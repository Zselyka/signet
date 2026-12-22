# -*- coding: utf-8 -*-
"""Local Llama commentary via Ollama.

Llama selects evidence for an already-completed classification. The local
renderer turns validated selections into explanations and safety advice.
"""
from __future__ import annotations

import json
import os
import re
import time
from dataclasses import dataclass
from urllib.parse import urlparse

import requests

OLLAMA_URL = "http://localhost:11434/api/generate"
DEFAULT_MODEL = "llama3.1:8b"
DEFAULT_TIMEOUT_SECONDS = 180

_NO_PROXY_MAP: dict[str, str | None] = {
    "http": None,
    "https": None,
    "all": None,
    "no_proxy": "localhost,127.0.0.1,::1,*",
}

_REFUSAL_RE = re.compile(
    r"\b(I can(?:not|'t) (?:provide|help|assist|create)|as an AI\b)", re.I)

_PROMPT = """Select the one or two most relevant numbered observations for
explaining a fixed email classification and choose one listed safety step.
If there are no observations, return an empty evidence list.
Return only JSON with evidence_ids and advice_id.

Classifier verdict: {verdict} (calibrated confidence {confidence:.2f})
Observations: {evidence}
Safety steps: {advice}"""

_SUBJECT_URGENCY = re.compile(r"\b(?:urgent|immediate(?:ly)?|overdue|(?:by|due) today)\b", re.I)
_INVOICE = re.compile(r"\binvoices?\b", re.I)
_PAYMENT = re.compile(r"\b(payments?|transfer(?:s|red|ring)?|bank(?:ing)? details)\b", re.I)
_CHANGED_DETAILS = re.compile(r"\b(?:new (?:bank )?account|updated banking details)\b", re.I)
PAYMENT_EVIDENCE_ID = 2
_ADVICE = {
    1: "Verify unexpected requests using contact details you already trust.",
    2: "Check payment details through a trusted contact before making any payment.",
}


def _selection_schema(observations: dict[int, str], advice: dict[int, str]) -> dict:
    evidence_item = {"type": "integer"}
    if observations:
        evidence_item["enum"] = list(observations)
    return {
        "type": "object",
        "required": ["evidence_ids", "advice_id"],
        "additionalProperties": False,
        "properties": {
            "evidence_ids": {
                "type": "array",
                "items": evidence_item,
                "minItems": min(1, len(observations)),
                "maxItems": min(2, len(observations)),
            },
            "advice_id": {"type": "integer", "enum": list(advice)},
        },
    }


def _observations(evidence_lines: list[str]) -> dict[int, str]:
    """Use recognised evidence fields and render only facts we can check."""
    observations = {}
    for line in evidence_lines:
        field, _, value = line.partition(":")
        if not value.strip():
            continue
        if field == "Subject" and _SUBJECT_URGENCY.search(value):
            observations[1] = "The subject uses urgency-related wording. Urgency can pressure recipients to act quickly."
        elif field == "Body (truncated)" and _PAYMENT.search(value):
            payment = ["The body includes payment-related wording."]
            if _INVOICE.search(value):
                payment.append("It refers to an invoice.")
            if _CHANGED_DETAILS.search(value):
                payment.append("It mentions new or updated account details.")
            observations[PAYMENT_EVIDENCE_ID] = " ".join(payment)
        elif field == "Reply-To differs from sender address":
            observations[3] = "The reply address differs from the sender address. A reply would go to a different address."
        elif field in (
            "Supplied Authentication-Results header (not independently verified)",
            "Authentication-Results",
        ):
            observations[4] = "The email supplies an authentication results header. Its contents are unverified."
        elif field == "Script notice":
            observations[5] = (
                "The message uses a predominantly non-Latin script, which is outside "
                "the English-only classifier training scope."
            )
    return observations


def _render_selection(raw: str, observations: dict[int, str], advice: dict[int, str]) -> str:
    selection = json.loads(raw)
    if not isinstance(selection, dict) or set(selection) != {"evidence_ids", "advice_id"}:
        raise ValueError("Unexpected selection fields")
    ids = selection["evidence_ids"]
    minimum, maximum = min(1, len(observations)), min(2, len(observations))
    if not isinstance(ids, list) or not minimum <= len(ids) <= maximum:
        raise ValueError("Unexpected number of evidence selections")
    if any(type(item) is not int or item not in observations for item in ids) or len(set(ids)) != len(ids):
        raise ValueError("Unknown or repeated evidence selection")
    advice_id = selection["advice_id"]
    if type(advice_id) is not int or advice_id not in advice:
        raise ValueError("Unknown safety advice")
    selected = [observations[item] for item in ids]
    if not selected:
        selected.append("Review the message in context.")
    return " ".join([*selected, advice[advice_id]])


@dataclass
class Commentary:
    text: str
    refused: bool
    model: str
    latency_s: float
    tokens_per_s: float | None
    error: str | None = None

    @property
    def ok(self) -> bool:
        return bool(self.text) and not self.refused and self.error is None


def _require_loopback_endpoint(url: str) -> None:
    if not isinstance(url, str) or not url:
        raise RuntimeError("Commentary endpoint must be a loopback URL.")
    if "\\" in url or any(
        ch.isspace() or ord(ch) < 0x20 or 0x7F <= ord(ch) <= 0x9F
        for ch in url
    ):
        raise RuntimeError("Commentary endpoint must be a loopback URL.")
    try:
        parsed = urlparse(url)
        _ = parsed.port
    except ValueError as exc:
        raise RuntimeError("Commentary endpoint must be a loopback URL.") from exc
    if (
        parsed.username is not None
        or parsed.password is not None
        or "@" in parsed.netloc
    ):
        raise RuntimeError("Commentary endpoint must be a loopback URL.")
    if parsed.scheme not in {"http", "https"} or parsed.hostname not in {
        "localhost",
        "127.0.0.1",
        "::1",
    }:
        raise RuntimeError("Commentary endpoint must be a loopback URL.")


def generate(verdict_display: str, confidence: float, evidence_lines: list[str],
             model: str | None = None, timeout_s: int = DEFAULT_TIMEOUT_SECONDS) -> Commentary:
    _require_loopback_endpoint(OLLAMA_URL)
    if model is None:
        model = os.environ.get("PHISHING_OLLAMA_MODEL") or DEFAULT_MODEL
    observations = _observations(evidence_lines)
    advice = _ADVICE if PAYMENT_EVIDENCE_ID in observations else {1: _ADVICE[1]}
    prompt = _PROMPT.format(
        verdict=verdict_display, confidence=confidence,
        evidence=json.dumps(observations), advice=json.dumps(advice),
    )
    options = {"temperature": 0, "num_predict": 100}
    if os.environ.get("PHISHING_OLLAMA_USE_MMAP") == "1":
        options["use_mmap"] = True
    t0 = time.perf_counter()
    try:
        r = requests.post(
            OLLAMA_URL,
            timeout=timeout_s,
            json={
                "model": model, "prompt": prompt, "stream": False,
                "format": _selection_schema(observations, advice),
                "options": options,
            },
            allow_redirects=False,
            proxies=dict(_NO_PROXY_MAP),
        )
        if 300 <= r.status_code < 400:
            raise requests.RequestException("Ollama redirects are not permitted")
        r.raise_for_status()
        data = r.json()
    except (requests.RequestException, ValueError) as exc:
        return Commentary(
            text="",
            refused=False,
            model=model,
            latency_s=round(time.perf_counter() - t0, 2),
            tokens_per_s=None,
            error=f"Commentary unavailable: {exc.__class__.__name__}",
        )
    if not isinstance(data, dict):
        return Commentary(
            text="",
            refused=False,
            model=model,
            latency_s=round(time.perf_counter() - t0, 2),
            tokens_per_s=None,
            error="Commentary unavailable: invalid Ollama response",
        )
    raw = data.get("response", "")
    text, error = "", None
    refused = isinstance(raw, str) and bool(_REFUSAL_RE.search(raw))
    if not isinstance(raw, str):
        error = "Commentary unavailable: invalid evidence selection"
    elif not raw.strip():
        error = "Commentary unavailable: empty Ollama response"
    elif not refused:
        try:
            text = _render_selection(raw, observations, advice)
        except ValueError:
            error = "Commentary unavailable: invalid evidence selection"
    tps = None
    duration = data.get("eval_duration")
    count = data.get("eval_count")
    if (
        isinstance(duration, (int, float))
        and duration > 0
        and isinstance(count, (int, float))
    ):
        tps = round(count / (duration / 1e9), 1)
    return Commentary(
        text=text,
        refused=refused,
        model=model,
        latency_s=round(time.perf_counter() - t0, 2),
        tokens_per_s=tps,
        error=error,
    )
