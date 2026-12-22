# -*- coding: utf-8 -*-
"""Authenticated loopback HTTP bridge for the optional Chrome MV3 extension.

Strictly a decoupled post-core enhancement under ``system/extension/``:
- Pure Python 3.10+ stdlib HTTP server (zero new dependencies).
- Binds exclusively to ``127.0.0.1`` (refuses any non-loopback host).
- Enforces exact ``Host`` header (DNS rebinding guard), strict
  ``chrome-extension://`` ``Origin`` validation (with optional extension ID
  pinning), and constant-time ``X-FYP-Token`` authentication.
- Keeps completed ``AnalysisResult`` objects in a bounded RAM-only cache
  (never written to disk) and enforces SHA-256 verdict invariance across
  the two-stage ``/api/v1/classify`` -> ``/api/v1/commentary`` workflow.
"""
from __future__ import annotations

import argparse
import base64
import binascii
from collections import OrderedDict
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import secrets
import signal
import socket
import sys
import threading
import time
from typing import Any

_EXT_DIR = Path(__file__).resolve().parent
_SRC_DIR = _EXT_DIR.parent / "src"
for _path_str in (str(_EXT_DIR), str(_SRC_DIR)):
    if _path_str not in sys.path:
        sys.path.insert(0, _path_str)

from email_input import InputValidationError, MAX_EML_BYTES as _CORE_MAX_EML_BYTES  # noqa: E402
import workbench_config  # noqa: E402

API_VERSION = "v1"
BRAND_NAME = "Signet"
DESKTOP_ORIGIN = "signet-desktop://app"
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8511
MIN_UNPRIVILEGED_PORT = 1024
MAX_PORT = 65535
MAX_PAYLOAD_BYTES = 220_000
MAX_EML_BYTES = _CORE_MAX_EML_BYTES  # 5 * 1024 * 1024 (aligned with system/src/email_input.py)
MAX_EML_PAYLOAD_BYTES = 7_200_000
MAX_CONTENT_LENGTH_DIGITS = 10
REQUEST_TIMEOUT_SECONDS = 30
MAX_CACHE_ENTRIES = 16
MIN_TOKEN_LENGTH = 32

LEGITIMATE_LABEL = "legitimate email"
LOWER_RESEMBLANCE_LABEL = "phishing with lower AI-text resemblance"
HIGHER_RESEMBLANCE_LABEL = "phishing with higher AI-text resemblance"
UNCERTAIN_OUTCOME = "uncertain/manual review"
LABELS = (
    LEGITIMATE_LABEL,
    LOWER_RESEMBLANCE_LABEL,
    HIGHER_RESEMBLANCE_LABEL,
)

CAVEATS = (
    "AI-text resemblance reflects similarity to the research training groups "
    "and is never proof of authorship.",
    "Webmail DOM extraction excludes raw SMTP and Authentication-Results "
    "headers. Upload the full .eml file in Signet Desktop or the Streamlit app "
    "for header inspection.",
)
EML_CAVEATS = (
    "AI-text resemblance reflects similarity to the research training groups "
    "and is never proof of authorship.",
    "Supplied SMTP and Authentication-Results headers from the .eml file are "
    "parsed locally for inspection and are not independently verified against "
    "external DNS or mail servers.",
)

_EXTENSION_ID_RE = re.compile(r"\A[a-p]{32}\Z")
_EXTENSION_ORIGIN_RE = re.compile(r"\Achrome-extension://([a-p]{32})\Z")
_INSTANCE_ID_RE = re.compile(r"\A[A-Za-z0-9_-]{8,64}\Z")
_SUBJECT_NEWLINE_RE = re.compile(r"[\r\n\u2028\u2029]+")
_BENIGN_CLIENT_DISCONNECT_ERRORS = (
    BrokenPipeError,
    ConnectionResetError,
    ConnectionAbortedError,
    TimeoutError,
)
_CLASSIFY_ALLOWED_KEYS = frozenset({
    "subject",
    "body_text",
    "sender_display",
    "sender_email",
    "source_client",
})
_ALLOWED_SOURCE_CLIENTS = frozenset({
    "",
    "gmail",
    "outlook_web",
    "selection",
    "generic",
})
MAX_SENDER_DISPLAY_CHARS = 256
MAX_SENDER_EMAIL_CHARS = 254
_CLASSIFY_EML_ALLOWED_KEYS = frozenset({"eml_base64", "filename"})
_COMMENTARY_ALLOWED_KEYS = frozenset({"analysis_id"})
_DESKTOP_ONLY_ROUTES = frozenset({
    "/api/v1/history",
    "/api/v1/history/clear",
})
_KNOWN_ROUTES = frozenset({
    "/api/v1/health",
    "/api/v1/classify",
    "/api/v1/classify-eml",
    "/api/v1/commentary",
    "/api/v1/history",
    "/api/v1/history/clear",
})


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def validate_bind_host(host: str) -> str:
    """Permit exclusively the IPv4 loopback address 127.0.0.1."""
    if not isinstance(host, str) or host != "127.0.0.1":
        raise ValueError(
            "Bridge bind host must be strictly '127.0.0.1' (non-loopback hosts "
            "and hostnames are refused)."
        )
    return host


def validate_port(port: int, *, allow_ephemeral: bool = True) -> int:
    """Validate TCP bind port (1024..65535, plus 0 when ephemeral ports are allowed)."""
    if isinstance(port, bool) or not isinstance(port, int):
        raise ValueError("Bridge port must be an integer.")
    if allow_ephemeral and port == 0:
        return port
    if not MIN_UNPRIVILEGED_PORT <= port <= MAX_PORT:
        raise ValueError(
            f"Bridge port must be between {MIN_UNPRIVILEGED_PORT} and {MAX_PORT}."
        )
    return port


def validate_token(token: str) -> str:
    """Validate the per-session authentication token."""
    if not isinstance(token, str):
        raise ValueError("Bridge session token must be a string.")
    if len(token) < MIN_TOKEN_LENGTH:
        raise ValueError(
            f"Bridge session token must be at least {MIN_TOKEN_LENGTH} characters."
        )
    if token.strip() != token or any(ord(ch) < 33 or ord(ch) > 126 for ch in token):
        raise ValueError(
            "Bridge session token must contain printable ASCII characters without spaces."
        )
    return token


def validate_extension_id(extension_id: str) -> str:
    """Validate a Chrome extension ID (32 lowercase characters from a to p)."""
    if not isinstance(extension_id, str) or not _EXTENSION_ID_RE.match(extension_id):
        raise ValueError(
            "Chrome extension ID must match exactly 32 lowercase letters in [a-p]."
        )
    return extension_id


def validate_instance_id(instance_id: str) -> str:
    """Validate a per-launch bridge instance identifier."""
    if not isinstance(instance_id, str) or not _INSTANCE_ID_RE.match(instance_id):
        raise ValueError(
            "Bridge instance ID must be 8 to 64 ASCII letters, digits, hyphens, or underscores."
        )
    return instance_id


def validate_origin(
    origin: str | None,
    allowed_extension_id: str | None,
    *,
    allow_desktop_origin: bool = False,
) -> str | None:
    """Return validated authorised origin or None if rejected."""
    if not isinstance(origin, str):
        return None
    if allow_desktop_origin and origin == DESKTOP_ORIGIN:
        return DESKTOP_ORIGIN
    match = _EXTENSION_ORIGIN_RE.match(origin)
    if not match:
        return None
    ext_id = match.group(1)
    if allowed_extension_id is not None:
        if not hmac.compare_digest(
            ext_id.encode("ascii"),
            allowed_extension_id.encode("ascii"),
        ):
            return None
    return origin


def serialize_evidence(evidence: Any) -> dict[str, Any]:
    """Serialise an EmailEvidence object for workbench presentation."""
    raw_notes = getattr(evidence, "notes", ()) or ()
    notes = [str(item) for item in raw_notes]
    from_addr = str(getattr(evidence, "from_addr", "") or "")
    reply_to = str(getattr(evidence, "reply_to", "") or "")
    reply_to_differs_attr = getattr(evidence, "reply_to_differs", None)
    if isinstance(reply_to_differs_attr, bool):
        reply_to_differs = reply_to_differs_attr
    else:
        reply_to_differs = bool(from_addr and reply_to and reply_to != from_addr)
    received_raw = getattr(evidence, "received_count", 0)
    received_count = (
        int(received_raw)
        if isinstance(received_raw, int) and not isinstance(received_raw, bool)
        else 0
    )
    return {
        "source": str(getattr(evidence, "source", "") or ""),
        "subject": str(getattr(evidence, "subject", "") or ""),
        "body_text": str(getattr(evidence, "body_text", "") or ""),
        "from_display": str(getattr(evidence, "from_display", "") or ""),
        "from_addr": from_addr,
        "reply_to": reply_to,
        "reply_to_differs": reply_to_differs,
        "authentication_results": str(getattr(evidence, "authentication_results", "") or ""),
        "received_count": received_count,
        "notes": notes,
    }


def combine_subject_and_body(subject: str, body_text: str) -> str:
    """Combine subject and body safely for Pipeline.analyse_text().

    Newlines in ``subject`` are collapsed to single spaces so the ``Subject:``
    header remains strictly on line 1 for ``email_input.from_pasted_text``.
    """
    clean_subject = _SUBJECT_NEWLINE_RE.sub(" ", subject).strip()
    if clean_subject:
        return f"Subject: {clean_subject}\n{body_text}"
    return body_text


def serialize_classification(classification: Any) -> dict[str, Any]:
    """Serialise a frozen Classification object preserving exact research labels."""
    raw_probs = classification.probabilities
    missing = [label for label in LABELS if label not in raw_probs]
    if missing:
        raise ValueError(f"Classification missing required label probabilities: {missing}")
    probabilities = {label: float(raw_probs[label]) for label in LABELS}
    display_fn = getattr(classification, "display_verdict", None)
    display_verdict = str(display_fn()) if callable(display_fn) else str(classification.verdict)
    return {
        "verdict": str(classification.verdict),
        "display_verdict": display_verdict,
        "confidence": float(classification.confidence),
        "probabilities": probabilities,
        "overall_phishing_probability": float(classification.overall_phishing_probability),
        "phishing_subclass_margin": float(classification.phishing_subclass_margin),
        "decision_reason": str(classification.decision_reason),
        "trained": bool(classification.trained),
        "temperature": float(classification.temperature),
        "legitimate_threshold": float(classification.legitimate_threshold),
        "phishing_threshold": float(classification.phishing_threshold),
        "subclass_margin_threshold": float(classification.subclass_margin_threshold),
        "latency_ms": float(classification.latency_ms),
    }


def compute_classification_sha256(classification_dict: dict[str, Any]) -> str:
    """Compute a deterministic 64-character SHA-256 digest over a classification dict."""
    canonical = json.dumps(
        classification_dict,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def serialize_commentary(commentary: Any) -> dict[str, Any]:
    """Serialise a Commentary object into the bridge response contract."""
    text = str(getattr(commentary, "text", "") or "")
    refused = bool(getattr(commentary, "refused", False))
    error_val = getattr(commentary, "error", None)
    error = str(error_val) if error_val is not None else None
    ok_attr = getattr(commentary, "ok", None)
    ok = bool(ok_attr) if ok_attr is not None else (bool(text) and not refused and error is None)
    tps = getattr(commentary, "tokens_per_s", None)
    return {
        "ok": ok,
        "text": text,
        "refused": refused,
        "model": str(getattr(commentary, "model", "") or ""),
        "latency_s": float(getattr(commentary, "latency_s", 0.0)),
        "tokens_per_s": float(tps) if isinstance(tps, (int, float)) and not isinstance(tps, bool) else None,
        "error": error,
    }


def build_pipeline(
    model_dir: str | None = None,
    commentary_model: str | None = None,
):
    """Lazily instantiate the frozen core Pipeline."""
    from classifier import LABELS as CLASSIFIER_LABELS
    from pipeline import Pipeline

    if tuple(CLASSIFIER_LABELS) != LABELS:
        raise RuntimeError("Core classifier research labels do not match bridge contract.")
    return Pipeline(model_dir=model_dir, commentary_model=commentary_model)


@dataclass
class _CachedAnalysis:
    result: Any
    classification_sha256: str
    analysis_id: str = ""
    created_at_utc: str = ""
    source_origin: str = "extension"
    input_mode: str = "text"
    filename: str | None = None
    commentary: dict[str, Any] | None = None
    webmail_sender: dict[str, str] | None = None


def serialize_history_entry(entry: _CachedAnalysis) -> dict[str, Any]:
    """Serialise a cached RAM-only session history entry for Signet Desktop."""
    evidence = (
        serialize_evidence(entry.result.evidence)
        if hasattr(entry.result, "evidence") and entry.result.evidence is not None
        else None
    )
    return {
        "analysis_id": entry.analysis_id,
        "created_at_utc": entry.created_at_utc,
        "source_origin": entry.source_origin,
        "input_mode": entry.input_mode,
        "filename": entry.filename,
        "classification": serialize_classification(entry.result.classification),
        "classification_sha256": entry.classification_sha256,
        "evidence": evidence,
        "commentary": dict(entry.commentary) if entry.commentary is not None else None,
        "webmail_sender": dict(entry.webmail_sender) if entry.webmail_sender else None,
    }


class BoundedAnalysisCache:
    """Thread-safe RAM-only LRU cache for frozen AnalysisResult objects."""

    def __init__(self, max_entries: int = MAX_CACHE_ENTRIES):
        if isinstance(max_entries, bool) or not isinstance(max_entries, int) or max_entries < 1:
            raise ValueError("max_entries must be a positive integer.")
        self._max_entries = max_entries
        self._lock = threading.Lock()
        self._items: OrderedDict[str, _CachedAnalysis] = OrderedDict()
        self._revision = 0

    @property
    def max_entries(self) -> int:
        return self._max_entries

    @property
    def revision(self) -> int:
        with self._lock:
            return self._revision

    def put(
        self,
        result: Any,
        classification_sha256: str,
        *,
        source_origin: str = "extension",
        input_mode: str = "text",
        filename: str | None = None,
        webmail_sender: dict[str, str] | None = None,
    ) -> str:
        analysis_id = secrets.token_urlsafe(16)
        created_at_utc = _utc_now_iso()
        sender_copy = dict(webmail_sender) if webmail_sender else None
        with self._lock:
            self._items[analysis_id] = _CachedAnalysis(
                result=result,
                classification_sha256=classification_sha256,
                analysis_id=analysis_id,
                created_at_utc=created_at_utc,
                source_origin=source_origin,
                input_mode=input_mode,
                filename=filename,
                commentary=None,
                webmail_sender=sender_copy,
            )
            self._items.move_to_end(analysis_id)
            while len(self._items) > self._max_entries:
                self._items.popitem(last=False)
            self._revision += 1
        return analysis_id

    def get(self, analysis_id: str) -> _CachedAnalysis | None:
        with self._lock:
            entry = self._items.get(analysis_id)
            if entry is not None:
                self._items.move_to_end(analysis_id)
            return entry

    def set_commentary(self, analysis_id: str, commentary: dict[str, Any]) -> bool:
        with self._lock:
            entry = self._items.get(analysis_id)
            if entry is None:
                return False
            entry.commentary = dict(commentary)
            self._revision += 1
            return True

    def snapshot(self) -> tuple[list[_CachedAnalysis], int]:
        """Return a consistent copy of entries (newest first) and the current revision."""
        with self._lock:
            entries = [
                _CachedAnalysis(
                    result=entry.result,
                    classification_sha256=entry.classification_sha256,
                    analysis_id=entry.analysis_id,
                    created_at_utc=entry.created_at_utc,
                    source_origin=entry.source_origin,
                    input_mode=entry.input_mode,
                    filename=entry.filename,
                    commentary=dict(entry.commentary) if entry.commentary is not None else None,
                    webmail_sender=dict(entry.webmail_sender) if entry.webmail_sender is not None else None,
                )
                for entry in reversed(self._items.values())
            ]
            return entries, self._revision

    def list_entries(self) -> list[_CachedAnalysis]:
        entries, _ = self.snapshot()
        return entries

    def clear(self) -> int:
        with self._lock:
            count = len(self._items)
            self._items.clear()
            self._revision += 1
            return count

    def __len__(self) -> int:
        with self._lock:
            return len(self._items)


class BridgeRequestHandler(BaseHTTPRequestHandler):
    """Security-hardened request handler for the local extension bridge."""

    protocol_version = "HTTP/1.1"
    server_version = "FYP-Local-Bridge"
    sys_version = ""
    timeout = REQUEST_TIMEOUT_SECONDS

    def log_message(self, format: str, *args: Any) -> None:
        """Suppress default stderr request logs to avoid recording sensitive headers/paths."""
        return

    def _send_security_headers(self, validated_origin: str | None) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        if validated_origin is not None:
            self.send_header("Access-Control-Allow-Origin", validated_origin)
            self.send_header("Vary", "Origin")

    def _send_json(
        self,
        status: int,
        payload: dict[str, Any],
        *,
        validated_origin: str | None = None,
        extra_headers: dict[str, str] | None = None,
        close_connection: bool = False,
    ) -> None:
        is_head = self.command == "HEAD"
        body = b"" if is_head else json.dumps(payload, ensure_ascii=False, allow_nan=False).encode("utf-8")
        if close_connection:
            self.close_connection = True
        self.send_response(status)
        self._send_security_headers(validated_origin)
        if extra_headers:
            for key, value in extra_headers.items():
                self.send_header(key, value)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        if close_connection:
            self.send_header("Connection", "close")
        self.end_headers()
        if not is_head:
            self.wfile.write(body)

    def _send_preflight_ok(self, validated_origin: str) -> None:
        self.send_response(204)
        self._send_security_headers(validated_origin)
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, X-FYP-Token")
        self.send_header("Access-Control-Max-Age", "600")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _validate_peer_host_origin(self) -> str | None:
        """Enforce loopback peer, exact Host header, and strict chrome-extension Origin.

        Returns the validated Origin string on success, or sends a 403 JSON
        response with NO Access-Control-Allow-Origin header and returns None.
        """
        peer_ip = self.client_address[0] if self.client_address else ""
        if peer_ip != "127.0.0.1":
            self._send_json(
                403,
                {"error": "Forbidden: non-loopback client address."},
                validated_origin=None,
                close_connection=True,
            )
            return None

        expected_host = f"127.0.0.1:{self.server.server_port}"
        host_headers = self.headers.get_all("Host") or []
        if len(host_headers) != 1 or host_headers[0] != expected_host:
            self._send_json(
                403,
                {"error": "Forbidden: invalid Host header."},
                validated_origin=None,
                close_connection=True,
            )
            return None

        origin_headers = self.headers.get_all("Origin") or []
        if len(origin_headers) != 1:
            self._send_json(
                403,
                {"error": "Forbidden: missing or duplicate Origin header."},
                validated_origin=None,
                close_connection=True,
            )
            return None

        validated_origin = validate_origin(
            origin_headers[0],
            self.server.allowed_extension_id,
            allow_desktop_origin=self.server.allow_desktop_origin,
        )
        if validated_origin is None:
            error_msg = (
                "Forbidden: Origin is not an authorised Signet client."
                if self.server.allow_desktop_origin
                else "Forbidden: Origin is not an authorised Chrome extension."
            )
            self._send_json(
                403,
                {"error": error_msg},
                validated_origin=None,
                close_connection=True,
            )
            return None

        return validated_origin

    def _validate_token(self, validated_origin: str) -> bool:
        token_headers = self.headers.get_all("X-FYP-Token") or []
        if len(token_headers) != 1:
            self._send_json(
                401,
                {"error": "Unauthorised: missing X-FYP-Token header."},
                validated_origin=validated_origin,
                close_connection=True,
            )
            return False
        provided = token_headers[0]
        if not hmac.compare_digest(
            provided.encode("utf-8"),
            self.server.token.encode("utf-8"),
        ):
            self._send_json(
                401,
                {"error": "Unauthorised: invalid X-FYP-Token."},
                validated_origin=validated_origin,
                close_connection=True,
            )
            return False
        return True

    def _read_json_object(
        self,
        validated_origin: str,
        *,
        max_bytes: int = MAX_PAYLOAD_BYTES,
    ) -> dict[str, Any] | None:
        if self.headers.get_all("Transfer-Encoding"):
            self._send_json(
                400,
                {"error": "Transfer-Encoding is not permitted. Send an explicit Content-Length."},
                validated_origin=validated_origin,
                close_connection=True,
            )
            return None
        length_headers = self.headers.get_all("Content-Length") or []
        if len(length_headers) == 0:
            self._send_json(
                411,
                {"error": "Content-Length header is required."},
                validated_origin=validated_origin,
                close_connection=True,
            )
            return None
        if len(length_headers) > 1:
            self._send_json(
                400,
                {"error": "Duplicate Content-Length header is not permitted."},
                validated_origin=validated_origin,
                close_connection=True,
            )
            return None
        raw_length = length_headers[0].strip()
        if not (raw_length.isascii() and raw_length.isdigit()):
            self._send_json(
                400,
                {"error": "Invalid Content-Length header."},
                validated_origin=validated_origin,
                close_connection=True,
            )
            return None
        if len(raw_length) > MAX_CONTENT_LENGTH_DIGITS:
            self._send_json(
                413,
                {
                    "error": (
                        f"Payload exceeds maximum allowed size of "
                        f"{max_bytes:,} bytes."
                    )
                },
                validated_origin=validated_origin,
                close_connection=True,
            )
            return None
        content_length = int(raw_length)
        if content_length > max_bytes:
            self._send_json(
                413,
                {
                    "error": (
                        f"Payload exceeds maximum allowed size of "
                        f"{max_bytes:,} bytes."
                    )
                },
                validated_origin=validated_origin,
                close_connection=True,
            )
            return None

        content_type_headers = self.headers.get_all("Content-Type") or []
        if len(content_type_headers) != 1:
            self._send_json(
                415,
                {"error": "Content-Type must be application/json."},
                validated_origin=validated_origin,
                close_connection=True,
            )
            return None
        media_type = content_type_headers[0].split(";", 1)[0].strip().lower()
        if media_type != "application/json":
            self._send_json(
                415,
                {"error": "Content-Type must be application/json."},
                validated_origin=validated_origin,
                close_connection=True,
            )
            return None

        raw_body = self.rfile.read(content_length) if content_length > 0 else b""
        if len(raw_body) != content_length:
            self._send_json(
                400,
                {"error": "Incomplete request body."},
                validated_origin=validated_origin,
                close_connection=True,
            )
            return None

        try:
            decoded = raw_body.decode("utf-8")
        except UnicodeDecodeError:
            self._send_json(
                400,
                {"error": "Request body must be valid UTF-8."},
                validated_origin=validated_origin,
                close_connection=True,
            )
            return None

        def _reject_constant(token: str) -> Any:
            raise ValueError(f"Unsupported JSON constant: {token}")

        try:
            parsed = json.loads(decoded, parse_constant=_reject_constant)
        except (ValueError, RecursionError):
            self._send_json(
                400,
                {"error": "Request body must be valid strict JSON."},
                validated_origin=validated_origin,
                close_connection=True,
            )
            return None

        if not isinstance(parsed, dict):
            self._send_json(
                400,
                {"error": "JSON payload must be an object."},
                validated_origin=validated_origin,
                close_connection=True,
            )
            return None
        return parsed

    def _require_desktop_origin(self, validated_origin: str) -> bool:
        if not (self.server.allow_desktop_origin and validated_origin == DESKTOP_ORIGIN):
            self._send_json(
                403,
                {"error": "Forbidden: session history endpoints are restricted to Signet Desktop."},
                validated_origin=None,
                close_connection=True,
            )
            return False
        return True

    def _read_empty_json_object(self, validated_origin: str) -> bool:
        payload = self._read_json_object(validated_origin)
        if payload is None:
            return False
        if payload:
            unknown_keys = sorted(payload.keys())
            self._send_json(
                400,
                {"error": f"Unknown payload field(s): {', '.join(unknown_keys)}."},
                validated_origin=validated_origin,
            )
            return False
        return True

    def do_OPTIONS(self) -> None:
        validated_origin = self._validate_peer_host_origin()
        if validated_origin is None:
            return
        if self.path not in _KNOWN_ROUTES:
            self._send_json(
                404,
                {"error": "Unknown API endpoint."},
                validated_origin=validated_origin,
            )
            return
        if self.path in _DESKTOP_ONLY_ROUTES:
            if not self._require_desktop_origin(validated_origin):
                return
        self._send_preflight_ok(validated_origin)

    def do_GET(self) -> None:
        validated_origin = self._validate_peer_host_origin()
        if validated_origin is None:
            return
        if self.path in _DESKTOP_ONLY_ROUTES:
            if not self._require_desktop_origin(validated_origin):
                return
        if not self._validate_token(validated_origin):
            return
        self.server.record_authenticated_origin(validated_origin)
        if self.path == "/api/v1/health":
            self._handle_health(validated_origin)
            return
        if self.path in _KNOWN_ROUTES:
            self._send_json(
                405,
                {"error": "Method not allowed for this endpoint."},
                validated_origin=validated_origin,
                extra_headers={"Allow": "POST, OPTIONS"},
            )
            return
        self._send_json(
            404,
            {"error": "Unknown API endpoint."},
            validated_origin=validated_origin,
        )

    def do_POST(self) -> None:
        validated_origin = self._validate_peer_host_origin()
        if validated_origin is None:
            return
        if self.path in _DESKTOP_ONLY_ROUTES:
            if not self._require_desktop_origin(validated_origin):
                return
        if not self._validate_token(validated_origin):
            return
        self.server.record_authenticated_origin(validated_origin)
        if self.path == "/api/v1/health":
            self._handle_health_post(validated_origin)
            return
        if self.path == "/api/v1/classify":
            self._handle_classify(validated_origin)
            return
        if self.path == "/api/v1/classify-eml":
            self._handle_classify_eml(validated_origin)
            return
        if self.path == "/api/v1/commentary":
            self._handle_commentary(validated_origin)
            return
        if self.path == "/api/v1/history":
            self._handle_history(validated_origin)
            return
        if self.path == "/api/v1/history/clear":
            self._handle_history_clear(validated_origin)
            return
        self._send_json(
            404,
            {"error": "Unknown API endpoint."},
            validated_origin=validated_origin,
            close_connection=True,
        )

    def _reject_unsupported_method(self) -> None:
        validated_origin = self._validate_peer_host_origin()
        if validated_origin is None:
            return
        if self.path in _DESKTOP_ONLY_ROUTES:
            if not self._require_desktop_origin(validated_origin):
                return
        self._send_json(
            405,
            {"error": "HTTP method not allowed."},
            validated_origin=validated_origin,
            extra_headers={"Allow": "GET, POST, OPTIONS"},
            close_connection=True,
        )

    do_PUT = _reject_unsupported_method
    do_DELETE = _reject_unsupported_method
    do_PATCH = _reject_unsupported_method
    do_HEAD = _reject_unsupported_method

    def _handle_health_post(self, validated_origin: str) -> None:
        if not self._read_empty_json_object(validated_origin):
            return
        self._handle_health(validated_origin)

    def _handle_health(self, validated_origin: str) -> None:
        clf = self.server.pipeline.classifier
        self._send_json(
            200,
            {
                "status": "ok",
                "brand": BRAND_NAME,
                "instance_id": self.server.instance_id,
                "cache_revision": self.server.cache.revision,
                "trained": bool(clf.trained),
                "temperature": float(clf.temperature),
                "legitimate_threshold": float(clf.legitimate_threshold),
                "phishing_threshold": float(clf.phishing_threshold),
                "subclass_margin_threshold": float(clf.subclass_margin_threshold),
                "pinned_extension_id": self.server.allowed_extension_id is not None,
                "pinned_extension_id_value": self.server.allowed_extension_id,
                "last_seen_extension_id": self.server.last_seen_extension_id,
                "allow_desktop_origin": bool(self.server.allow_desktop_origin),
                "version": API_VERSION,
            },
            validated_origin=validated_origin,
        )

    def _handle_classify(self, validated_origin: str) -> None:
        payload = self._read_json_object(validated_origin)
        if payload is None:
            return

        unknown_keys = sorted(set(payload.keys()) - _CLASSIFY_ALLOWED_KEYS)
        if unknown_keys:
            self._send_json(
                400,
                {"error": f"Unknown payload field(s): {', '.join(unknown_keys)}."},
                validated_origin=validated_origin,
            )
            return

        subject = payload.get("subject", "")
        body_text = payload.get("body_text", "")
        if not isinstance(subject, str) or not isinstance(body_text, str):
            self._send_json(
                400,
                {"error": "Fields 'subject' and 'body_text' must be strings."},
                validated_origin=validated_origin,
            )
            return

        if not subject.strip() and not body_text.strip():
            self._send_json(
                400,
                {"error": "At least one of 'subject' or 'body_text' must be non-empty."},
                validated_origin=validated_origin,
            )
            return

        raw_sender_display = payload.get("sender_display", "")
        raw_sender_email = payload.get("sender_email", "")
        raw_source_client = payload.get("source_client", "")
        if (
            not isinstance(raw_sender_display, str)
            or not isinstance(raw_sender_email, str)
            or not isinstance(raw_source_client, str)
        ):
            self._send_json(
                400,
                {"error": "Optional metadata fields 'sender_display', 'sender_email', and 'source_client' must be strings."},
                validated_origin=validated_origin,
            )
            return

        clean_sender_display = _SUBJECT_NEWLINE_RE.sub(" ", raw_sender_display).strip()
        clean_sender_email = _SUBJECT_NEWLINE_RE.sub(" ", raw_sender_email).strip()
        clean_source_client = raw_source_client.strip().lower()
        if len(clean_sender_display) > MAX_SENDER_DISPLAY_CHARS:
            self._send_json(
                400,
                {"error": f"Field 'sender_display' exceeds {MAX_SENDER_DISPLAY_CHARS} characters."},
                validated_origin=validated_origin,
            )
            return
        if len(clean_sender_email) > MAX_SENDER_EMAIL_CHARS:
            self._send_json(
                400,
                {"error": f"Field 'sender_email' exceeds {MAX_SENDER_EMAIL_CHARS} characters."},
                validated_origin=validated_origin,
            )
            return
        if clean_source_client not in _ALLOWED_SOURCE_CLIENTS:
            self._send_json(
                400,
                {"error": "Field 'source_client' is not in the approved allowlist."},
                validated_origin=validated_origin,
            )
            return

        webmail_sender: dict[str, str] | None = None
        if clean_sender_display or clean_sender_email or clean_source_client:
            webmail_sender = {
                "from_display": clean_sender_display,
                "from_addr": clean_sender_email,
                "source_client": clean_source_client,
            }

        # Display-only webmail metadata is NEVER passed to DistilBERT or Llama.
        combined = combine_subject_and_body(subject, body_text)
        try:
            with self.server.classify_lock:
                result = self.server.pipeline.analyse_text(combined, with_commentary=False)
        except InputValidationError as exc:
            self._send_json(
                400,
                {"error": str(exc)},
                validated_origin=validated_origin,
            )
            return
        except Exception:
            self._send_json(
                500,
                {"error": "Local classification failed unexpectedly."},
                validated_origin=validated_origin,
            )
            return

        classification_dict = serialize_classification(result.classification)
        classification_sha256 = compute_classification_sha256(classification_dict)
        source_origin = "desktop" if validated_origin == DESKTOP_ORIGIN else "extension"
        analysis_id = self.server.cache.put(
            result,
            classification_sha256,
            source_origin=source_origin,
            input_mode="text",
            filename=None,
            webmail_sender=webmail_sender if source_origin == "extension" else None,
        )

        response_payload: dict[str, Any] = {
            "analysis_id": analysis_id,
            "classification": classification_dict,
            "classification_sha256": classification_sha256,
            "caveats": list(CAVEATS),
        }
        if hasattr(result, "evidence") and result.evidence is not None:
            response_payload["evidence"] = serialize_evidence(result.evidence)

        self._send_json(
            200,
            response_payload,
            validated_origin=validated_origin,
        )

    def _handle_classify_eml(self, validated_origin: str) -> None:
        payload = self._read_json_object(
            validated_origin,
            max_bytes=MAX_EML_PAYLOAD_BYTES,
        )
        if payload is None:
            return

        unknown_keys = sorted(set(payload.keys()) - _CLASSIFY_EML_ALLOWED_KEYS)
        if unknown_keys:
            self._send_json(
                400,
                {"error": f"Unknown payload field(s): {', '.join(unknown_keys)}."},
                validated_origin=validated_origin,
            )
            return

        filename_val = payload.get("filename")
        if filename_val is not None:
            if not isinstance(filename_val, str):
                self._send_json(
                    400,
                    {"error": "Optional field 'filename' must be a string."},
                    validated_origin=validated_origin,
                )
                return
        clean_filename = filename_val.strip() if isinstance(filename_val, str) else None

        eml_base64 = payload.get("eml_base64")
        if not isinstance(eml_base64, str) or not eml_base64 or not eml_base64.isascii():
            self._send_json(
                400,
                {"error": "Field 'eml_base64' must be a non-empty ASCII base64 string."},
                validated_origin=validated_origin,
            )
            return

        try:
            raw_bytes = base64.b64decode(eml_base64, validate=True)
        except (binascii.Error, ValueError):
            self._send_json(
                400,
                {"error": "Field 'eml_base64' is not valid base64 data."},
                validated_origin=validated_origin,
            )
            return

        if not raw_bytes:
            self._send_json(
                400,
                {"error": "Decoded .eml file must not be empty."},
                validated_origin=validated_origin,
            )
            return

        if len(raw_bytes) > MAX_EML_BYTES:
            self._send_json(
                413,
                {
                    "error": (
                        f"Decoded .eml file exceeds maximum allowed size of "
                        f"{MAX_EML_BYTES:,} bytes."
                    )
                },
                validated_origin=validated_origin,
                close_connection=True,
            )
            return

        try:
            with self.server.classify_lock:
                result = self.server.pipeline.analyse_eml(raw_bytes, with_commentary=False)
        except InputValidationError as exc:
            self._send_json(
                400,
                {"error": str(exc)},
                validated_origin=validated_origin,
            )
            return
        except Exception:
            self._send_json(
                500,
                {"error": "Local .eml classification failed unexpectedly."},
                validated_origin=validated_origin,
            )
            return

        classification_dict = serialize_classification(result.classification)
        classification_sha256 = compute_classification_sha256(classification_dict)
        source_origin = "desktop" if validated_origin == DESKTOP_ORIGIN else "extension"
        analysis_id = self.server.cache.put(
            result,
            classification_sha256,
            source_origin=source_origin,
            input_mode="eml",
            filename=clean_filename or None,
        )

        self._send_json(
            200,
            {
                "analysis_id": analysis_id,
                "classification": classification_dict,
                "classification_sha256": classification_sha256,
                "evidence": serialize_evidence(result.evidence),
                "caveats": list(EML_CAVEATS),
            },
            validated_origin=validated_origin,
        )

    def _handle_commentary(self, validated_origin: str) -> None:
        payload = self._read_json_object(validated_origin)
        if payload is None:
            return

        if set(payload.keys()) != _COMMENTARY_ALLOWED_KEYS:
            self._send_json(
                400,
                {"error": "Payload must contain exclusively 'analysis_id'."},
                validated_origin=validated_origin,
            )
            return

        analysis_id = payload["analysis_id"]
        if not isinstance(analysis_id, str) or not analysis_id.strip():
            self._send_json(
                400,
                {"error": "'analysis_id' must be a non-empty string."},
                validated_origin=validated_origin,
            )
            return

        entry = self.server.cache.get(analysis_id)
        if entry is None:
            self._send_json(
                404,
                {"error": "Unknown or expired analysis_id."},
                validated_origin=validated_origin,
            )
            return

        t0 = time.perf_counter()
        commentary_dict: dict[str, Any]
        try:
            with self.server.commentary_lock:
                cm = self.server.pipeline.explain(entry.result)
            commentary_dict = serialize_commentary(cm)
        except Exception as exc:
            model_name = getattr(self.server.pipeline, "commentary_model", None) or ""
            commentary_dict = {
                "ok": False,
                "text": "",
                "refused": False,
                "model": str(model_name),
                "latency_s": round(time.perf_counter() - t0, 2),
                "tokens_per_s": None,
                "error": f"Commentary unavailable: {exc.__class__.__name__}",
            }

        after_dict = serialize_classification(entry.result.classification)
        after_sha256 = compute_classification_sha256(after_dict)
        verdict_invariant = hmac.compare_digest(
            entry.classification_sha256.encode("ascii"),
            after_sha256.encode("ascii"),
        )
        if not verdict_invariant:
            self._send_json(
                500,
                {
                    "error": "Frozen classification invariance check failed.",
                    "analysis_id": analysis_id,
                    "classification_sha256": entry.classification_sha256,
                    "verdict_invariant": False,
                },
                validated_origin=validated_origin,
            )
            return

        self.server.cache.set_commentary(analysis_id, commentary_dict)

        self._send_json(
            200,
            {
                "analysis_id": analysis_id,
                "classification_sha256": after_sha256,
                "verdict_invariant": True,
                "commentary": commentary_dict,
            },
            validated_origin=validated_origin,
        )

    def _handle_history(self, validated_origin: str) -> None:
        if not self._require_desktop_origin(validated_origin):
            return
        if not self._read_empty_json_object(validated_origin):
            return
        cached_entries, cache_revision = self.server.cache.snapshot()
        entries = [
            serialize_history_entry(entry)
            for entry in cached_entries
        ]
        self._send_json(
            200,
            {
                "entries": entries,
                "max_entries": self.server.cache.max_entries,
                "cache_revision": cache_revision,
            },
            validated_origin=validated_origin,
        )

    def _handle_history_clear(self, validated_origin: str) -> None:
        if not self._require_desktop_origin(validated_origin):
            return
        if not self._read_empty_json_object(validated_origin):
            return
        cleared_count = self.server.cache.clear()
        self._send_json(
            200,
            {
                "cleared": True,
                "cleared_count": cleared_count,
                "remaining": 0,
            },
            validated_origin=validated_origin,
        )


class BridgeServer(ThreadingHTTPServer):
    """Loopback-only authenticated HTTP server wrapping the frozen Pipeline."""

    daemon_threads = True
    allow_reuse_address = os.name != "nt"

    def __init__(
        self,
        *,
        host: str = DEFAULT_HOST,
        port: int = DEFAULT_PORT,
        token: str | None = None,
        allowed_extension_id: str | None = None,
        allow_desktop_origin: bool = False,
        instance_id: str | None = None,
        pipeline: Any | None = None,
        model_dir: str | None = None,
        commentary_model: str | None = None,
        max_cache_entries: int = MAX_CACHE_ENTRIES,
    ):
        validated_host = validate_bind_host(host)
        validated_port = validate_port(port, allow_ephemeral=True)
        resolved_token = token if token is not None else secrets.token_urlsafe(32)
        self.token = validate_token(resolved_token)
        self.allowed_extension_id = (
            validate_extension_id(allowed_extension_id)
            if allowed_extension_id is not None
            else None
        )
        self.allow_desktop_origin = bool(allow_desktop_origin)
        self.instance_id = (
            validate_instance_id(instance_id)
            if instance_id is not None
            else secrets.token_hex(16)
        )
        self._last_seen_extension_lock = threading.Lock()
        self._last_seen_extension_id: str | None = None
        self.cache = BoundedAnalysisCache(max_entries=max_cache_entries)
        self.classify_lock = threading.Lock()
        self.commentary_lock = threading.Lock()
        self.pipeline: Any | None = None

        # Bind the loopback socket before loading PyTorch/DistilBERT so port
        # conflicts fail immediately rather than after model initialisation.
        super().__init__((validated_host, validated_port), BridgeRequestHandler)
        try:
            self.pipeline = (
                pipeline
                if pipeline is not None
                else build_pipeline(model_dir=model_dir, commentary_model=commentary_model)
            )
        except BaseException:
            self.server_close()
            raise

    def server_bind(self) -> None:
        """Bind loopback socket with exclusive address ownership on Windows."""
        if os.name == "nt" and hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()

    def handle_error(self, request: Any, client_address: Any) -> None:
        """Suppress benign disconnect tracebacks and avoid logging request details."""
        exc_type, exc_val, _ = sys.exc_info()
        if exc_val is not None and isinstance(exc_val, _BENIGN_CLIENT_DISCONNECT_ERRORS):
            return
        if exc_type is not None and issubclass(exc_type, _BENIGN_CLIENT_DISCONNECT_ERRORS):
            return
        exc_name = exc_type.__name__ if exc_type is not None else "UnknownError"
        print(f"Bridge request error: {exc_name}", file=sys.stderr, flush=True)

    @property
    def last_seen_extension_id(self) -> str | None:
        """Return the last authenticated Chrome extension ID observed by this server."""
        with self._last_seen_extension_lock:
            return self._last_seen_extension_id

    def record_authenticated_origin(self, origin: str) -> None:
        """Record the Chrome extension ID after both Origin and token checks succeed."""
        match = _EXTENSION_ORIGIN_RE.match(origin)
        if match:
            ext_id = match.group(1)
            with self._last_seen_extension_lock:
                self._last_seen_extension_id = ext_id


def format_startup_banner(
    host: str,
    port: int,
    token: str,
    allowed_extension_id: str | None,
    trained: bool,
    *,
    allow_desktop_origin: bool = False,
    print_token: bool = True,
) -> str:
    mode = "frozen trained classifier" if trained else "prototype (untrained head)"
    pin_status = (
        f"ACTIVE ({allowed_extension_id})"
        if allowed_extension_id
        else "INACTIVE (pass --allowed-extension-id <32-char-id> to pin)"
    )
    desktop_status = (
        f"ENABLED ({DESKTOP_ORIGIN})"
        if allow_desktop_origin
        else "DISABLED"
    )
    token_line = (
        f" {token}"
        if print_token
        else " [hidden, loaded from local Signet config]"
    )
    lines = [
        "======================================================================",
        " Signet Local Phishing Email Analysis: Authenticated Loopback Bridge (v1)",
        "======================================================================",
        f" Endpoint             : http://{host}:{port}",
        f" Classifier mode      : {mode}",
        f" Extension ID pinning : {pin_status}",
        f" Desktop origin       : {desktop_status}",
        " Persistence          : RAM-only bounded cache (max 16 entries, no disk writes)",
        "----------------------------------------------------------------------",
        " Session token (paste into the Chrome extension Settings panel):",
        token_line,
        "----------------------------------------------------------------------",
        " Press Ctrl+C to stop.",
        "======================================================================",
    ]
    return "\n".join(lines)


class _TrackExplicitPort(argparse.Action):
    """Record whether --port was explicitly provided on the command line."""

    def __call__(
        self,
        parser: argparse.ArgumentParser,
        namespace: argparse.Namespace,
        values: Any,
        option_string: str | None = None,
    ) -> None:
        setattr(namespace, self.dest, values)
        setattr(namespace, "_port_explicit", True)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Run the local loopback-only authenticated Signet bridge for the "
            "desktop workbench and optional Chrome Manifest V3 extension."
        )
    )
    parser.set_defaults(_port_explicit=False)
    parser.add_argument(
        "--host",
        default=DEFAULT_HOST,
        help="Loopback bind host (must be strictly 127.0.0.1).",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=DEFAULT_PORT,
        action=_TrackExplicitPort,
        help=f"Loopback TCP port ({MIN_UNPRIVILEGED_PORT}..{MAX_PORT}, default: {DEFAULT_PORT}).",
    )
    parser.add_argument(
        "--token",
        default=None,
        help=(
            "Optional session token override (>= 32 printable ASCII chars). "
            "Defaults to FYP_BRIDGE_TOKEN, persistent Signet config, or a fresh 256-bit token."
        ),
    )
    parser.add_argument(
        "--allowed-extension-id",
        default=None,
        help=(
            "Optional 32-character Chrome extension ID ([a-p]{32}) to pin the "
            "Origin allowlist. Defaults to FYP_EXTENSION_ID or persistent Signet config."
        ),
    )
    parser.add_argument(
        "--use-persistent-config",
        action="store_true",
        help=(
            "Load or create persistent Signet pairing configuration (port, token, "
            "pinned extension ID) from the user-private config directory."
        ),
    )
    parser.add_argument(
        "--config-dir",
        default=None,
        help="Optional Signet configuration directory override used with --use-persistent-config.",
    )
    parser.add_argument(
        "--allow-desktop-origin",
        action="store_true",
        help=f"Permit authenticated requests from the local desktop origin ({DESKTOP_ORIGIN}).",
    )
    parser.add_argument(
        "--no-print-token",
        action="store_true",
        help="Omit the raw secret token from the stdout startup banner.",
    )
    parser.add_argument(
        "--instance-id",
        default=None,
        help=(
            "Optional per-launch instance identifier (8..64 chars in [A-Za-z0-9_-]). "
            "Defaults to SIGNET_BRIDGE_INSTANCE_ID or a fresh random hex identifier."
        ),
    )
    parser.add_argument(
        "--watch-stdin",
        action="store_true",
        help=(
            "Monitor stdin for EOF and shut down the server cleanly when the "
            "parent process closes the pipe or exits unexpectedly."
        ),
    )
    parser.add_argument(
        "--model-dir",
        default=None,
        help="Optional local classifier directory override passed to Pipeline.",
    )
    parser.add_argument(
        "--commentary-model",
        default=None,
        help="Optional Ollama commentary model override passed to Pipeline.",
    )
    return parser.parse_args(argv)


def resolve_runtime_settings(args: argparse.Namespace) -> dict[str, Any]:
    """Resolve host, port, token, extension ID, instance ID, and desktop flags."""
    host = validate_bind_host(args.host)
    persisted: dict[str, Any] | None = None
    if getattr(args, "use_persistent_config", False):
        persisted = workbench_config.load_or_create_config(
            getattr(args, "config_dir", None),
        )

    port_explicit = bool(getattr(args, "_port_explicit", False))
    raw_port = (
        args.port
        if port_explicit or persisted is None
        else persisted["port"]
    )
    port = validate_port(raw_port, allow_ephemeral=False)

    env_token = os.environ.get("FYP_BRIDGE_TOKEN")
    if args.token is not None:
        resolved_token: str | None = args.token
    elif env_token:
        resolved_token = env_token
    elif persisted is not None:
        resolved_token = persisted["token"]
    else:
        resolved_token = None

    env_ext_id = os.environ.get("FYP_EXTENSION_ID")
    if args.allowed_extension_id is not None:
        resolved_ext_id: str | None = args.allowed_extension_id
    elif env_ext_id:
        resolved_ext_id = env_ext_id
    elif persisted is not None:
        resolved_ext_id = persisted["allowed_extension_id"]
    else:
        resolved_ext_id = None

    cli_instance_id = getattr(args, "instance_id", None)
    env_instance_id = os.environ.get("SIGNET_BRIDGE_INSTANCE_ID")
    if cli_instance_id is not None:
        resolved_instance_id: str | None = validate_instance_id(cli_instance_id)
    elif env_instance_id:
        resolved_instance_id = validate_instance_id(env_instance_id)
    else:
        resolved_instance_id = None

    return {
        "host": host,
        "port": port,
        "token": resolved_token,
        "allowed_extension_id": resolved_ext_id,
        "allow_desktop_origin": bool(getattr(args, "allow_desktop_origin", False)),
        "print_token": not bool(getattr(args, "no_print_token", False)),
        "instance_id": resolved_instance_id,
        "watch_stdin": bool(getattr(args, "watch_stdin", False)),
    }


def _start_stdin_watchdog(
    server: BridgeServer,
    stream: Any | None = None,
) -> threading.Thread:
    """Spawn a daemon thread that shuts down the bridge when stdin hits EOF."""
    target_stream = stream if stream is not None else getattr(sys.stdin, "buffer", None)

    def _watch() -> None:
        if target_stream is None:
            return
        try:
            while True:
                chunk = target_stream.read(1)
                if not chunk:
                    break
        except (OSError, ValueError):
            pass
        try:
            server.shutdown()
        except Exception:
            pass

    thread = threading.Thread(target=_watch, name="signet-stdin-watchdog", daemon=True)
    thread.start()
    return thread


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    settings = resolve_runtime_settings(args)

    server = BridgeServer(
        host=settings["host"],
        port=settings["port"],
        token=settings["token"],
        allowed_extension_id=settings["allowed_extension_id"],
        allow_desktop_origin=settings["allow_desktop_origin"],
        instance_id=settings["instance_id"],
        model_dir=args.model_dir,
        commentary_model=args.commentary_model,
    )
    banner = format_startup_banner(
        settings["host"],
        server.server_port,
        server.token,
        server.allowed_extension_id,
        bool(server.pipeline.classifier.trained),
        allow_desktop_origin=server.allow_desktop_origin,
        print_token=settings["print_token"],
    )
    print(banner, flush=True)

    previous_sigterm = None
    sigterm_registered = False
    shutdown_started = threading.Event()
    if hasattr(signal, "SIGTERM"):
        def _handle_sigterm(_signum: int, _frame: Any) -> None:
            if not shutdown_started.is_set():
                shutdown_started.set()
                threading.Thread(target=server.shutdown, daemon=True).start()

        try:
            previous_sigterm = signal.signal(signal.SIGTERM, _handle_sigterm)
            sigterm_registered = True
        except (OSError, ValueError):
            sigterm_registered = False

    if settings["watch_stdin"]:
        _start_stdin_watchdog(server)

    try:
        server.serve_forever(poll_interval=0.2)
    except KeyboardInterrupt:
        print("\nBridge stopped.", flush=True)
    finally:
        if sigterm_registered and previous_sigterm is not None:
            try:
                signal.signal(signal.SIGTERM, previous_sigterm)
            except (OSError, ValueError):
                pass
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
