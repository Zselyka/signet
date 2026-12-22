#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Strictly offline accuracy evaluation harness for genuine real-time emails.

Reuses the repository's frozen DistilBERT analysis pipeline
(``system/src/pipeline.py``) without outbound network calls so input validation,
subject/body serialisation, token allocation, temperature calibration, operating
thresholds, non-Latin script abstention, verdict freezing, and freeze-manifest
SHA-256 verification match the shipped desktop system exactly.

External real-time emails do not carry a verifiable ground-truth AI authorship
label. Accuracy metrics are therefore computed strictly on the binary phishing
versus legitimate dimension, while the exact three-class AI-text resemblance
labels are recorded observationally. AI-text resemblance is not proof of
authorship, and ``uncertain/manual review`` is an abstention outcome rather than
a fourth class.
"""
from __future__ import annotations

import argparse
import csv
import datetime as dt
import hashlib
import json
import math
import os
import re
import statistics
import sys
from pathlib import Path
from typing import Any

# Enforce offline Hugging Face behaviour before any transformers import.
os.environ["HF_HUB_OFFLINE"] = "1"
os.environ["TRANSFORMERS_OFFLINE"] = "1"
os.environ["HF_HUB_DISABLE_TELEMETRY"] = "1"

REPO_ROOT = Path(__file__).resolve().parent.parent
SYSTEM_SRC = REPO_ROOT / "system" / "src"
if str(SYSTEM_SRC) not in sys.path:
    sys.path.insert(0, str(SYSTEM_SRC))

DEFAULT_FREEZE_MANIFEST = (
    REPO_ROOT
    / "system"
    / "data"
    / "deployment"
    / "classifier"
    / "freeze_manifest.json"
)
DEFAULT_INPUT_DIR = REPO_ROOT / "system" / "data" / "incoming" / "realtime_eval"
DEFAULT_MIN_SAMPLES = 10

# Canonical labels copied from system/src/classifier.py (cross-checked on load).
LEGITIMATE_LABEL = "legitimate email"
LOWER_RESEMBLANCE_LABEL = "phishing with lower AI-text resemblance"
HIGHER_RESEMBLANCE_LABEL = "phishing with higher AI-text resemblance"
UNCERTAIN_OUTCOME = "uncertain/manual review"
COVERED_LABELS = (
    LEGITIMATE_LABEL,
    LOWER_RESEMBLANCE_LABEL,
    HIGHER_RESEMBLANCE_LABEL,
)
PHISHING_LABELS = frozenset({LOWER_RESEMBLANCE_LABEL, HIGHER_RESEMBLANCE_LABEL})
ALL_OUTCOMES = (*COVERED_LABELS, UNCERTAIN_OUTCOME)
VALID_TRUE_BINARY_LABELS = frozenset({"legitimate", "phishing"})
SUPPORTED_EXTENSIONS = frozenset({".eml", ".txt"})

REQUIRED_CSV_COLUMNS = (
    "sample_id",
    "filename",
    "received_date",
    "source_category",
    "true_binary_label",
    "redacted_subject_summary",
)

RESULT_CSV_COLUMNS = (
    "sample_id",
    "file_sha256",
    "file_type",
    "received_date",
    "source_category",
    "redacted_subject_summary",
    "true_binary_label",
    "predicted_outcome",
    "abstention_reason",
    "binary_match",
    "p_legit",
    "p_lower",
    "p_higher",
    "p_phishing",
    "subclass_margin",
    "classify_ms",
    "commentary_enabled",
    "commentary_status",
    "commentary_ms",
    "commentary_word_count",
    "verdict_sha256_verified",
)

SUMMARY_FILENAME = "realtime_eval_summary.json"
RESULTS_CSV_FILENAME = "realtime_eval_results.csv"
TABLE_MD_FILENAME = "realtime_eval_table.md"

EVALUATION_SCOPE_NOTE = (
    "External real-time emails have no verifiable ground-truth AI authorship "
    "label. Accuracy is evaluated strictly on the binary phishing versus "
    "legitimate dimension, while the three-class AI-text resemblance "
    "prediction is recorded observationally. AI-text resemblance reflects "
    "similarity to training groups and is not proof of authorship. "
    "uncertain/manual review is an abstention outcome, not a fourth class."
)

_SAMPLE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_ISO_DATE_RE = re.compile(r"^(?:19|20)\d{2}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\d|3[01])$")
_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")
_WHITESPACE_RE = re.compile(r"\s+")

_URL_RE = re.compile(r"(?i)(?:(?:https?|ftp)://|www\.|mailto:)[^\s<>\"']+")
_EMAIL_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9._%+-])"
    r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+"
    r"(?![A-Za-z0-9-])"
)
_NRIC_RE = re.compile(r"(?<!\d)\d{6}-\d{2}-\d{4}(?!\d)")
_IPV4_RE = re.compile(
    r"(?<!\d)(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}(?!\d)"
)
_LONG_DIGITS_RE = re.compile(r"(?<!\d)\d{8,}(?!\d)")
_FORMATTED_DIGITS_RE = re.compile(r"(?<![A-Za-z0-9])\+?\d(?:[\s-]?\d){7,}(?!\d)")
_REDACTED_REPEAT_RE = re.compile(r"(?:\[REDACTED\]){2,}")
_SHA256_RE = re.compile(r"\b[0-9a-f]{64}\b")

MAX_SOURCE_CATEGORY_CHARS = 120
MAX_SUMMARY_CHARS = 160
MAX_EML_READ_BYTES = (5 * 1024 * 1024) + 1
MAX_TXT_READ_BYTES = (200_000 * 4) + 1


def _replace_formatted_digits(match: re.Match[str]) -> str:
    token = match.group(0)
    if _ISO_DATE_RE.fullmatch(token):
        return token
    return "[REDACTED]"


def scrub_pii(text: str) -> str:
    """Redact accidental URLs, emails, NRICs, IPv4 addresses, and 8+ digit runs."""
    cleaned = _WHITESPACE_RE.sub(" ", str(text or "")).strip()
    if not cleaned:
        return ""
    cleaned = _URL_RE.sub("[REDACTED]", cleaned)
    cleaned = _EMAIL_RE.sub("[REDACTED]", cleaned)
    cleaned = _NRIC_RE.sub("[REDACTED]", cleaned)
    cleaned = _IPV4_RE.sub("[REDACTED]", cleaned)
    cleaned = _LONG_DIGITS_RE.sub("[REDACTED]", cleaned)
    cleaned = _FORMATTED_DIGITS_RE.sub(_replace_formatted_digits, cleaned)
    cleaned = _REDACTED_REPEAT_RE.sub("[REDACTED]", cleaned)
    return cleaned


def _contains_residual_pii(text: str, ignored_tokens: set[str] | None = None) -> list[str]:
    """Scan serialised output text for patterns prohibited by the privacy guard."""
    probe = text
    for token in sorted((t for t in (ignored_tokens or ()) if t), key=len, reverse=True):
        probe = probe.replace(token, " ")
    probe = _SHA256_RE.sub(" ", probe)
    findings: list[str] = []
    if _URL_RE.search(probe):
        findings.append("raw URL")
    if _EMAIL_RE.search(probe):
        findings.append("email address")
    if _NRIC_RE.search(probe):
        findings.append("Malaysian NRIC pattern")
    if _IPV4_RE.search(probe):
        findings.append("IPv4 address")
    if _LONG_DIGITS_RE.search(probe):
        findings.append("long digit sequence")
    elif any(not _ISO_DATE_RE.fullmatch(m.group(0)) for m in _FORMATTED_DIGITS_RE.finditer(probe)):
        findings.append("formatted phone or account digit sequence")
    return findings


_DIGEST_JSON_KEYS = frozenset(
    {
        "file_sha256",
        "manifest_sha256",
        "labels_csv_sha256",
        "verdict_sha256",
    }
)


def _iter_non_digest_json_strings(obj: Any, parent_key: str = "") -> list[str]:
    collected: list[str] = []
    if isinstance(obj, dict):
        for key, value in obj.items():
            key_str = str(key)
            collected.append(key_str)
            collected.extend(_iter_non_digest_json_strings(value, key_str))
    elif isinstance(obj, list):
        for item in obj:
            collected.extend(_iter_non_digest_json_strings(item, parent_key))
    elif isinstance(obj, str) and parent_key not in _DIGEST_JSON_KEYS:
        collected.append(obj)
    return collected


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _safe_manifest_display(manifest_path: Path | None) -> str:
    if manifest_path is None:
        return "injected-pipeline"
    resolved = manifest_path.resolve()
    repo_resolved = REPO_ROOT.resolve()
    try:
        return resolved.relative_to(repo_resolved).as_posix()
    except ValueError:
        return resolved.name


def classification_snapshot(classification: Any) -> dict[str, Any]:
    """Return a canonical dictionary representing the frozen Stage-1 verdict."""
    return {
        "probabilities": {
            label: float(classification.probabilities[label])
            for label in COVERED_LABELS
        },
        "verdict": str(classification.verdict),
        "confidence": float(classification.confidence),
        "overall_phishing_probability": float(
            classification.overall_phishing_probability
        ),
        "phishing_subclass_margin": float(classification.phishing_subclass_margin),
        "trained": bool(classification.trained),
        "temperature": float(classification.temperature),
        "legitimate_threshold": float(classification.legitimate_threshold),
        "phishing_threshold": float(classification.phishing_threshold),
        "subclass_margin_threshold": float(classification.subclass_margin_threshold),
        "decision_reason": str(classification.decision_reason),
    }


def classification_sha256(classification: Any) -> str:
    """Hash the frozen Stage-1 classification payload using canonical JSON."""
    payload = json.dumps(
        classification_snapshot(classification),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _resolve_sample_file(input_dir_real: Path, raw_filename: str, row_num: int) -> Path:
    filename = raw_filename.strip()
    if not filename:
        raise ValueError(f"Row {row_num}: filename must not be empty.")
    if filename.upper().startswith("REPLACE_ME_"):
        raise ValueError(
            f"Row {row_num}: template placeholder filename detected. "
            "Replace template rows with genuine emails before running evaluation."
        )
    if "\x00" in filename or any(ord(ch) < 0x20 for ch in filename):
        raise ValueError(f"Row {row_num}: filename contains forbidden control characters.")
    if filename.startswith(("/", "\\")) or _WINDOWS_DRIVE_RE.match(filename):
        raise ValueError(f"Row {row_num}: filename must be relative to --input-dir.")
    parts = re.split(r"[\\/]+", filename)
    if any(part in ("", ".", "..") for part in parts):
        raise ValueError(
            f"Row {row_num}: filename must not traverse directories or contain empty segments."
        )
    rel_path = Path(*parts)
    if rel_path.is_absolute():
        raise ValueError(f"Row {row_num}: filename must be relative to --input-dir.")

    # Reject symlinks inside input_dir that could redirect outside the dataset root.
    walk = input_dir_real
    for part in parts:
        walk = walk / part
        if walk.is_symlink():
            raise ValueError(
                f"Row {row_num}: symbolic links are not permitted inside --input-dir."
            )

    candidate = (input_dir_real / rel_path).resolve(strict=False)
    try:
        candidate.relative_to(input_dir_real)
    except ValueError as exc:
        raise ValueError(
            f"Row {row_num}: filename escapes --input-dir."
        ) from exc
    if candidate == input_dir_real:
        raise ValueError(f"Row {row_num}: filename must reference a file.")
    if candidate.suffix.lower() not in SUPPORTED_EXTENSIONS:
        raise ValueError(
            f"Row {row_num}: unsupported file extension '{candidate.suffix}'. "
            "Only .eml and .txt files are accepted."
        )
    if not candidate.is_file():
        raise ValueError(f"Row {row_num}: referenced email file does not exist.")
    return candidate


def load_labels_csv(labels_csv: Path, input_dir: Path) -> list[dict[str, Any]]:
    """Validate and parse ``labels.csv`` against ``input_dir`` without reading bodies."""
    if not input_dir.is_dir():
        raise FileNotFoundError(f"Input directory does not exist: {input_dir}")
    if not labels_csv.is_file():
        raise FileNotFoundError(f"Labels CSV file does not exist: {labels_csv}")

    input_dir_real = input_dir.resolve(strict=True)
    records: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    errors: list[str] = []

    with labels_csv.open("r", encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(handle)
        if reader.fieldnames is None:
            raise ValueError("Labels CSV is empty or missing a header row.")
        fieldnames = [name.strip() for name in reader.fieldnames]
        reader.fieldnames = fieldnames
        missing = [col for col in REQUIRED_CSV_COLUMNS if col not in fieldnames]
        extra = [col for col in fieldnames if col not in REQUIRED_CSV_COLUMNS]
        if missing:
            raise ValueError(
                "Labels CSV is missing required column(s): " + ", ".join(missing)
            )
        if extra:
            raise ValueError(
                "Labels CSV contains unexpected column(s): "
                + ", ".join(extra)
                + ". Remove extra metadata columns to avoid leaking personal data."
            )
        if len(set(fieldnames)) != len(fieldnames):
            raise ValueError("Labels CSV contains duplicate header column names.")

        for row_num, row in enumerate(reader, start=2):
            if None in row:
                errors.append(
                    f"Row {row_num}: contains more fields than header columns "
                    "(quote commas inside text columns)."
                )
                continue
            if any(row[col] is None for col in REQUIRED_CSV_COLUMNS):
                errors.append(f"Row {row_num}: contains fewer fields than header columns.")
                continue
            if all(not str(row[col]).strip() for col in REQUIRED_CSV_COLUMNS):
                continue

            sample_id = row["sample_id"].strip()
            if not sample_id or not _SAMPLE_ID_RE.fullmatch(sample_id):
                errors.append(
                    f"Row {row_num}: invalid sample_id (use 1 to 64 ASCII letters, "
                    "digits, dots, hyphens, or underscores)."
                )
                continue
            if sample_id.upper().startswith("EXAMPLE-"):
                errors.append(
                    f"Row {row_num}: template placeholder sample_id '{sample_id}' detected. "
                    "Replace EXAMPLE rows with genuine emails before running evaluation."
                )
                continue
            if _NRIC_RE.search(sample_id) or _LONG_DIGITS_RE.search(sample_id) or any(
                not _ISO_DATE_RE.fullmatch(m.group(0))
                for m in _FORMATTED_DIGITS_RE.finditer(sample_id)
            ):
                errors.append(
                    f"Row {row_num}: sample_id '{sample_id}' contains an 8+ digit or "
                    "ID-like sequence blocked by the privacy guard. Use a short "
                    "anonymised identifier such as RT-01."
                )
                continue
            normalised_id = sample_id.upper()
            if normalised_id in seen_ids:
                errors.append(f"Row {row_num}: duplicate sample_id '{sample_id}'.")
                continue
            seen_ids.add(normalised_id)

            try:
                file_path = _resolve_sample_file(input_dir_real, row["filename"], row_num)
            except ValueError as exc:
                errors.append(str(exc))
                continue

            received_date = row["received_date"].strip()
            if not _ISO_DATE_RE.fullmatch(received_date):
                errors.append(
                    f"Row {row_num} ({sample_id}): received_date must use YYYY-MM-DD format."
                )
                continue
            try:
                dt.date.fromisoformat(received_date)
            except ValueError:
                errors.append(
                    f"Row {row_num} ({sample_id}): received_date is not a valid calendar date."
                )
                continue

            true_binary_label = row["true_binary_label"].strip().lower()
            if true_binary_label not in VALID_TRUE_BINARY_LABELS:
                errors.append(
                    f"Row {row_num} ({sample_id}): true_binary_label must be "
                    "'legitimate' or 'phishing' (got an unsupported value)."
                )
                continue

            raw_category = row["source_category"].strip()
            if not raw_category:
                errors.append(
                    f"Row {row_num} ({sample_id}): source_category must not be empty."
                )
                continue
            source_category = scrub_pii(raw_category)[:MAX_SOURCE_CATEGORY_CHARS].strip()
            if not source_category:
                source_category = "[REDACTED]"

            raw_summary = row["redacted_subject_summary"].strip()
            if not raw_summary:
                errors.append(
                    f"Row {row_num} ({sample_id}): redacted_subject_summary must not be empty."
                )
                continue
            redacted_summary = scrub_pii(raw_summary)[:MAX_SUMMARY_CHARS].strip()
            if not redacted_summary:
                redacted_summary = "[REDACTED]"

            records.append(
                {
                    "sample_id": sample_id,
                    "file_path": file_path,
                    "file_type": file_path.suffix.lower().lstrip("."),
                    "received_date": received_date,
                    "source_category": source_category,
                    "true_binary_label": true_binary_label,
                    "redacted_subject_summary": redacted_summary,
                }
            )

    if errors:
        raise ValueError("Labels CSV validation failed:\n- " + "\n- ".join(errors))
    if not records:
        raise ValueError("Labels CSV contains no email sample rows.")
    return records


def resolve_manifest_path(explicit_manifest: str | os.PathLike[str] | None = None) -> Path:
    """Resolve the frozen TC-1 deployment manifest path or fail closed."""
    if explicit_manifest is not None and str(explicit_manifest).strip():
        candidate = Path(explicit_manifest)
    else:
        env_manifest = os.environ.get("PHISHING_FREEZE_MANIFEST", "").strip()
        candidate = Path(env_manifest) if env_manifest else DEFAULT_FREEZE_MANIFEST
    if not candidate.is_file():
        raise FileNotFoundError(
            f"Frozen deployment manifest not found: {candidate}. "
            "Supply --manifest pointing to a verified freeze_manifest.json."
        )
    return candidate


def _import_pipeline_modules() -> tuple[Any, Any, Any]:
    try:
        import classifier as classifier_module
        import experiment_runner as runner_module
        import pipeline as pipeline_module
    except ModuleNotFoundError as exc:
        raise RuntimeError(
            f"Missing dependency '{exc.name}' required by the local analysis pipeline. "
            "Run this script using the project virtual environment "
            "(for example system/.venv/bin/python or system\\.venv\\Scripts\\python.exe)."
        ) from exc
    if tuple(classifier_module.LABELS) != COVERED_LABELS:
        raise RuntimeError("Classifier label configuration does not match canonical thesis labels.")
    if classifier_module.UNCERTAIN_OUTCOME != UNCERTAIN_OUTCOME:
        raise RuntimeError("Classifier abstention outcome does not match canonical wording.")
    return pipeline_module, classifier_module, runner_module


def _assert_calibrated_trained_parameters(
    trained: bool,
    temperature: float,
    legitimate_threshold: float,
    phishing_threshold: float,
    subclass_margin_threshold: float,
) -> None:
    if not trained:
        raise RuntimeError(
            "Refusing to produce evaluation output: classifier is in untrained "
            "or placeholder prototype mode."
        )
    for name, value in (
        ("temperature", temperature),
        ("legitimate_threshold", legitimate_threshold),
        ("phishing_threshold", phishing_threshold),
        ("subclass_margin_threshold", subclass_margin_threshold),
    ):
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(float(value)):
            raise RuntimeError(f"Invalid classifier parameter '{name}'.")
    if float(temperature) <= 0.0:
        raise RuntimeError("Classifier temperature must be strictly positive.")
    if not 0.5 <= float(legitimate_threshold) <= 1.0:
        raise RuntimeError("Classifier legitimate_threshold must lie between 0.5 and 1.0.")
    if not 0.5 <= float(phishing_threshold) <= 1.0:
        raise RuntimeError("Classifier phishing_threshold must lie between 0.5 and 1.0.")
    if not 0.0 <= float(subclass_margin_threshold) <= 1.0:
        raise RuntimeError("Classifier subclass_margin_threshold must lie between 0.0 and 1.0.")


def load_frozen_pipeline(
    manifest_path: Path,
    commentary_model: str | None = None,
) -> tuple[Any, dict[str, Any], str]:
    """Validate ``freeze_manifest.json`` (SHA-256) and load ``Pipeline`` offline."""
    pipeline_module, _classifier_module, runner_module = _import_pipeline_modules()
    frozen_meta, manifest_sha256 = runner_module.validate_freeze_manifest(manifest_path)

    prev_manifest = os.environ.get("PHISHING_FREEZE_MANIFEST")
    prev_model_dir = os.environ.get("PHISHING_MODEL_DIR")
    os.environ["PHISHING_FREEZE_MANIFEST"] = str(manifest_path.resolve())
    os.environ.pop("PHISHING_MODEL_DIR", None)
    try:
        pipeline = pipeline_module.Pipeline(
            model_dir=None,
            commentary_model=commentary_model,
        )
    finally:
        if prev_manifest is None:
            os.environ.pop("PHISHING_FREEZE_MANIFEST", None)
        else:
            os.environ["PHISHING_FREEZE_MANIFEST"] = prev_manifest
        if prev_model_dir is not None:
            os.environ["PHISHING_MODEL_DIR"] = prev_model_dir

    clf = pipeline.classifier
    _assert_calibrated_trained_parameters(
        bool(getattr(clf, "trained", False)),
        clf.temperature,
        clf.legitimate_threshold,
        clf.phishing_threshold,
        clf.subclass_margin_threshold,
    )
    policy = frozen_meta["selected_policy"]
    expected = (
        float(frozen_meta["temperature"]),
        float(policy["legitimate_threshold"]),
        float(policy["phishing_threshold"]),
        float(policy["subclass_margin_threshold"]),
    )
    loaded = (
        float(clf.temperature),
        float(clf.legitimate_threshold),
        float(clf.phishing_threshold),
        float(clf.subclass_margin_threshold),
    )
    if loaded != expected:
        raise RuntimeError(
            "Loaded classifier calibration or operating policy does not match "
            "the frozen deployment manifest."
        )
    return pipeline, frozen_meta, manifest_sha256


def _safe_rate(numerator: int, denominator: int) -> float | None:
    if denominator <= 0:
        return None
    return round(numerator / denominator, 6)


def _format_pct(rate: float | None) -> str:
    if rate is None:
        return "n/a"
    return f"{rate * 100:.1f}%"


def _format_prob(value: float | None) -> str:
    if value is None:
        return "n/a"
    return f"{value:.4f}"


def _md_cell(value: Any) -> str:
    text = _WHITESPACE_RE.sub(" ", str(value)).strip()
    return text.replace("|", "\\|")


def _predicted_binary(outcome: str) -> str | None:
    if outcome == LEGITIMATE_LABEL:
        return "legitimate"
    if outcome in PHISHING_LABELS:
        return "phishing"
    return None


def _latency_stats(values: list[float]) -> dict[str, float | None]:
    if not values:
        return {"median_ms": None, "min_ms": None, "max_ms": None}
    return {
        "median_ms": round(float(statistics.median(values)), 1),
        "min_ms": round(float(min(values)), 1),
        "max_ms": round(float(max(values)), 1),
    }


def _read_bounded(path: Path, max_bytes: int) -> bytes:
    with path.open("rb") as handle:
        return handle.read(max_bytes)


def _classify_record(
    pipeline: Any,
    record: dict[str, Any],
    with_commentary: bool,
    input_validation_error_cls: type[Exception],
    allow_untrained: bool,
) -> dict[str, Any]:
    file_path: Path = record["file_path"]
    file_type: str = record["file_type"]
    file_sha256 = _sha256_file(file_path)

    base = {
        "sample_id": record["sample_id"],
        "file_sha256": file_sha256,
        "file_type": file_type,
        "received_date": record["received_date"],
        "source_category": record["source_category"],
        "redacted_subject_summary": record["redacted_subject_summary"],
        "true_binary_label": record["true_binary_label"],
    }

    try:
        if file_type == "eml":
            raw = _read_bounded(file_path, MAX_EML_READ_BYTES)
            analysis = pipeline.analyse_eml(raw, with_commentary=False)
        else:
            raw = _read_bounded(file_path, MAX_TXT_READ_BYTES)
            if len(raw) >= MAX_TXT_READ_BYTES:
                raise input_validation_error_cls(
                    "The .txt file exceeds the maximum supported size (800,000 bytes / 200,000 characters)."
                )
            try:
                text = raw.decode("utf-8-sig", errors="strict")
            except UnicodeDecodeError as exc:
                raise input_validation_error_cls(
                    "The .txt file is not valid UTF-8 text."
                ) from exc
            analysis = pipeline.analyse_text(text, with_commentary=False)
    except input_validation_error_cls as exc:
        return {
            **base,
            "predicted_outcome": "input_validation_error",
            "abstention_reason": "",
            "binary_match": "Validation error",
            "p_legit": None,
            "p_lower": None,
            "p_higher": None,
            "p_phishing": None,
            "subclass_margin": None,
            "classify_ms": None,
            "commentary_enabled": bool(with_commentary),
            "commentary_status": "skipped_validation_error" if with_commentary else "not_run",
            "commentary_ms": None,
            "commentary_word_count": None,
            "verdict_sha256": None,
            "verdict_sha256_verified": None,
            "validation_error": scrub_pii(str(exc)) or "Input validation error.",
        }

    clf_out = analysis.classification
    if not allow_untrained:
        _assert_calibrated_trained_parameters(
            bool(clf_out.trained),
            clf_out.temperature,
            clf_out.legitimate_threshold,
            clf_out.phishing_threshold,
            clf_out.subclass_margin_threshold,
        )
    if clf_out.verdict not in ALL_OUTCOMES:
        raise RuntimeError(f"Unexpected classifier verdict: {clf_out.verdict!r}")

    before_sha256 = classification_sha256(clf_out)
    commentary_status = "not_run"
    commentary_ms: float | None = None
    commentary_word_count: int | None = None
    commentary_model_used: str | None = None
    verdict_verified: bool | None = None

    if with_commentary:
        import time

        t0 = time.perf_counter()
        commentary = pipeline.explain(analysis)
        commentary_ms = round((time.perf_counter() - t0) * 1000.0, 1)
        analysis.commentary = commentary
        after_sha256 = classification_sha256(analysis.classification)
        verdict_verified = before_sha256 == after_sha256
        if not verdict_verified:
            raise RuntimeError(
                f"Sample {record['sample_id']}: frozen Stage-1 classification SHA-256 "
                "changed during the commentary stage."
            )
        commentary_model_used = scrub_pii(getattr(commentary, "model", "")) or None
        text_out = getattr(commentary, "text", "") or ""
        commentary_word_count = len(text_out.split()) if text_out.strip() else 0
        if getattr(commentary, "ok", False):
            commentary_status = "ok"
        elif getattr(commentary, "refused", False):
            commentary_status = "refused"
        else:
            commentary_status = "error"

    predicted_outcome = clf_out.verdict
    pred_bin = _predicted_binary(predicted_outcome)
    if pred_bin is None:
        binary_match = "Abstained"
        abstention_reason = scrub_pii(str(clf_out.decision_reason))
    elif pred_bin == record["true_binary_label"]:
        binary_match = "Correct"
        abstention_reason = ""
    else:
        binary_match = "Incorrect"
        abstention_reason = ""

    row_result = {
        **base,
        "predicted_outcome": predicted_outcome,
        "abstention_reason": abstention_reason,
        "binary_match": binary_match,
        "p_legit": round(float(clf_out.probabilities[LEGITIMATE_LABEL]), 4),
        "p_lower": round(float(clf_out.probabilities[LOWER_RESEMBLANCE_LABEL]), 4),
        "p_higher": round(float(clf_out.probabilities[HIGHER_RESEMBLANCE_LABEL]), 4),
        "p_phishing": round(float(clf_out.overall_phishing_probability), 4),
        "subclass_margin": round(float(clf_out.phishing_subclass_margin), 4),
        "classify_ms": round(float(clf_out.latency_ms), 1),
        "commentary_enabled": bool(with_commentary),
        "commentary_status": commentary_status,
        "commentary_ms": commentary_ms,
        "commentary_word_count": commentary_word_count,
        "verdict_sha256": before_sha256,
        "verdict_sha256_verified": verdict_verified,
        "validation_error": None,
    }
    if commentary_model_used:
        row_result["_commentary_model_used"] = commentary_model_used
    return row_result


def render_markdown_report(summary: dict[str, Any]) -> str:
    """Render privacy-redacted British-English Markdown tables for thesis use."""
    prov = summary["provenance"]
    metrics = summary["metrics"]
    cm = metrics["binary_confusion_covered"]
    abstained_by_true = metrics["abstained_by_true_label"]
    outcome_counts = metrics["predicted_outcome_counts"]
    outcome_by_true = metrics["predicted_outcome_by_true_label"]
    latency = metrics["classify_latency"]
    samples = summary["samples"]
    with_commentary = bool(prov["commentary_enabled"])
    min_samples = int(summary["min_samples"])

    lines: list[str] = [
        "# Real-Time Email Offline Evaluation Report",
        "",
        (
            "This report records a strictly offline evaluation of the frozen "
            f"{prov['configuration']} DistilBERT pipeline on user-supplied "
            "real-time emails."
        ),
        "",
    ]

    if not summary["meets_min_samples"]:
        lines.extend(
            [
                (
                    f"> **Sample count warning:** Only {metrics['valid_evaluated']} "
                    f"valid email(s) were evaluated, which is below the minimum "
                    f"target of {min_samples} emails. Do not cite this partial "
                    "run as the completed accuracy test."
                ),
                "",
            ]
        )

    lines.extend(
        [
            "## Methodological Scope",
            "",
            EVALUATION_SCOPE_NOTE,
            "",
            "## Summary Metrics",
            "",
            "| Metric | Value | Notes |",
            "| --- | ---: | --- |",
            f"| Total submitted rows | {metrics['total_samples']} | Validated entries in labels CSV |",
            f"| Valid evaluated emails | {metrics['valid_evaluated']} | Passed pipeline input validation |",
            f"| Input validation errors | {metrics['input_validation_errors']} | Excluded from accuracy denominator |",
            f"| Covered predictions | {metrics['covered_count']} | Assigned one of the three research labels |",
            f"| Abstained predictions | {metrics['abstained_count']} | Routed to `{UNCERTAIN_OUTCOME}` |",
            f"| Coverage rate | {_format_pct(metrics['coverage_rate'])} | Covered divided by valid evaluated |",
            f"| Accuracy on covered predictions | {_format_pct(metrics['accuracy_on_covered'])} | `(TP + TN) / covered` |",
            f"| Overall strict accuracy | {_format_pct(metrics['accuracy_overall_strict'])} | `(TP + TN) / valid`, treating abstentions as not correct |",
            f"| Phishing recall on covered predictions | {_format_pct(metrics['phishing_recall_covered'])} | `TP / (TP + FN)` |",
            f"| Phishing precision on covered predictions | {_format_pct(metrics['phishing_precision_covered'])} | `TP / (TP + FP)` |",
            f"| Legitimate specificity on covered predictions | {_format_pct(metrics['legitimate_specificity_covered'])} | `TN / (TN + FP)` |",
            f"| False positive rate on covered predictions | {_format_pct(metrics['false_positive_rate_covered'])} | `FP / (TN + FP)` |",
            f"| Minimum sample requirement ({min_samples}) | {'Met' if summary['meets_min_samples'] else 'Not met'} | Requires at least {min_samples} valid evaluated emails |",
            "",
            "## Binary Confusion Matrix and Abstentions",
            "",
            "| True binary label | Predicted legitimate | Predicted phishing | `uncertain/manual review` | Valid total |",
            "| --- | ---: | ---: | ---: | ---: |",
            (
                f"| legitimate | {cm['tn']} | {cm['fp']} | "
                f"{abstained_by_true['legitimate']} | "
                f"{cm['tn'] + cm['fp'] + abstained_by_true['legitimate']} |"
            ),
            (
                f"| phishing | {cm['fn']} | {cm['tp']} | "
                f"{abstained_by_true['phishing']} | "
                f"{cm['fn'] + cm['tp'] + abstained_by_true['phishing']} |"
            ),
            (
                f"| Total | {cm['tn'] + cm['fn']} | {cm['fp'] + cm['tp']} | "
                f"{metrics['abstained_count']} | {metrics['valid_evaluated']} |"
            ),
            "",
            (
                "Note: Both `phishing with lower AI-text resemblance` and "
                "`phishing with higher AI-text resemblance` map to predicted "
                "binary `phishing`, and `legitimate email` maps to predicted "
                "binary `legitimate`."
            ),
            "",
            "## Observational Three-Class and Abstention Distribution",
            "",
            "| Pipeline outcome | True legitimate | True phishing | Total |",
            "| --- | ---: | ---: | ---: |",
        ]
    )

    for outcome in ALL_OUTCOMES:
        lines.append(
            f"| `{outcome}` | {outcome_by_true['legitimate'][outcome]} | "
            f"{outcome_by_true['phishing'][outcome]} | {outcome_counts[outcome]} |"
        )

    if metrics["abstention_reason_counts"]:
        lines.extend(
            [
                "",
                "### Abstention Reasons",
                "",
                "| Decision reason | Count |",
                "| --- | ---: |",
            ]
        )
        for reason, count in sorted(metrics["abstention_reason_counts"].items()):
            lines.append(f"| `{_md_cell(reason)}` | {count} |")

    lines.extend(
        [
            "",
            "## Per-Sample Redacted Evaluation Log",
            "",
        ]
    )

    if with_commentary:
        lines.append(
            "| Sample ID | SHA-256 (12) | Type | Received | Source category | "
            "Redacted subject summary | True label | Predicted outcome | "
            "Abstention reason | Match | P(legit) | P(lower) | P(higher) | "
            "P(phishing) | Margin | Classify (ms) | Commentary | Comm. (ms) | "
            "Words | Verdict SHA-256 |"
        )
        lines.append(
            "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | "
            "---: | ---: | ---: | ---: | ---: | ---: | --- | ---: | ---: | --- |"
        )
    else:
        lines.append(
            "| Sample ID | SHA-256 (12) | Type | Received | Source category | "
            "Redacted subject summary | True label | Predicted outcome | "
            "Abstention reason | Match | P(legit) | P(lower) | P(higher) | "
            "P(phishing) | Margin | Classify (ms) |"
        )
        lines.append(
            "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | "
            "---: | ---: | ---: | ---: | ---: | ---: |"
        )

    for row in samples:
        reason_cell = f"`{_md_cell(row['abstention_reason'])}`" if row["abstention_reason"] else ""
        base_cells = [
            _md_cell(row["sample_id"]),
            f"`{row['file_sha256'][:12]}`",
            _md_cell(row["file_type"]),
            _md_cell(row["received_date"]),
            _md_cell(row["source_category"]),
            _md_cell(row["redacted_subject_summary"]),
            _md_cell(row["true_binary_label"]),
            f"`{_md_cell(row['predicted_outcome'])}`",
            reason_cell,
            _md_cell(row["binary_match"]),
            _format_prob(row["p_legit"]),
            _format_prob(row["p_lower"]),
            _format_prob(row["p_higher"]),
            _format_prob(row["p_phishing"]),
            _format_prob(row["subclass_margin"]),
            f"{row['classify_ms']:.1f}" if row["classify_ms"] is not None else "n/a",
        ]
        if with_commentary:
            comm_ms_str = f"{row['commentary_ms']:.1f}" if row["commentary_ms"] is not None else "n/a"
            words_str = str(row["commentary_word_count"]) if row["commentary_word_count"] is not None else "n/a"
            if row["verdict_sha256_verified"] is True:
                verified_str = "Verified"
            elif row["verdict_sha256_verified"] is False:
                verified_str = "Mismatch"
            else:
                verified_str = "n/a"
            base_cells.extend(
                [
                    _md_cell(row["commentary_status"]),
                    comm_ms_str,
                    words_str,
                    verified_str,
                ]
            )
        lines.append("| " + " | ".join(base_cells) + " |")

    if latency["median_ms"] is not None:
        latency_text = (
            f"median {latency['median_ms']:.1f} ms "
            f"(range {latency['min_ms']:.1f} to {latency['max_ms']:.1f} ms)"
        )
    else:
        latency_text = "n/a"

    lines.extend(
        [
            "",
            "## Privacy Notice",
            "",
            (
                "Raw email bodies, headers, sender addresses, reply addresses, "
                "links, and original filenames are excluded from all generated "
                "outputs. Author-written descriptions are additionally scrubbed "
                "for accidental email addresses, URLs, IPv4 addresses, "
                "Malaysian NRIC numbers, and digit sequences of eight or more "
                "digits. Full 64-character SHA-256 digests are retained in "
                f"`{RESULTS_CSV_FILENAME}` and `{SUMMARY_FILENAME}` for offline "
                "audit traceability."
            ),
            "",
            "## Provenance",
            "",
            f"- Run timestamp (UTC): `{prov['run_timestamp_utc']}`",
            f"- Configuration: `{prov['configuration']}`",
            f"- Freeze manifest path: `{prov['manifest_path']}`",
            f"- Freeze manifest SHA-256: `{prov['manifest_sha256']}`",
            f"- Labels CSV SHA-256: `{prov['labels_csv_sha256']}`",
            f"- Temperature scaling: `{prov['temperature_display']}`",
            f"- Operating thresholds (legitimate / phishing / subclass margin): `{prov['thresholds_display']}`",
            f"- Stage-1 classification latency: {latency_text}",
        ]
    )

    if with_commentary:
        comm_latency = metrics["commentary_latency"]
        if comm_latency["median_ms"] is not None:
            comm_latency_text = (
                f"median {comm_latency['median_ms']:.1f} ms "
                f"(range {comm_latency['min_ms']:.1f} to {comm_latency['max_ms']:.1f} ms)"
            )
        else:
            comm_latency_text = "n/a"
        status_summary = ", ".join(
            f"{key}: {value}"
            for key, value in sorted(metrics["commentary_status_counts"].items())
        ) or "none"
        invariant = metrics["all_commentary_verdicts_invariant"]
        invariant_label = "Verified for all valid emails" if invariant else "Not applicable or failed"
        lines.extend(
            [
                f"- Stage-2 commentary: enabled (model `{prov['commentary_model'] or 'default'}`)",
                f"- Stage-2 commentary status counts: {status_summary}",
                f"- Stage-2 commentary latency: {comm_latency_text}",
                f"- Stage-2 frozen verdict SHA-256 invariance: {invariant_label}",
            ]
        )
    else:
        lines.append("- Stage-2 commentary: disabled (Stage-1 classifier pass only)")

    lines.append("")
    return "\n".join(lines)


def _write_outputs(output_dir: Path, summary: dict[str, Any], markdown_text: str) -> dict[str, Path]:
    ignored_tokens = {
        str(summary["provenance"].get("manifest_sha256") or ""),
        str(summary["provenance"].get("labels_csv_sha256") or ""),
    }
    for row in summary["samples"]:
        ignored_tokens.add(row["file_sha256"])
        ignored_tokens.add(row["file_sha256"][:12])
        if row.get("verdict_sha256"):
            ignored_tokens.add(row["verdict_sha256"])

    json_text = json.dumps(summary, indent=2, ensure_ascii=False) + "\n"

    from io import StringIO

    csv_buffer = StringIO()
    writer = csv.DictWriter(
        csv_buffer,
        fieldnames=list(RESULT_CSV_COLUMNS),
        extrasaction="ignore",
        lineterminator="\n",
    )
    writer.writeheader()
    for row in summary["samples"]:
        serialised_row = {
            col: ("" if row.get(col) is None else row.get(col))
            for col in RESULT_CSV_COLUMNS
        }
        writer.writerow(serialised_row)
    csv_text = csv_buffer.getvalue()

    json_findings = _contains_residual_pii(
        "\n".join(_iter_non_digest_json_strings(summary)),
        ignored_tokens=ignored_tokens,
    )
    if json_findings:
        raise RuntimeError(
            f"Privacy guard blocked writing {SUMMARY_FILENAME}: detected "
            + ", ".join(json_findings)
            + "."
        )

    for artifact_name, content in (
        (RESULTS_CSV_FILENAME, csv_text),
        (TABLE_MD_FILENAME, markdown_text),
    ):
        findings = _contains_residual_pii(content, ignored_tokens=ignored_tokens)
        if findings:
            raise RuntimeError(
                f"Privacy guard blocked writing {artifact_name}: detected "
                + ", ".join(findings)
                + "."
            )

    output_dir.mkdir(parents=True, exist_ok=True)
    summary_path = output_dir / SUMMARY_FILENAME
    csv_path = output_dir / RESULTS_CSV_FILENAME
    md_path = output_dir / TABLE_MD_FILENAME
    summary_path.write_text(json_text, encoding="utf-8")
    csv_path.write_text(csv_text, encoding="utf-8")
    md_path.write_text(markdown_text, encoding="utf-8")
    return {
        "summary_json": summary_path,
        "results_csv": csv_path,
        "table_md": md_path,
    }


def evaluate_dataset(
    labels_csv: str | os.PathLike[str],
    input_dir: str | os.PathLike[str],
    output_dir: str | os.PathLike[str],
    *,
    manifest_path: str | os.PathLike[str] | None = None,
    with_commentary: bool = False,
    commentary_model: str | None = None,
    min_samples: int = DEFAULT_MIN_SAMPLES,
    pipeline: Any | None = None,
    frozen_meta: dict[str, Any] | None = None,
    manifest_sha256: str | None = None,
    allow_untrained: bool = False,
) -> tuple[dict[str, Any], dict[str, Path]]:
    """Run offline evaluation on ``labels_csv`` and emit redacted report files."""
    if min_samples < 1:
        raise ValueError("min_samples must be at least 1.")

    labels_path = Path(labels_csv)
    input_path = Path(input_dir)
    output_path = Path(output_dir)

    records = load_labels_csv(labels_path, input_path)
    labels_csv_sha256 = _sha256_file(labels_path)

    from email_input import InputValidationError

    resolved_manifest: Path | None = None
    if pipeline is None:
        resolved_manifest = resolve_manifest_path(manifest_path)
        pipeline, frozen_meta, manifest_sha256 = load_frozen_pipeline(
            resolved_manifest,
            commentary_model=commentary_model,
        )
    else:
        if manifest_path is not None:
            resolved_manifest = Path(manifest_path)
        clf = getattr(pipeline, "classifier", None)
        if clf is None:
            raise RuntimeError("Injected pipeline must expose a classifier attribute.")
        if not allow_untrained:
            _assert_calibrated_trained_parameters(
                bool(getattr(clf, "trained", False)),
                clf.temperature,
                clf.legitimate_threshold,
                clf.phishing_threshold,
                clf.subclass_margin_threshold,
            )

    clf = pipeline.classifier
    sample_rows: list[dict[str, Any]] = []
    commentary_models_seen: list[str] = []
    for record in records:
        row = _classify_record(
            pipeline=pipeline,
            record=record,
            with_commentary=with_commentary,
            input_validation_error_cls=InputValidationError,
            allow_untrained=allow_untrained,
        )
        model_used = row.pop("_commentary_model_used", None)
        if model_used and model_used not in commentary_models_seen:
            commentary_models_seen.append(model_used)
        sample_rows.append(row)

    total_samples = len(sample_rows)
    valid_rows = [r for r in sample_rows if r["predicted_outcome"] != "input_validation_error"]
    valid_evaluated = len(valid_rows)
    input_validation_errors = total_samples - valid_evaluated

    tp = tn = fp = fn = 0
    abstained_by_true = {"legitimate": 0, "phishing": 0}
    true_label_counts = {"legitimate": 0, "phishing": 0}
    valid_true_label_counts = {"legitimate": 0, "phishing": 0}
    predicted_outcome_counts = {outcome: 0 for outcome in ALL_OUTCOMES}
    predicted_outcome_by_true = {
        "legitimate": {outcome: 0 for outcome in ALL_OUTCOMES},
        "phishing": {outcome: 0 for outcome in ALL_OUTCOMES},
    }
    abstention_reason_counts: dict[str, int] = {}

    for row in sample_rows:
        true_label_counts[row["true_binary_label"]] += 1

    for row in valid_rows:
        truth = row["true_binary_label"]
        outcome = row["predicted_outcome"]
        valid_true_label_counts[truth] += 1
        predicted_outcome_counts[outcome] += 1
        predicted_outcome_by_true[truth][outcome] += 1

        pred_bin = _predicted_binary(outcome)
        if pred_bin is None:
            abstained_by_true[truth] += 1
            reason = row["abstention_reason"] or "unspecified"
            abstention_reason_counts[reason] = abstention_reason_counts.get(reason, 0) + 1
        elif truth == "phishing" and pred_bin == "phishing":
            tp += 1
        elif truth == "legitimate" and pred_bin == "legitimate":
            tn += 1
        elif truth == "legitimate" and pred_bin == "phishing":
            fp += 1
        else:
            fn += 1

    covered_count = tp + tn + fp + fn
    abstained_count = abstained_by_true["legitimate"] + abstained_by_true["phishing"]

    classify_latencies = [float(r["classify_ms"]) for r in valid_rows if r["classify_ms"] is not None]
    commentary_latencies = [
        float(r["commentary_ms"]) for r in valid_rows if r["commentary_ms"] is not None
    ]
    commentary_status_counts: dict[str, int] = {}
    if with_commentary:
        for row in sample_rows:
            status = row["commentary_status"]
            commentary_status_counts[status] = commentary_status_counts.get(status, 0) + 1

    temperature = float(clf.temperature)
    legit_thr = float(clf.legitimate_threshold)
    phish_thr = float(clf.phishing_threshold)
    margin_thr = float(clf.subclass_margin_threshold)

    meta = frozen_meta or {}
    effective_comm_model = (
        ", ".join(commentary_models_seen)
        if commentary_models_seen
        else (commentary_model if with_commentary else None)
    )
    run_timestamp_utc = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    summary: dict[str, Any] = {
        "schema_version": "fyp-realtime-email-eval-v1",
        "min_samples": int(min_samples),
        "meets_min_samples": valid_evaluated >= min_samples,
        "provenance": {
            "run_timestamp_utc": run_timestamp_utc,
            "configuration": scrub_pii(str(meta.get("configuration", "TC-1"))) or "TC-1",
            "manifest_schema_version": meta.get("schema_version"),
            "manifest_path": _safe_manifest_display(resolved_manifest),
            "manifest_sha256": manifest_sha256 or "not_applicable",
            "labels_csv_sha256": labels_csv_sha256,
            "temperature": temperature,
            "temperature_display": f"{temperature:.2f}",
            "thresholds": {
                "legitimate_threshold": legit_thr,
                "phishing_threshold": phish_thr,
                "subclass_margin_threshold": margin_thr,
            },
            "thresholds_display": f"{legit_thr:.2f} / {phish_thr:.2f} / {margin_thr:.2f}",
            "commentary_enabled": bool(with_commentary),
            "commentary_model": effective_comm_model,
            "offline_mode": True,
            "evaluation_scope_note": EVALUATION_SCOPE_NOTE,
        },
        "metrics": {
            "total_samples": total_samples,
            "valid_evaluated": valid_evaluated,
            "input_validation_errors": input_validation_errors,
            "covered_count": covered_count,
            "abstained_count": abstained_count,
            "coverage_rate": _safe_rate(covered_count, valid_evaluated),
            "true_label_counts": true_label_counts,
            "valid_true_label_counts": valid_true_label_counts,
            "binary_confusion_covered": {
                "tp": tp,
                "tn": tn,
                "fp": fp,
                "fn": fn,
            },
            "accuracy_on_covered": _safe_rate(tp + tn, covered_count),
            "accuracy_overall_strict": _safe_rate(tp + tn, valid_evaluated),
            "phishing_recall_covered": _safe_rate(tp, tp + fn),
            "phishing_precision_covered": _safe_rate(tp, tp + fp),
            "legitimate_specificity_covered": _safe_rate(tn, tn + fp),
            "false_positive_rate_covered": _safe_rate(fp, tn + fp),
            "abstained_by_true_label": abstained_by_true,
            "predicted_outcome_counts": predicted_outcome_counts,
            "predicted_outcome_by_true_label": predicted_outcome_by_true,
            "abstention_reason_counts": abstention_reason_counts,
            "classify_latency": _latency_stats(classify_latencies),
            "commentary_latency": _latency_stats(commentary_latencies),
            "commentary_status_counts": commentary_status_counts,
            "all_commentary_verdicts_invariant": (
                all(row["verdict_sha256_verified"] is True for row in valid_rows)
                if (with_commentary and valid_rows)
                else None
            ),
        },
        "samples": sample_rows,
    }

    markdown_text = render_markdown_report(summary)
    written_paths = _write_outputs(output_path, summary, markdown_text)
    return summary, written_paths


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Run a strictly offline evaluation of genuine real-time .eml/.txt "
            "emails using the frozen TC-1 DistilBERT analysis pipeline."
        )
    )
    parser.add_argument(
        "--labels-csv",
        required=True,
        help="Path to labels CSV with the required anonymised metadata columns.",
    )
    parser.add_argument(
        "--input-dir",
        default=str(DEFAULT_INPUT_DIR),
        help=(
            "Directory containing the .eml/.txt email files referenced in "
            "--labels-csv (default: system/data/incoming/realtime_eval)."
        ),
    )
    parser.add_argument(
        "--output-dir",
        required=True,
        help=(
            "Directory where realtime_eval_summary.json, realtime_eval_results.csv, "
            "and realtime_eval_table.md will be written."
        ),
    )
    parser.add_argument(
        "--manifest",
        default=None,
        help=(
            "Optional path to the frozen TC-1 freeze_manifest.json "
            "(auto-detects system/data/deployment/classifier/freeze_manifest.json "
            "or PHISHING_FREEZE_MANIFEST when omitted)."
        ),
    )
    parser.add_argument(
        "--with-commentary",
        action="store_true",
        help=(
            "Also invoke local loopback Ollama commentary via the existing "
            "frozen pipeline and record status, latency, word count, and "
            "SHA-256 verdict invariance verification."
        ),
    )
    parser.add_argument(
        "--commentary-model",
        default=None,
        help=(
            "Optional Ollama model tag passed to Pipeline when --with-commentary "
            "is enabled (defaults to PHISHING_OLLAMA_MODEL or llama3.1:8b)."
        ),
    )
    parser.add_argument(
        "--min-samples",
        type=int,
        default=DEFAULT_MIN_SAMPLES,
        help=f"Minimum valid evaluated emails expected (default: {DEFAULT_MIN_SAMPLES}).",
    )
    parser.add_argument(
        "--strict-min-samples",
        action="store_true",
        help="Exit with a non-zero status code if fewer than --min-samples valid emails are evaluated.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    try:
        summary, written = evaluate_dataset(
            labels_csv=args.labels_csv,
            input_dir=args.input_dir,
            output_dir=args.output_dir,
            manifest_path=args.manifest,
            with_commentary=args.with_commentary,
            commentary_model=args.commentary_model,
            min_samples=args.min_samples,
        )
    except (FileNotFoundError, ValueError, RuntimeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    metrics = summary["metrics"]
    print(
        f"Evaluated {metrics['valid_evaluated']}/{metrics['total_samples']} valid email(s) "
        f"(covered: {metrics['covered_count']}, abstained: {metrics['abstained_count']}, "
        f"validation errors: {metrics['input_validation_errors']})."
    )
    print(
        f"Covered accuracy: {_format_pct(metrics['accuracy_on_covered'])} | "
        f"Strict overall accuracy: {_format_pct(metrics['accuracy_overall_strict'])} | "
        f"Coverage: {_format_pct(metrics['coverage_rate'])}"
    )
    print(f"Summary JSON: {written['summary_json']}")
    print(f"Results CSV:  {written['results_csv']}")
    print(f"Report MD:    {written['table_md']}")

    if not summary["meets_min_samples"]:
        print(
            f"WARNING: Only {metrics['valid_evaluated']} valid email(s) evaluated, "
            f"below --min-samples={summary['min_samples']}.",
            file=sys.stderr,
        )
        if args.strict_min_samples:
            return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
