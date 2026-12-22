#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Cross-host offline Docker Compose deployment resource benchmark runner (T13).

Uses Python 3.10+ standard library and the host Docker CLI only.
Measures offline startup readiness, cold/warm DistilBERT classification latency,
cold/warm local Llama commentary latency (with DistilBERT resident in `app`),
scoped `docker stats` peak container RAM, `ollama ps` model residency, exact
deployment storage accounting, and read-only / no-log / `docker diff` checks.
"""
from __future__ import annotations

import argparse
import base64
import ctypes
import dataclasses
import hashlib
import json
import math
import ntpath
import os
import platform
import queue
import re
import shutil
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Sequence

SCHEMA_VERSION = "fyp-t13-deployment-benchmark-v1"
EVIDENCE_MANIFEST_SCHEMA_VERSION = "fyp-t13-evidence-sha256-v1"

DEFAULT_COMPOSE_FILE = Path("system/docker/compose.yaml")
DEFAULT_CLASSIFIER_DIR = Path("system/data/deployment/classifier")
DEFAULT_OLLAMA_MODELS_DIR = Path("system/data/deployment/ollama")
DEFAULT_PORT = 8501
DEFAULT_OLLAMA_MODEL = "llama3.1:8b-instruct-q2_K"
DEFAULT_WARM_CLASSIFY_RUNS = 10
DEFAULT_WARM_COMMENTARY_RUNS = 3
DEFAULT_STATS_INTERVAL_S = 0.5
DEFAULT_READY_TIMEOUT_S = 120

EXPECTED_IMAGES = (
    "fyp-phishing-app:local",
    "ollama/ollama:0.32.5",
    "nginx:1.28-alpine",
)
SERVICE_NAMES = ("app", "ollama", "web")
REQUIRED_RO_MOUNTS = {
    "app": "/classifier",
    "ollama": "/models",
    "web": "/etc/nginx/fyp.conf",
}
BENCHMARK_PHASES = (
    "idle",
    "cold_classify",
    "warm_classify",
    "cold_commentary",
    "warm_commentary",
)

EXPECTED_LABELS = (
    "legitimate email",
    "phishing with lower AI-text resemblance",
    "phishing with higher AI-text resemblance",
)
UNCERTAIN_OUTCOME = "uncertain/manual review"
EXPECTED_FREEZE_SCHEMA = "fyp-freeze-manifest-v1"
EXPECTED_INPUT_POLICY = "fyp-email-input-v2"
EXPECTED_TEMPERATURE = 1.20
EXPECTED_THRESHOLDS = {
    "legitimate_threshold": 0.80,
    "phishing_threshold": 0.50,
    "subclass_margin_threshold": 0.00,
}
EXPECTED_MANIFEST_LINK_KEYS = frozenset(
    {
        "approved_candidate",
        "calibration",
        "data_manifest",
        "model:config.json",
        "model:model.safetensors",
        "model:token_allocation.json",
        "owner_approval",
        "run_config",
        "run_result",
        "tokenizer:tokenizer.json",
        "tokenizer:tokenizer_config.json",
        "validation_output",
        "validation_report",
    }
)

# Exact G7 word-counting regex used in system/tests/review_commentary.py.
G7_WORD_RE = re.compile(r"[^\W_]+(?:[’'-][^\W_]+)*")
MAX_COMMENTARY_WORDS = 130
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

# Memory unit parsing (exact binary IEC and decimal SI conversion to MiB).
_MIB_BYTES = 1024.0 * 1024.0
_SIZE_UNIT_BYTES = {
    "B": 1.0,
    "KiB": 1024.0,
    "MiB": 1024.0 ** 2,
    "GiB": 1024.0 ** 3,
    "TiB": 1024.0 ** 4,
    "kB": 1_000.0,
    "KB": 1_000.0,
    "MB": 1_000_000.0,
    "GB": 1_000_000_000.0,
    "TB": 1_000_000_000_000.0,
}
_SIZE_TOKEN_RE = re.compile(
    r"^\s*([0-9]+(?:\.[0-9]+)?)\s*(KiB|MiB|GiB|TiB|kB|KB|MB|GB|TB|B)\s*$"
)

# Windows GetDriveTypeW constants.
DRIVE_UNKNOWN = 0
DRIVE_NO_ROOT_DIR = 1
DRIVE_REMOVABLE = 2
DRIVE_FIXED = 3
DRIVE_REMOTE = 4
DRIVE_CDROM = 5
DRIVE_RAMDISK = 6
_DRIVE_TYPE_NAMES = {
    DRIVE_UNKNOWN: "DRIVE_UNKNOWN",
    DRIVE_NO_ROOT_DIR: "DRIVE_NO_ROOT_DIR",
    DRIVE_REMOVABLE: "DRIVE_REMOVABLE",
    DRIVE_FIXED: "DRIVE_FIXED",
    DRIVE_REMOTE: "DRIVE_REMOTE",
    DRIVE_CDROM: "DRIVE_CDROM",
    DRIVE_RAMDISK: "DRIVE_RAMDISK",
}
_NON_LOCAL_FS_TOKENS = (
    "fuse",
    "rclone",
    "winfsp",
    "nfs",
    "smb",
    "cifs",
    "webdav",
    "9p",
    "vboxsf",
    "hgfs",
    "prlfs",
)

# Known benign Docker container mount-point / startup entries in `docker diff`.
_EXPECTED_DIFF_PATHS = frozenset(
    {
        "/classifier",
        "/models",
        "/tmp",
        "/etc",
        "/etc/hosts",
        "/etc/hostname",
        "/etc/resolv.conf",
        "/etc/mtab",
        "/etc/nginx",
        "/etc/nginx/fyp.conf",
        "/dev",
        "/dev/shm",
        "/proc",
        "/sys",
        "/run",
        "/sbin",
        "/sbin/docker-init",
        "/.dockerenv",
    }
)

# Synthetic benchmark fixtures (reserved RFC 2606 example domains only; zero real corpora).
# Exact EXAMPLE constant from system/src/app.py.
PASTE_INVOICE_TEXT = (
    "Subject: Urgent invoice payment - supplier account details changed\n"
    "Dear team,\n\n"
    "Our supplier has updated the banking details for outstanding invoice INV-2291. "
    "Please process the transfer to the new account today and keep this confidential "
    "until the audit closes.\n\n"
    "Managing Director"
)

PASTE_SHORT_UNCERTAIN_TEXT = "Please confirm the change to your account."

PASTE_LONG_LEGIT_TEXT = (
    "Subject: Quarterly operations review and facilities schedule for October\n"
    "Hello colleagues,\n\n"
    "Please find below the consolidated quarterly operations summary and facilities "
    "schedule prepared for the October review meeting. All department leads are invited "
    "to review the provisional timetable and send any scheduling conflicts to "
    "operations@example.com by Friday afternoon so the final calendar can be circulated "
    "on Monday morning.\n\n"
    "1. Building Access and Maintenance Windows\n"
    "The facilities team confirmed that routine heating, ventilation, and lighting "
    "inspections will take place across Floors 2 through 5 during the second weekend "
    "of October. Standard badge access will remain active throughout the inspection "
    "period, and no power interruptions are planned for the primary server room or study "
    "lounges. Staff who need quiet workspace during Saturday morning may book Seminar "
    "Room B through the shared directory at https://intranet.example.com/rooms/bookings. "
    "Any equipment relocation requests should be logged with facilities@example.com at "
    "least three working days in advance so porters can coordinate lift availability "
    "and corridor access.\n\n"
    "2. Quarterly Training and Orientation Calendar\n"
    "Three optional workshop sessions have been scheduled for staff and incoming project "
    "coordinators during the next four weeks. The first session covers document version "
    "control, archive naming conventions, and shared folder hygiene for multi-team "
    "deliverables. The second session reviews meeting minute templates, accessible slide "
    "formatting, and plain-language reporting guidelines. The third session introduces "
    "the updated laboratory booking workflow and equipment sign-out ledger. Attendance "
    "sheets, presenter notes, and reference handouts will be archived on "
    "https://intranet.example.com/training/autumn following each session for anyone "
    "unable to join in person.\n\n"
    "3. Software Updates and Planned Service Checks\n"
    "The internal IT support desk will apply standard monthly operating system "
    "maintenance patches to classroom workstations next Wednesday evening between 19:00 "
    "and 21:00 local time. Please save local work and close open spreadsheets before "
    "leaving the office that day so automated restarts complete cleanly. Core file "
    "backups will run on their normal overnight schedule without disruption. If any "
    "workstation displays an unexpected driver prompt or display scaling change on "
    "Thursday morning, please log a standard ticket through "
    "https://intranet.example.com/helpdesk with the room number and asset label.\n\n"
    "4. Library, Printing, and Supply Inventory\n"
    "Paper stock, whiteboard markers, and printer toner cartridges have been replenished "
    "across all three departmental print stations. The quarterly equipment stocktake "
    "found all shared projectors, conference microphones, and portable adapters "
    "accounted for, with two spare HDMI cables and three USB-C hubs added to the "
    "reception cabinet. Teams planning poster prints for the November research showcase "
    "should submit print-ready files before 24 October so the print room can balance "
    "batch workloads smoothly and verify colour proofs in good time.\n\n"
    "5. Meeting Logistics and Follow-Up Actions\n"
    "Our next full operations review will take place on Tuesday 14 October at 10:00 in "
    "Conference Room 3A, with hybrid audio available for colleagues working remotely. "
    "Agenda items include reviewing autumn room utilisation figures, confirming winter "
    "closure dates, finalising the volunteer rota for the open-day welcome desk, and "
    "updating emergency contact posters on departmental noticeboards. Draft minutes from "
    "the September meeting and the updated seating chart are stored in the shared folder "
    "at https://intranet.example.com/meetings/october for confirmation at the start of "
    "the session.\n\n"
    "Thank you to everyone who contributed updates to this quarterly summary. Please let "
    "the coordination desk at operations@example.com know before Thursday if any room "
    "booking, maintenance slot, or workshop time needs adjustment before the final "
    "October schedule is published to the wider department.\n\n"
    "Best regards,\n"
    "Operations Coordination Team\n"
    "Departmental Services Office"
)

EML_MULTIPART_BYTES = (
    "From: Dispatch Desk <dispatch@example.com>\r\n"
    "Reply-To: exercise@example.net\r\n"
    "To: Operations Team <ops@example.com>\r\n"
    "Subject: Quarterly inventory handover notes for Storeroom B\r\n"
    "Authentication-Results: mx.example.org; spf=pass smtp.mailfrom=example.com\r\n"
    "MIME-Version: 1.0\r\n"
    'Content-Type: multipart/mixed; boundary="fyp-t13-boundary-01"\r\n'
    "\r\n"
    "--fyp-t13-boundary-01\r\n"
    'Content-Type: text/plain; charset="utf-8"\r\n'
    "\r\n"
    "Hi everyone,\r\n\r\n"
    "Attached are the quarterly inventory handover notes for Storeroom B following\r\n"
    "Tuesday's stocktake. All shelving labels, spare power cables, and seminar\r\n"
    "projectors matched the autumn asset register, and the updated shelf count\r\n"
    "has been filed in the departmental operations folder for next week's review\r\n"
    "meeting.\r\n\r\n"
    "Best regards,\r\n"
    "Dispatch Desk\r\n"
    "--fyp-t13-boundary-01\r\n"
    'Content-Type: text/plain; charset="utf-8"\r\n'
    'Content-Disposition: attachment; filename="inventory-summary.txt"\r\n'
    "\r\n"
    "Quarterly inventory summary placeholder for local testing.\r\n"
    "--fyp-t13-boundary-01--\r\n"
).encode("utf-8")


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def count_g7_words(text: str) -> int:
    """Count English words using the exact G7 regex from review_commentary.py."""
    return len(G7_WORD_RE.findall(text))


def snapshot_classification(classification: Any) -> str:
    """Serialise a Classification dataclass or dict deterministically for invariance checks."""
    if dataclasses.is_dataclass(classification) and not isinstance(classification, type):
        payload = dataclasses.asdict(classification)
    elif isinstance(classification, dict):
        payload = classification
    else:
        raise TypeError("classification must be a dataclass instance or dict")
    return json.dumps(payload, sort_keys=True, ensure_ascii=False)


def assert_verdict_invariant(
    before_snapshot: str,
    after_snapshot: str,
    *,
    context: str = "",
) -> None:
    """Assert byte-identical classification snapshot before and after commentary."""
    if before_snapshot != after_snapshot:
        prefix = f"[{context}] " if context else ""
        raise AssertionError(
            f"{prefix}Classification snapshot mutated during commentary stage: "
            f"before={before_snapshot!r} after={after_snapshot!r}"
        )


def percentile(values: Sequence[float], p: float) -> float:
    """Compute linear-interpolated percentile (matching NumPy default R-7 method)."""
    if not values:
        raise ValueError("percentile requires at least one numeric value")
    if not 0.0 <= p <= 100.0:
        raise ValueError(f"percentile p must be in [0, 100], got {p}")
    ordered = sorted(float(v) for v in values)
    if len(ordered) == 1:
        return ordered[0]
    rank = (p / 100.0) * (len(ordered) - 1)
    low = math.floor(rank)
    high = math.ceil(rank)
    if low == high:
        return ordered[low]
    fraction = rank - low
    return ordered[low] + fraction * (ordered[high] - ordered[low])


def summarize_numeric(values: Sequence[float], *, decimals: int = 3) -> dict[str, Any]:
    """Compute count, mean, median, p95, min, max summary statistics."""
    clean = [float(v) for v in values if v is not None and math.isfinite(float(v))]
    if not clean:
        return {
            "count": 0,
            "mean": None,
            "median": None,
            "p95": None,
            "min": None,
            "max": None,
        }
    return {
        "count": len(clean),
        "mean": round(sum(clean) / len(clean), decimals),
        "median": round(percentile(clean, 50.0), decimals),
        "p95": round(percentile(clean, 95.0), decimals),
        "min": round(min(clean), decimals),
        "max": round(max(clean), decimals),
    }


def parse_size_to_mib(token: str) -> float:
    """Parse a Docker size token (B, KiB/MiB/GiB/TiB, kB/KB/MB/GB/TB) into exact MiB."""
    if not isinstance(token, str):
        raise ValueError(f"size token must be a string, got {type(token).__name__}")
    match = _SIZE_TOKEN_RE.match(token)
    if not match:
        raise ValueError(f"unsupported or malformed size token: {token!r}")
    value = float(match.group(1))
    unit = match.group(2)
    return (value * _SIZE_UNIT_BYTES[unit]) / _MIB_BYTES


def parse_mem_usage(mem_usage: str) -> tuple[float, float]:
    """Parse Docker `MemUsage` ('<used> / <limit>') into `(used_mib, limit_mib)`."""
    parts = mem_usage.split("/")
    if len(parts) != 2:
        raise ValueError(f"malformed Docker MemUsage value: {mem_usage!r}")
    return parse_size_to_mib(parts[0]), parse_size_to_mib(parts[1])


def parse_percent(token: str) -> float | None:
    """Parse a Docker percentage string (e.g. '12.34%') or return None for '--'."""
    cleaned = token.strip()
    if not cleaned or cleaned in {"--", "N/A"}:
        return None
    if cleaned.endswith("%"):
        cleaned = cleaned[:-1].strip()
    try:
        value = float(cleaned)
    except ValueError as exc:
        raise ValueError(f"malformed percentage token: {token!r}") from exc
    return value if math.isfinite(value) else None


def derive_project_name(host_label: str | None) -> str:
    """Derive a valid Docker Compose project name (`fyp-t13-<slug>`) from host label."""
    raw = (host_label or "local").strip().lower()
    slug = re.sub(r"[^a-z0-9]+", "-", raw).strip("-") or "local"
    return f"fyp-t13-{slug}"


def build_synthetic_fixtures() -> dict[str, dict[str, Any]]:
    """Return the four synthetic fixtures (reserved example domains only)."""
    return {
        "paste_invoice": {
            "route": "pasted",
            "text": PASTE_INVOICE_TEXT,
            "sha256": sha256_bytes(PASTE_INVOICE_TEXT.encode("utf-8")),
            "word_count": count_g7_words(PASTE_INVOICE_TEXT),
        },
        "paste_short_uncertain": {
            "route": "pasted",
            "text": PASTE_SHORT_UNCERTAIN_TEXT,
            "sha256": sha256_bytes(PASTE_SHORT_UNCERTAIN_TEXT.encode("utf-8")),
            "word_count": count_g7_words(PASTE_SHORT_UNCERTAIN_TEXT),
        },
        "paste_long_legit": {
            "route": "pasted",
            "text": PASTE_LONG_LEGIT_TEXT,
            "sha256": sha256_bytes(PASTE_LONG_LEGIT_TEXT.encode("utf-8")),
            "word_count": count_g7_words(PASTE_LONG_LEGIT_TEXT),
        },
        "eml_multipart": {
            "route": "eml",
            "raw_b64": base64.b64encode(EML_MULTIPART_BYTES).decode("ascii"),
            "size_bytes": len(EML_MULTIPART_BYTES),
            "sha256": sha256_bytes(EML_MULTIPART_BYTES),
        },
    }


def _safe_link_path(root: Path, relative_path: str) -> Path:
    if not isinstance(relative_path, str) or not relative_path:
        raise ValueError("artifact link path is required")
    if os.path.isabs(relative_path) or ntpath.isabs(relative_path):
        raise ValueError(f"artifact link path must be relative: {relative_path!r}")
    resolved_root = root.resolve()
    resolved_target = (resolved_root / relative_path).resolve()
    if os.path.commonpath((str(resolved_root), str(resolved_target))) != str(resolved_root):
        raise ValueError(f"artifact link escapes classifier directory: {relative_path!r}")
    return resolved_target


def measure_directory(directory: Path, *, check_readable: bool = True) -> dict[str, Any]:
    """Compute exact recursive file count, byte size, and readability of a directory."""
    result: dict[str, Any] = {
        "path": str(directory),
        "resolved_path": str(directory.resolve()) if directory.exists() else None,
        "exists": directory.exists(),
        "is_dir": directory.is_dir(),
        "readable": False,
        "file_count": 0,
        "total_bytes": 0,
        "total_mib": 0.0,
        "unreadable_files": [],
        "errors": [],
    }
    if not directory.exists():
        result["errors"].append(f"Directory does not exist: {directory}")
        return result
    if not directory.is_dir():
        result["errors"].append(f"Path is not a directory: {directory}")
        return result

    file_count = 0
    total_bytes = 0
    unreadable: list[str] = []
    errors: list[str] = []

    def _on_walk_error(exc: OSError) -> None:
        errors.append(f"Directory walk error: {exc}")

    for root_dir, _dirnames, filenames in os.walk(directory, onerror=_on_walk_error):
        for filename in sorted(filenames):
            full_path = Path(root_dir) / filename
            rel_path = full_path.relative_to(directory).as_posix()
            try:
                st = full_path.stat()
                total_bytes += int(st.st_size)
                file_count += 1
                if check_readable:
                    with full_path.open("rb") as handle:
                        handle.read(1)
            except OSError as exc:
                unreadable.append(f"{rel_path}: {exc}")

    result["file_count"] = file_count
    result["total_bytes"] = total_bytes
    result["total_mib"] = round(total_bytes / _MIB_BYTES, 3)
    result["unreadable_files"] = unreadable
    result["errors"] = errors
    result["readable"] = (not errors) and (not unreadable)
    return result


def verify_freeze_manifest_bundle(classifier_dir: Path) -> dict[str, Any]:
    """Verify freeze_manifest.json and all 13 SHA-256 artifact links plus dir accounting."""
    directory_info = measure_directory(classifier_dir, check_readable=True)
    manifest_path = classifier_dir / "freeze_manifest.json"
    errors: list[str] = list(directory_info["errors"])
    if directory_info["unreadable_files"]:
        errors.append(
            f"Unreadable files in classifier directory: {len(directory_info['unreadable_files'])}"
        )

    report: dict[str, Any] = {
        "ok": False,
        "path": str(classifier_dir),
        "manifest_path": str(manifest_path),
        "manifest_exists": manifest_path.is_file(),
        "manifest_sha256": None,
        "expected_links_count": len(EXPECTED_MANIFEST_LINK_KEYS),
        "declared_links_count": 0,
        "verified_links_count": 0,
        "missing_expected_links": [],
        "mismatched_links": [],
        "links": {},
        "manifest_summary": {},
        "directory": directory_info,
        "errors": errors,
    }

    if not directory_info["is_dir"]:
        return report
    if not manifest_path.is_file():
        errors.append(f"Missing freeze_manifest.json: {manifest_path}")
        return report

    try:
        manifest_sha = sha256_file(manifest_path)
        report["manifest_sha256"] = manifest_sha
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        errors.append(f"Failed to read or parse freeze_manifest.json: {exc}")
        return report

    if not isinstance(manifest, dict):
        errors.append("freeze_manifest.json must contain a JSON object")
        return report

    if manifest.get("schema_version") != EXPECTED_FREEZE_SCHEMA:
        errors.append(
            f"Unexpected schema_version: {manifest.get('schema_version')!r} "
            f"(expected {EXPECTED_FREEZE_SCHEMA!r})"
        )
    if manifest.get("state") != "model_policy_frozen":
        errors.append(f"Unexpected freeze manifest state: {manifest.get('state')!r}")
    if manifest.get("input_policy_version") != EXPECTED_INPUT_POLICY:
        errors.append(
            f"Unexpected input_policy_version: {manifest.get('input_policy_version')!r}"
        )
    if manifest.get("label_map") != list(EXPECTED_LABELS):
        errors.append(f"Label map mismatch: {manifest.get('label_map')!r}")
    if not str(manifest.get("approval_record", "")).strip():
        errors.append("freeze_manifest.json has no approval_record")

    temperature = manifest.get("temperature")
    if (
        isinstance(temperature, bool)
        or not isinstance(temperature, (int, float))
        or not math.isfinite(float(temperature))
        or float(temperature) <= 0.0
    ):
        errors.append(f"Invalid temperature in freeze_manifest.json: {temperature!r}")

    policy = manifest.get("selected_policy")
    if not isinstance(policy, dict) or set(policy) != set(EXPECTED_THRESHOLDS):
        errors.append(f"Invalid selected_policy in freeze_manifest.json: {policy!r}")
    else:
        lt = policy.get("legitimate_threshold")
        pt = policy.get("phishing_threshold")
        mt = policy.get("subclass_margin_threshold")
        if any(isinstance(v, bool) or not isinstance(v, (int, float)) for v in (lt, pt, mt)):
            errors.append(f"Non-numeric selected_policy values: {policy!r}")
        elif not (0.5 <= lt <= 1.0 and 0.5 <= pt <= 1.0 and 0.0 <= mt <= 1.0):
            errors.append(f"Out-of-range selected_policy values: {policy!r}")

    report["manifest_summary"] = {
        "schema_version": manifest.get("schema_version"),
        "state": manifest.get("state"),
        "configuration": manifest.get("configuration"),
        "seed": manifest.get("seed"),
        "epoch": manifest.get("epoch"),
        "temperature": manifest.get("temperature"),
        "selected_policy": manifest.get("selected_policy"),
        "input_policy_version": manifest.get("input_policy_version"),
        "label_map": manifest.get("label_map"),
    }

    links = manifest.get("artifact_links")
    if not isinstance(links, dict):
        errors.append("freeze_manifest.json artifact_links must be a JSON object")
        return report

    report["declared_links_count"] = len(links)
    missing_expected = sorted(EXPECTED_MANIFEST_LINK_KEYS - set(links))
    report["missing_expected_links"] = missing_expected
    if missing_expected:
        errors.append(
            f"Missing expected artifact_links ({len(missing_expected)}): "
            + ", ".join(missing_expected)
        )

    verified_count = 0
    mismatched: list[str] = []
    link_reports: dict[str, dict[str, Any]] = {}

    for link_name in sorted(links):
        entry = links[link_name]
        if not isinstance(entry, dict) or set(entry) != {"path", "sha256"}:
            msg = f"Malformed artifact link entry: {link_name}"
            errors.append(msg)
            mismatched.append(link_name)
            link_reports[link_name] = {"matched": False, "error": msg}
            continue

        rel_path = entry["path"]
        expected_sha = entry["sha256"]
        if not isinstance(expected_sha, str) or not SHA256_RE.fullmatch(expected_sha):
            msg = f"Invalid expected SHA-256 for {link_name}: {expected_sha!r}"
            errors.append(msg)
            mismatched.append(link_name)
            link_reports[link_name] = {
                "path": rel_path,
                "expected_sha256": expected_sha,
                "actual_sha256": None,
                "matched": False,
                "error": msg,
            }
            continue

        try:
            target_path = _safe_link_path(classifier_dir, rel_path)
        except ValueError as exc:
            errors.append(str(exc))
            mismatched.append(link_name)
            link_reports[link_name] = {
                "path": rel_path,
                "expected_sha256": expected_sha,
                "actual_sha256": None,
                "matched": False,
                "error": str(exc),
            }
            continue

        if not target_path.is_file():
            msg = f"Linked artefact missing: {link_name} -> {rel_path}"
            errors.append(msg)
            mismatched.append(link_name)
            link_reports[link_name] = {
                "path": rel_path,
                "expected_sha256": expected_sha,
                "actual_sha256": None,
                "size_bytes": None,
                "matched": False,
                "error": msg,
            }
            continue

        try:
            actual_sha = sha256_file(target_path)
            size_bytes = target_path.stat().st_size
        except OSError as exc:
            msg = f"Failed reading linked artefact {link_name} ({rel_path}): {exc}"
            errors.append(msg)
            mismatched.append(link_name)
            link_reports[link_name] = {
                "path": rel_path,
                "expected_sha256": expected_sha,
                "actual_sha256": None,
                "size_bytes": None,
                "matched": False,
                "error": msg,
            }
            continue

        matched = actual_sha == expected_sha
        if matched:
            verified_count += 1
        else:
            msg = (
                f"SHA-256 mismatch for {link_name} ({rel_path}): "
                f"expected {expected_sha}, got {actual_sha}"
            )
            errors.append(msg)
            mismatched.append(link_name)

        link_reports[link_name] = {
            "path": rel_path,
            "expected_sha256": expected_sha,
            "actual_sha256": actual_sha,
            "size_bytes": size_bytes,
            "matched": matched,
        }

    report["verified_links_count"] = verified_count
    report["mismatched_links"] = mismatched
    report["links"] = link_reports
    report["ok"] = (
        not errors
        and directory_info["readable"]
        and not missing_expected
        and not mismatched
        and verified_count == len(links)
        and verified_count >= len(EXPECTED_MANIFEST_LINK_KEYS)
    )
    return report


def resolve_ollama_manifest_path(ollama_models_dir: Path, model_tag: str) -> Path:
    """Resolve the local Ollama OCI manifest path inside an `OLLAMA_MODELS` store."""
    cleaned = model_tag.strip()
    if ":" in cleaned:
        name, tag = cleaned.rsplit(":", 1)
    else:
        name, tag = cleaned, "latest"
    parts = [part for part in name.split("/") if part]
    if len(parts) == 1:
        return ollama_models_dir / "manifests" / "registry.ollama.ai" / "library" / parts[0] / tag
    if len(parts) == 2:
        return ollama_models_dir / "manifests" / "registry.ollama.ai" / parts[0] / parts[1] / tag
    return ollama_models_dir / "manifests" / Path(*parts) / tag


def verify_ollama_models_dir(ollama_models_dir: Path, ollama_model: str) -> dict[str, Any]:
    """Verify readability, recursive counts/bytes, and requested model manifest/blobs."""
    directory_info = measure_directory(ollama_models_dir, check_readable=True)
    errors: list[str] = list(directory_info["errors"])
    warnings: list[str] = []

    if directory_info["unreadable_files"]:
        errors.append(
            f"Unreadable files in Ollama models directory: {len(directory_info['unreadable_files'])}"
        )
    if directory_info["is_dir"] and directory_info["file_count"] == 0:
        errors.append(f"Ollama models directory is empty: {ollama_models_dir}")

    manifest_path = resolve_ollama_manifest_path(ollama_models_dir, ollama_model)
    manifest_present = manifest_path.is_file()
    manifest_layers_verified = False
    model_layers_bytes: int | None = None

    if directory_info["is_dir"]:
        if not manifest_present:
            errors.append(
                f"Expected Ollama model manifest not found for {ollama_model!r}: {manifest_path}"
            )
        else:
            try:
                manifest_data = json.loads(manifest_path.read_text(encoding="utf-8"))
                blobs_dir = ollama_models_dir / "blobs"
                entries = []
                if isinstance(manifest_data.get("config"), dict):
                    entries.append(manifest_data["config"])
                if isinstance(manifest_data.get("layers"), list):
                    entries.extend(manifest_data["layers"])
                layer_bytes_sum = 0
                all_blobs_ok = bool(entries)
                for entry in entries:
                    digest = entry.get("digest", "")
                    expected_size = entry.get("size")
                    blob_name = digest.replace(":", "-")
                    blob_path = blobs_dir / blob_name
                    if not blob_path.is_file():
                        errors.append(f"Missing Ollama blob referenced by manifest: {blob_name}")
                        all_blobs_ok = False
                        continue
                    actual_size = blob_path.stat().st_size
                    layer_bytes_sum += actual_size
                    if isinstance(expected_size, int) and actual_size != expected_size:
                        errors.append(
                            f"Ollama blob size mismatch for {blob_name}: "
                            f"expected {expected_size}, got {actual_size}"
                        )
                        all_blobs_ok = False
                manifest_layers_verified = all_blobs_ok
                model_layers_bytes = layer_bytes_sum
            except (OSError, ValueError) as exc:
                errors.append(f"Failed parsing Ollama manifest {manifest_path}: {exc}")

    return {
        "ok": not errors and directory_info["readable"] and manifest_present and manifest_layers_verified,
        "path": str(ollama_models_dir),
        "requested_model": ollama_model,
        "manifest_path": str(manifest_path),
        "manifest_present": manifest_present,
        "manifest_layers_verified": manifest_layers_verified,
        "model_layers_bytes": model_layers_bytes,
        "model_layers_mib": round(model_layers_bytes / _MIB_BYTES, 3)
        if model_layers_bytes is not None
        else None,
        "directory": directory_info,
        "errors": errors,
        "warnings": warnings,
    }


def _windows_get_drive_type(root_path: str) -> int:
    """Query Windows kernel32.GetDriveTypeW for a drive root such as 'C:\\'."""
    kernel32 = getattr(ctypes, "windll", None)
    if kernel32 is None:
        return DRIVE_UNKNOWN
    return int(kernel32.kernel32.GetDriveTypeW(ctypes.c_wchar_p(root_path)))


def _windows_get_filesystem_name(root_path: str) -> str | None:
    """Query Windows kernel32.GetVolumeInformationW for the filesystem name."""
    windll = getattr(ctypes, "windll", None)
    if windll is None:
        return None
    fs_buf = ctypes.create_unicode_buffer(261)
    vol_buf = ctypes.create_unicode_buffer(261)
    ok = windll.kernel32.GetVolumeInformationW(
        ctypes.c_wchar_p(root_path),
        vol_buf,
        len(vol_buf),
        None,
        None,
        None,
        fs_buf,
        len(fs_buf),
    )
    if not ok:
        return None
    return fs_buf.value or None


def check_windows_path_risk(
    paths: dict[str, Path | str],
    *,
    platform_name: str | None = None,
    drive_type_resolver: Callable[[str], int] | None = None,
    filesystem_resolver: Callable[[str], str | None] | None = None,
) -> dict[str, Any]:
    """Detect Windows non-local/FUSE/network/non-C: mount risk per T12 runbook.

    `platform_name`, `drive_type_resolver`, and `filesystem_resolver` are injectable
    so the logic is fully unit-testable on Linux hosts.
    """
    active_platform = sys.platform if platform_name is None else platform_name
    if not active_platform.startswith("win"):
        return {
            "applicable": False,
            "ok": True,
            "blocking_issues": [],
            "warnings": [],
            "paths": {},
        }

    resolve_drive_type = drive_type_resolver or _windows_get_drive_type
    resolve_filesystem = filesystem_resolver or _windows_get_filesystem_name

    blocking_issues: list[str] = []
    warnings: list[str] = []
    path_details: dict[str, dict[str, Any]] = {}
    advice = (
        "Stage deployment files (`system/docker/`, `FYP_CLASSIFIER_DIR`, and "
        "`FYP_OLLAMA_MODELS`) on a local NTFS path under `C:\\` before running "
        "Docker Desktop WSL 2 bind mounts, per the T12 Windows 11 runbook."
    )

    for label, raw_value in paths.items():
        raw_str = str(raw_value)
        if active_platform.startswith("win") and sys.platform.startswith("win"):
            try:
                raw_str = str(Path(raw_value).resolve())
            except OSError:
                raw_str = str(raw_value)

        check_str = raw_str
        if check_str.startswith("\\\\?\\UNC\\"):
            check_str = "\\\\" + check_str[8:]
        elif check_str.startswith("\\\\?\\"):
            check_str = check_str[4:]

        is_unc = check_str.startswith("\\\\") or check_str.startswith("//")
        drive, _tail = ntpath.splitdrive(check_str)
        item_blocking: list[str] = []
        item_warnings: list[str] = []
        drive_type: int | None = None
        drive_type_name: str | None = None
        filesystem: str | None = None

        if is_unc:
            msg = (
                f"{label} ({raw_str}) uses a UNC/network path which Docker Desktop "
                f"WSL 2 cannot reliably bind-mount. {advice}"
            )
            item_blocking.append(msg)
            blocking_issues.append(msg)
        elif not drive or not drive.endswith(":"):
            msg = (
                f"{label} ({raw_str}) does not resolve to an explicit local Windows "
                f"drive letter. {advice}"
            )
            item_warnings.append(msg)
            warnings.append(msg)
        else:
            root = f"{drive}\\"
            drive_type = int(resolve_drive_type(root))
            drive_type_name = _DRIVE_TYPE_NAMES.get(drive_type, f"UNKNOWN({drive_type})")
            filesystem = resolve_filesystem(root)
            fs_lower = (filesystem or "").lower()

            if drive_type != DRIVE_FIXED:
                msg = (
                    f"{label} ({raw_str}) is on {drive} ({drive_type_name}, not a local "
                    f"fixed drive). Docker Desktop WSL 2 bind mounts fail on network/FUSE/"
                    f"rclone drives. {advice}"
                )
                item_blocking.append(msg)
                blocking_issues.append(msg)
            elif any(tok in fs_lower for tok in _NON_LOCAL_FS_TOKENS):
                msg = (
                    f"{label} ({raw_str}) is on non-local/FUSE filesystem "
                    f"{filesystem!r} ({drive}). {advice}"
                )
                item_blocking.append(msg)
                blocking_issues.append(msg)

            if drive.upper() != "C:":
                msg = (
                    f"{label} ({raw_str}) is on non-C: drive {drive} "
                    f"(drive_type={drive_type_name}, filesystem={filesystem or 'unknown'}). "
                    f"T12 verified local NTFS staging on C:\\; verify this drive is a local "
                    f"NTFS disk rather than a WinFsp/rclone/FUSE mount. {advice}"
                )
                item_warnings.append(msg)
                warnings.append(msg)

        path_details[label] = {
            "path": raw_str,
            "is_unc": is_unc,
            "drive": drive or None,
            "drive_type": drive_type,
            "drive_type_name": drive_type_name,
            "filesystem": filesystem,
            "blocking": bool(item_blocking),
            "blocking_issues": item_blocking,
            "warnings": item_warnings,
            "advice": advice if (item_blocking or item_warnings) else None,
        }

    return {
        "applicable": True,
        "ok": len(blocking_issues) == 0,
        "blocking_issues": blocking_issues,
        "warnings": warnings,
        "paths": path_details,
    }


def run_cmd(
    cmd: Sequence[str],
    *,
    env: dict[str, str] | None = None,
    input_text: str | None = None,
    timeout: float | None = None,
    check: bool = False,
) -> subprocess.CompletedProcess[str]:
    """Run a host CLI command safely (`shell=False`, UTF-8 decoding)."""
    proc = subprocess.run(
        list(cmd),
        env=env,
        input=input_text,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        check=False,
    )
    if check and proc.returncode != 0:
        raise RuntimeError(
            f"Command failed (rc={proc.returncode}): {' '.join(cmd)}\n"
            f"stdout: {proc.stdout.strip()}\nstderr: {proc.stderr.strip()}"
        )
    return proc


def inspect_docker_environment() -> dict[str, Any]:
    """Inspect Docker Engine/CLI version, Docker Compose version, and active context."""
    errors: list[str] = []
    docker_version_info: dict[str, Any] = {}
    compose_version_info: dict[str, Any] = {}
    active_context: str | None = None

    try:
        dv = run_cmd(["docker", "version", "--format", "{{json .}}"], timeout=15)
    except FileNotFoundError:
        return {
            "ok": False,
            "docker_available": False,
            "docker_version": {},
            "compose_version": {},
            "active_context": None,
            "errors": ["`docker` CLI executable not found on PATH"],
        }
    except subprocess.TimeoutExpired:
        return {
            "ok": False,
            "docker_available": False,
            "docker_version": {},
            "compose_version": {},
            "active_context": None,
            "errors": ["`docker version` timed out"],
        }

    if dv.returncode != 0:
        errors.append(
            f"`docker version` failed (rc={dv.returncode}): {dv.stderr.strip() or dv.stdout.strip()}"
        )
    else:
        try:
            raw_dv = json.loads(dv.stdout)
            client = raw_dv.get("Client", {}) if isinstance(raw_dv, dict) else {}
            server = raw_dv.get("Server", {}) if isinstance(raw_dv, dict) else {}
            docker_version_info = {
                "client_version": client.get("Version"),
                "client_api_version": client.get("ApiVersion"),
                "client_os": client.get("Os"),
                "client_arch": client.get("Arch"),
                "client_context": client.get("Context"),
                "server_version": server.get("Version") if isinstance(server, dict) else None,
                "server_api_version": server.get("ApiVersion") if isinstance(server, dict) else None,
                "server_os": server.get("Os") if isinstance(server, dict) else None,
                "server_arch": server.get("Arch") if isinstance(server, dict) else None,
                "server_kernel": server.get("KernelVersion") if isinstance(server, dict) else None,
            }
            if not docker_version_info["server_version"]:
                errors.append("Docker daemon Server version is unavailable (daemon not running?)")
        except ValueError as exc:
            errors.append(f"Could not parse `docker version --format json`: {exc}")

    cv = run_cmd(["docker", "compose", "version", "--format", "json"], timeout=15)
    if cv.returncode != 0:
        cv_plain = run_cmd(["docker", "compose", "version"], timeout=15)
        if cv_plain.returncode != 0:
            errors.append(
                f"`docker compose version` failed (rc={cv_plain.returncode}): "
                f"{cv_plain.stderr.strip() or cv_plain.stdout.strip()}"
            )
        else:
            compose_version_info = {"version": cv_plain.stdout.strip()}
    else:
        try:
            parsed_cv = json.loads(cv.stdout)
            compose_version_info = (
                parsed_cv if isinstance(parsed_cv, dict) else {"version": str(parsed_cv)}
            )
        except ValueError:
            compose_version_info = {"version": cv.stdout.strip()}

    ctx = run_cmd(["docker", "context", "show"], timeout=15)
    if ctx.returncode == 0:
        active_context = ctx.stdout.strip() or None
    else:
        errors.append(f"`docker context show` failed (rc={ctx.returncode}): {ctx.stderr.strip()}")

    return {
        "ok": len(errors) == 0,
        "docker_available": dv.returncode == 0,
        "docker_version": docker_version_info,
        "compose_version": compose_version_info,
        "active_context": active_context,
        "errors": errors,
    }


def inspect_required_images(images: Sequence[str] = EXPECTED_IMAGES) -> dict[str, Any]:
    """Verify presence, exact image IDs, and exact byte sizes of required Docker images."""
    details: dict[str, dict[str, Any]] = {}
    errors: list[str] = []
    total_inspect_bytes = 0
    total_ls_mib = 0.0
    all_ls_parsed = True

    for image_ref in images:
        proc = run_cmd(["docker", "image", "inspect", image_ref], timeout=20)
        if proc.returncode != 0:
            msg = f"Required Docker image not present locally: {image_ref}"
            errors.append(msg)
            details[image_ref] = {
                "exists": False,
                "image_id": None,
                "size_bytes": None,
                "size_mib": None,
                "ls_size_raw": None,
                "ls_size_mib": None,
                "architecture": None,
                "os": None,
                "created": None,
                "repo_tags": [],
                "error": proc.stderr.strip() or msg,
            }
            all_ls_parsed = False
            continue

        try:
            parsed_list = json.loads(proc.stdout)
            if not isinstance(parsed_list, list) or not parsed_list:
                raise ValueError("docker image inspect returned empty list")
            info = parsed_list[0]
            size_bytes = int(info["Size"])
            total_inspect_bytes += size_bytes

            ls_size_raw: str | None = None
            ls_size_mib: float | None = None
            ls_proc = run_cmd(
                ["docker", "image", "ls", image_ref, "--format", "{{.Size}}"],
                timeout=15,
            )
            if ls_proc.returncode == 0 and ls_proc.stdout.strip():
                ls_size_raw = ls_proc.stdout.strip().splitlines()[0].strip()
                try:
                    ls_size_mib = round(parse_size_to_mib(ls_size_raw), 3)
                    total_ls_mib += ls_size_mib
                except ValueError:
                    all_ls_parsed = False
            else:
                all_ls_parsed = False

            details[image_ref] = {
                "exists": True,
                "image_id": info.get("Id"),
                "size_bytes": size_bytes,
                "size_mib": round(size_bytes / _MIB_BYTES, 3),
                "ls_size_raw": ls_size_raw,
                "ls_size_mib": ls_size_mib,
                "architecture": info.get("Architecture"),
                "os": info.get("Os"),
                "created": info.get("Created"),
                "repo_tags": info.get("RepoTags") or [],
            }
        except (ValueError, KeyError, TypeError) as exc:
            msg = f"Failed parsing `docker image inspect {image_ref}`: {exc}"
            errors.append(msg)
            details[image_ref] = {"exists": False, "error": msg}
            all_ls_parsed = False

    return {
        "ok": len(errors) == 0,
        "images": details,
        "total_images_bytes": total_inspect_bytes,
        "total_images_mib": round(total_inspect_bytes / _MIB_BYTES, 3),
        "total_ls_disk_usage_mib": round(total_ls_mib, 3) if all_ls_parsed else None,
        "errors": errors,
    }


def check_compose_files(compose_file: Path) -> dict[str, Any]:
    """Verify existence and SHA-256 of `--compose-file` and sibling `nginx.conf`."""
    nginx_conf = compose_file.parent / "nginx.conf"
    errors: list[str] = []

    def _inspect_file(path: Path, label: str) -> dict[str, Any]:
        if not path.is_file():
            errors.append(f"Missing required file ({label}): {path}")
            return {
                "path": str(path),
                "exists": False,
                "size_bytes": None,
                "sha256": None,
            }
        try:
            return {
                "path": str(path),
                "resolved_path": str(path.resolve()),
                "exists": True,
                "size_bytes": path.stat().st_size,
                "sha256": sha256_file(path),
            }
        except OSError as exc:
            errors.append(f"Unreadable required file ({label}): {path}: {exc}")
            return {
                "path": str(path),
                "exists": True,
                "size_bytes": None,
                "sha256": None,
                "error": str(exc),
            }

    compose_info = _inspect_file(compose_file, "compose.yaml")
    nginx_info = _inspect_file(nginx_conf, "sibling nginx.conf")
    return {
        "ok": len(errors) == 0,
        "compose_file": compose_info,
        "nginx_conf": nginx_info,
        "errors": errors,
    }


def check_prerequisites(
    *,
    compose_file: Path,
    classifier_dir: Path,
    ollama_models_dir: Path,
    ollama_model: str = DEFAULT_OLLAMA_MODEL,
    platform_name: str | None = None,
) -> dict[str, Any]:
    """Run all T13 prerequisite checks without starting any Docker containers."""
    docker_env = inspect_docker_environment()
    images = (
        inspect_required_images(EXPECTED_IMAGES)
        if docker_env["ok"]
        else {
            "ok": False,
            "images": {},
            "total_images_bytes": 0,
            "total_images_mib": 0.0,
            "total_ls_disk_usage_mib": None,
            "errors": ["Skipped image inspection because Docker daemon check failed"],
        }
    )
    compose_files = check_compose_files(compose_file)
    classifier = verify_freeze_manifest_bundle(classifier_dir)
    ollama_store = verify_ollama_models_dir(ollama_models_dir, ollama_model)
    windows_paths = check_windows_path_risk(
        {
            "compose_file": compose_file,
            "nginx_conf": compose_file.parent / "nginx.conf",
            "classifier_dir": classifier_dir,
            "ollama_models_dir": ollama_models_dir,
        },
        platform_name=platform_name,
    )

    errors: list[str] = []
    warnings: list[str] = []
    for section in (docker_env, images, compose_files, classifier, ollama_store):
        errors.extend(section.get("errors", []))
        warnings.extend(section.get("warnings", []))
    errors.extend(windows_paths.get("blocking_issues", []))
    warnings.extend(windows_paths.get("warnings", []))

    ready = all(
        (
            docker_env["ok"],
            images["ok"],
            compose_files["ok"],
            classifier["ok"],
            ollama_store["ok"],
            windows_paths["ok"],
        )
    )
    return {
        "schema_version": SCHEMA_VERSION,
        "checked_at_utc": utc_now(),
        "ready": ready,
        "docker": docker_env,
        "images": images,
        "compose_files": compose_files,
        "classifier_bundle": classifier,
        "ollama_models": ollama_store,
        "windows_path_risk": windows_paths,
        "errors": errors,
        "warnings": warnings,
    }


def collect_host_memory() -> dict[str, Any]:
    """Collect host total and available physical RAM (Linux /proc/meminfo or Windows API)."""
    if sys.platform.startswith("linux"):
        meminfo = Path("/proc/meminfo")
        if meminfo.is_file():
            values: dict[str, int] = {}
            for line in meminfo.read_text(encoding="utf-8", errors="replace").splitlines():
                if ":" not in line:
                    continue
                key, rest = line.split(":", 1)
                parts = rest.strip().split()
                if parts and parts[0].isdigit():
                    values[key] = int(parts[0]) * 1024
            total = values.get("MemTotal")
            avail = values.get("MemAvailable", values.get("MemFree"))
            return {
                "total_bytes": total,
                "available_bytes": avail,
                "total_mib": round(total / _MIB_BYTES, 3) if total is not None else None,
                "available_mib": round(avail / _MIB_BYTES, 3) if avail is not None else None,
                "source": "/proc/meminfo",
            }

    if sys.platform.startswith("win"):
        try:
            class _MEMORYSTATUSEX(ctypes.Structure):
                _fields_ = [
                    ("dwLength", ctypes.c_ulong),
                    ("dwMemoryLoad", ctypes.c_ulong),
                    ("ullTotalPhys", ctypes.c_ulonglong),
                    ("ullAvailPhys", ctypes.c_ulonglong),
                    ("ullTotalPageFile", ctypes.c_ulonglong),
                    ("ullAvailPageFile", ctypes.c_ulonglong),
                    ("ullTotalVirtual", ctypes.c_ulonglong),
                    ("ullAvailVirtual", ctypes.c_ulonglong),
                    ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
                ]

            stat = _MEMORYSTATUSEX()
            stat.dwLength = ctypes.sizeof(_MEMORYSTATUSEX)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat)):
                total = int(stat.ullTotalPhys)
                avail = int(stat.ullAvailPhys)
                return {
                    "total_bytes": total,
                    "available_bytes": avail,
                    "total_mib": round(total / _MIB_BYTES, 3),
                    "available_mib": round(avail / _MIB_BYTES, 3),
                    "source": "GlobalMemoryStatusEx",
                }
        except Exception:
            pass

    return {
        "total_bytes": None,
        "available_bytes": None,
        "total_mib": None,
        "available_mib": None,
        "source": "unavailable",
    }


def _collect_cpu_model() -> str | None:
    if sys.platform.startswith("linux"):
        cpuinfo = Path("/proc/cpuinfo")
        if cpuinfo.is_file():
            for key in ("model name", "Model", "Hardware"):
                for line in cpuinfo.read_text(encoding="utf-8", errors="replace").splitlines():
                    if line.lower().startswith(key.lower()):
                        _, _, val = line.partition(":")
                        if val.strip():
                            return val.strip()
        proc = run_cmd(["lscpu"], timeout=5)
        if proc.returncode == 0:
            for line in proc.stdout.splitlines():
                if line.lower().startswith("model name:"):
                    return line.split(":", 1)[1].strip()
    return platform.processor() or None


def collect_disk_usage(paths: dict[str, Path]) -> dict[str, dict[str, Any]]:
    """Collect total/used/free bytes for each relevant filesystem path."""
    usage: dict[str, dict[str, Any]] = {}
    for label, path in paths.items():
        probe = path if path.exists() else path.parent
        while not probe.exists() and probe.parent != probe:
            probe = probe.parent
        try:
            du = shutil.disk_usage(probe)
            usage[label] = {
                "path": str(probe),
                "total_bytes": int(du.total),
                "used_bytes": int(du.used),
                "free_bytes": int(du.free),
                "free_gib": round(du.free / (1024.0 ** 3), 3),
            }
        except OSError as exc:
            usage[label] = {"path": str(probe), "error": str(exc)}
    return usage


def collect_git_metadata(search_root: Path) -> dict[str, Any]:
    """Best-effort collection of Git HEAD commit, branch, and working-tree status."""
    try:
        head = run_cmd(["git", "-C", str(search_root), "rev-parse", "HEAD"], timeout=5)
        if head.returncode != 0:
            return {"available": False, "head": None, "branch": None, "dirty": None}
        branch = run_cmd(
            ["git", "-C", str(search_root), "rev-parse", "--abbrev-ref", "HEAD"],
            timeout=5,
        )
        status = run_cmd(
            ["git", "-C", str(search_root), "status", "--porcelain"],
            timeout=5,
        )
        return {
            "available": True,
            "head": head.stdout.strip() or None,
            "branch": branch.stdout.strip() if branch.returncode == 0 else None,
            "dirty": bool(status.stdout.strip()) if status.returncode == 0 else None,
        }
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return {"available": False, "head": None, "branch": None, "dirty": None}


def collect_host_metadata(
    *,
    host_label: str,
    compose_file: Path,
    classifier_dir: Path,
    ollama_models_dir: Path,
    output_dir: Path,
) -> dict[str, Any]:
    """Collect host OS, CPU, RAM, disk, Python, and Git metadata."""
    git_root = compose_file.resolve().parent
    return {
        "host_label": host_label,
        "os_system": platform.system(),
        "os_release": platform.release(),
        "os_version": platform.version(),
        "platform": platform.platform(),
        "machine": platform.machine(),
        "processor": platform.processor(),
        "cpu_model": _collect_cpu_model(),
        "cpu_count_logical": os.cpu_count(),
        "python_version": platform.python_version(),
        "memory_before": collect_host_memory(),
        "disk_before": collect_disk_usage(
            {
                "output_dir": output_dir,
                "classifier_dir": classifier_dir,
                "ollama_models_dir": ollama_models_dir,
            }
        ),
        "git": collect_git_metadata(git_root),
    }


def parse_ollama_ps_output(raw_output: str) -> dict[str, Any]:
    """Parse `ollama ps` tabular output into structured model residency records."""
    lines = [line.rstrip() for line in raw_output.splitlines() if line.strip()]
    if not lines:
        return {"raw": raw_output, "headers": [], "models": [], "loaded_count": 0}
    headers = [h.strip().lower() for h in re.split(r"\s{2,}", lines[0].strip())]
    models: list[dict[str, Any]] = []
    for line in lines[1:]:
        cols = [c.strip() for c in re.split(r"\s{2,}", line.strip())]
        row: dict[str, Any] = {}
        for idx, header in enumerate(headers):
            row[header] = cols[idx] if idx < len(cols) else None
        size_raw = row.get("size")
        size_mib: float | None = None
        if isinstance(size_raw, str):
            try:
                size_mib = round(parse_size_to_mib(size_raw), 3)
            except ValueError:
                size_mib = None
        row["size_mib"] = size_mib
        models.append(row)
    return {
        "raw": raw_output,
        "headers": headers,
        "models": models,
        "loaded_count": len(models),
    }


def parse_docker_stats_output(
    stdout: str,
    container_map: dict[str, str],
) -> dict[str, dict[str, Any]]:
    """Parse scoped `docker stats --no-stream` output strictly matching `container_map`."""
    id_to_service: list[tuple[str, str]] = [
        (cid.strip().lower(), service) for service, cid in container_map.items()
    ]

    def _match_service(observed_id: str) -> str | None:
        obs = observed_id.strip().lower()
        if not obs:
            return None
        for full_id, service in id_to_service:
            if full_id == obs or full_id.startswith(obs) or obs.startswith(full_id[:12]):
                return service
        return None

    parsed: dict[str, dict[str, Any]] = {}
    for raw_line in stdout.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith("{"):
            row = json.loads(line)
            obs_id = str(row.get("ID", ""))
            name = str(row.get("Name", ""))
            mem_raw = str(row.get("MemUsage", ""))
            mem_perc_raw = str(row.get("MemPerc", ""))
            cpu_perc_raw = str(row.get("CPUPerc", ""))
        else:
            if "\t" in line:
                parts = line.split("\t")
            elif "\\t" in line:
                parts = line.split("\\t")
            elif "|" in line:
                parts = line.split("|")
            else:
                parts = re.split(r"\s{2,}", line)
            if len(parts) < 5:
                raise ValueError(f"Unexpected docker stats row format: {line!r}")
            obs_id, name, mem_raw, mem_perc_raw, cpu_perc_raw = [p.strip() for p in parts[:5]]

        service = _match_service(obs_id)
        if service is None:
            raise ValueError(
                f"Scoped docker stats returned unexpected container ID {obs_id!r} "
                f"(allowed: {list(container_map.values())})"
            )

        mem_mib, mem_limit_mib = parse_mem_usage(mem_raw)
        parsed[service] = {
            "id": container_map[service],
            "observed_id": obs_id,
            "name": name,
            "mem_usage_raw": mem_raw,
            "mem_mib": round(mem_mib, 3),
            "mem_limit_mib": round(mem_limit_mib, 3),
            "mem_perc": parse_percent(mem_perc_raw),
            "cpu_perc": parse_percent(cpu_perc_raw),
        }
    return parsed


def aggregate_stats_samples(
    samples: Sequence[dict[str, Any]],
    services: Sequence[str] = SERVICE_NAMES,
) -> dict[str, Any]:
    """Aggregate per-phase and overall container memory/CPU peaks and intervals."""

    def _agg_bucket(bucket: Sequence[dict[str, Any]]) -> dict[str, Any]:
        n = len(bucket)
        boundary_count = sum(1 for s in bucket if s.get("boundary") is not None)
        if n >= 2:
            times = sorted(float(s["monotonic_s"]) for s in bucket)
            mean_interval = round((times[-1] - times[0]) / (n - 1), 3)
        else:
            mean_interval = None

        per_container_peak_mib: dict[str, float | None] = {}
        per_container_mean_mib: dict[str, float | None] = {}
        per_container_peak_cpu: dict[str, float | None] = {}
        for svc in services:
            mems = [
                float(s["containers"][svc]["mem_mib"])
                for s in bucket
                if svc in s.get("containers", {})
            ]
            cpus = [
                float(s["containers"][svc]["cpu_perc"])
                for s in bucket
                if svc in s.get("containers", {})
                and s["containers"][svc].get("cpu_perc") is not None
            ]
            per_container_peak_mib[svc] = round(max(mems), 3) if mems else None
            per_container_mean_mib[svc] = round(sum(mems) / len(mems), 3) if mems else None
            per_container_peak_cpu[svc] = round(max(cpus), 3) if cpus else None

        combined_vals = [float(s["combined_mem_mib"]) for s in bucket if "combined_mem_mib" in s]
        return {
            "sample_count": n,
            "boundary_snapshot_count": boundary_count,
            "achieved_mean_interval_s": mean_interval,
            "per_container_peak_mib": per_container_peak_mib,
            "per_container_mean_mib": per_container_mean_mib,
            "per_container_peak_cpu_perc": per_container_peak_cpu,
            "combined_peak_mib": round(max(combined_vals), 3) if combined_vals else None,
            "combined_mean_mib": round(sum(combined_vals) / len(combined_vals), 3)
            if combined_vals
            else None,
        }

    observed_phases: list[str] = list(BENCHMARK_PHASES)
    for sample in samples:
        ph = sample.get("phase")
        if isinstance(ph, str) and ph not in observed_phases:
            observed_phases.append(ph)

    phases_summary: dict[str, dict[str, Any]] = {}
    for phase in observed_phases:
        bucket = [s for s in samples if s.get("phase") == phase]
        phases_summary[phase] = _agg_bucket(bucket)

    overall = _agg_bucket(samples)
    combined_peak_phase: str | None = None
    if samples:
        peak_sample = max(samples, key=lambda s: float(s.get("combined_mem_mib", -1.0)))
        combined_peak_phase = peak_sample.get("phase")

    individual_peaks = [
        v for v in overall["per_container_peak_mib"].values() if v is not None
    ]
    overall["combined_peak_phase"] = combined_peak_phase
    overall["sum_of_individual_peaks_mib"] = (
        round(sum(individual_peaks), 3) if individual_peaks else None
    )

    return {
        "total_samples": len(samples),
        "phases": phases_summary,
        "overall": overall,
    }


class DockerStatsSampler:
    """Thread-safe scoped `docker stats --no-stream` sampler with boundary snapshots."""

    def __init__(
        self,
        container_map: dict[str, str],
        *,
        poll_interval_s: float = DEFAULT_STATS_INTERVAL_S,
        stats_runner: Callable[[list[str]], str] | None = None,
    ) -> None:
        if not container_map:
            raise ValueError("container_map must contain at least one service container ID")
        self.container_map = dict(container_map)
        self.container_ids = [self.container_map[svc] for svc in sorted(self.container_map)]
        self.poll_interval_s = max(0.05, float(poll_interval_s))
        self._stats_runner = stats_runner or self._default_stats_runner

        self._state_lock = threading.Lock()
        self._poll_lock = threading.Lock()
        self._stop_event = threading.Event()
        self._phase: str = "idle"
        self._samples: list[dict[str, Any]] = []
        self._errors: list[str] = []
        self._thread: threading.Thread | None = None

    @staticmethod
    def _default_stats_runner(container_ids: list[str]) -> str:
        cmd = [
            "docker",
            "stats",
            "--no-stream",
            "--no-trunc",
            "--format",
            "{{.ID}}\t{{.Name}}\t{{.MemUsage}}\t{{.MemPerc}}\t{{.CPUPerc}}",
            *container_ids,
        ]
        proc = run_cmd(cmd, timeout=20, check=True)
        return proc.stdout

    @property
    def phase(self) -> str:
        with self._state_lock:
            return self._phase

    def set_phase(self, phase: str) -> None:
        with self._state_lock:
            self._phase = phase

    def _collect_once(
        self,
        *,
        phase_override: str | None = None,
        boundary: str | None = None,
    ) -> dict[str, Any]:
        with self._poll_lock:
            active_phase = phase_override if phase_override is not None else self.phase
            t0 = time.perf_counter()
            stdout = self._stats_runner(list(self.container_ids))
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            containers = parse_docker_stats_output(stdout, self.container_map)
            combined_mib = round(
                sum(float(info["mem_mib"]) for info in containers.values()), 3
            )
            sample = {
                "timestamp_utc": utc_now(),
                "monotonic_s": round(time.perf_counter(), 6),
                "phase": active_phase,
                "boundary": boundary,
                "collection_ms": round(elapsed_ms, 2),
                "containers": containers,
                "combined_mem_mib": combined_mib,
            }
            with self._state_lock:
                self._samples.append(sample)
            return sample

    def snapshot(
        self,
        phase: str | None = None,
        *,
        boundary: str | None = "explicit",
    ) -> dict[str, Any]:
        """Take an immediate synchronous scoped `docker stats` snapshot."""
        return self._collect_once(phase_override=phase, boundary=boundary)

    def enter_phase(self, phase: str) -> dict[str, Any]:
        """Switch active phase and record an explicit synchronous `start` boundary snapshot."""
        self.set_phase(phase)
        return self.snapshot(phase=phase, boundary="start")

    def exit_phase(self, phase: str) -> dict[str, Any]:
        """Record an explicit synchronous `end` boundary snapshot for the given phase."""
        return self.snapshot(phase=phase, boundary="end")

    def _loop(self) -> None:
        while not self._stop_event.wait(self.poll_interval_s):
            if self._stop_event.is_set():
                break
            try:
                self._collect_once(phase_override=None, boundary=None)
            except Exception as exc:
                with self._state_lock:
                    self._errors.append(f"{utc_now()} [{self._phase}]: {exc}")

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._loop,
            name="fyp-docker-stats-sampler",
            daemon=True,
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=10.0)
            self._thread = None

    @property
    def samples(self) -> list[dict[str, Any]]:
        with self._state_lock:
            return list(self._samples)

    @property
    def errors(self) -> list[str]:
        with self._state_lock:
            return list(self._errors)

    def summarize(self) -> dict[str, Any]:
        summary = aggregate_stats_samples(self.samples, services=tuple(self.container_map))
        summary["sampler_errors"] = self.errors
        summary["poll_interval_target_s"] = self.poll_interval_s
        return summary


# ---------------------------------------------------------------------------
# In-container probe scripts (executed inside `app` with PYTHONPATH=/app/src)
# ---------------------------------------------------------------------------

_PROBE1_COLD_SCRIPT = r"""
import dataclasses
import json
import math
import resource
import sys
import time

sys.path.insert(0, "/app/src")
_PROTO_OUT = sys.stdout
sys.stdout = sys.stderr


def _emit(obj):
    _PROTO_OUT.write(json.dumps(obj, ensure_ascii=False) + "\n")
    _PROTO_OUT.flush()


def _read_proc_memory_kib():
    ru_maxrss = int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
    vm_hwm = None
    vm_rss = None
    try:
        with open("/proc/self/status", "r", encoding="utf-8") as handle:
            for line in handle:
                if line.startswith("VmHWM:"):
                    vm_hwm = int(line.split()[1])
                elif line.startswith("VmRSS:"):
                    vm_rss = int(line.split()[1])
    except OSError:
        pass
    return {
        "ru_maxrss_kib": ru_maxrss,
        "vm_hwm_kib": vm_hwm,
        "vm_rss_kib": vm_rss,
    }


try:
    init_line = sys.stdin.readline()
    payload = json.loads(init_line)
    t_load_0 = time.perf_counter()
    from pipeline import Pipeline
    pipe = Pipeline()
    model_load_ms = (time.perf_counter() - t_load_0) * 1000.0

    clf = pipe.classifier
    if clf.trained is not True:
        raise AssertionError(f"Expected trained=True, got {clf.trained!r}")
    if not math.isclose(clf.temperature, 1.20, rel_tol=0.0, abs_tol=0.005):
        raise AssertionError(f"Expected temperature ~1.20, got {clf.temperature!r}")
    if not math.isclose(clf.legitimate_threshold, 0.80, rel_tol=0.0, abs_tol=1e-6):
        raise AssertionError(f"Expected legitimate_threshold=0.80, got {clf.legitimate_threshold!r}")
    if not math.isclose(clf.phishing_threshold, 0.50, rel_tol=0.0, abs_tol=1e-6):
        raise AssertionError(f"Expected phishing_threshold=0.50, got {clf.phishing_threshold!r}")
    if not math.isclose(clf.subclass_margin_threshold, 0.00, rel_tol=0.0, abs_tol=1e-6):
        raise AssertionError(
            f"Expected subclass_margin_threshold=0.00, got {clf.subclass_margin_threshold!r}"
        )

    t_cls_0 = time.perf_counter()
    res = pipe.analyse_text(payload["paste_invoice"], with_commentary=False)
    first_classify_ms = (time.perf_counter() - t_cls_0) * 1000.0
    expected_labels = {
        "legitimate email",
        "phishing with lower AI-text resemblance",
        "phishing with higher AI-text resemblance",
    }
    if set(res.classification.probabilities) != expected_labels:
        raise AssertionError(
            f"Unexpected probability label keys: {set(res.classification.probabilities)!r}"
        )
    mem = _read_proc_memory_kib()

    _emit({
        "ok": True,
        "model_load_ms": round(model_load_ms, 3),
        "first_classify_ms": round(first_classify_ms, 3),
        "cold_total_ms": round(model_load_ms + first_classify_ms, 3),
        "classifier_reported_latency_ms": res.classification.latency_ms,
        "trained": clf.trained,
        "temperature": clf.temperature,
        "thresholds": {
            "legitimate_threshold": clf.legitimate_threshold,
            "phishing_threshold": clf.phishing_threshold,
            "subclass_margin_threshold": clf.subclass_margin_threshold,
        },
        "classification": dataclasses.asdict(res.classification),
        "process_memory": mem,
    })
    # Wait for host to acknowledge after taking boundary `docker stats` snapshot.
    sys.stdin.readline()
except Exception as exc:
    _emit({"ok": False, "error": f"{exc.__class__.__name__}: {exc}"})
    sys.exit(1)
"""

_PROBE2_RESIDENT_SCRIPT = r"""
import base64
import dataclasses
import hashlib
import json
import math
import re
import resource
import sys
import time

sys.path.insert(0, "/app/src")
_PROTO_OUT = sys.stdout
sys.stdout = sys.stderr

G7_WORD_RE = re.compile(r"[^\W_]+(?:[’'-][^\W_]+)*")
MAX_COMMENTARY_WORDS = 130
UNCERTAIN_OUTCOME = "uncertain/manual review"


def _emit(obj):
    _PROTO_OUT.write(json.dumps(obj, ensure_ascii=False) + "\n")
    _PROTO_OUT.flush()


def _read_proc_memory_kib():
    ru_maxrss = int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
    vm_hwm = None
    vm_rss = None
    try:
        with open("/proc/self/status", "r", encoding="utf-8") as handle:
            for line in handle:
                if line.startswith("VmHWM:"):
                    vm_hwm = int(line.split()[1])
                elif line.startswith("VmRSS:"):
                    vm_rss = int(line.split()[1])
    except OSError:
        pass
    return {
        "ru_maxrss_kib": ru_maxrss,
        "vm_hwm_kib": vm_hwm,
        "vm_rss_kib": vm_rss,
    }


def _analyse_fixture(pipe, spec):
    if spec["route"] == "pasted":
        return pipe.analyse_text(spec["text"], with_commentary=False)
    if spec["route"] == "eml":
        raw = base64.b64decode(spec["raw_b64"])
        return pipe.analyse_eml(raw, with_commentary=False)
    raise ValueError(f"Unsupported fixture route: {spec['route']!r}")


try:
    from classifier_input import encode_with_token_diagnostics
    from pipeline import Pipeline

    t_load_0 = time.perf_counter()
    pipe = Pipeline()
    model_load_ms = (time.perf_counter() - t_load_0) * 1000.0
    clf = pipe.classifier

    if clf.trained is not True:
        raise AssertionError(f"Expected trained=True, got {clf.trained!r}")
    if not math.isclose(clf.temperature, 1.20, rel_tol=0.0, abs_tol=0.005):
        raise AssertionError(f"Expected temperature ~1.20, got {clf.temperature!r}")
    if not math.isclose(clf.legitimate_threshold, 0.80, rel_tol=0.0, abs_tol=1e-6):
        raise AssertionError(f"Expected legitimate_threshold=0.80, got {clf.legitimate_threshold!r}")
    if not math.isclose(clf.phishing_threshold, 0.50, rel_tol=0.0, abs_tol=1e-6):
        raise AssertionError(f"Expected phishing_threshold=0.50, got {clf.phishing_threshold!r}")
    if not math.isclose(clf.subclass_margin_threshold, 0.00, rel_tol=0.0, abs_tol=1e-6):
        raise AssertionError(
            f"Expected subclass_margin_threshold=0.00, got {clf.subclass_margin_threshold!r}"
        )

    _emit({
        "ok": True,
        "event": "ready",
        "model_load_ms": round(model_load_ms, 3),
        "trained": clf.trained,
        "temperature": clf.temperature,
        "thresholds": {
            "legitimate_threshold": clf.legitimate_threshold,
            "phishing_threshold": clf.phishing_threshold,
            "subclass_margin_threshold": clf.subclass_margin_threshold,
        },
        "process_memory": _read_proc_memory_kib(),
    })

    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        req = json.loads(line)
        cmd = req.get("cmd")

        if cmd == "quit":
            _emit({"ok": True, "event": "bye", "process_memory": _read_proc_memory_kib()})
            break

        if cmd == "memory":
            _emit({"ok": True, "process_memory": _read_proc_memory_kib()})
            continue

        if cmd == "warm_classify":
            fixtures = req["fixtures"]
            iterations = int(req["iterations"])
            fixture_names = list(fixtures.keys())

            # 1 untimed warmup pass across all fixtures + token truncation diagnostics.
            diagnostics = {}
            warmup_verdicts = {}
            for name in fixture_names:
                spec = fixtures[name]
                res = _analyse_fixture(pipe, spec)
                enc, subj_trunc, body_trunc = encode_with_token_diagnostics(
                    res.evidence.classifier_text(),
                    clf.tokenizer,
                    clf.token_allocation,
                )
                warmup_verdicts[name] = res.classification.verdict
                diagnostics[name] = {
                    "route": spec["route"],
                    "verdict": res.classification.verdict,
                    "confidence": res.classification.confidence,
                    "probabilities": res.classification.probabilities,
                    "decision_reason": res.classification.decision_reason,
                    "non_pad_tokens": int(sum(enc["attention_mask"])),
                    "max_length": clf.token_allocation.max_length,
                    "prefix_cap": clf.token_allocation.prefix_cap,
                    "subject_truncated": bool(subj_trunc),
                    "body_truncated": bool(body_trunc),
                    "source": res.evidence.source,
                    "from_addr": res.evidence.from_addr,
                    "reply_to": res.evidence.reply_to,
                    "reply_to_differs": bool(res.evidence.reply_to_differs),
                    "has_authentication_results": bool(res.evidence.authentication_results),
                    "notes": list(res.evidence.notes),
                }

            if diagnostics["paste_short_uncertain"]["verdict"] != UNCERTAIN_OUTCOME:
                raise AssertionError(
                    "paste_short_uncertain did not abstain: "
                    f"got {diagnostics['paste_short_uncertain']['verdict']!r}"
                )
            if diagnostics["paste_long_legit"]["body_truncated"] is not True:
                raise AssertionError("paste_long_legit did not trigger body_truncated == True")
            if not diagnostics["eml_multipart"]["reply_to_differs"]:
                raise AssertionError("eml_multipart did not detect Reply-To mismatch")
            if not diagnostics["eml_multipart"]["has_authentication_results"]:
                raise AssertionError("eml_multipart did not extract Authentication-Results")
            if "attachments present but not analysed (out of scope)" not in diagnostics["eml_multipart"]["notes"]:
                raise AssertionError("eml_multipart did not record attachment scope note")

            per_fixture_latencies = {name: [] for name in fixture_names}
            per_fixture_reported_latencies = {name: [] for name in fixture_names}
            for name in fixture_names:
                spec = fixtures[name]
                for _ in range(iterations):
                    t0 = time.perf_counter()
                    res = _analyse_fixture(pipe, spec)
                    elapsed_ms = (time.perf_counter() - t0) * 1000.0
                    if res.classification.verdict != warmup_verdicts[name]:
                        raise AssertionError(
                            f"Non-deterministic verdict for {name}: "
                            f"{res.classification.verdict!r} != {warmup_verdicts[name]!r}"
                        )
                    per_fixture_latencies[name].append(round(elapsed_ms, 3))
                    per_fixture_reported_latencies[name].append(res.classification.latency_ms)

            _emit({
                "ok": True,
                "iterations_per_fixture": iterations,
                "total_runs": iterations * len(fixture_names),
                "per_fixture_latencies_ms": per_fixture_latencies,
                "per_fixture_reported_latencies_ms": per_fixture_reported_latencies,
                "diagnostics": diagnostics,
                "process_memory": _read_proc_memory_kib(),
            })
            continue

        if cmd == "commentary":
            fixture_name = req["fixture"]
            spec = req["spec"]
            res = _analyse_fixture(pipe, spec)
            before_snap = json.dumps(
                dataclasses.asdict(res.classification),
                sort_keys=True,
                ensure_ascii=False,
            )
            t0 = time.perf_counter()
            cm = pipe.explain(res)
            wall_latency_s = time.perf_counter() - t0
            after_snap = json.dumps(
                dataclasses.asdict(res.classification),
                sort_keys=True,
                ensure_ascii=False,
            )
            verdict_invariant = (before_snap == after_snap)
            words = len(G7_WORD_RE.findall(cm.text))
            word_limit_ok = words <= MAX_COMMENTARY_WORDS

            _emit({
                "ok": True,
                "fixture": fixture_name,
                "verdict": res.classification.verdict,
                "verdict_invariant": verdict_invariant,
                "classification_before_sha256": hashlib.sha256(before_snap.encode("utf-8")).hexdigest(),
                "classification_after_sha256": hashlib.sha256(after_snap.encode("utf-8")).hexdigest(),
                "commentary": {
                    "ok": bool(cm.ok),
                    "refused": bool(cm.refused),
                    "error": cm.error,
                    "model": cm.model,
                    "latency_s": round(wall_latency_s, 3),
                    "commentary_reported_latency_s": cm.latency_s,
                    "tokens_per_s": cm.tokens_per_s,
                    "words": words,
                    "word_limit_ok": word_limit_ok,
                    "text": cm.text,
                },
                "process_memory": _read_proc_memory_kib(),
            })
            continue

        raise ValueError(f"Unknown Probe #2 command: {cmd!r}")

except Exception as exc:
    _emit({"ok": False, "error": f"{exc.__class__.__name__}: {exc}"})
    sys.exit(1)
"""


def _encode_probe_bootstrap(script: str) -> str:
    b64 = base64.b64encode(script.encode("utf-8")).decode("ascii")
    return (
        "import base64, sys; "
        "sys.path.insert(0, '/app/src'); "
        f"exec(compile(base64.b64decode('{b64}'), '<fyp_t13_probe>', 'exec'))"
    )


class _LineStreamReader:
    """Cross-platform non-blocking line reader for subprocess pipes (Linux & Windows)."""

    def __init__(self, stream: Any) -> None:
        self._queue: queue.Queue[str | None] = queue.Queue()
        self._thread = threading.Thread(
            target=self._pump,
            args=(stream,),
            daemon=True,
        )
        self._thread.start()

    def _pump(self, stream: Any) -> None:
        try:
            for line in stream:
                self._queue.put(line)
        finally:
            self._queue.put(None)

    def readline(self, timeout_s: float) -> str:
        try:
            item = self._queue.get(timeout=timeout_s)
        except queue.Empty as exc:
            raise TimeoutError(f"Timed out waiting {timeout_s}s for probe stdout line") from exc
        if item is None:
            raise EOFError("Probe stdout closed unexpectedly")
        return item


def _drain_stream_to_list(stream: Any) -> tuple[list[str], threading.Thread]:
    lines: list[str] = []

    def _reader() -> None:
        for line in stream:
            lines.append(line.rstrip("\r\n"))

    thread = threading.Thread(target=_reader, daemon=True)
    thread.start()
    return lines, thread


def build_compose_env(
    *,
    classifier_dir: Path,
    ollama_models_dir: Path,
    port: int,
    ollama_model: str,
) -> dict[str, str]:
    env = dict(os.environ)
    env["FYP_CLASSIFIER_DIR"] = str(classifier_dir.resolve())
    env["FYP_OLLAMA_MODELS"] = str(ollama_models_dir.resolve())
    env["FYP_PORT"] = str(port)
    env["PHISHING_OLLAMA_MODEL"] = ollama_model
    return env


def _poll_app_web_ready(
    *,
    compose_cmd: list[str],
    env: dict[str, str],
    port: int,
    t_start: float,
    timeout_s: float,
) -> dict[str, Any]:
    """Poll host loopback `_stcore/health` and `app` container health status."""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    health_url = f"http://127.0.0.1:{port}/_stcore/health"
    deadline = time.perf_counter() + timeout_s
    last_error = ""

    while time.perf_counter() < deadline:
        http_ok = False
        app_healthy = False
        body = ""
        try:
            with opener.open(health_url, timeout=3) as resp:
                if resp.status == 200:
                    http_ok = True
                    body = resp.read().decode("utf-8", errors="replace").strip()
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            last_error = f"HTTP health poll error: {exc}"

        if http_ok:
            ps_app = run_cmd([*compose_cmd, "ps", "-q", "app"], env=env, timeout=10)
            app_id = ps_app.stdout.strip()
            if ps_app.returncode == 0 and app_id:
                insp = run_cmd(
                    [
                        "docker",
                        "inspect",
                        "--format",
                        "{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}",
                        app_id,
                    ],
                    timeout=10,
                )
                status = insp.stdout.strip()
                if insp.returncode == 0 and status == "healthy":
                    app_healthy = True
                else:
                    last_error = f"app health status is {status!r}"
            else:
                last_error = "app container ID unavailable"

        if http_ok and app_healthy:
            return {
                "ready": True,
                "app_web_ready_s": round(time.perf_counter() - t_start, 3),
                "health_url": health_url,
                "health_body": body,
            }
        time.sleep(0.5)

    raise TimeoutError(
        f"Timed out after {timeout_s}s waiting for {health_url} and healthy `app` "
        f"(last error: {last_error})"
    )


def _poll_ollama_ready(
    *,
    compose_cmd: list[str],
    env: dict[str, str],
    t_start: float,
    timeout_s: float,
) -> dict[str, Any]:
    """Poll `http://127.0.0.1:11434/api/version` from inside `app`."""
    deadline = time.perf_counter() + timeout_s
    last_error = ""
    probe_code = (
        "import json, sys, urllib.request; "
        "sys.path.insert(0, '/app/src'); "
        "opener = urllib.request.build_opener(urllib.request.ProxyHandler({})); "
        "resp = opener.open('http://127.0.0.1:11434/api/version', timeout=3); "
        "print(json.dumps({'status': resp.status, 'body': resp.read().decode('utf-8', errors='replace')}))"
    )
    while time.perf_counter() < deadline:
        proc = run_cmd(
            [
                *compose_cmd,
                "exec",
                "-T",
                "-e",
                "PYTHONPATH=/app/src",
                "app",
                "python",
                "-c",
                probe_code,
            ],
            env=env,
            timeout=15,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            try:
                payload = json.loads(proc.stdout.strip().splitlines()[-1])
                if payload.get("status") == 200:
                    version_body = payload.get("body", "")
                    parsed_version: Any = version_body
                    try:
                        parsed_version = json.loads(version_body)
                    except ValueError:
                        pass
                    return {
                        "ready": True,
                        "ollama_ready_s": round(time.perf_counter() - t_start, 3),
                        "version_response": parsed_version,
                    }
            except ValueError as exc:
                last_error = f"JSON decode error: {exc}"
        else:
            last_error = proc.stderr.strip() or proc.stdout.strip() or f"rc={proc.returncode}"
        time.sleep(0.5)

    raise TimeoutError(
        f"Timed out after {timeout_s}s waiting for Ollama loopback readiness inside `app` "
        f"(last error: {last_error})"
    )


def _resolve_container_map(
    compose_cmd: list[str],
    env: dict[str, str],
) -> dict[str, str]:
    """Resolve exact container IDs for `app`, `ollama`, and `web` via `compose ps -q`."""
    combined = run_cmd([*compose_cmd, "ps", "-q", *SERVICE_NAMES], env=env, timeout=15, check=True)
    combined_ids = {line.strip() for line in combined.stdout.splitlines() if line.strip()}
    container_map: dict[str, str] = {}
    for service in SERVICE_NAMES:
        proc = run_cmd([*compose_cmd, "ps", "-q", service], env=env, timeout=15, check=True)
        ids = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
        if len(ids) != 1:
            raise RuntimeError(
                f"Expected exactly 1 container ID for service {service!r}, got {ids!r}"
            )
        container_map[service] = ids[0]
    if set(container_map.values()) != combined_ids:
        raise RuntimeError(
            f"Mismatch between per-service and combined `compose ps -q` IDs: "
            f"{container_map} vs {sorted(combined_ids)}"
        )
    return container_map


def _capture_ollama_ps(compose_cmd: list[str], env: dict[str, str]) -> dict[str, Any]:
    proc = run_cmd(
        [*compose_cmd, "exec", "-T", "ollama", "ollama", "ps"],
        env=env,
        timeout=20,
        check=True,
    )
    return parse_ollama_ps_output(proc.stdout)


def _run_probe1_cold_classify(
    *,
    compose_cmd: list[str],
    env: dict[str, str],
    sampler: DockerStatsSampler,
) -> dict[str, Any]:
    """Run fresh-process Probe #1 inside `app` for isolated cold model load + first classify."""
    cmd = [
        *compose_cmd,
        "exec",
        "-T",
        "-e",
        "PYTHONPATH=/app/src",
        "app",
        "python",
        "-c",
        _encode_probe_bootstrap(_PROBE1_COLD_SCRIPT),
    ]
    sampler.enter_phase("cold_classify")
    proc = subprocess.Popen(
        cmd,
        env=env,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        bufsize=1,
    )
    stderr_lines, stderr_thread = _drain_stream_to_list(proc.stderr)
    reader = _LineStreamReader(proc.stdout)
    try:
        assert proc.stdin is not None
        proc.stdin.write(json.dumps({"paste_invoice": PASTE_INVOICE_TEXT}) + "\n")
        proc.stdin.flush()
        result_line = reader.readline(timeout_s=180.0)
        result = json.loads(result_line)
        # Capture synchronous boundary snapshot while DistilBERT is resident in Probe #1.
        sampler.exit_phase("cold_classify")
        try:
            proc.stdin.write("exit\n")
            proc.stdin.flush()
            proc.stdin.close()
        except OSError:
            pass
        rc = proc.wait(timeout=30.0)
        stderr_thread.join(timeout=5.0)
        if not result.get("ok") or rc != 0:
            raise RuntimeError(
                f"Probe #1 cold classification failed (rc={rc}): "
                f"{result.get('error')} | stderr={'; '.join(stderr_lines[-10:])}"
            )
        result["stderr_tail"] = stderr_lines[-10:]
        return result
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=10.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5.0)


def inspect_post_run_security_and_diff(
    container_map: dict[str, str],
) -> dict[str, Any]:
    """Run `docker inspect` security assertions and `docker diff` across app/ollama/web."""
    ordered_ids = [container_map[svc] for svc in SERVICE_NAMES]
    insp_proc = run_cmd(["docker", "inspect", *ordered_ids], timeout=20, check=True)
    insp_list = json.loads(insp_proc.stdout)
    insp_by_id = {entry["Id"]: entry for entry in insp_list}

    containers_report: dict[str, dict[str, Any]] = {}
    failures: list[str] = []

    for service in SERVICE_NAMES:
        cid = container_map[service]
        info = insp_by_id.get(cid)
        if info is None:
            failures.append(f"Missing docker inspect record for {service} ({cid})")
            continue

        host_cfg = info.get("HostConfig", {})
        readonly_rootfs = bool(host_cfg.get("ReadonlyRootfs"))
        log_cfg = host_cfg.get("LogConfig", {})
        log_type = log_cfg.get("Type")
        log_path = info.get("LogPath", "")
        network_mode = host_cfg.get("NetworkMode")
        port_bindings = host_cfg.get("PortBindings") or {}
        mounts = info.get("Mounts") or []

        required_target = REQUIRED_RO_MOUNTS[service]
        matching_mounts = [m for m in mounts if m.get("Destination") == required_target]
        mount_found = len(matching_mounts) == 1
        mount_rw = matching_mounts[0].get("RW") if mount_found else None

        if readonly_rootfs is not True:
            failures.append(f"{service}: ReadonlyRootfs is {readonly_rootfs!r} (expected True)")
        if log_type != "none":
            failures.append(f"{service}: LogConfig.Type is {log_type!r} (expected 'none')")
        if not mount_found:
            failures.append(f"{service}: required mount {required_target!r} not found")
        elif mount_rw is not False:
            failures.append(
                f"{service}: mount {required_target!r} has RW={mount_rw!r} (expected False)"
            )

        diff_proc = run_cmd(["docker", "diff", cid], timeout=20, check=True)
        raw_diff_lines = [line.strip() for line in diff_proc.stdout.splitlines() if line.strip()]
        diff_entries: list[dict[str, str]] = []
        unexpected_diff: list[dict[str, str]] = []
        for line in raw_diff_lines:
            change, _, path_val = line.partition(" ")
            entry = {"change": change.strip(), "path": path_val.strip()}
            diff_entries.append(entry)
            if entry["path"] not in _EXPECTED_DIFF_PATHS:
                unexpected_diff.append(entry)

        containers_report[service] = {
            "container_id": cid,
            "name": info.get("Name", "").lstrip("/"),
            "readonly_rootfs": readonly_rootfs,
            "log_config_type": log_type,
            "log_path": log_path,
            "network_mode": network_mode,
            "port_bindings": port_bindings,
            "required_ro_mount": {
                "target": required_target,
                "found": mount_found,
                "rw": mount_rw,
                "type": matching_mounts[0].get("Type") if mount_found else None,
            },
            "docker_diff": {
                "raw_lines": raw_diff_lines,
                "entries": diff_entries,
                "entry_count": len(diff_entries),
                "unexpected_entries": unexpected_diff,
            },
        }

    return {
        "all_passed": len(failures) == 0,
        "failures": failures,
        "containers": containers_report,
    }


def write_evidence_sha256_manifest(
    output_dir: Path,
    *,
    manifest_filename: str = "evidence_sha256.json",
) -> dict[str, Any]:
    """Write full 64-char SHA-256 and byte sizes of every file in `output_dir`."""
    output_dir.mkdir(parents=True, exist_ok=True)
    files_index: dict[str, dict[str, Any]] = {}
    for root_dir, _dirnames, filenames in os.walk(output_dir):
        for filename in sorted(filenames):
            full_path = Path(root_dir) / filename
            rel_posix = full_path.relative_to(output_dir).as_posix()
            if rel_posix == manifest_filename:
                continue
            files_index[rel_posix] = {
                "size_bytes": int(full_path.stat().st_size),
                "sha256": sha256_file(full_path),
            }

    manifest = {
        "schema_version": EVIDENCE_MANIFEST_SCHEMA_VERSION,
        "generated_at_utc": utc_now(),
        "file_count": len(files_index),
        "files": dict(sorted(files_index.items())),
    }
    manifest_path = output_dir / manifest_filename
    manifest_path.write_text(
        json.dumps(manifest, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return manifest


def run_benchmark(
    *,
    compose_file: Path,
    classifier_dir: Path,
    ollama_models_dir: Path,
    port: int,
    project_name: str,
    host_label: str,
    output_dir: Path,
    warm_classify_runs: int = DEFAULT_WARM_CLASSIFY_RUNS,
    warm_commentary_runs: int = DEFAULT_WARM_COMMENTARY_RUNS,
    ollama_model: str = DEFAULT_OLLAMA_MODEL,
    stats_interval_s: float = DEFAULT_STATS_INTERVAL_S,
    ready_timeout_s: int = DEFAULT_READY_TIMEOUT_S,
) -> dict[str, Any]:
    """Execute the complete isolated T13 offline deployment resource benchmark."""
    prereqs = check_prerequisites(
        compose_file=compose_file,
        classifier_dir=classifier_dir,
        ollama_models_dir=ollama_models_dir,
        ollama_model=ollama_model,
    )
    if not prereqs["ready"]:
        raise RuntimeError(
            "Prerequisites failed; aborting benchmark before starting containers:\n"
            + "\n".join(f"- {err}" for err in prereqs["errors"])
        )

    output_dir.mkdir(parents=True, exist_ok=True)
    host_meta = collect_host_metadata(
        host_label=host_label,
        compose_file=compose_file,
        classifier_dir=classifier_dir,
        ollama_models_dir=ollama_models_dir,
        output_dir=output_dir,
    )
    fixtures = build_synthetic_fixtures()
    compose_cmd = ["docker", "compose", "-p", project_name, "-f", str(compose_file)]
    env = build_compose_env(
        classifier_dir=classifier_dir,
        ollama_models_dir=ollama_models_dir,
        port=port,
        ollama_model=ollama_model,
    )

    storage = {
        "images": prereqs["images"]["images"],
        "total_images_bytes": prereqs["images"]["total_images_bytes"],
        "total_images_mib": prereqs["images"]["total_images_mib"],
        "total_images_ls_disk_usage_mib": prereqs["images"]["total_ls_disk_usage_mib"],
        "classifier_dir": {
            "path": str(classifier_dir),
            "file_count": prereqs["classifier_bundle"]["directory"]["file_count"],
            "total_bytes": prereqs["classifier_bundle"]["directory"]["total_bytes"],
            "total_mib": prereqs["classifier_bundle"]["directory"]["total_mib"],
            "freeze_manifest_sha256": prereqs["classifier_bundle"]["manifest_sha256"],
            "verified_links_count": prereqs["classifier_bundle"]["verified_links_count"],
        },
        "ollama_models_dir": {
            "path": str(ollama_models_dir),
            "requested_model": ollama_model,
            "file_count": prereqs["ollama_models"]["directory"]["file_count"],
            "total_bytes": prereqs["ollama_models"]["directory"]["total_bytes"],
            "total_mib": prereqs["ollama_models"]["directory"]["total_mib"],
            "model_layers_bytes": prereqs["ollama_models"]["model_layers_bytes"],
            "model_layers_mib": prereqs["ollama_models"]["model_layers_mib"],
        },
    }
    combined_bytes = (
        storage["total_images_bytes"]
        + storage["classifier_dir"]["total_bytes"]
        + storage["ollama_models_dir"]["total_bytes"]
    )
    storage["combined_deployment_bytes"] = combined_bytes
    storage["combined_deployment_mib"] = round(combined_bytes / _MIB_BYTES, 3)

    sampler: DockerStatsSampler | None = None
    probe2_proc: subprocess.Popen[str] | None = None
    stack_started = False
    teardown_report: dict[str, Any] = {"executed": False}
    assertion_failures: list[str] = []

    benchmark_started_utc = utc_now()
    t_run_0 = time.perf_counter()

    try:
        # 1. Start isolated offline stack.
        t_up_0 = time.perf_counter()
        up_proc = run_cmd(
            [*compose_cmd, "up", "-d", "--no-build", "--pull", "never"],
            env=env,
            timeout=ready_timeout_s,
            check=True,
        )
        stack_started = True
        compose_up_cmd_s = round(time.perf_counter() - t_up_0, 3)

        # 2. Dual readiness polling: web/app health + in-container Ollama loopback version.
        app_web_ready = _poll_app_web_ready(
            compose_cmd=compose_cmd,
            env=env,
            port=port,
            t_start=t_up_0,
            timeout_s=ready_timeout_s,
        )
        ollama_ready = _poll_ollama_ready(
            compose_cmd=compose_cmd,
            env=env,
            t_start=t_up_0,
            timeout_s=ready_timeout_s,
        )

        # 3. Resolve exact 3 container IDs and start scoped `docker stats` sampler.
        container_map = _resolve_container_map(compose_cmd, env)
        sampler = DockerStatsSampler(container_map, poll_interval_s=stats_interval_s)
        sampler.enter_phase("idle")
        sampler.start()
        time.sleep(min(1.0, max(0.2, stats_interval_s)))
        sampler.exit_phase("idle")

        # 4. Probe #1: isolated fresh-process cold DistilBERT load + first classification.
        cold_classify = _run_probe1_cold_classify(
            compose_cmd=compose_cmd,
            env=env,
            sampler=sampler,
        )

        # 5. Probe #2: single resident process for warm_classify -> cold_commentary -> warm_commentary.
        probe2_cmd = [
            *compose_cmd,
            "exec",
            "-T",
            "-e",
            "PYTHONPATH=/app/src",
            "app",
            "python",
            "-c",
            _encode_probe_bootstrap(_PROBE2_RESIDENT_SCRIPT),
        ]
        probe2_proc = subprocess.Popen(
            probe2_cmd,
            env=env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
        )
        probe2_stderr, probe2_stderr_thread = _drain_stream_to_list(probe2_proc.stderr)
        probe2_reader = _LineStreamReader(probe2_proc.stdout)

        def _probe2_rpc(request: dict[str, Any], timeout_s: float) -> dict[str, Any]:
            assert probe2_proc is not None and probe2_proc.stdin is not None
            probe2_proc.stdin.write(json.dumps(request, ensure_ascii=False) + "\n")
            probe2_proc.stdin.flush()
            resp_line = probe2_reader.readline(timeout_s=timeout_s)
            resp = json.loads(resp_line)
            if not resp.get("ok"):
                raise RuntimeError(
                    f"Probe #2 command {request.get('cmd')!r} failed: "
                    f"{resp.get('error')} | stderr={'; '.join(probe2_stderr[-10:])}"
                )
            return resp

        ready_msg = json.loads(probe2_reader.readline(timeout_s=180.0))
        if not ready_msg.get("ok") or ready_msg.get("event") != "ready":
            raise RuntimeError(
                f"Probe #2 failed to initialise: {ready_msg} | "
                f"stderr={'; '.join(probe2_stderr[-10:])}"
            )

        # 5a. Warm classification (1 warmup + N timed runs per fixture).
        sampler.enter_phase("warm_classify")
        warm_cls_raw = _probe2_rpc(
            {
                "cmd": "warm_classify",
                "fixtures": fixtures,
                "iterations": warm_classify_runs,
            },
            timeout_s=max(300.0, warm_classify_runs * 30.0),
        )
        sampler.exit_phase("warm_classify")

        per_fixture_summary: dict[str, Any] = {}
        all_warm_latencies: list[float] = []
        for fname, latencies in warm_cls_raw["per_fixture_latencies_ms"].items():
            all_warm_latencies.extend(latencies)
            per_fixture_summary[fname] = {
                "stats_ms": summarize_numeric(latencies, decimals=3),
                "latencies_ms": latencies,
                "reported_latencies_ms": warm_cls_raw["per_fixture_reported_latencies_ms"][fname],
                "diagnostics": warm_cls_raw["diagnostics"][fname],
            }
        warm_classify = {
            "iterations_per_fixture": warm_classify_runs,
            "total_runs": warm_cls_raw["total_runs"],
            "overall_ms": summarize_numeric(all_warm_latencies, decimals=3),
            "per_fixture": per_fixture_summary,
            "process_memory": warm_cls_raw["process_memory"],
        }

        # 5b. Pre-cold-commentary `ollama ps` (assert 0 loaded models).
        ollama_ps_before_cold = _capture_ollama_ps(compose_cmd, env)
        if ollama_ps_before_cold["loaded_count"] != 0:
            assertion_failures.append(
                "Expected 0 loaded Ollama models before cold_commentary, "
                f"observed {ollama_ps_before_cold['loaded_count']}"
            )

        # 5c. Cold commentary on `paste_invoice` (with DistilBERT resident in Probe #2).
        sampler.enter_phase("cold_commentary")
        cold_cm_resp = _probe2_rpc(
            {
                "cmd": "commentary",
                "fixture": "paste_invoice",
                "spec": fixtures["paste_invoice"],
            },
            timeout_s=240.0,
        )
        sampler.exit_phase("cold_commentary")
        ollama_ps_after_cold = _capture_ollama_ps(compose_cmd, env)

        cold_cm = cold_cm_resp["commentary"]
        if not cold_cm_resp["verdict_invariant"]:
            assertion_failures.append("cold_commentary violated classification verdict invariance")
        if not cold_cm["word_limit_ok"]:
            assertion_failures.append(
                f"cold_commentary exceeded {MAX_COMMENTARY_WORDS} words: {cold_cm['words']}"
            )
        if not cold_cm["ok"]:
            assertion_failures.append(
                f"cold_commentary was not ok (refused={cold_cm['refused']}, error={cold_cm['error']})"
            )

        cold_commentary = {
            "fixture": "paste_invoice",
            "verdict": cold_cm_resp["verdict"],
            "verdict_invariant": cold_cm_resp["verdict_invariant"],
            "classification_before_sha256": cold_cm_resp["classification_before_sha256"],
            "classification_after_sha256": cold_cm_resp["classification_after_sha256"],
            **cold_cm,
            "process_memory": cold_cm_resp["process_memory"],
        }

        # 5d. Warm commentary: M timed calls each on `paste_invoice` and `eml_multipart`.
        warm_cm_fixtures = ("paste_invoice", "eml_multipart")
        warm_cm_runs: list[dict[str, Any]] = []
        warm_cm_by_fixture: dict[str, list[dict[str, Any]]] = {f: [] for f in warm_cm_fixtures}

        sampler.enter_phase("warm_commentary")
        for fname in warm_cm_fixtures:
            for run_index in range(1, warm_commentary_runs + 1):
                resp = _probe2_rpc(
                    {
                        "cmd": "commentary",
                        "fixture": fname,
                        "spec": fixtures[fname],
                    },
                    timeout_s=240.0,
                )
                cm = resp["commentary"]
                if not resp["verdict_invariant"]:
                    assertion_failures.append(
                        f"warm_commentary[{fname}#{run_index}] violated classification invariance"
                    )
                if not cm["word_limit_ok"]:
                    assertion_failures.append(
                        f"warm_commentary[{fname}#{run_index}] exceeded {MAX_COMMENTARY_WORDS} "
                        f"words: {cm['words']}"
                    )
                if not cm["ok"]:
                    assertion_failures.append(
                        f"warm_commentary[{fname}#{run_index}] was not ok "
                        f"(refused={cm['refused']}, error={cm['error']})"
                    )
                run_record = {
                    "fixture": fname,
                    "iteration": run_index,
                    "verdict": resp["verdict"],
                    "verdict_invariant": resp["verdict_invariant"],
                    "classification_before_sha256": resp["classification_before_sha256"],
                    "classification_after_sha256": resp["classification_after_sha256"],
                    **cm,
                }
                warm_cm_runs.append(run_record)
                warm_cm_by_fixture[fname].append(run_record)
        sampler.exit_phase("warm_commentary")
        ollama_ps_after_warm = _capture_ollama_ps(compose_cmd, env)

        # Capture resident Probe #2 final process memory before exiting.
        probe2_mem_resp = _probe2_rpc({"cmd": "memory"}, timeout_s=15.0)
        probe2_final_memory = probe2_mem_resp["process_memory"]
        _probe2_rpc({"cmd": "quit"}, timeout_s=15.0)
        probe2_rc = probe2_proc.wait(timeout=20.0)
        probe2_stderr_thread.join(timeout=5.0)
        if probe2_rc != 0:
            assertion_failures.append(f"Probe #2 exited with non-zero code {probe2_rc}")
        probe2_proc = None

        warm_commentary = {
            "runs_per_fixture": warm_commentary_runs,
            "total_runs": len(warm_cm_runs),
            "ok_count": sum(1 for r in warm_cm_runs if r["ok"]),
            "refused_count": sum(1 for r in warm_cm_runs if r["refused"]),
            "error_count": sum(1 for r in warm_cm_runs if r["error"] is not None),
            "all_verdicts_invariant": all(r["verdict_invariant"] for r in warm_cm_runs),
            "all_within_word_limit": all(r["word_limit_ok"] for r in warm_cm_runs),
            "latency_s": summarize_numeric([r["latency_s"] for r in warm_cm_runs], decimals=3),
            "tokens_per_s": summarize_numeric(
                [r["tokens_per_s"] for r in warm_cm_runs if r["tokens_per_s"] is not None],
                decimals=2,
            ),
            "per_fixture": {
                fname: {
                    "ok_count": sum(1 for r in items if r["ok"]),
                    "refused_count": sum(1 for r in items if r["refused"]),
                    "error_count": sum(1 for r in items if r["error"] is not None),
                    "latency_s": summarize_numeric([r["latency_s"] for r in items], decimals=3),
                    "tokens_per_s": summarize_numeric(
                        [r["tokens_per_s"] for r in items if r["tokens_per_s"] is not None],
                        decimals=2,
                    ),
                }
                for fname, items in warm_cm_by_fixture.items()
            },
            "runs": warm_cm_runs,
        }

        # Stop background stats sampler before post-run inspections & teardown.
        sampler.stop()
        docker_stats_summary = sampler.summarize()
        docker_stats_samples = sampler.samples

        # 6. Post-run security / read-only / no-log / `docker diff` checks.
        post_run_checks = inspect_post_run_security_and_diff(container_map)
        if not post_run_checks["all_passed"]:
            assertion_failures.extend(post_run_checks["failures"])

        probe2_summary = {
            "initial_model_load_ms": ready_msg["model_load_ms"],
            "initial_process_memory": ready_msg["process_memory"],
            "final_process_memory": probe2_final_memory,
            "stderr_tail": probe2_stderr[-10:],
        }

        ollama_ps_snapshots = {
            "before_cold_commentary": ollama_ps_before_cold,
            "after_cold_commentary": ollama_ps_after_cold,
            "after_warm_commentary": ollama_ps_after_warm,
        }
        startup_report = {
            "compose_up_cmd_s": compose_up_cmd_s,
            "compose_up_stderr_tail": up_proc.stderr.strip().splitlines()[-10:],
            **app_web_ready,
            **ollama_ready,
        }
    finally:
        if sampler is not None:
            sampler.stop()
        if probe2_proc is not None and probe2_proc.poll() is None:
            probe2_proc.terminate()
            try:
                probe2_proc.wait(timeout=10.0)
            except subprocess.TimeoutExpired:
                probe2_proc.kill()
                probe2_proc.wait(timeout=5.0)
        if stack_started:
            t_down_0 = time.perf_counter()
            down_proc = run_cmd([*compose_cmd, "down"], env=env, timeout=60)
            teardown_report = {
                "executed": True,
                "returncode": down_proc.returncode,
                "elapsed_s": round(time.perf_counter() - t_down_0, 3),
                "stdout": down_proc.stdout.strip(),
                "stderr": down_proc.stderr.strip(),
            }
            if down_proc.returncode != 0:
                assertion_failures.append(
                    f"`docker compose down` exited with code {down_proc.returncode}: "
                    f"{down_proc.stderr.strip()}"
                )

    host_meta["memory_after"] = collect_host_memory()
    host_meta["disk_after"] = collect_disk_usage(
        {
            "output_dir": output_dir,
            "classifier_dir": classifier_dir,
            "ollama_models_dir": ollama_models_dir,
        }
    )

    overall_passed = len(assertion_failures) == 0
    result = {
        "schema_version": SCHEMA_VERSION,
        "started_at_utc": benchmark_started_utc,
        "completed_at_utc": utc_now(),
        "total_benchmark_elapsed_s": round(time.perf_counter() - t_run_0, 3),
        "overall_passed": overall_passed,
        "assertion_failures": assertion_failures,
        "configuration": {
            "host_label": host_label,
            "project_name": project_name,
            "compose_file": str(compose_file),
            "compose_file_sha256": prereqs["compose_files"]["compose_file"]["sha256"],
            "nginx_conf_sha256": prereqs["compose_files"]["nginx_conf"]["sha256"],
            "port": port,
            "ollama_model": ollama_model,
            "warm_classify_runs": warm_classify_runs,
            "warm_commentary_runs": warm_commentary_runs,
            "stats_interval_s": stats_interval_s,
            "ready_timeout_s": ready_timeout_s,
            "offline_flags": ["--no-build", "--pull", "never"],
        },
        "host": host_meta,
        "docker": prereqs["docker"],
        "storage": storage,
        "fixtures": {
            name: {
                "route": spec["route"],
                "sha256": spec["sha256"],
                **({"word_count": spec["word_count"]} if "word_count" in spec else {}),
                **({"size_bytes": spec["size_bytes"]} if "size_bytes" in spec else {}),
            }
            for name, spec in fixtures.items()
        },
        "containers": container_map,
        "startup": startup_report,
        "cold_classify": cold_classify,
        "warm_classify": warm_classify,
        "cold_commentary": cold_commentary,
        "warm_commentary": warm_commentary,
        "probe2_resident": probe2_summary,
        "ollama_ps": ollama_ps_snapshots,
        "docker_stats": {
            "summary": docker_stats_summary,
            "samples": docker_stats_samples,
        },
        "post_run_checks": post_run_checks,
        "teardown": teardown_report,
    }

    result_path = output_dir / "benchmark_result.json"
    result_path.write_text(
        json.dumps(result, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    evidence_manifest = write_evidence_sha256_manifest(output_dir)
    result["evidence_manifest"] = evidence_manifest
    return result


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Cross-host offline Docker Compose deployment resource benchmark runner (T13). "
            "Uses Python 3.10+ stdlib and the host Docker CLI only."
        )
    )
    parser.add_argument(
        "--compose-file",
        type=Path,
        default=DEFAULT_COMPOSE_FILE,
        help=f"Path to docker compose.yaml (default: {DEFAULT_COMPOSE_FILE})",
    )
    parser.add_argument(
        "--classifier-dir",
        type=Path,
        default=Path(os.environ.get("FYP_CLASSIFIER_DIR") or DEFAULT_CLASSIFIER_DIR),
        help=(
            "Path to staged classifier bundle directory "
            "(default: $FYP_CLASSIFIER_DIR or system/data/deployment/classifier)"
        ),
    )
    parser.add_argument(
        "--ollama-models-dir",
        type=Path,
        default=Path(os.environ.get("FYP_OLLAMA_MODELS") or DEFAULT_OLLAMA_MODELS_DIR),
        help=(
            "Path to staged Ollama models directory "
            "(default: $FYP_OLLAMA_MODELS or system/data/deployment/ollama)"
        ),
    )
    parser.add_argument(
        "--port",
        type=int,
        default=DEFAULT_PORT,
        help=f"Loopback host port passed via FYP_PORT (default: {DEFAULT_PORT})",
    )
    parser.add_argument(
        "--project-name",
        type=str,
        default=None,
        help="Isolated Compose project name (default: fyp-t13-<host-label-slug>)",
    )
    parser.add_argument(
        "--host-label",
        type=str,
        default=None,
        help="Host identifier (e.g. linux-arm64, windows-11-x64); required unless --check-prereqs",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=None,
        help="Output directory for benchmark_result.json and evidence_sha256.json; required unless --check-prereqs",
    )
    parser.add_argument(
        "--warm-classify-runs",
        type=int,
        default=DEFAULT_WARM_CLASSIFY_RUNS,
        help=f"Timed warm classification iterations per fixture (default: {DEFAULT_WARM_CLASSIFY_RUNS})",
    )
    parser.add_argument(
        "--warm-commentary-runs",
        type=int,
        default=DEFAULT_WARM_COMMENTARY_RUNS,
        help=f"Timed warm commentary calls per fixture (default: {DEFAULT_WARM_COMMENTARY_RUNS})",
    )
    parser.add_argument(
        "--ollama-model",
        type=str,
        default=os.environ.get("PHISHING_OLLAMA_MODEL") or DEFAULT_OLLAMA_MODEL,
        help=(
            "Local Ollama model tag passed via PHISHING_OLLAMA_MODEL "
            f"(default: $PHISHING_OLLAMA_MODEL or {DEFAULT_OLLAMA_MODEL})"
        ),
    )
    parser.add_argument(
        "--stats-interval",
        type=float,
        default=DEFAULT_STATS_INTERVAL_S,
        help=f"Target docker stats polling interval in seconds (default: {DEFAULT_STATS_INTERVAL_S})",
    )
    parser.add_argument(
        "--ready-timeout",
        type=int,
        default=DEFAULT_READY_TIMEOUT_S,
        help=f"Startup readiness timeout in seconds (default: {DEFAULT_READY_TIMEOUT_S})",
    )
    parser.add_argument(
        "--check-prereqs",
        action="store_true",
        help="Verify Docker, images, compose/nginx files, 13-link manifest, and Windows mount safety without starting containers",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if not 1 <= args.port <= 65535:
        parser.error("--port must be between 1 and 65535")
    if args.warm_classify_runs < 1:
        parser.error("--warm-classify-runs must be >= 1")
    if args.warm_commentary_runs < 1:
        parser.error("--warm-commentary-runs must be >= 1")
    if args.stats_interval <= 0:
        parser.error("--stats-interval must be > 0")
    if args.ready_timeout < 5:
        parser.error("--ready-timeout must be >= 5")

    if args.check_prereqs:
        report = check_prerequisites(
            compose_file=args.compose_file,
            classifier_dir=args.classifier_dir,
            ollama_models_dir=args.ollama_models_dir,
            ollama_model=args.ollama_model,
        )
        print(json.dumps(report, indent=2, sort_keys=True, ensure_ascii=False))
        return 0 if report["ready"] else 1

    if not args.host_label or not args.host_label.strip():
        parser.error("--host-label is required when running the benchmark")
    if args.output_dir is None:
        parser.error("--output-dir is required when running the benchmark")

    project_name = args.project_name or derive_project_name(args.host_label)
    result = run_benchmark(
        compose_file=args.compose_file,
        classifier_dir=args.classifier_dir,
        ollama_models_dir=args.ollama_models_dir,
        port=args.port,
        project_name=project_name,
        host_label=args.host_label.strip(),
        output_dir=args.output_dir,
        warm_classify_runs=args.warm_classify_runs,
        warm_commentary_runs=args.warm_commentary_runs,
        ollama_model=args.ollama_model,
        stats_interval_s=args.stats_interval,
        ready_timeout_s=args.ready_timeout,
    )
    summary = {
        "overall_passed": result["overall_passed"],
        "host_label": args.host_label.strip(),
        "project_name": project_name,
        "output_dir": str(args.output_dir.resolve()),
        "benchmark_result_sha256": result["evidence_manifest"]["files"]["benchmark_result.json"]["sha256"],
        "evidence_manifest_sha256": sha256_file(args.output_dir / "evidence_sha256.json"),
        "assertion_failures": result["assertion_failures"],
    }
    print(json.dumps(summary, indent=2, sort_keys=True, ensure_ascii=False))
    return 0 if result["overall_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
