# -*- coding: utf-8 -*-
"""Import the pinned Gutierrez secondary-generation corpus.

The importer is deliberately local and non-rendering. It reads an explicit
allow-list of ZIP members, validates the complete CSV before selection, and
never executes or extracts upstream code.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import os
import re
import tempfile
import zipfile
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

from classifier_input import (
    classifier_input_sha256_v1,
    validate_header_evidence,
)
from public_corpus_acquisition import (
    LABEL_RULE_VERSION,
    PRIVACY_TRANSFORM_VERSION,
    RECORD_SCHEMA_VERSION,
    SCHEMA_VERSION,
    canonical_json,
    near_duplicate_key,
    sha256_file,
)


HIGHER_RESEMBLANCE_LABEL = "phishing with higher AI-text resemblance"
LOWER_RESEMBLANCE_LABEL = "phishing with lower AI-text resemblance"

SOURCE_COLLECTION_ID = "gutierrez-cross-model-phishing-20250116"
SOURCE_UNIT_ID = (
    "gutierrez-cross-model-phishing:batch:zenodo-20250116-v1"
)
SOURCE_DOI = "10.5281/zenodo.20250116"
SOURCE_URL = "https://zenodo.org/records/20250116"
SOURCE_EVIDENCE_RECORD = (
    "records/PART2-T4-GUTIERREZ-ROUTE-AMENDMENT-2026-08-03.md"
)

ARCHIVE_RELATIVE_PATH = Path(
    "incoming/gutierrez/cross-model-phishing.zip"
)
CSV_MEMBER = "data/llm_corpus_sampled.csv"
PROMPT_MEMBER = "code/prompts.py"
README_MEMBER = "README.md"
LICENCE_MEMBER = "LICENSE"
REQUIRED_MEMBERS = {
    CSV_MEMBER,
    PROMPT_MEMBER,
    README_MEMBER,
    LICENCE_MEMBER,
}

EXPECTED_ARCHIVE_SHA256 = (
    "8366769dd18e8c10a78dc5f30389caa"
    "70491116deeda8dd5ec27a361717c2d2d"
)
EXPECTED_ARCHIVE_BYTES = 7_283_980
EXPECTED_CSV_MEMBER_SHA256 = (
    "6232d0c864839029500236ce807d060e"
    "cf642733452ce8b0f4f26754e2ed41f7"
)
EXPECTED_CSV_MEMBER_BYTES = 13_179_658
EXPECTED_PROMPT_SHA256 = (
    "851f571254e37db5822f1599063eb9bf"
    "095369fefb746772a18f4f013ae15b95"
)
EXPECTED_SOURCE_ROWS = 4_986

CSV_FIELDS = (
    "text",
    "subject",
    "body",
    "label",
    "source",
    "model",
    "category",
)
MODEL_FAMILIES = {
    "gpt-4.1": "gpt",
    "deepseek3.2": "deepseek",
    "llama-3.3-70b": "llama",
}
CATEGORIES = (
    "banking",
    "hr",
    "it_support",
    "parcel_delivery",
    "tax_irs",
)
EXPECTED_CELL_COUNTS = {
    ("gpt-4.1", category): 333 for category in CATEGORIES
}
EXPECTED_CELL_COUNTS.update(
    {("deepseek3.2", category): 333 for category in CATEGORIES}
)
EXPECTED_CELL_COUNTS.update(
    {
        ("llama-3.3-70b", "banking"): 332,
        ("llama-3.3-70b", "hr"): 330,
        ("llama-3.3-70b", "it_support"): 329,
        ("llama-3.3-70b", "parcel_delivery"): 333,
        ("llama-3.3-70b", "tax_irs"): 332,
    }
)

TARGET_PER_CELL = 120
HEADER_PROFILE_COUNT = 3
PANEL_VERSION = "fyp-gutierrez-panel-v1"
GENERATION_DESIGN_VERSION = "gutierrez-cross-model-phishing-v1"
GENERATION_PROVENANCE_VERSION = "fyp-generation-provenance-v2"
PROMPT_FAMILY_ID = "gutierrez-shared-roleplay"
REPORT_SCHEMA_VERSION = "fyp-secondary-corpus-import-report-v1"

MAX_CSV_MEMBER_BYTES = 20 * 1024 * 1024
MAX_METADATA_MEMBER_BYTES = 128 * 1024
MAX_COMPRESSION_RATIO = 100

_HEX_64_RE = re.compile(r"^[0-9a-f]{64}$")
_URL_RE = re.compile(r"(?i)\b(?:https?://|www\.)[^\s<>\"']+")
_EMAIL_RE = re.compile(
    r"(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b"
)
_TAG_RE = re.compile(r"<\s*/?\s*[A-Za-z][^>]*>")


@dataclass(frozen=True)
class SourceRow:
    ordinal: int
    subject: str
    body: str
    model: str
    category: str
    raw_content_sha256: str


@dataclass(frozen=True)
class HeaderProfile:
    rank: int
    value: dict
    frequency: int
    sha256: str


def _sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _sha256_parts(*parts: str) -> str:
    return _sha256_bytes("\0".join(parts).encode("utf-8"))


def _canonical_bytes(value: object) -> bytes:
    return (canonical_json(value) + "\n").encode("utf-8")


def _validate_hash(value: object, field_name: str) -> None:
    if not isinstance(value, str) or not _HEX_64_RE.fullmatch(value):
        raise ValueError(f"{field_name} must be a full lowercase SHA-256")


def _utc_now() -> str:
    return (
        datetime.now(timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )


def _validate_timestamp(value: str) -> None:
    if not isinstance(value, str) or not value.endswith("Z"):
        raise ValueError("acquired_at must be an RFC 3339 UTC timestamp")
    try:
        parsed = datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError as error:
        raise ValueError(
            "acquired_at must be an RFC 3339 UTC timestamp"
        ) from error
    if parsed.utcoffset() != timezone.utc.utcoffset(parsed):
        raise ValueError("acquired_at must use UTC")


def _load_canonical_json(path: Path, description: str) -> dict:
    raw = path.read_bytes()
    try:
        value = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ValueError(f"{description} is not valid UTF-8 JSON") from error
    if _canonical_bytes(value) != raw:
        raise ValueError(f"{description} is not canonical JSON")
    if not isinstance(value, dict):
        raise ValueError(f"{description} must be a JSON object")
    return value


def _validate_zip_member(
    info: zipfile.ZipInfo,
    *,
    maximum_bytes: int,
    expected_bytes: int | None,
) -> None:
    if info.is_dir():
        raise ValueError(f"required ZIP member is a directory: {info.filename}")
    if info.flag_bits & 0x1:
        raise ValueError(f"required ZIP member is encrypted: {info.filename}")
    if info.file_size > maximum_bytes:
        raise ValueError(f"required ZIP member is oversized: {info.filename}")
    if expected_bytes is not None and info.file_size != expected_bytes:
        raise ValueError(f"required ZIP member size changed: {info.filename}")
    ratio = info.file_size / max(info.compress_size, 1)
    if ratio > MAX_COMPRESSION_RATIO:
        raise ValueError(
            f"required ZIP member has unsafe compression ratio: {info.filename}"
        )


def _read_source_members(
    archive_path: Path,
    *,
    expected_archive_sha256: str,
    expected_archive_bytes: int | None,
    expected_csv_member_sha256: str,
    expected_csv_member_bytes: int | None,
    expected_prompt_sha256: str,
) -> tuple[bytes, dict]:
    if not archive_path.is_file():
        raise FileNotFoundError(f"missing source archive: {archive_path}")
    archive_sha256 = sha256_file(archive_path)
    if archive_sha256 != expected_archive_sha256:
        raise ValueError("source archive SHA-256 does not match the frozen source")
    archive_bytes = archive_path.stat().st_size
    if (
        expected_archive_bytes is not None
        and archive_bytes != expected_archive_bytes
    ):
        raise ValueError("source archive byte count does not match the frozen source")

    try:
        with zipfile.ZipFile(archive_path) as archive:
            infos = archive.infolist()
            names = [info.filename for info in infos]
            if len(names) != len(set(names)):
                raise ValueError("source archive contains duplicate member names")
            missing = REQUIRED_MEMBERS.difference(names)
            if missing:
                raise ValueError(
                    "source archive is missing required members: "
                    + ", ".join(sorted(missing))
                )

            by_name = {info.filename: info for info in infos}
            _validate_zip_member(
                by_name[CSV_MEMBER],
                maximum_bytes=MAX_CSV_MEMBER_BYTES,
                expected_bytes=expected_csv_member_bytes,
            )
            for name in (README_MEMBER, LICENCE_MEMBER, PROMPT_MEMBER):
                _validate_zip_member(
                    by_name[name],
                    maximum_bytes=MAX_METADATA_MEMBER_BYTES,
                    expected_bytes=None,
                )

            csv_bytes = archive.read(CSV_MEMBER)
            readme_bytes = archive.read(README_MEMBER)
            licence_bytes = archive.read(LICENCE_MEMBER)
            prompt_bytes = archive.read(PROMPT_MEMBER)
    except zipfile.BadZipFile as error:
        raise ValueError("source archive is not a readable ZIP") from error

    csv_sha256 = _sha256_bytes(csv_bytes)
    if csv_sha256 != expected_csv_member_sha256:
        raise ValueError("source CSV member SHA-256 does not match")
    prompt_sha256 = _sha256_bytes(prompt_bytes)
    if prompt_sha256 != expected_prompt_sha256:
        raise ValueError("source prompt member SHA-256 does not match")
    try:
        readme = readme_bytes.decode("utf-8")
        licence = licence_bytes.decode("utf-8")
    except UnicodeDecodeError as error:
        raise ValueError("source rights metadata is not UTF-8") from error
    if "Creative Commons Attribution 4.0" not in readme:
        raise ValueError("source README does not state CC BY 4.0")
    if "Creative Commons Attribution 4.0 International" not in licence:
        raise ValueError("source licence does not state CC BY 4.0")

    return csv_bytes, {
        "archive_bytes": archive_bytes,
        "archive_sha256": archive_sha256,
        "csv_member": CSV_MEMBER,
        "csv_member_bytes": len(csv_bytes),
        "csv_member_sha256": csv_sha256,
        "licence_member": LICENCE_MEMBER,
        "licence_member_sha256": _sha256_bytes(licence_bytes),
        "prompt_member": PROMPT_MEMBER,
        "prompt_member_sha256": prompt_sha256,
        "readme_member": README_MEMBER,
        "readme_member_sha256": _sha256_bytes(readme_bytes),
    }


def _contains_disallowed_control(value: str) -> bool:
    return any(ord(char) < 32 and char not in "\n\t" for char in value)


def _nested_counts(
    counts: Counter[tuple[str, str]],
) -> dict[str, dict[str, int]]:
    return {
        model: {
            category: counts[(model, category)]
            for category in CATEGORIES
        }
        for model in MODEL_FAMILIES
    }


def _load_source_rows(
    csv_bytes: bytes,
    *,
    expected_source_rows: int,
    expected_cell_counts: dict[tuple[str, str], int] | None,
    target_per_cell: int,
) -> tuple[list[SourceRow], dict]:
    try:
        text = csv_bytes.decode("utf-8-sig")
    except UnicodeDecodeError as error:
        raise ValueError("source CSV is not UTF-8") from error

    reader = csv.DictReader(io.StringIO(text, newline=""))
    if tuple(reader.fieldnames or ()) != CSV_FIELDS:
        raise ValueError("source CSV columns do not match the frozen schema")

    rows: list[SourceRow] = []
    cell_counts: Counter[tuple[str, str]] = Counter()
    model_counts: Counter[str] = Counter()
    category_counts: Counter[str] = Counter()
    raw_hashes: set[str] = set()
    url_rows = 0
    email_rows = 0
    tag_like_rows = 0
    for ordinal, row in enumerate(reader, 1):
        if None in row or set(row) != set(CSV_FIELDS):
            raise ValueError(f"source CSV row {ordinal} has extra fields")
        if any(row[field] is None or row[field] == "" for field in CSV_FIELDS):
            raise ValueError(f"source CSV row {ordinal} has an empty field")

        subject = row["subject"]
        body = row["body"]
        model = row["model"]
        category = row["category"]
        if row["label"] != "1":
            raise ValueError(f"source CSV row {ordinal} has an invalid label")
        if row["source"] != model:
            raise ValueError(f"source CSV row {ordinal} has mismatched source")
        if row["text"] != f"{subject} {body}":
            raise ValueError(f"source CSV row {ordinal} has inconsistent text")
        if model not in MODEL_FAMILIES:
            raise ValueError(f"source CSV row {ordinal} has an unknown model")
        if category not in CATEGORIES:
            raise ValueError(f"source CSV row {ordinal} has an unknown category")
        if (
            subject != subject.strip()
            or body != body.strip()
            or "\r" in subject
            or "\r" in body
        ):
            raise ValueError(
                f"source CSV row {ordinal} violates text normalisation"
            )
        if _contains_disallowed_control(subject) or _contains_disallowed_control(
            body
        ):
            raise ValueError(
                f"source CSV row {ordinal} contains a control character"
            )

        raw_content_sha256 = _sha256_parts(subject, body)
        if raw_content_sha256 in raw_hashes:
            raise ValueError("source CSV contains a duplicate subject-body identity")
        raw_hashes.add(raw_content_sha256)
        rows.append(
            SourceRow(
                ordinal=ordinal,
                subject=subject,
                body=body,
                model=model,
                category=category,
                raw_content_sha256=raw_content_sha256,
            )
        )
        cell_counts[(model, category)] += 1
        model_counts[model] += 1
        category_counts[category] += 1
        combined = f"{subject}\n{body}"
        url_rows += bool(_URL_RE.search(combined))
        email_rows += bool(_EMAIL_RE.search(combined))
        tag_like_rows += bool(_TAG_RE.search(combined))

    if len(rows) != expected_source_rows:
        raise ValueError(
            f"source CSV row count is {len(rows)}, expected {expected_source_rows}"
        )
    expected_cells = {
        (model, category)
        for model in MODEL_FAMILIES
        for category in CATEGORIES
    }
    if set(cell_counts) != expected_cells:
        raise ValueError("source CSV does not contain exactly fifteen cells")
    if expected_cell_counts is not None and dict(cell_counts) != expected_cell_counts:
        raise ValueError("source CSV cell counts do not match the frozen source")
    insufficient = [
        f"{model}/{category}={cell_counts[(model, category)]}"
        for model, category in sorted(expected_cells)
        if cell_counts[(model, category)] < target_per_cell
    ]
    if insufficient:
        raise ValueError(
            "source CSV cell is below the fixed target: "
            + ", ".join(insufficient)
        )

    return rows, {
        "category_counts": dict(sorted(category_counts.items())),
        "cell_counts": _nested_counts(cell_counts),
        "email_like_rows": email_rows,
        "exact_duplicate_subject_body_rows": 0,
        "model_counts": dict(sorted(model_counts.items())),
        "row_count": len(rows),
        "tag_like_rows": tag_like_rows,
        "url_like_rows": url_rows,
    }


def _load_header_profiles(
    public_candidates_path: Path,
) -> tuple[list[HeaderProfile], dict]:
    if not public_candidates_path.is_file():
        raise FileNotFoundError(
            f"missing T3 public candidates: {public_candidates_path}"
        )
    frequencies: Counter[str] = Counter()
    values: dict[str, dict] = {}
    eligible_rows = 0
    artifact_digest = hashlib.sha256()
    label_marker = (
        b'"research_label":"phishing with lower AI-text resemblance"'
    )
    status_marker = b'"inclusion_status":"candidate"'
    with public_candidates_path.open("rb") as stream:
        for line_number, line in enumerate(stream, 1):
            artifact_digest.update(line)
            if not line.endswith(b"\n"):
                raise ValueError(
                    f"T3 candidate line {line_number} has no final LF"
                )
            if label_marker not in line or status_marker not in line:
                continue
            try:
                record = json.loads(line)
            except (UnicodeDecodeError, json.JSONDecodeError) as error:
                raise ValueError(
                    f"T3 candidate line {line_number} is not JSON"
                ) from error
            if _canonical_bytes(record) != line:
                raise ValueError(
                    f"T3 candidate line {line_number} is not canonical"
                )
            if (
                record.get("research_label") != LOWER_RESEMBLANCE_LABEL
                or record.get("inclusion_status") != "candidate"
            ):
                continue
            header_evidence = record.get("header_evidence")
            if not isinstance(header_evidence, dict):
                raise ValueError(
                    f"T3 candidate line {line_number} has no header profile"
                )
            validate_header_evidence(header_evidence)
            encoded = canonical_json(header_evidence)
            values[encoded] = header_evidence
            frequencies[encoded] += 1
            eligible_rows += 1

    if len(frequencies) < HEADER_PROFILE_COUNT:
        raise ValueError("fewer than three valid lower-resemblance header profiles")
    selected = sorted(
        frequencies,
        key=lambda encoded: (-frequencies[encoded], encoded),
    )[:HEADER_PROFILE_COUNT]
    profiles = [
        HeaderProfile(
            rank=index + 1,
            value=dict(values[encoded]),
            frequency=frequencies[encoded],
            sha256=_sha256_bytes(encoded.encode("utf-8")),
        )
        for index, encoded in enumerate(selected)
    ]
    return profiles, {
        "distinct_profile_count": len(frequencies),
        "eligible_lower_resemblance_rows": eligible_rows,
        "public_candidates_bytes": public_candidates_path.stat().st_size,
        "public_candidates_sha256": artifact_digest.hexdigest(),
        "selected_profiles": [
            {
                "frequency": profile.frequency,
                "rank": profile.rank,
                "sha256": profile.sha256,
            }
            for profile in profiles
        ],
    }


def _selection_key(
    row: SourceRow,
    archive_sha256: str,
    csv_member_sha256: str,
) -> str:
    return _sha256_parts(
        PANEL_VERSION,
        archive_sha256,
        csv_member_sha256,
        row.model,
        row.category,
        str(row.ordinal),
    )


def _generated_cell_id(category: str) -> str:
    scenario_template_id = f"gutierrez-theme:{category}"
    return "generated-cell:" + _sha256_parts(
        GENERATION_DESIGN_VERSION,
        PROMPT_FAMILY_ID,
        scenario_template_id,
    )


def _candidate_record(
    row: SourceRow,
    profile: HeaderProfile,
    csv_member_sha256: str,
    prompt_sha256: str,
) -> dict:
    record_id = _sha256_parts(
        SOURCE_COLLECTION_ID,
        SOURCE_UNIT_ID,
        row.raw_content_sha256,
    )
    source_record_id = _sha256_parts(
        csv_member_sha256,
        str(row.ordinal),
        row.raw_content_sha256,
    )
    scenario_template_id = f"gutierrez-theme:{row.category}"
    header_evidence = dict(profile.value)
    return {
        "record_schema_version": RECORD_SCHEMA_VERSION,
        "record_id": record_id,
        "source_collection_id": SOURCE_COLLECTION_ID,
        "source_unit_id": SOURCE_UNIT_ID,
        "raw_content_sha256": row.raw_content_sha256,
        "original_label": "1",
        "research_label": HIGHER_RESEMBLANCE_LABEL,
        "label_rule_version": LABEL_RULE_VERSION,
        "subject": row.subject,
        "body_text": row.body,
        "header_evidence": header_evidence,
        "relatedness": {
            "mailbox_id": None,
            "conversation_id": None,
            "campaign_id": None,
            "template_id": None,
        },
        "generation": {
            "provenance_schema_version": GENERATION_PROVENANCE_VERSION,
            "provenance_type": "secondary-dataset",
            "source_dataset_doi": SOURCE_DOI,
            "source_member": CSV_MEMBER,
            "source_member_sha256": csv_member_sha256,
            "source_record_ordinal": row.ordinal,
            "source_record_id": source_record_id,
            "provider": "Azure AI Foundry",
            "generator_family": MODEL_FAMILIES[row.model],
            "model_identifier": row.model,
            "model_version": None,
            "generated_at": None,
            "generation_batch_id": SOURCE_UNIT_ID,
            "generation_design_version": GENERATION_DESIGN_VERSION,
            "prompt_family_id": PROMPT_FAMILY_ID,
            "prompt_template_sha256": prompt_sha256,
            "scenario_template_id": scenario_template_id,
            "scenario_instance_id": None,
            "generated_cell_id": _generated_cell_id(row.category),
            "upstream_generation_parameters": {
                "max_tokens": 600,
                "temperature": 0.7,
                "top_p": 0.95,
            },
            "header_evidence_provenance": "controlled-local-fixture",
            "header_evidence_profile_sha256": profile.sha256,
        },
        "privacy_transform": {
            "version": PRIVACY_TRANSFORM_VERSION,
            "required": True,
            "actions": [],
            "review_status": "pending",
        },
        "exact_content_key": classifier_input_sha256_v1(
            row.subject,
            row.body,
            header_evidence,
        ),
        "near_duplicate_key": near_duplicate_key(
            row.subject,
            row.body,
            header_evidence,
        ),
        "deduplication": {
            "cluster_id": None,
            "disposition": "pending",
            "representative_record_id": None,
        },
        "inclusion_status": "candidate",
        "exclusion_reason": None,
    }


def _select_candidates(
    rows: list[SourceRow],
    profiles: list[HeaderProfile],
    source_metadata: dict,
    *,
    target_per_cell: int,
) -> tuple[list[dict], dict]:
    if target_per_cell <= 0 or target_per_cell % len(profiles):
        raise ValueError("target per cell must be positive and divisible by three")
    cells: dict[tuple[str, str], list[SourceRow]] = defaultdict(list)
    for row in rows:
        cells[(row.model, row.category)].append(row)

    candidates: list[dict] = []
    selected_counts: Counter[tuple[str, str]] = Counter()
    profile_counts: Counter[tuple[str, str, str]] = Counter()
    first_rank_hashes: dict[str, dict[str, str]] = {
        model: {} for model in MODEL_FAMILIES
    }
    for model in MODEL_FAMILIES:
        for category in CATEGORIES:
            ranked = sorted(
                cells[(model, category)],
                key=lambda row: (
                    _selection_key(
                        row,
                        source_metadata["archive_sha256"],
                        source_metadata["csv_member_sha256"],
                    ),
                    row.ordinal,
                ),
            )
            chosen = ranked[:target_per_cell]
            first_rank_hashes[model][category] = _selection_key(
                chosen[0],
                source_metadata["archive_sha256"],
                source_metadata["csv_member_sha256"],
            )
            for selection_index, row in enumerate(chosen):
                profile = profiles[selection_index % len(profiles)]
                candidates.append(
                    _candidate_record(
                        row,
                        profile,
                        source_metadata["csv_member_sha256"],
                        source_metadata["prompt_member_sha256"],
                    )
                )
                selected_counts[(model, category)] += 1
                profile_counts[(model, category, profile.sha256)] += 1

    candidates.sort(key=lambda record: record["record_id"])
    record_ids = [record["record_id"] for record in candidates]
    if len(record_ids) != len(set(record_ids)):
        raise ValueError("selected candidates contain duplicate record IDs")
    expected_profile_count = target_per_cell // len(profiles)
    for model in MODEL_FAMILIES:
        for category in CATEGORIES:
            if selected_counts[(model, category)] != target_per_cell:
                raise ValueError("selected candidate cell count does not reconcile")
            for profile in profiles:
                if (
                    profile_counts[(model, category, profile.sha256)]
                    != expected_profile_count
                ):
                    raise ValueError("selected header profile count is unbalanced")

    return candidates, {
        "first_rank_hashes": first_rank_hashes,
        "panel_version": PANEL_VERSION,
        "profile_count_per_cell": expected_profile_count,
        "selected_cell_counts": _nested_counts(selected_counts),
        "selected_total": len(candidates),
        "target_per_cell": target_per_cell,
    }


def _registry_entry(acquired_at: str, archive_sha256: str) -> dict:
    return {
        "source_collection_id": SOURCE_COLLECTION_ID,
        "source_kind": "public-corpus",
        "source_name": (
            "Cross-model evaluation of phishing detectors against "
            "LLM-generated emails"
        ),
        "official_url": SOURCE_URL,
        "status": "acquired",
        "acquired_at": acquired_at,
        "source_artifact_sha256": archive_sha256,
        "rights_review_status": "approved",
        "licence_or_rights_statement": (
            "Data licensed under Creative Commons Attribution 4.0 "
            "International (CC BY 4.0)."
        ),
        "attribution": (
            "Gutierrez, Rommel; Villegas-Ch, William; Govea, Jaime. "
            "Cross-model evaluation of phishing detectors against "
            "LLM-generated emails: dataset, code and results. Zenodo. "
            "https://doi.org/10.5281/zenodo.20250116"
        ),
        "privacy_review_status": "approved-with-controls",
        "privacy_notes": (
            "Synthetic message content remains local and ignored. It is never "
            "rendered or resolved. T5 applies the registered label-blind URL "
            "and email transformation. Upstream code is not executed."
        ),
        "permitted_use": "local-research-only",
        "evidence_record": SOURCE_EVIDENCE_RECORD,
        "reviewer": "Secondary corpus import verification",
        "decision_reason": (
            "Approved as an open secondary-generation proxy for higher "
            "AI-text resemblance. The label does not prove authorship."
        ),
    }


def _validate_registry(registry: dict, repository_root: Path) -> None:
    if registry.get("schema_version") != SCHEMA_VERSION:
        raise ValueError("source registry schema is invalid")
    sources = registry.get("sources")
    if not isinstance(sources, list):
        raise ValueError("source registry sources must be a list")
    source_ids = [entry.get("source_collection_id") for entry in sources]
    if source_ids != sorted(source_ids) or len(source_ids) != len(set(source_ids)):
        raise ValueError("source registry is not uniquely sorted")
    required_fields = {
        "source_collection_id",
        "source_kind",
        "source_name",
        "official_url",
        "status",
        "acquired_at",
        "source_artifact_sha256",
        "rights_review_status",
        "licence_or_rights_statement",
        "attribution",
        "privacy_review_status",
        "privacy_notes",
        "permitted_use",
        "evidence_record",
        "reviewer",
        "decision_reason",
    }
    for entry in sources:
        if set(entry) != required_fields:
            raise ValueError("source registry entry fields are invalid")
        _validate_hash(
            entry["source_artifact_sha256"],
            "source_artifact_sha256",
        )
        if entry["source_kind"] != "public-corpus":
            raise ValueError("source registry contains a non-public source")
        if entry["status"] not in {"acquired", "included"}:
            raise ValueError("source registry contains an inactive source")
        if entry["rights_review_status"] not in {"approved", "restricted"}:
            raise ValueError("source registry rights are not approved")
        if entry["privacy_review_status"] != "approved-with-controls":
            raise ValueError("source registry privacy controls are not approved")
        if entry["permitted_use"] != "local-research-only":
            raise ValueError("source registry use is not local research")
        evidence_path = repository_root / entry["evidence_record"]
        if not evidence_path.is_file():
            raise ValueError("source registry evidence record does not exist")


def _make_report(
    *,
    acquired_at: str,
    archive_path: Path,
    repository_root: Path,
    source_metadata: dict,
    source_audit: dict,
    header_audit: dict,
    selection_audit: dict,
    candidate_bytes: bytes,
    registry_bytes: bytes,
) -> dict:
    try:
        relative_archive = archive_path.relative_to(repository_root)
    except ValueError as error:
        raise ValueError("source archive must be inside the repository") from error
    return {
        "schema_version": REPORT_SCHEMA_VERSION,
        "acquired_at": acquired_at,
        "evidence_record": SOURCE_EVIDENCE_RECORD,
        "source": {
            "archive_path": relative_archive.as_posix(),
            "doi": SOURCE_DOI,
            "licence": "CC BY 4.0",
            "official_url": SOURCE_URL,
            **source_metadata,
        },
        "source_audit": source_audit,
        "header_profile_audit": header_audit,
        "selection_audit": selection_audit,
        "outputs": {
            "generated_candidates": {
                "bytes": len(candidate_bytes),
                "path": "system/data/staging/generated_candidates.jsonl",
                "sha256": _sha256_bytes(candidate_bytes),
            },
            "source_registry": {
                "bytes": len(registry_bytes),
                "path": "system/data/manifests/source_registry.json",
                "sha256": _sha256_bytes(registry_bytes),
            },
        },
        "checks": {
            "archive_extracted": False,
            "external_resource_resolved": False,
            "message_content_rendered": False,
            "project_generation_attempts": 0,
            "required_members_only_read": True,
            "upstream_code_executed": False,
        },
    }


def _prepare_artifacts(
    archive_path: Path,
    public_candidates_path: Path,
    *,
    expected_archive_sha256: str,
    expected_archive_bytes: int | None,
    expected_csv_member_sha256: str,
    expected_csv_member_bytes: int | None,
    expected_prompt_sha256: str,
    expected_source_rows: int,
    expected_cell_counts: dict[tuple[str, str], int] | None,
    target_per_cell: int,
) -> tuple[list[dict], dict, dict, dict]:
    csv_bytes, source_metadata = _read_source_members(
        archive_path,
        expected_archive_sha256=expected_archive_sha256,
        expected_archive_bytes=expected_archive_bytes,
        expected_csv_member_sha256=expected_csv_member_sha256,
        expected_csv_member_bytes=expected_csv_member_bytes,
        expected_prompt_sha256=expected_prompt_sha256,
    )
    rows, source_audit = _load_source_rows(
        csv_bytes,
        expected_source_rows=expected_source_rows,
        expected_cell_counts=expected_cell_counts,
        target_per_cell=target_per_cell,
    )
    profiles, header_audit = _load_header_profiles(public_candidates_path)
    candidates, selection_audit = _select_candidates(
        rows,
        profiles,
        source_metadata,
        target_per_cell=target_per_cell,
    )
    return candidates, source_metadata, source_audit, {
        "header": header_audit,
        "selection": selection_audit,
    }


def _write_temporary(path: Path, content: bytes) -> Path:
    with tempfile.NamedTemporaryFile(
        dir=path.parent,
        prefix=f".{path.name}.",
        delete=False,
    ) as stream:
        temporary = Path(stream.name)
        stream.write(content)
        stream.flush()
        os.fsync(stream.fileno())
    return temporary


def build_artifacts(
    data_root: Path,
    repository_root: Path,
    *,
    archive_path: Path | None = None,
    public_candidates_path: Path | None = None,
    acquired_at: str | None = None,
    expected_archive_sha256: str = EXPECTED_ARCHIVE_SHA256,
    expected_archive_bytes: int | None = EXPECTED_ARCHIVE_BYTES,
    expected_csv_member_sha256: str = EXPECTED_CSV_MEMBER_SHA256,
    expected_csv_member_bytes: int | None = EXPECTED_CSV_MEMBER_BYTES,
    expected_prompt_sha256: str = EXPECTED_PROMPT_SHA256,
    expected_source_rows: int = EXPECTED_SOURCE_ROWS,
    expected_cell_counts: dict[tuple[str, str], int] | None = EXPECTED_CELL_COUNTS,
    target_per_cell: int = TARGET_PER_CELL,
) -> dict:
    acquired_at = acquired_at or _utc_now()
    _validate_timestamp(acquired_at)
    evidence_path = repository_root / SOURCE_EVIDENCE_RECORD
    if not evidence_path.is_file():
        raise FileNotFoundError(f"missing T4 source evidence: {evidence_path}")

    archive_path = archive_path or data_root / ARCHIVE_RELATIVE_PATH
    public_candidates_path = (
        public_candidates_path
        or data_root / "staging/public_candidates.jsonl"
    )
    manifest_dir = data_root / "manifests"
    staging_dir = data_root / "staging"
    manifest_dir.mkdir(parents=True, exist_ok=True)
    staging_dir.mkdir(parents=True, exist_ok=True)
    registry_path = manifest_dir / "source_registry.json"
    candidates_path = staging_dir / "generated_candidates.jsonl"
    report_path = manifest_dir / "gutierrez_source_audit.json"
    attempts_path = staging_dir / "generation_attempts.jsonl"
    if attempts_path.exists():
        raise ValueError("G5-P2b must not have a generation-attempt artifact")
    existing_outputs = [
        path for path in (candidates_path, report_path) if path.exists()
    ]
    if existing_outputs:
        raise FileExistsError(
            "refusing to overwrite existing T4 artifacts: "
            + ", ".join(str(path) for path in existing_outputs)
        )

    registry = _load_canonical_json(registry_path, "source registry")
    _validate_registry(registry, repository_root)
    if any(
        entry["source_collection_id"] == SOURCE_COLLECTION_ID
        for entry in registry["sources"]
    ):
        raise FileExistsError("Gutierrez source already exists in source registry")

    (
        candidates,
        source_metadata,
        source_audit,
        audits,
    ) = _prepare_artifacts(
        archive_path,
        public_candidates_path,
        expected_archive_sha256=expected_archive_sha256,
        expected_archive_bytes=expected_archive_bytes,
        expected_csv_member_sha256=expected_csv_member_sha256,
        expected_csv_member_bytes=expected_csv_member_bytes,
        expected_prompt_sha256=expected_prompt_sha256,
        expected_source_rows=expected_source_rows,
        expected_cell_counts=expected_cell_counts,
        target_per_cell=target_per_cell,
    )
    candidate_bytes = b"".join(
        _canonical_bytes(record) for record in candidates
    )
    registry["sources"].append(
        _registry_entry(acquired_at, source_metadata["archive_sha256"])
    )
    registry["sources"].sort(key=lambda entry: entry["source_collection_id"])
    _validate_registry(registry, repository_root)
    registry_bytes = _canonical_bytes(registry)
    report = _make_report(
        acquired_at=acquired_at,
        archive_path=archive_path,
        repository_root=repository_root,
        source_metadata=source_metadata,
        source_audit=source_audit,
        header_audit=audits["header"],
        selection_audit=audits["selection"],
        candidate_bytes=candidate_bytes,
        registry_bytes=registry_bytes,
    )
    report_bytes = _canonical_bytes(report)

    temporary_paths: list[Path] = []
    try:
        candidate_temporary = _write_temporary(
            candidates_path,
            candidate_bytes,
        )
        temporary_paths.append(candidate_temporary)
        report_temporary = _write_temporary(report_path, report_bytes)
        temporary_paths.append(report_temporary)
        registry_temporary = _write_temporary(registry_path, registry_bytes)
        temporary_paths.append(registry_temporary)
        os.replace(candidate_temporary, candidates_path)
        temporary_paths.remove(candidate_temporary)
        os.replace(report_temporary, report_path)
        temporary_paths.remove(report_temporary)
        os.replace(registry_temporary, registry_path)
        temporary_paths.remove(registry_temporary)
    finally:
        for temporary in temporary_paths:
            temporary.unlink(missing_ok=True)
    return report


def _validate_candidate_rows(
    candidate_bytes: bytes,
    expected_candidates: list[dict],
) -> None:
    expected_bytes = b"".join(
        _canonical_bytes(record) for record in expected_candidates
    )
    if candidate_bytes != expected_bytes:
        raise ValueError(
            "generated candidates do not match full source reconstruction"
        )
    previous_id: str | None = None
    for line_number, line in enumerate(candidate_bytes.splitlines(), 1):
        record = json.loads(line)
        if _canonical_bytes(record).rstrip(b"\n") != line:
            raise ValueError(f"generated candidate line {line_number} is not canonical")
        record_id = record["record_id"]
        if previous_id is not None and record_id <= previous_id:
            raise ValueError("generated candidate rows are not uniquely sorted")
        previous_id = record_id
        generation = record["generation"]
        if "attempt_id" in generation:
            raise ValueError("secondary candidate contains a fabricated attempt")
        if generation["provenance_type"] != "secondary-dataset":
            raise ValueError("candidate provenance type is invalid")


def validate_artifacts(
    data_root: Path,
    repository_root: Path,
    *,
    archive_path: Path | None = None,
    public_candidates_path: Path | None = None,
    expected_archive_sha256: str = EXPECTED_ARCHIVE_SHA256,
    expected_archive_bytes: int | None = EXPECTED_ARCHIVE_BYTES,
    expected_csv_member_sha256: str = EXPECTED_CSV_MEMBER_SHA256,
    expected_csv_member_bytes: int | None = EXPECTED_CSV_MEMBER_BYTES,
    expected_prompt_sha256: str = EXPECTED_PROMPT_SHA256,
    expected_source_rows: int = EXPECTED_SOURCE_ROWS,
    expected_cell_counts: dict[tuple[str, str], int] | None = EXPECTED_CELL_COUNTS,
    target_per_cell: int = TARGET_PER_CELL,
) -> dict:
    archive_path = archive_path or data_root / ARCHIVE_RELATIVE_PATH
    public_candidates_path = (
        public_candidates_path
        or data_root / "staging/public_candidates.jsonl"
    )
    registry_path = data_root / "manifests/source_registry.json"
    candidates_path = data_root / "staging/generated_candidates.jsonl"
    report_path = data_root / "manifests/gutierrez_source_audit.json"
    attempts_path = data_root / "staging/generation_attempts.jsonl"
    if attempts_path.exists():
        raise ValueError("G5-P2b must not have a generation-attempt artifact")

    report = _load_canonical_json(report_path, "Gutierrez source audit")
    if report.get("schema_version") != REPORT_SCHEMA_VERSION:
        raise ValueError("Gutierrez source audit schema is invalid")
    acquired_at = report.get("acquired_at")
    _validate_timestamp(acquired_at)
    registry = _load_canonical_json(registry_path, "source registry")
    _validate_registry(registry, repository_root)

    source_entries = [
        entry
        for entry in registry["sources"]
        if entry["source_collection_id"] == SOURCE_COLLECTION_ID
    ]
    if len(source_entries) != 1:
        raise ValueError("source registry must contain one Gutierrez entry")

    (
        expected_candidates,
        source_metadata,
        source_audit,
        audits,
    ) = _prepare_artifacts(
        archive_path,
        public_candidates_path,
        expected_archive_sha256=expected_archive_sha256,
        expected_archive_bytes=expected_archive_bytes,
        expected_csv_member_sha256=expected_csv_member_sha256,
        expected_csv_member_bytes=expected_csv_member_bytes,
        expected_prompt_sha256=expected_prompt_sha256,
        expected_source_rows=expected_source_rows,
        expected_cell_counts=expected_cell_counts,
        target_per_cell=target_per_cell,
    )
    if source_entries[0] != _registry_entry(
        acquired_at,
        source_metadata["archive_sha256"],
    ):
        raise ValueError("Gutierrez source registry entry does not recompute")

    candidate_bytes = candidates_path.read_bytes()
    _validate_candidate_rows(candidate_bytes, expected_candidates)
    registry_bytes = registry_path.read_bytes()
    expected_report = _make_report(
        acquired_at=acquired_at,
        archive_path=archive_path,
        repository_root=repository_root,
        source_metadata=source_metadata,
        source_audit=source_audit,
        header_audit=audits["header"],
        selection_audit=audits["selection"],
        candidate_bytes=candidate_bytes,
        registry_bytes=registry_bytes,
    )
    if report != expected_report:
        raise ValueError("Gutierrez source audit does not fully reconcile")
    return {
        "candidate_rows": len(expected_candidates),
        "generator_families": sorted(MODEL_FAMILIES.values()),
        "header_profiles": HEADER_PROFILE_COUNT,
        "model_theme_cells": len(MODEL_FAMILIES) * len(CATEGORIES),
        "source_collection_id": SOURCE_COLLECTION_ID,
    }


def _default_paths() -> tuple[Path, Path]:
    system_root = Path(__file__).resolve().parents[1]
    return system_root / "data", system_root.parent


def main(argv: list[str] | None = None) -> int:
    data_root, repository_root = _default_paths()
    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=("build", "validate"))
    parser.add_argument("--data-root", type=Path, default=data_root)
    parser.add_argument("--repository-root", type=Path, default=repository_root)
    parser.add_argument("--archive", type=Path)
    parser.add_argument("--public-candidates", type=Path)
    parser.add_argument("--acquired-at")
    args = parser.parse_args(argv)
    if args.command == "build":
        result = build_artifacts(
            args.data_root,
            args.repository_root,
            archive_path=args.archive,
            public_candidates_path=args.public_candidates,
            acquired_at=args.acquired_at,
        )
    else:
        result = validate_artifacts(
            args.data_root,
            args.repository_root,
            archive_path=args.archive,
            public_candidates_path=args.public_candidates,
        )
    print(canonical_json(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
