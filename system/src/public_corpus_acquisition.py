# -*- coding: utf-8 -*-
"""Build the ignored T3 registry and candidate artifacts from local corpora.

The module performs no network access. Official artifacts must already exist
under ``system/data/raw`` and are never extracted onto the filesystem.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import re
import sqlite3
import tarfile
import tempfile
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import BinaryIO, Iterable, Iterator

from classifier_input import (
    DEFAULT_HEADER_EVIDENCE,
    classifier_input_sha256_v1,
    derive_header_evidence as derive_classifier_header_evidence,
    normalise_content_text,
    serialise_classifier_input_v1,
    validate_header_evidence,
)
from email_input import InputValidationError, MAX_EML_BYTES, from_eml_bytes


LEGITIMATE_LABEL = "legitimate email"
LOWER_RESEMBLANCE_LABEL = "phishing with lower AI-text resemblance"
SCHEMA_VERSION = "fyp-source-registry-v1"
RECORD_SCHEMA_VERSION = "fyp-corpus-record-v1"
LABEL_RULE_VERSION = "fyp-label-rule-v1"
PRIVACY_TRANSFORM_VERSION = "fyp-privacy-transform-v1"
REPORT_SCHEMA_VERSION = "fyp-public-acquisition-report-v1"
EVIDENCE_RECORD = "records/PART2-T3-PUBLIC-CORPUS-AUDIT-2026-08-03.md"

_URL_RE = re.compile(r"(?i)\b(?:https?://|www\.)\S+")
_NUMBER_RE = re.compile(r"\b\d[\d,.\-:/]*\b")
_WHITESPACE_RE = re.compile(r"\s+")
_HEX_64_RE = re.compile(r"^[0-9a-f]{64}$")

EXCLUSION_REASONS = {
    "rights-not-approved",
    "privacy-not-approved",
    "invalid-schema",
    "unsupported-format",
    "empty-text",
    "uncertain-provenance",
    "conflicting-source-label",
    "same-label-duplicate",
    "cross-label-conflict",
    "generated-cell-incomplete",
    "generated-cell-excess",
    "generation-refusal",
    "generation-failure",
    "unsafe-generated-content",
}


@dataclass(frozen=True)
class SourceSpec:
    source_collection_id: str
    source_name: str
    official_url: str
    artifact_url: str
    relative_path: str
    container: str
    research_label: str
    original_label: str | None
    source_unit_kind: str
    source_unit_value: str | None
    expected_root: str | None
    rights_review_status: str
    licence_or_rights_statement: str
    attribution: str | None
    privacy_notes: str
    decision_reason: str


def _source_specs() -> tuple[SourceSpec, ...]:
    specs = [
        SourceSpec(
            source_collection_id="enron-mail-20150507",
            source_name="Enron Email Dataset, 7 May 2015 version",
            official_url="https://www.cs.cmu.edu/~enron/",
            artifact_url=(
                "https://www.cs.cmu.edu/~enron/enron_mail_20150507.tar.gz"
            ),
            relative_path="raw/enron/enron_mail_20150507.tar.gz",
            container="tar.gz",
            research_label=LEGITIMATE_LABEL,
            original_label=None,
            source_unit_kind="mailbox",
            source_unit_value=None,
            expected_root="maildir",
            rights_review_status="restricted",
            licence_or_rights_statement=(
                "Distributed by the official page as a resource for researchers; "
                "no standard open-data licence is stated."
            ),
            attribution=None,
            privacy_notes=(
                "Official page warns users to be sensitive to privacy. Raw and "
                "candidate content stays in ignored local storage; source-native "
                "mailbox identifiers are one-way hashed; attachments are excluded."
            ),
            decision_reason=(
                "Approved as legitimate-email candidates for restricted local "
                "research with privacy and authenticity caveats."
            ),
        ),
        SourceSpec(
            source_collection_id="spamassassin-easy-ham-20030228",
            source_name="SpamAssassin public corpus, easy_ham",
            official_url=(
                "https://spamassassin.apache.org/old/publiccorpus/readme.html"
            ),
            artifact_url=(
                "https://spamassassin.apache.org/old/publiccorpus/"
                "20030228_easy_ham.tar.bz2"
            ),
            relative_path="raw/spamassassin/20030228_easy_ham.tar.bz2",
            container="tar.bz2",
            research_label=LEGITIMATE_LABEL,
            original_label="easy_ham",
            source_unit_kind="subset",
            source_unit_value="spamassassin:subset:easy_ham",
            expected_root="easy_ham",
            rights_review_status="restricted",
            licence_or_rights_statement=(
                "Copyright for message text remains with the original senders; "
                "the official readme prohibits live-system transmission."
            ),
            attribution=None,
            privacy_notes=(
                "Raw headers may contain personal data. Content stays local and "
                "ignored; no live mail, URL or reputation lookup is permitted."
            ),
            decision_reason=(
                "Approved as legitimate-email candidates for restricted local "
                "spam-filter research."
            ),
        ),
        SourceSpec(
            source_collection_id="spamassassin-hard-ham-20030228",
            source_name="SpamAssassin public corpus, hard_ham",
            official_url=(
                "https://spamassassin.apache.org/old/publiccorpus/readme.html"
            ),
            artifact_url=(
                "https://spamassassin.apache.org/old/publiccorpus/"
                "20030228_hard_ham.tar.bz2"
            ),
            relative_path="raw/spamassassin/20030228_hard_ham.tar.bz2",
            container="tar.bz2",
            research_label=LEGITIMATE_LABEL,
            original_label="hard_ham",
            source_unit_kind="subset",
            source_unit_value="spamassassin:subset:hard_ham",
            expected_root="hard_ham",
            rights_review_status="restricted",
            licence_or_rights_statement=(
                "Copyright for message text remains with the original senders; "
                "the official readme prohibits live-system transmission."
            ),
            attribution=None,
            privacy_notes=(
                "Raw headers may contain personal data. Content stays local and "
                "ignored; no live mail, URL or reputation lookup is permitted."
            ),
            decision_reason=(
                "Approved as difficult legitimate-email candidates for restricted "
                "local spam-filter research."
            ),
        ),
    ]
    for year in range(2015, 2022):
        specs.append(
            SourceSpec(
                source_collection_id=f"nazario-phishing-{year}",
                source_name=f"Nazario phishing corpus, {year}",
                official_url="https://monkey.org/~jose/phishing/",
                artifact_url=(
                    f"https://monkey.org/~jose/phishing/phishing-{year}"
                ),
                relative_path=f"raw/nazario/phishing-{year}",
                container="mbox",
                research_label=LOWER_RESEMBLANCE_LABEL,
                original_label="phishing",
                source_unit_kind="year",
                source_unit_value=f"nazario:year:{year}",
                expected_root=None,
                rights_review_status="approved",
                licence_or_rights_statement=(
                    "Creative Commons Attribution 4.0 International (CC BY 4.0)."
                ),
                attribution=(
                    "Joseph Nazario, Phishing Corpus, "
                    "https://monkey.org/~jose/phishing/, CC BY 4.0."
                ),
                privacy_notes=(
                    "Official readme says later mailboxes may not be anonymised. "
                    "Raw and candidate content stays in ignored local storage; "
                    "source-native identifiers are not emitted."
                ),
                decision_reason=(
                    "Approved as a historical lower-AI-text-resemblance proxy; "
                    "hand classification may contain errors and does not prove "
                    "authorship."
                ),
            )
        )
    return tuple(specs)


SOURCE_SPECS = _source_specs()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def canonical_json(value: object) -> str:
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    )


def _write_canonical_json(path: Path, value: object) -> None:
    with path.open("w", encoding="utf-8", newline="\n") as stream:
        stream.write(canonical_json(value))
        stream.write("\n")


def _privacy_safe_id(source_id: str, kind: str, raw_value: str) -> str:
    normalised = raw_value.strip().replace("\r\n", "\n").replace("\r", "\n")
    digest = hashlib.sha256(normalised.encode("utf-8")).hexdigest()
    return f"{source_id}:{kind}:{digest}"


def _sha256_parts(*parts: str) -> str:
    return hashlib.sha256("\0".join(parts).encode("utf-8")).hexdigest()


def derive_header_evidence(evidence) -> dict:
    return derive_classifier_header_evidence(
        from_addr=evidence.from_addr,
        reply_to=evidence.reply_to,
        authentication_results=evidence.authentication_results,
    )


def near_duplicate_key(
    subject: str,
    body_text: str,
    header_evidence: dict,
) -> str:
    text = serialise_classifier_input_v1(subject, body_text, header_evidence)
    text = text.casefold()
    text = _URL_RE.sub(" URL ", text)
    text = _NUMBER_RE.sub(" NUM ", text)
    text = _WHITESPACE_RE.sub(" ", text).strip()
    token_count = len(
        [token for token in text.split() if token not in {"URL", "NUM"}]
    )
    return hashlib.sha256(f"{token_count}|{text}".encode("utf-8")).hexdigest()


def _safe_member_path(name: str) -> PurePosixPath:
    path = PurePosixPath(name)
    if path.is_absolute() or not path.parts or ".." in path.parts:
        raise ValueError(f"unsafe archive member path: {name!r}")
    return path


def _read_member(stream: BinaryIO, size: int) -> tuple[bytes | None, str]:
    digest = hashlib.sha256()
    if size <= MAX_EML_BYTES:
        raw = stream.read()
        if len(raw) != size:
            raise ValueError("archive member size does not match the tar index")
        digest.update(raw)
        return raw, digest.hexdigest()
    total = 0
    for chunk in iter(lambda: stream.read(1024 * 1024), b""):
        digest.update(chunk)
        total += len(chunk)
    if total != size:
        raise ValueError("archive member size does not match the tar index")
    return None, digest.hexdigest()


def iter_tar_messages(
    spec: SourceSpec,
    artifact_path: Path,
) -> Iterator[tuple[str, bytes | None, str]]:
    with tarfile.open(artifact_path, "r:*") as archive:
        for member in archive:
            member_path = _safe_member_path(member.name)
            if member.isdir():
                continue
            if not member.isfile():
                raise ValueError(
                    f"unsupported non-file archive member: {member.name!r}"
                )
            if member_path.parts[0] != spec.expected_root:
                raise ValueError(
                    f"unexpected archive root for {member.name!r}"
                )
            extracted = archive.extractfile(member)
            if extracted is None:
                raise ValueError(f"cannot read archive member: {member.name!r}")
            raw, raw_hash = _read_member(extracted, member.size)
            if spec.source_unit_kind == "mailbox":
                if len(member_path.parts) < 3:
                    raise ValueError(
                        f"Enron member has no mailbox component: {member.name!r}"
                    )
                source_unit = _privacy_safe_id(
                    spec.source_collection_id,
                    "mailbox",
                    member_path.parts[1],
                )
            else:
                source_unit = str(spec.source_unit_value)
            yield source_unit, raw, raw_hash


def iter_mbox_message_bytes(path: Path) -> Iterator[bytes]:
    current: list[bytes] = []
    started = False
    with path.open("rb") as stream:
        for line in stream:
            if line.startswith(b"From "):
                if started:
                    yield b"".join(current)
                started = True
                current = []
                continue
            if started:
                current.append(line)
            elif line.strip():
                raise ValueError("mbox content exists before the first separator")
    if started:
        yield b"".join(current)


def iter_source_messages(
    spec: SourceSpec,
    artifact_path: Path,
) -> Iterator[tuple[str, bytes | None, str]]:
    if spec.container.startswith("tar."):
        yield from iter_tar_messages(spec, artifact_path)
        return
    if spec.container == "mbox":
        source_unit = str(spec.source_unit_value)
        for raw in iter_mbox_message_bytes(artifact_path):
            yield source_unit, raw, hashlib.sha256(raw).hexdigest()
        return
    raise ValueError(f"unsupported source container: {spec.container}")


def _candidate_record(
    spec: SourceSpec,
    source_unit_id: str,
    raw: bytes | None,
    raw_content_sha256: str,
) -> tuple[dict, str | None, str | None]:
    header_evidence = copy.deepcopy(DEFAULT_HEADER_EVIDENCE)
    subject = ""
    body_text = ""
    exclusion_reason = None
    parser_error = None
    if raw is None:
        exclusion_reason = "unsupported-format"
        parser_error = "message exceeds the local input byte limit"
    else:
        try:
            evidence = from_eml_bytes(raw)
            subject = normalise_content_text(evidence.subject)
            body_text = normalise_content_text(evidence.body_text)
            header_evidence = derive_header_evidence(evidence)
            if not subject and not body_text:
                exclusion_reason = "empty-text"
                parser_error = "message has no subject or text body"
        except InputValidationError as exc:
            exclusion_reason = "unsupported-format"
            parser_error = str(exc)

    record_id = _sha256_parts(
        spec.source_collection_id,
        source_unit_id,
        raw_content_sha256,
    )
    record = {
        "record_schema_version": RECORD_SCHEMA_VERSION,
        "record_id": record_id,
        "source_collection_id": spec.source_collection_id,
        "source_unit_id": source_unit_id,
        "raw_content_sha256": raw_content_sha256,
        "original_label": spec.original_label,
        "research_label": spec.research_label,
        "label_rule_version": LABEL_RULE_VERSION,
        "subject": subject,
        "body_text": body_text,
        "header_evidence": header_evidence,
        "relatedness": {
            "mailbox_id": (
                source_unit_id if spec.source_unit_kind == "mailbox" else None
            ),
            "conversation_id": None,
            "campaign_id": None,
            "template_id": None,
        },
        "generation": None,
        "privacy_transform": {
            "version": PRIVACY_TRANSFORM_VERSION,
            "required": True,
            "actions": [],
            "review_status": "pending",
        },
        "exact_content_key": classifier_input_sha256_v1(
            subject, body_text, header_evidence
        ),
        "near_duplicate_key": near_duplicate_key(
            subject, body_text, header_evidence
        ),
        "deduplication": {
            "cluster_id": None,
            "disposition": "pending",
            "representative_record_id": None,
        },
        "inclusion_status": "excluded" if exclusion_reason else "candidate",
        "exclusion_reason": exclusion_reason,
    }
    return record, exclusion_reason, parser_error


def _registry_entry(
    spec: SourceSpec,
    acquired_at: str,
    artifact_sha256: str,
) -> dict:
    return {
        "source_collection_id": spec.source_collection_id,
        "source_kind": "public-corpus",
        "source_name": spec.source_name,
        "official_url": spec.official_url,
        "status": "acquired",
        "acquired_at": acquired_at,
        "source_artifact_sha256": artifact_sha256,
        "rights_review_status": spec.rights_review_status,
        "licence_or_rights_statement": spec.licence_or_rights_statement,
        "attribution": spec.attribution,
        "privacy_review_status": "approved-with-controls",
        "privacy_notes": spec.privacy_notes,
        "permitted_use": "local-research-only",
        "evidence_record": EVIDENCE_RECORD,
        "reviewer": "Primary corpus acquisition verification",
        "decision_reason": spec.decision_reason,
    }


def _utc_now() -> str:
    return (
        datetime.now(timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )


def _new_database(path: Path) -> sqlite3.Connection:
    connection = sqlite3.connect(path)
    connection.execute(
        """
        CREATE TABLE candidates (
            record_id TEXT PRIMARY KEY,
            source_collection_id TEXT NOT NULL,
            inclusion_status TEXT NOT NULL,
            exclusion_reason TEXT,
            json_text TEXT NOT NULL,
            occurrences INTEGER NOT NULL DEFAULT 1
        )
        """
    )
    return connection


def _insert_candidate(connection: sqlite3.Connection, record: dict) -> bool:
    encoded = canonical_json(record)
    try:
        connection.execute(
            """
            INSERT INTO candidates (
                record_id,
                source_collection_id,
                inclusion_status,
                exclusion_reason,
                json_text
            ) VALUES (?, ?, ?, ?, ?)
            """,
            (
                record["record_id"],
                record["source_collection_id"],
                record["inclusion_status"],
                record["exclusion_reason"],
                encoded,
            ),
        )
        return True
    except sqlite3.IntegrityError:
        existing = connection.execute(
            "SELECT json_text FROM candidates WHERE record_id = ?",
            (record["record_id"],),
        ).fetchone()
        if existing is None or existing[0] != encoded:
            raise ValueError(
                f"record ID collision with unequal content: {record['record_id']}"
            )
        connection.execute(
            "UPDATE candidates SET occurrences = occurrences + 1 WHERE record_id = ?",
            (record["record_id"],),
        )
        return False


def _ensure_new_outputs(paths: Iterable[Path]) -> None:
    existing = [str(path) for path in paths if path.exists()]
    if existing:
        raise FileExistsError(
            "refusing to overwrite existing generated artifacts: "
            + ", ".join(existing)
        )


def build_artifacts(
    data_root: Path,
    repository_root: Path,
    *,
    specs: tuple[SourceSpec, ...] = SOURCE_SPECS,
    acquired_at: str | None = None,
) -> dict:
    acquired_at = acquired_at or _utc_now()
    evidence_path = repository_root / EVIDENCE_RECORD
    if not evidence_path.is_file():
        raise FileNotFoundError(f"missing source evidence record: {evidence_path}")

    manifest_dir = data_root / "manifests"
    staging_dir = data_root / "staging"
    manifest_dir.mkdir(parents=True, exist_ok=True)
    staging_dir.mkdir(parents=True, exist_ok=True)
    registry_path = manifest_dir / "source_registry.json"
    candidates_path = staging_dir / "public_candidates.jsonl"
    report_path = manifest_dir / "public_acquisition_report.json"
    _ensure_new_outputs((registry_path, candidates_path, report_path))

    with tempfile.NamedTemporaryFile(
        dir=staging_dir,
        prefix=".public-candidates-",
        suffix=".sqlite3",
        delete=False,
    ) as temporary:
        database_path = Path(temporary.name)

    connection = _new_database(database_path)
    registry_entries = []
    source_reports = []
    try:
        for spec in specs:
            artifact_path = data_root / spec.relative_path
            if not artifact_path.is_file():
                raise FileNotFoundError(f"missing source artifact: {artifact_path}")
            artifact_sha256 = sha256_file(artifact_path)
            registry_entries.append(
                _registry_entry(spec, acquired_at, artifact_sha256)
            )
            raw_records = 0
            unique_rows = 0
            identity_repeats = 0
            status_counts: Counter[str] = Counter()
            exclusion_counts: Counter[str] = Counter()
            parser_error_counts: Counter[str] = Counter()

            for source_unit_id, raw, raw_hash in iter_source_messages(
                spec, artifact_path
            ):
                raw_records += 1
                record, exclusion_reason, parser_error = _candidate_record(
                    spec, source_unit_id, raw, raw_hash
                )
                if _insert_candidate(connection, record):
                    unique_rows += 1
                    status_counts[record["inclusion_status"]] += 1
                    if exclusion_reason:
                        exclusion_counts[exclusion_reason] += 1
                    if parser_error:
                        parser_error_counts[parser_error] += 1
                else:
                    identity_repeats += 1
                if raw_records % 10_000 == 0:
                    connection.commit()
            connection.commit()
            source_reports.append(
                {
                    "source_collection_id": spec.source_collection_id,
                    "artifact_url": spec.artifact_url,
                    "artifact_path": str(
                        Path("system/data") / spec.relative_path
                    ),
                    "artifact_bytes": artifact_path.stat().st_size,
                    "artifact_sha256": artifact_sha256,
                    "raw_records": raw_records,
                    "unique_candidate_rows": unique_rows,
                    "identity_repeats": identity_repeats,
                    "status_counts": dict(sorted(status_counts.items())),
                    "exclusion_counts": dict(sorted(exclusion_counts.items())),
                    "parser_error_counts": dict(
                        sorted(parser_error_counts.items())
                    ),
                }
            )

        registry = {
            "schema_version": SCHEMA_VERSION,
            "sources": sorted(
                registry_entries,
                key=lambda entry: entry["source_collection_id"],
            ),
        }
        _write_canonical_json(registry_path, registry)

        with candidates_path.open("w", encoding="utf-8", newline="\n") as stream:
            for (encoded,) in connection.execute(
                "SELECT json_text FROM candidates ORDER BY record_id"
            ):
                stream.write(encoded)
                stream.write("\n")

        total_unique = connection.execute(
            "SELECT COUNT(*) FROM candidates"
        ).fetchone()[0]
        total_occurrences = connection.execute(
            "SELECT COALESCE(SUM(occurrences), 0) FROM candidates"
        ).fetchone()[0]
        report = {
            "schema_version": REPORT_SCHEMA_VERSION,
            "acquired_at": acquired_at,
            "rights_evidence_record": EVIDENCE_RECORD,
            "sources": sorted(
                source_reports,
                key=lambda entry: entry["source_collection_id"],
            ),
            "totals": {
                "raw_records": total_occurrences,
                "unique_candidate_rows": total_unique,
                "identity_repeats": total_occurrences - total_unique,
            },
            "outputs": {
                "source_registry": {
                    "path": "system/data/manifests/source_registry.json",
                    "bytes": registry_path.stat().st_size,
                    "sha256": sha256_file(registry_path),
                },
                "public_candidates": {
                    "path": "system/data/staging/public_candidates.jsonl",
                    "bytes": candidates_path.stat().st_size,
                    "sha256": sha256_file(candidates_path),
                },
            },
        }
        _write_canonical_json(report_path, report)
        return report
    except Exception:
        for path in (registry_path, candidates_path, report_path):
            if path.exists():
                path.unlink()
        raise
    finally:
        connection.close()
        database_path.unlink(missing_ok=True)


def _validate_hash(value: object, field_name: str) -> None:
    if not isinstance(value, str) or not _HEX_64_RE.fullmatch(value):
        raise ValueError(f"{field_name} must be a full lowercase SHA-256")


def _validate_record(record: dict, source_ids: set[str]) -> None:
    required = {
        "record_schema_version",
        "record_id",
        "source_collection_id",
        "source_unit_id",
        "raw_content_sha256",
        "original_label",
        "research_label",
        "label_rule_version",
        "subject",
        "body_text",
        "header_evidence",
        "relatedness",
        "generation",
        "privacy_transform",
        "exact_content_key",
        "near_duplicate_key",
        "deduplication",
        "inclusion_status",
        "exclusion_reason",
    }
    if set(record) != required:
        raise ValueError("candidate record fields do not match the approved schema")
    if record["record_schema_version"] != RECORD_SCHEMA_VERSION:
        raise ValueError("invalid candidate record schema version")
    if record["source_collection_id"] not in source_ids:
        raise ValueError("candidate references an unknown source")
    if not isinstance(record["source_unit_id"], str) or not record["source_unit_id"]:
        raise ValueError("candidate has no source unit")
    if not isinstance(record["subject"], str) or not isinstance(
        record["body_text"], str
    ):
        raise ValueError("candidate subject and body must be text")
    for field_name in (
        "record_id",
        "raw_content_sha256",
        "exact_content_key",
        "near_duplicate_key",
    ):
        _validate_hash(record[field_name], field_name)
    expected_record_id = _sha256_parts(
        record["source_collection_id"],
        record["source_unit_id"],
        record["raw_content_sha256"],
    )
    if record["record_id"] != expected_record_id:
        raise ValueError("candidate record ID does not recompute")
    validate_header_evidence(record["header_evidence"])
    expected_exact = classifier_input_sha256_v1(
        record["subject"],
        record["body_text"],
        record["header_evidence"],
    )
    if record["exact_content_key"] != expected_exact:
        raise ValueError("candidate exact content key does not recompute")
    expected_near = near_duplicate_key(
        record["subject"],
        record["body_text"],
        record["header_evidence"],
    )
    if record["near_duplicate_key"] != expected_near:
        raise ValueError("candidate near-duplicate key does not recompute")
    if record["generation"] is not None:
        raise ValueError("public candidate has generated metadata")
    if record["label_rule_version"] != LABEL_RULE_VERSION:
        raise ValueError("invalid public candidate label rule")
    if record["research_label"] not in {
        LEGITIMATE_LABEL,
        LOWER_RESEMBLANCE_LABEL,
    }:
        raise ValueError("invalid public candidate research label")
    if record["inclusion_status"] == "candidate":
        if record["exclusion_reason"] is not None:
            raise ValueError("candidate row has an exclusion reason")
        if not record["subject"] and not record["body_text"]:
            raise ValueError("candidate row has no subject or body")
    elif record["inclusion_status"] == "excluded":
        if record["exclusion_reason"] not in EXCLUSION_REASONS:
            raise ValueError("excluded row has an invalid exclusion reason")
    else:
        raise ValueError("invalid public candidate inclusion status")
    if record["deduplication"] != {
        "cluster_id": None,
        "disposition": "pending",
        "representative_record_id": None,
    }:
        raise ValueError("T3 candidate has non-pending deduplication state")
    if record["privacy_transform"]["version"] != PRIVACY_TRANSFORM_VERSION:
        raise ValueError("invalid privacy transform version")
    if record["privacy_transform"]["required"] is not True:
        raise ValueError("T3 candidate privacy transform must be required")
    if record["privacy_transform"]["actions"] != []:
        raise ValueError("T3 must not pre-empt the privacy transformation")
    if record["privacy_transform"]["review_status"] != "pending":
        raise ValueError("T3 candidate privacy review must remain pending")
    relatedness = record["relatedness"]
    if set(relatedness) != {
        "mailbox_id",
        "conversation_id",
        "campaign_id",
        "template_id",
    }:
        raise ValueError("candidate relatedness fields do not match the schema")
    source_id = record["source_collection_id"]
    if source_id == "enron-mail-20150507":
        expected_prefix = f"{source_id}:mailbox:"
        if (
            not record["source_unit_id"].startswith(expected_prefix)
            or not _HEX_64_RE.fullmatch(
                record["source_unit_id"][len(expected_prefix) :]
            )
            or relatedness["mailbox_id"] != record["source_unit_id"]
        ):
            raise ValueError("Enron candidate has an unsafe mailbox identity")
    elif source_id.startswith("spamassassin-"):
        expected = (
            "spamassassin:subset:easy_ham"
            if "easy-ham" in source_id
            else "spamassassin:subset:hard_ham"
        )
        if record["source_unit_id"] != expected:
            raise ValueError("SpamAssassin candidate has the wrong source unit")
    elif source_id.startswith("nazario-phishing-"):
        year = source_id.rsplit("-", 1)[1]
        if record["source_unit_id"] != f"nazario:year:{year}":
            raise ValueError("Nazario candidate has the wrong source unit")


def _load_canonical_json(path: Path, artifact_name: str) -> dict:
    raw = path.read_text(encoding="utf-8")
    if not raw.endswith("\n"):
        raise ValueError(f"{artifact_name} has no final LF")
    value = json.loads(raw)
    if canonical_json(value) + "\n" != raw:
        raise ValueError(f"{artifact_name} is not canonical JSON")
    return value


def validate_artifacts(
    data_root: Path,
    repository_root: Path,
    *,
    owned_source_ids: set[str] | None = None,
) -> dict:
    registry_path = data_root / "manifests/source_registry.json"
    candidates_path = data_root / "staging/public_candidates.jsonl"
    report_path = data_root / "manifests/public_acquisition_report.json"
    registry = _load_canonical_json(registry_path, "source registry")
    report = _load_canonical_json(report_path, "acquisition report")

    if registry.get("schema_version") != SCHEMA_VERSION:
        raise ValueError("invalid source registry schema")
    source_ids = [entry["source_collection_id"] for entry in registry["sources"]]
    if source_ids != sorted(source_ids) or len(source_ids) != len(set(source_ids)):
        raise ValueError("source registry is not uniquely sorted")
    for entry in registry["sources"]:
        required_source_fields = {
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
        if set(entry) != required_source_fields:
            raise ValueError("source registry fields do not match the schema")
        _validate_hash(
            entry["source_artifact_sha256"],
            "source_artifact_sha256",
        )
        if entry["source_kind"] != "public-corpus":
            raise ValueError("T3 registry contains a non-public source")
        if entry["status"] != "acquired":
            raise ValueError("T3 registry source must be acquired")
        if entry["rights_review_status"] not in {"approved", "restricted"}:
            raise ValueError("public source rights are not approved")
        if entry["privacy_review_status"] != "approved-with-controls":
            raise ValueError("public source privacy controls are not approved")
        if entry["permitted_use"] != "local-research-only":
            raise ValueError("public source is not restricted to local research")
        evidence_path = repository_root / entry["evidence_record"]
        if not evidence_path.is_file():
            raise ValueError("source registry evidence record does not exist")

    if report.get("schema_version") != REPORT_SCHEMA_VERSION:
        raise ValueError("invalid acquisition report schema")
    report_source_ids = [
        entry["source_collection_id"] for entry in report["sources"]
    ]
    if report_source_ids != sorted(report_source_ids) or len(
        report_source_ids
    ) != len(set(report_source_ids)):
        raise ValueError("public acquisition report sources are not uniquely sorted")
    if owned_source_ids is not None and set(report_source_ids) != owned_source_ids:
        raise ValueError("public acquisition report does not contain its owned sources")
    if not set(report_source_ids).issubset(source_ids):
        raise ValueError("public acquisition report source is absent from registry")

    previous_id = None
    candidate_counts: Counter[str] = Counter()
    source_counts: Counter[str] = Counter()
    with candidates_path.open(encoding="utf-8") as stream:
        for line_number, line in enumerate(stream, 1):
            if not line.endswith("\n"):
                raise ValueError(f"candidate line {line_number} has no LF")
            record = json.loads(line)
            if canonical_json(record) + "\n" != line:
                raise ValueError(f"candidate line {line_number} is not canonical")
            _validate_record(record, set(report_source_ids))
            record_id = record["record_id"]
            if previous_id is not None and record_id <= previous_id:
                raise ValueError("candidate rows are not uniquely sorted")
            previous_id = record_id
            candidate_counts[record["inclusion_status"]] += 1
            source_counts[record["source_collection_id"]] += 1

    expected_total = report["totals"]["unique_candidate_rows"]
    if sum(candidate_counts.values()) != expected_total:
        raise ValueError("candidate total does not reconcile with the report")
    raw_total = 0
    repeat_total = 0
    for source_report in report["sources"]:
        source_id = source_report["source_collection_id"]
        if (
            source_report["raw_records"]
            != source_report["unique_candidate_rows"]
            + source_report["identity_repeats"]
        ):
            raise ValueError(f"raw count does not reconcile for {source_id}")
        if (
            sum(source_report["status_counts"].values())
            != source_report["unique_candidate_rows"]
        ):
            raise ValueError(f"status counts do not reconcile for {source_id}")
        if (
            sum(source_report["exclusion_counts"].values())
            != source_report["status_counts"].get("excluded", 0)
        ):
            raise ValueError(f"exclusion counts do not reconcile for {source_id}")
        if source_counts[source_id] != source_report["unique_candidate_rows"]:
            raise ValueError(f"source count does not reconcile for {source_id}")
        raw_total += source_report["raw_records"]
        repeat_total += source_report["identity_repeats"]
        artifact_path = repository_root / source_report["artifact_path"]
        if artifact_path.stat().st_size != source_report["artifact_bytes"]:
            raise ValueError(f"artifact byte count changed for {source_id}")
        if sha256_file(artifact_path) != source_report["artifact_sha256"]:
            raise ValueError(f"artifact hash changed for {source_id}")
        registry_hash = next(
            entry["source_artifact_sha256"]
            for entry in registry["sources"]
            if entry["source_collection_id"] == source_id
        )
        if registry_hash != source_report["artifact_sha256"]:
            raise ValueError(f"registry artifact hash differs for {source_id}")
    if report["totals"] != {
        "raw_records": raw_total,
        "unique_candidate_rows": sum(candidate_counts.values()),
        "identity_repeats": repeat_total,
    }:
        raise ValueError("overall acquisition totals do not reconcile")
    outputs = report["outputs"]
    report_source_id_set = set(report_source_ids)
    owned_registry = {
        "schema_version": registry["schema_version"],
        "sources": [
            entry
            for entry in registry["sources"]
            if entry["source_collection_id"] in report_source_id_set
        ],
    }
    owned_registry_bytes = (canonical_json(owned_registry) + "\n").encode("utf-8")
    if len(owned_registry_bytes) != outputs["source_registry"]["bytes"]:
        raise ValueError("owned source registry byte count does not match the report")
    if candidates_path.stat().st_size != outputs["public_candidates"]["bytes"]:
        raise ValueError("candidate byte count does not match the report")
    if (
        hashlib.sha256(owned_registry_bytes).hexdigest()
        != outputs["source_registry"]["sha256"]
    ):
        raise ValueError("owned source registry hash does not match the report")
    if sha256_file(candidates_path) != outputs["public_candidates"]["sha256"]:
        raise ValueError("candidate artifact hash does not match the report")
    return {
        "sources": len(report_source_ids),
        "registry_sources": len(source_ids),
        "extension_sources": len(source_ids) - len(report_source_ids),
        "candidate_rows": sum(candidate_counts.values()),
        "status_counts": dict(sorted(candidate_counts.items())),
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
    parser.add_argument("--acquired-at")
    args = parser.parse_args(argv)

    if args.command == "build":
        result = build_artifacts(
            args.data_root,
            args.repository_root,
            acquired_at=args.acquired_at,
        )
    else:
        result = validate_artifacts(
            args.data_root,
            args.repository_root,
            owned_source_ids={
                spec.source_collection_id for spec in SOURCE_SPECS
            },
        )
    print(canonical_json(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
