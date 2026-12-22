# -*- coding: utf-8 -*-
"""T5 prepared-corpus construction and deterministic partition algorithms."""
from __future__ import annotations

import hashlib
import itertools
import json
import os
import re
import sqlite3
import uuid
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime, timezone
from fractions import Fraction
from pathlib import Path
from typing import Callable, Iterator, Mapping, Sequence

from classifier_input import (
    classifier_input_sha256,
    classifier_input_sha256_v1,
    normalise_and_tokenise_locators,
    serialise_classifier_input,
    validate_header_evidence,
)


CORPUS_SCHEMA_VERSION = "fyp-corpus-partition-v2"
RECORD_SCHEMA_VERSION = "fyp-corpus-record-v1"
PRIVACY_TRANSFORM_VERSION = "fyp-privacy-transform-v2"
DEDUPLICATION_REPORT_VERSION = "fyp-deduplication-report-v1"
PARTITION_MANIFEST_VERSION = "fyp-partition-manifest-v2"
DATA_MANIFEST_VERSION = "fyp-data-manifest-v2"
GROUP_ALLOCATOR_VERSION = "fyp-group-allocator-v1"
OUTER_CELL_ALLOCATOR_VERSION = "fyp-outer-cell-allocator-v1"
INPUT_POLICY_VERSION = "fyp-email-input-v2"
SEED = 20260726
SOURCE_REGISTRY_VERSION = "fyp-source-registry-v1"
LABEL_RULE_VERSION = "fyp-label-rule-v1"
STAGING_PRIVACY_VERSION = "fyp-privacy-transform-v1"
GENERATION_PROVENANCE_VERSION = "fyp-generation-provenance-v2"
GUTIERREZ_SOURCE_ID = "gutierrez-cross-model-phishing-20250116"

LEGITIMATE_LABEL = "legitimate email"
LOWER_RESEMBLANCE_LABEL = "phishing with lower AI-text resemblance"
HIGHER_RESEMBLANCE_LABEL = "phishing with higher AI-text resemblance"
LABELS = (
    LEGITIMATE_LABEL,
    LOWER_RESEMBLANCE_LABEL,
    HIGHER_RESEMBLANCE_LABEL,
)
GENERATOR_FAMILIES = ("gpt", "deepseek", "llama")
PARTITIONS = ("train", "validation", "test")
DEVELOPMENT_PARTITIONS = ("train", "validation")

_URL_RE = re.compile(r"(?i)\b(?:https?://|www\.)\S+")
_NUMBER_RE = re.compile(r"\b\d[\d,.\-:/]*\b")
_WHITESPACE_RE = re.compile(r"\s+")
_HEX_64_RE = re.compile(r"^[0-9a-f]{64}$")
_TIMESTAMP_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")

_RECORD_FIELDS = {
    "body_text",
    "deduplication",
    "exact_content_key",
    "exclusion_reason",
    "generation",
    "header_evidence",
    "inclusion_status",
    "label_rule_version",
    "near_duplicate_key",
    "original_label",
    "privacy_transform",
    "raw_content_sha256",
    "record_id",
    "record_schema_version",
    "relatedness",
    "research_label",
    "source_collection_id",
    "source_unit_id",
    "subject",
}
_RELATEDNESS_FIELDS = {
    "mailbox_id",
    "conversation_id",
    "campaign_id",
    "template_id",
}
_SOURCE_FIELDS = {
    "acquired_at",
    "attribution",
    "decision_reason",
    "evidence_record",
    "licence_or_rights_statement",
    "official_url",
    "permitted_use",
    "privacy_notes",
    "privacy_review_status",
    "reviewer",
    "rights_review_status",
    "source_artifact_sha256",
    "source_collection_id",
    "source_kind",
    "source_name",
    "status",
}
_EXCLUSION_REASONS = {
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


def canonical_json(value: object) -> str:
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    )


def sha256_parts(*parts: str) -> str:
    return hashlib.sha256("\0".join(parts).encode("utf-8")).hexdigest()


def validate_full_sha256(value: object, field_name: str) -> str:
    if not isinstance(value, str) or not _HEX_64_RE.fullmatch(value):
        raise ValueError(f"{field_name} must be a full lowercase SHA-256")
    return value


def near_duplicate_key(
    subject: str,
    body_text: str,
    header_evidence: dict,
) -> str:
    """Return the registered v2 near-duplicate identity."""
    text = serialise_classifier_input(subject, body_text, header_evidence)
    text = text.casefold()
    text = _URL_RE.sub(" URL ", text)
    text = _NUMBER_RE.sub(" NUM ", text)
    text = _WHITESPACE_RE.sub(" ", text).strip()
    token_count = len(
        [token for token in text.split() if token not in {"URL", "NUM"}]
    )
    return hashlib.sha256(f"{token_count}|{text}".encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class DeduplicationDecision:
    record_id: str
    cluster_id: str
    disposition: str
    representative_record_id: str | None
    exclusion_reason: str | None


def resolve_duplicate_component(
    records: Sequence[Mapping[str, object]],
) -> tuple[list[DeduplicationDecision], dict]:
    """Resolve one exact-or-near connected component deterministically."""
    if not records:
        raise ValueError("deduplication component cannot be empty")

    ordered = sorted(records, key=lambda row: str(row["record_id"]))
    record_ids = [validate_full_sha256(row.get("record_id"), "record_id") for row in ordered]
    if len(set(record_ids)) != len(record_ids):
        raise ValueError("deduplication component contains a duplicate record ID")

    near_keys = {
        validate_full_sha256(row.get("near_duplicate_key"), "near_duplicate_key")
        for row in ordered
    }
    if len(near_keys) != 1:
        raise ValueError("deduplication component contains multiple near keys")
    labels = {row.get("research_label") for row in ordered}
    if not labels.issubset(set(LABELS)):
        raise ValueError("deduplication component contains an invalid label")

    cluster_id = "dedup-cluster:" + hashlib.sha256(
        "\0".join(record_ids).encode("utf-8")
    ).hexdigest()
    conflict = len(labels) > 1
    representative = None if conflict else record_ids[0]
    decisions = []
    members = []
    for row, record_id in zip(ordered, record_ids):
        if conflict:
            disposition = "cross-label-conflict"
            exclusion_reason = "cross-label-conflict"
        elif record_id == representative:
            disposition = "retained"
            exclusion_reason = None
        else:
            disposition = "same-label-duplicate"
            exclusion_reason = "same-label-duplicate"
        decisions.append(
            DeduplicationDecision(
                record_id=record_id,
                cluster_id=cluster_id,
                disposition=disposition,
                representative_record_id=representative,
                exclusion_reason=exclusion_reason,
            )
        )
        members.append(
            {
                "disposition": disposition,
                "exact_content_key": validate_full_sha256(
                    row.get("exact_content_key"),
                    "exact_content_key",
                ),
                "near_duplicate_key": next(iter(near_keys)),
                "record_id": record_id,
                "representative_record_id": representative,
                "research_label": row.get("research_label"),
                "source_collection_id": row.get("source_collection_id"),
            }
        )

    report = {
        "cluster_id": cluster_id,
        "labels": sorted(labels),
        "members": members,
        "representative_record_id": representative,
    }
    return decisions, report


def balance_generated_cells(
    records: Sequence[Mapping[str, object]],
) -> tuple[set[str], dict[str, str], list[dict]]:
    """Equalise deduplicated generator support within every shared theme."""
    by_cell: dict[str, dict[str, list[str]]] = defaultdict(
        lambda: defaultdict(list)
    )
    for row in records:
        record_id = validate_full_sha256(row.get("record_id"), "record_id")
        cell_id = row.get("generated_cell_id")
        family = row.get("generator_family")
        if not isinstance(cell_id, str) or not cell_id.startswith("generated-cell:"):
            raise ValueError("generated record has no valid generated cell")
        if family not in GENERATOR_FAMILIES:
            raise ValueError("generated record has an invalid generator family")
        by_cell[cell_id][str(family)].append(record_id)

    accepted: set[str] = set()
    exclusions: dict[str, str] = {}
    reports: list[dict] = []
    for cell_id in sorted(by_cell):
        family_records = {
            family: sorted(by_cell[cell_id].get(family, []))
            for family in GENERATOR_FAMILIES
        }
        if any(not family_records[family] for family in GENERATOR_FAMILIES):
            common_count = 0
            for record_ids in family_records.values():
                for record_id in record_ids:
                    exclusions[record_id] = "generated-cell-incomplete"
        else:
            common_count = min(len(ids) for ids in family_records.values())
            for family in GENERATOR_FAMILIES:
                record_ids = family_records[family]
                accepted.update(record_ids[:common_count])
                for record_id in record_ids[common_count:]:
                    exclusions[record_id] = "generated-cell-excess"
        reports.append(
            {
                "accepted_per_family": common_count,
                "attempted_by_family": {
                    family: len(family_records[family])
                    for family in GENERATOR_FAMILIES
                },
                "generated_cell_id": cell_id,
                "removed_by_family": {
                    family: len(family_records[family]) - common_count
                    for family in GENERATOR_FAMILIES
                },
            }
        )
    if accepted.intersection(exclusions):
        raise AssertionError("generated record is both accepted and excluded")
    return accepted, exclusions, reports


@dataclass(frozen=True)
class AllocationGroup:
    group_id: str
    label: str
    record_ids: tuple[str, ...]
    source_counts: tuple[tuple[str, int], ...] = ()
    generator_counts: tuple[tuple[str, int], ...] = ()

    def __post_init__(self) -> None:
        if not self.group_id:
            raise ValueError("allocation group has no identity")
        if self.label not in LABELS:
            raise ValueError("allocation group has an invalid label")
        if not self.record_ids:
            raise ValueError("allocation group is empty")
        if tuple(sorted(self.record_ids)) != self.record_ids:
            raise ValueError("allocation group record IDs are not sorted")
        if len(set(self.record_ids)) != len(self.record_ids):
            raise ValueError("allocation group has duplicate record IDs")
        for record_id in self.record_ids:
            validate_full_sha256(record_id, "allocation record_id")
        if sum(value for _name, value in self.source_counts) not in {
            0,
            len(self.record_ids),
        }:
            raise ValueError("allocation source counts do not reconcile")
        if sum(value for _name, value in self.generator_counts) not in {
            0,
            len(self.record_ids),
        }:
            raise ValueError("allocation generator counts do not reconcile")

    @property
    def size(self) -> int:
        return len(self.record_ids)


@dataclass(frozen=True)
class AllocationResult:
    assignments: dict[str, str]
    locked_group_ids: tuple[str, ...]
    initial_score: tuple
    final_score: tuple
    accepted_moves: int
    accepted_swaps: int


def _assignment_digest(assignments: Mapping[str, str]) -> str:
    content = "".join(
        f"{group_id}={assignments[group_id]}\n"
        for group_id in sorted(assignments)
    )
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


def _stable_group_hash(seed_material: str, group_id: str) -> str:
    return sha256_parts(seed_material, group_id)


def _validate_groups(groups: Sequence[AllocationGroup]) -> dict[str, AllocationGroup]:
    by_id = {}
    seen_records = set()
    for group in groups:
        if group.group_id in by_id:
            raise ValueError("duplicate allocation group ID")
        overlap = seen_records.intersection(group.record_ids)
        if overlap:
            raise ValueError(
                "record occurs in multiple allocation groups: " + min(overlap)
            )
        seen_records.update(group.record_ids)
        by_id[group.group_id] = group
    if not by_id:
        raise ValueError("allocation requires at least one group")
    return by_id


def _three_way_score(
    assignments: Mapping[str, str],
    groups: Mapping[str, AllocationGroup],
    targets: Mapping[str, Fraction],
    required_labels: Sequence[str],
) -> tuple:
    label_totals = Counter()
    source_totals = Counter()
    total_records = 0
    for group in groups.values():
        label_totals[group.label] += group.size
        source_totals.update(dict(group.source_counts))
        total_records += group.size

    label_partition = Counter()
    source_partition = Counter()
    partition_counts = Counter()
    for group_id, partition in assignments.items():
        group = groups[group_id]
        label_partition[(group.label, partition)] += group.size
        partition_counts[partition] += group.size
        for source_id, count in group.source_counts:
            source_partition[(source_id, partition)] += count

    label_errors = [
        abs(
            Fraction(label_partition[(label, partition)], label_totals[label])
            - targets[partition]
        )
        for label in required_labels
        for partition in PARTITIONS
    ]
    source_errors = [
        abs(
            Fraction(source_partition[(source_id, partition)], total)
            - targets[partition]
        )
        for source_id, total in sorted(source_totals.items())
        for partition in PARTITIONS
    ]
    record_errors = [
        abs(
            Fraction(partition_counts[partition], total_records)
            - targets[partition]
        )
        for partition in PARTITIONS
    ]
    return (
        max(label_errors, default=Fraction(0)),
        sum(label_errors, Fraction(0)),
        max(source_errors, default=Fraction(0)),
        sum(record_errors, Fraction(0)),
        _assignment_digest(assignments),
    )


def _outer_cell_score(
    assignments: Mapping[str, str],
    groups: Mapping[str, AllocationGroup],
    targets: Mapping[str, Fraction],
    generator_families: Sequence[str],
) -> tuple:
    total_records = sum(group.size for group in groups.values())
    generator_totals = Counter()
    for group in groups.values():
        generator_totals.update(dict(group.generator_counts))

    partition_counts = Counter()
    generator_partition = Counter()
    for group_id, partition in assignments.items():
        group = groups[group_id]
        partition_counts[partition] += group.size
        for family, count in group.generator_counts:
            generator_partition[(family, partition)] += count

    label_errors = [
        abs(
            Fraction(partition_counts[partition], total_records)
            - targets[partition]
        )
        for partition in DEVELOPMENT_PARTITIONS
    ]
    generator_errors = [
        abs(
            Fraction(generator_partition[(family, partition)], generator_totals[family])
            - targets[partition]
        )
        for family in generator_families
        for partition in DEVELOPMENT_PARTITIONS
    ]
    record_errors = list(label_errors)
    return (
        max(label_errors, default=Fraction(0)),
        sum(label_errors, Fraction(0)),
        max(generator_errors, default=Fraction(0)),
        sum(record_errors, Fraction(0)),
        _assignment_digest(assignments),
    )


def _improve_assignments(
    assignments: dict[str, str],
    locked: set[str],
    partitions: Sequence[str],
    scorer: Callable[[Mapping[str, str]], tuple],
) -> tuple[dict[str, str], tuple, int, int]:
    current_score = scorer(assignments)
    moves = 0
    swaps = 0
    unlocked = sorted(set(assignments) - locked)

    while True:
        while True:
            best = None
            for group_id in unlocked:
                old_partition = assignments[group_id]
                for partition in partitions:
                    if partition == old_partition:
                        continue
                    candidate = dict(assignments)
                    candidate[group_id] = partition
                    score = scorer(candidate)
                    if score >= current_score:
                        continue
                    choice = (score, group_id, partitions.index(partition), candidate)
                    if best is None or choice[:3] < best[:3]:
                        best = choice
            if best is None:
                break
            current_score, _group_id, _partition_index, assignments = best
            moves += 1

        best_swap = None
        for left_index, left_id in enumerate(unlocked):
            for right_id in unlocked[left_index + 1 :]:
                if assignments[left_id] == assignments[right_id]:
                    continue
                candidate = dict(assignments)
                candidate[left_id], candidate[right_id] = (
                    candidate[right_id],
                    candidate[left_id],
                )
                score = scorer(candidate)
                if score >= current_score:
                    continue
                choice = (score, left_id, right_id, candidate)
                if best_swap is None or choice[:3] < best_swap[:3]:
                    best_swap = choice
        if best_swap is None:
            break
        current_score, _left, _right, assignments = best_swap
        swaps += 1

    return assignments, current_score, moves, swaps


def allocate_three_way(
    groups: Sequence[AllocationGroup],
    *,
    identity: str,
    required_labels: Sequence[str],
    targets: Mapping[str, Fraction] | None = None,
    seed: int = SEED,
) -> AllocationResult:
    """Apply the registered pooled or outer-public group allocator."""
    targets = targets or {
        "train": Fraction(70, 100),
        "validation": Fraction(15, 100),
        "test": Fraction(15, 100),
    }
    if tuple(targets) != PARTITIONS or sum(targets.values()) != 1:
        raise ValueError("three-way targets must follow train, validation, test")
    if not identity:
        raise ValueError("allocation identity is required")
    if not required_labels or not set(required_labels).issubset(set(LABELS)):
        raise ValueError("allocation requires valid labels")

    group_map = _validate_groups(groups)
    by_label = defaultdict(list)
    for group in groups:
        by_label[group.label].append(group)
    missing = set(required_labels) - set(by_label)
    if missing:
        raise ValueError("allocation is missing labels: " + ", ".join(sorted(missing)))

    seed_material = str(seed) if identity == "pooled" else f"{seed}\0{identity}"
    reserved_by_label = {}
    for label in required_labels:
        available = by_label[label]
        if len(available) < 3:
            raise ValueError(f"label has fewer than three groups: {label}")
        reserved_by_label[label] = sorted(
            available,
            key=lambda group: (
                group.size,
                _stable_group_hash(seed_material, group.group_id),
                group.group_id,
            ),
        )[:3]

    scorer = lambda value: _three_way_score(
        value,
        group_map,
        targets,
        required_labels,
    )
    best_reserved = None
    permutations = list(itertools.permutations(PARTITIONS))
    for label_permutations in itertools.product(
        permutations,
        repeat=len(required_labels),
    ):
        candidate = {}
        for label, partition_order in zip(required_labels, label_permutations):
            for group, partition in zip(
                reserved_by_label[label],
                partition_order,
            ):
                candidate[group.group_id] = partition
        score = scorer(candidate)
        choice = (score, candidate)
        if best_reserved is None or choice[0] < best_reserved[0]:
            best_reserved = choice
    if best_reserved is None:
        raise AssertionError("reserved allocation search produced no result")

    assignments = best_reserved[1]
    locked = set(assignments)
    remaining = sorted(
        (group for group in groups if group.group_id not in locked),
        key=lambda group: (
            -group.size,
            _stable_group_hash(seed_material, group.group_id),
            group.group_id,
        ),
    )
    for group in remaining:
        best = None
        for partition_index, partition in enumerate(PARTITIONS):
            candidate = dict(assignments)
            candidate[group.group_id] = partition
            choice = (scorer(candidate), partition_index, candidate)
            if best is None or choice[:2] < best[:2]:
                best = choice
        assignments = best[2]

    initial_score = scorer(assignments)
    assignments, final_score, moves, swaps = _improve_assignments(
        assignments,
        locked,
        PARTITIONS,
        scorer,
    )
    _validate_complete_assignment(
        assignments,
        group_map,
        PARTITIONS,
        required_labels,
    )
    return AllocationResult(
        assignments=dict(sorted(assignments.items())),
        locked_group_ids=tuple(sorted(locked)),
        initial_score=initial_score,
        final_score=final_score,
        accepted_moves=moves,
        accepted_swaps=swaps,
    )


def allocate_outer_cells(
    groups: Sequence[AllocationGroup],
    *,
    fold_id: str,
    generator_families: Sequence[str],
    targets: Mapping[str, Fraction] | None = None,
    seed: int = SEED,
) -> AllocationResult:
    """Apply the registered two-way allocator to non-held-out theme cells."""
    targets = targets or {
        "train": Fraction(70, 85),
        "validation": Fraction(15, 85),
    }
    if (
        tuple(targets) != DEVELOPMENT_PARTITIONS
        or sum(targets.values()) != 1
    ):
        raise ValueError("outer targets must follow train and validation")
    if len(groups) < 2:
        raise ValueError("outer allocation requires at least two cells")
    if len(generator_families) != 2 or not set(generator_families).issubset(
        set(GENERATOR_FAMILIES)
    ):
        raise ValueError("outer allocation requires two generator families")

    group_map = _validate_groups(groups)
    if any(group.label != HIGHER_RESEMBLANCE_LABEL for group in groups):
        raise ValueError("outer generated cells must use the higher label")
    for group in groups:
        observed = {family for family, count in group.generator_counts if count}
        if observed != set(generator_families):
            raise ValueError("outer cell does not contain both development families")

    seed_material = f"{seed}\0{fold_id}"
    reserved = sorted(
        groups,
        key=lambda group: (
            group.size,
            _stable_group_hash(seed_material, group.group_id),
            group.group_id,
        ),
    )[:2]
    scorer = lambda value: _outer_cell_score(
        value,
        group_map,
        targets,
        generator_families,
    )
    options = []
    for partitions in itertools.permutations(DEVELOPMENT_PARTITIONS):
        candidate = {
            group.group_id: partition
            for group, partition in zip(reserved, partitions)
        }
        options.append((scorer(candidate), candidate))
    _score, assignments = min(options, key=lambda value: value[0])
    locked = set(assignments)

    remaining = sorted(
        (group for group in groups if group.group_id not in locked),
        key=lambda group: (
            -group.size,
            _stable_group_hash(seed_material, group.group_id),
            group.group_id,
        ),
    )
    for group in remaining:
        best = None
        for partition_index, partition in enumerate(DEVELOPMENT_PARTITIONS):
            candidate = dict(assignments)
            candidate[group.group_id] = partition
            choice = (scorer(candidate), partition_index, candidate)
            if best is None or choice[:2] < best[:2]:
                best = choice
        assignments = best[2]

    initial_score = scorer(assignments)
    assignments, final_score, moves, swaps = _improve_assignments(
        assignments,
        locked,
        DEVELOPMENT_PARTITIONS,
        scorer,
    )
    _validate_complete_assignment(
        assignments,
        group_map,
        DEVELOPMENT_PARTITIONS,
        (HIGHER_RESEMBLANCE_LABEL,),
    )
    return AllocationResult(
        assignments=dict(sorted(assignments.items())),
        locked_group_ids=tuple(sorted(locked)),
        initial_score=initial_score,
        final_score=final_score,
        accepted_moves=moves,
        accepted_swaps=swaps,
    )


def _validate_complete_assignment(
    assignments: Mapping[str, str],
    groups: Mapping[str, AllocationGroup],
    partitions: Sequence[str],
    required_labels: Sequence[str],
) -> None:
    if set(assignments) != set(groups):
        raise ValueError("allocation does not assign every group exactly once")
    if not set(assignments.values()).issubset(set(partitions)):
        raise ValueError("allocation contains an invalid partition")
    labels_by_partition = defaultdict(set)
    for group_id, partition in assignments.items():
        labels_by_partition[partition].add(groups[group_id].label)
    for partition in partitions:
        if not labels_by_partition[partition]:
            raise ValueError(f"allocation partition is empty: {partition}")
        missing = set(required_labels) - labels_by_partition[partition]
        if missing:
            raise ValueError(
                f"allocation partition {partition} is missing labels: "
                + ", ".join(sorted(missing))
            )


def fraction_json(value: Fraction) -> dict:
    return {
        "decimal": format(float(value), ".12f"),
        "denominator": value.denominator,
        "numerator": value.numerator,
    }


def score_json(score: tuple) -> dict:
    return {
        "assignment_digest": score[4],
        "maximum_primary_share_error": fraction_json(score[0]),
        "maximum_secondary_share_error": fraction_json(score[2]),
        "total_primary_share_error": fraction_json(score[1]),
        "total_record_count_share_error": fraction_json(score[3]),
    }


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def utc_now() -> str:
    return (
        datetime.now(timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )


def validate_timestamp(value: str) -> str:
    if not isinstance(value, str) or not _TIMESTAMP_RE.fullmatch(value):
        raise ValueError("created_at must be UTC RFC 3339 without fractions")
    try:
        parsed = datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError as error:
        raise ValueError("created_at is not a valid UTC timestamp") from error
    if parsed.strftime("%Y-%m-%dT%H:%M:%SZ") != value:
        raise ValueError("created_at is not canonical")
    return value


def _canonical_json_bytes(value: object) -> bytes:
    return (canonical_json(value) + "\n").encode("utf-8")


def _load_canonical_json(path: Path, description: str) -> dict:
    raw = path.read_bytes()
    try:
        value = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ValueError(f"{description} is not valid UTF-8 JSON") from error
    if not isinstance(value, dict):
        raise ValueError(f"{description} must be a JSON object")
    if raw != _canonical_json_bytes(value):
        raise ValueError(f"{description} is not canonical JSON")
    return value


def _write_canonical_json(path: Path, value: object) -> str:
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as output:
        output.write(_canonical_json_bytes(value))
    return sha256_file(path)


def _validate_source_registry(
    registry_path: Path,
    repository_root: Path,
) -> tuple[dict[str, dict], str]:
    registry = _load_canonical_json(registry_path, "source registry")
    if registry.get("schema_version") != SOURCE_REGISTRY_VERSION:
        raise ValueError("source registry schema is invalid")
    sources = registry.get("sources")
    if not isinstance(sources, list):
        raise ValueError("source registry sources must be a list")
    source_ids = [entry.get("source_collection_id") for entry in sources]
    if source_ids != sorted(source_ids) or len(source_ids) != len(set(source_ids)):
        raise ValueError("source registry is not uniquely sorted")
    if not source_ids:
        raise ValueError("source registry is empty")

    by_id = {}
    for entry in sources:
        if not isinstance(entry, dict) or set(entry) != _SOURCE_FIELDS:
            raise ValueError("source registry entry fields are invalid")
        source_id = entry["source_collection_id"]
        if not isinstance(source_id, str) or not source_id:
            raise ValueError("source registry entry has no identity")
        validate_full_sha256(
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
        by_id[source_id] = entry
    if GUTIERREZ_SOURCE_ID not in by_id:
        raise ValueError("source registry has no approved Gutierrez source")
    return by_id, sha256_file(registry_path)


def _new_database(path: Path) -> sqlite3.Connection:
    if path.exists():
        raise FileExistsError(f"T5 work database already exists: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(path)
    connection.execute("PRAGMA journal_mode=OFF")
    connection.execute("PRAGMA synchronous=OFF")
    connection.execute("PRAGMA temp_store=FILE")
    connection.execute("PRAGMA cache_size=-65536")
    connection.execute(
        """
        CREATE TABLE records (
            record_id TEXT PRIMARY KEY,
            source_collection_id TEXT NOT NULL,
            source_unit_id TEXT NOT NULL,
            research_label TEXT NOT NULL,
            exact_content_key TEXT NOT NULL,
            near_duplicate_key TEXT NOT NULL,
            generated_cell_id TEXT,
            generator_family TEXT,
            relatedness_json TEXT NOT NULL,
            canonical_record_json TEXT NOT NULL,
            preexisting_exclusion INTEGER NOT NULL,
            cluster_id TEXT,
            deduplication_disposition TEXT,
            representative_record_id TEXT,
            inclusion_status TEXT NOT NULL,
            exclusion_reason TEXT
        ) WITHOUT ROWID
        """
    )
    connection.execute(
        "CREATE INDEX records_near_idx "
        "ON records(preexisting_exclusion, near_duplicate_key, record_id)"
    )
    connection.execute(
        "CREATE INDEX records_status_idx "
        "ON records(inclusion_status, generated_cell_id, generator_family, record_id)"
    )
    return connection


def _validate_staging_record(
    row: dict,
    *,
    source_entries: Mapping[str, dict],
    expected_kind: str,
) -> None:
    if set(row) != _RECORD_FIELDS:
        raise ValueError("staging record fields do not match the approved schema")
    if row["record_schema_version"] != RECORD_SCHEMA_VERSION:
        raise ValueError("staging record schema is invalid")
    source_id = row["source_collection_id"]
    if source_id not in source_entries:
        raise ValueError("staging record references an unknown source")
    if not isinstance(row["source_unit_id"], str) or not row["source_unit_id"]:
        raise ValueError("staging record has no source unit")
    for field_name in (
        "record_id",
        "raw_content_sha256",
        "exact_content_key",
        "near_duplicate_key",
    ):
        validate_full_sha256(row[field_name], field_name)
    expected_record_id = sha256_parts(
        source_id,
        row["source_unit_id"],
        row["raw_content_sha256"],
    )
    if row["record_id"] != expected_record_id:
        raise ValueError("staging record ID does not recompute")
    if row["label_rule_version"] != LABEL_RULE_VERSION:
        raise ValueError("staging label rule is invalid")
    if row["research_label"] not in LABELS:
        raise ValueError("staging research label is invalid")
    if not isinstance(row["subject"], str) or not isinstance(row["body_text"], str):
        raise ValueError("staging subject and body must be text")
    validate_header_evidence(row["header_evidence"])
    if row["exact_content_key"] != classifier_input_sha256_v1(
        row["subject"],
        row["body_text"],
        row["header_evidence"],
    ):
        raise ValueError("staging exact key does not recompute")

    from public_corpus_acquisition import (
        near_duplicate_key as staging_near_duplicate_key,
    )

    if row["near_duplicate_key"] != staging_near_duplicate_key(
        row["subject"],
        row["body_text"],
        row["header_evidence"],
    ):
        raise ValueError("staging near key does not recompute")
    if not isinstance(row["relatedness"], dict) or set(
        row["relatedness"]
    ) != _RELATEDNESS_FIELDS:
        raise ValueError("staging relatedness fields are invalid")
    if any(
        value is not None and (not isinstance(value, str) or not value)
        for value in row["relatedness"].values()
    ):
        raise ValueError("staging relatedness identity is invalid")
    if row["deduplication"] != {
        "cluster_id": None,
        "disposition": "pending",
        "representative_record_id": None,
    }:
        raise ValueError("staging deduplication state is not pending")
    if row["privacy_transform"] != {
        "actions": [],
        "required": True,
        "review_status": "pending",
        "version": STAGING_PRIVACY_VERSION,
    }:
        raise ValueError("staging privacy state is invalid")

    if row["inclusion_status"] == "candidate":
        if row["exclusion_reason"] is not None:
            raise ValueError("candidate staging row has an exclusion reason")
        if not row["subject"] and not row["body_text"]:
            raise ValueError("candidate staging row has no text")
    elif row["inclusion_status"] == "excluded":
        if row["exclusion_reason"] not in _EXCLUSION_REASONS:
            raise ValueError("excluded staging row has an invalid reason")
    else:
        raise ValueError("staging inclusion status is invalid")

    generation = row["generation"]
    if expected_kind == "public":
        if source_id == GUTIERREZ_SOURCE_ID or generation is not None:
            raise ValueError("public staging row contains generated provenance")
        if row["research_label"] not in {
            LEGITIMATE_LABEL,
            LOWER_RESEMBLANCE_LABEL,
        }:
            raise ValueError("public staging label is invalid")
    elif expected_kind == "generated":
        if source_id != GUTIERREZ_SOURCE_ID:
            raise ValueError("generated staging source is invalid")
        if row["research_label"] != HIGHER_RESEMBLANCE_LABEL:
            raise ValueError("generated staging label is invalid")
        if not isinstance(generation, dict):
            raise ValueError("generated staging row has no provenance")
        if generation.get("provenance_schema_version") != GENERATION_PROVENANCE_VERSION:
            raise ValueError("generated provenance schema is invalid")
        if generation.get("provenance_type") != "secondary-dataset":
            raise ValueError("generated provenance type is invalid")
        if generation.get("generator_family") not in GENERATOR_FAMILIES:
            raise ValueError("generated family is invalid")
        cell_id = generation.get("generated_cell_id")
        if not isinstance(cell_id, str) or not cell_id.startswith("generated-cell:"):
            raise ValueError("generated cell identity is invalid")
        if "attempt_id" in generation:
            raise ValueError("secondary row contains a fabricated attempt")
    else:
        raise ValueError(f"unknown staging kind: {expected_kind}")


def _privacy_actions(generated: bool) -> list[str]:
    if generated:
        return ["email-tokenised", "url-tokenised"]
    return [
        "address-removed",
        "display-name-removed",
        "domain-derived-then-removed",
        "email-tokenised",
        "message-id-removed",
        "received-chain-removed",
        "url-tokenised",
    ]


def _prepare_staging_row(row: dict) -> dict:
    generation = row["generation"]
    row["subject"] = normalise_and_tokenise_locators(row["subject"])
    row["body_text"] = normalise_and_tokenise_locators(row["body_text"])
    row["exact_content_key"] = classifier_input_sha256(
        row["subject"],
        row["body_text"],
        row["header_evidence"],
    )
    row["near_duplicate_key"] = near_duplicate_key(
        row["subject"],
        row["body_text"],
        row["header_evidence"],
    )
    row["privacy_transform"] = {
        "actions": _privacy_actions(generation is not None),
        "required": True,
        "review_status": "approved",
        "version": PRIVACY_TRANSFORM_VERSION,
    }
    row["deduplication"] = {
        "cluster_id": None,
        "disposition": "pending",
        "representative_record_id": None,
    }
    return row


def _ingest_candidates(
    connection: sqlite3.Connection,
    path: Path,
    *,
    source_entries: Mapping[str, dict],
    expected_kind: str,
) -> tuple[int, str]:
    digest = hashlib.sha256()
    count = 0
    previous_id = None
    pending = []
    with path.open("rb") as source:
        for line_number, raw_line in enumerate(source, 1):
            digest.update(raw_line)
            if not raw_line.endswith(b"\n") or raw_line == b"\n":
                raise ValueError(
                    f"{expected_kind} candidate line {line_number} is not canonical"
                )
            try:
                row = json.loads(raw_line)
            except (UnicodeDecodeError, json.JSONDecodeError) as error:
                raise ValueError(
                    f"{expected_kind} candidate line {line_number} is invalid"
                ) from error
            if not isinstance(row, dict) or raw_line != _canonical_json_bytes(row):
                raise ValueError(
                    f"{expected_kind} candidate line {line_number} is not canonical"
                )
            _validate_staging_record(
                row,
                source_entries=source_entries,
                expected_kind=expected_kind,
            )
            record_id = row["record_id"]
            if previous_id is not None and record_id <= previous_id:
                raise ValueError(
                    f"{expected_kind} candidate rows are not uniquely sorted"
                )
            previous_id = record_id
            preexisting_exclusion = row["inclusion_status"] == "excluded"
            original_reason = row["exclusion_reason"]
            prepared = _prepare_staging_row(row)
            generation = prepared["generation"]
            pending.append(
                (
                    record_id,
                    prepared["source_collection_id"],
                    prepared["source_unit_id"],
                    prepared["research_label"],
                    prepared["exact_content_key"],
                    prepared["near_duplicate_key"],
                    generation.get("generated_cell_id") if generation else None,
                    generation.get("generator_family") if generation else None,
                    canonical_json(prepared["relatedness"]),
                    canonical_json(prepared),
                    int(preexisting_exclusion),
                    "excluded" if preexisting_exclusion else "candidate",
                    original_reason,
                )
            )
            count += 1
            if len(pending) >= 5000:
                _insert_rows(connection, pending)
                pending.clear()
    if pending:
        _insert_rows(connection, pending)
    connection.commit()
    if count == 0:
        raise ValueError(f"{expected_kind} candidate artifact is empty")
    return count, digest.hexdigest()


def _insert_rows(
    connection: sqlite3.Connection,
    rows: Sequence[tuple],
) -> None:
    try:
        connection.executemany(
            """
            INSERT INTO records (
                record_id,
                source_collection_id,
                source_unit_id,
                research_label,
                exact_content_key,
                near_duplicate_key,
                generated_cell_id,
                generator_family,
                relatedness_json,
                canonical_record_json,
                preexisting_exclusion,
                inclusion_status,
                exclusion_reason
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            rows,
        )
    except sqlite3.IntegrityError as error:
        raise ValueError("candidate artifacts contain a duplicate record ID") from error


def _iter_groups(
    rows: Iterator[sqlite3.Row] | sqlite3.Cursor,
    key_index: int,
) -> Iterator[list[tuple]]:
    current_key = None
    current = []
    for row in rows:
        row = tuple(row)
        key = row[key_index]
        if current and key != current_key:
            yield current
            current = []
        current_key = key
        current.append(row)
    if current:
        yield current


def _resolve_deduplication(connection: sqlite3.Connection) -> dict:
    invalid = connection.execute(
        """
        SELECT exact_content_key
        FROM records
        WHERE preexisting_exclusion = 0
        GROUP BY exact_content_key
        HAVING COUNT(DISTINCT near_duplicate_key) > 1
        LIMIT 1
        """
    ).fetchone()
    if invalid is not None:
        raise ValueError("equal exact keys produced different near keys")

    preexisting = connection.execute(
        """
        SELECT record_id
        FROM records
        WHERE preexisting_exclusion = 1
        ORDER BY record_id
        """
    )
    updates = []
    for (record_id,) in preexisting:
        cluster_id = "dedup-cluster:" + hashlib.sha256(
            record_id.encode("utf-8")
        ).hexdigest()
        updates.append((cluster_id, "retained", record_id, record_id))
    if updates:
        connection.executemany(
            """
            UPDATE records
            SET cluster_id = ?,
                deduplication_disposition = ?,
                representative_record_id = ?
            WHERE record_id = ?
            """,
            updates,
        )

    component_rows = connection.execute(
        """
        SELECT
            record_id,
            research_label,
            source_collection_id,
            exact_content_key,
            near_duplicate_key
        FROM records
        WHERE preexisting_exclusion = 0
        ORDER BY near_duplicate_key, record_id
        """
    )
    pending_updates = []
    counts = Counter()
    for component in _iter_groups(component_rows, 4):
        records = [
            {
                "record_id": row[0],
                "research_label": row[1],
                "source_collection_id": row[2],
                "exact_content_key": row[3],
                "near_duplicate_key": row[4],
            }
            for row in component
        ]
        decisions, _report = resolve_duplicate_component(records)
        for decision in decisions:
            final_status = (
                "candidate"
                if decision.exclusion_reason is None
                else "excluded"
            )
            pending_updates.append(
                (
                    decision.cluster_id,
                    decision.disposition,
                    decision.representative_record_id,
                    final_status,
                    decision.exclusion_reason,
                    decision.record_id,
                )
            )
            counts[decision.disposition] += 1
        if len(pending_updates) >= 5000:
            _apply_deduplication_updates(connection, pending_updates)
            pending_updates.clear()
    if pending_updates:
        _apply_deduplication_updates(connection, pending_updates)
    connection.commit()
    return {
        "cross_label_conflict_count": counts["cross-label-conflict"],
        "deduplication_retained_count": counts["retained"],
        "same_label_duplicate_count": counts["same-label-duplicate"],
    }


def _apply_deduplication_updates(
    connection: sqlite3.Connection,
    rows: Sequence[tuple],
) -> None:
    connection.executemany(
        """
        UPDATE records
        SET cluster_id = ?,
            deduplication_disposition = ?,
            representative_record_id = ?,
            inclusion_status = ?,
            exclusion_reason = ?
        WHERE record_id = ?
        """,
        rows,
    )


def _apply_generated_balance(connection: sqlite3.Connection) -> list[dict]:
    connection.execute(
        """
        UPDATE records
        SET inclusion_status = 'accepted'
        WHERE inclusion_status = 'candidate'
          AND generated_cell_id IS NULL
        """
    )
    input_counts = {
        (cell_id, family): count
        for cell_id, family, count in connection.execute(
            """
            SELECT generated_cell_id, generator_family, COUNT(*)
            FROM records
            WHERE generated_cell_id IS NOT NULL
            GROUP BY generated_cell_id, generator_family
            ORDER BY generated_cell_id, generator_family
            """
        )
    }
    generated_rows = [
        {
            "record_id": row[0],
            "generated_cell_id": row[1],
            "generator_family": row[2],
        }
        for row in connection.execute(
            """
            SELECT record_id, generated_cell_id, generator_family
            FROM records
            WHERE inclusion_status = 'candidate'
              AND generated_cell_id IS NOT NULL
            ORDER BY generated_cell_id, generator_family, record_id
            """
        )
    ]
    accepted, exclusions, reports = balance_generated_cells(generated_rows)
    if accepted:
        connection.executemany(
            """
            UPDATE records
            SET inclusion_status = 'accepted', exclusion_reason = NULL
            WHERE record_id = ?
            """,
            [(record_id,) for record_id in sorted(accepted)],
        )
    if exclusions:
        connection.executemany(
            """
            UPDATE records
            SET inclusion_status = 'excluded', exclusion_reason = ?
            WHERE record_id = ?
            """,
            [
                (reason, record_id)
                for record_id, reason in sorted(exclusions.items())
            ],
        )
    remaining = connection.execute(
        "SELECT COUNT(*) FROM records WHERE inclusion_status = 'candidate'"
    ).fetchone()[0]
    if remaining:
        raise AssertionError("T5 left candidate rows after generated balancing")
    connection.commit()
    complete_reports = []
    for report in reports:
        cell_id = report["generated_cell_id"]
        post_dedup = report["attempted_by_family"]
        accepted_by_family = {
            family: report["accepted_per_family"]
            for family in GENERATOR_FAMILIES
        }
        attempted_by_family = {
            family: input_counts.get((cell_id, family), 0)
            for family in GENERATOR_FAMILIES
        }
        complete_reports.append(
            {
                "accepted_by_family": accepted_by_family,
                "attempted_by_family": attempted_by_family,
                "balance_removed_by_family": {
                    family: (
                        post_dedup[family] - accepted_by_family[family]
                    )
                    for family in GENERATOR_FAMILIES
                },
                "deduplication_removed_by_family": {
                    family: attempted_by_family[family] - post_dedup[family]
                    for family in GENERATOR_FAMILIES
                },
                "generated_cell_id": cell_id,
                "post_deduplication_by_family": post_dedup,
                "removed_by_family": {
                    family: (
                        attempted_by_family[family]
                        - accepted_by_family[family]
                    )
                    for family in GENERATOR_FAMILIES
                },
            }
        )
    return complete_reports


class _DisjointSet:
    def __init__(self) -> None:
        self.parent: list[int] = []
        self.rank: list[int] = []

    def add(self) -> int:
        index = len(self.parent)
        self.parent.append(index)
        self.rank.append(0)
        return index

    def find(self, index: int) -> int:
        root = index
        while self.parent[root] != root:
            root = self.parent[root]
        while self.parent[index] != index:
            next_index = self.parent[index]
            self.parent[index] = root
            index = next_index
        return root

    def union(self, left: int, right: int) -> None:
        left_root = self.find(left)
        right_root = self.find(right)
        if left_root == right_root:
            return
        if self.rank[left_root] < self.rank[right_root]:
            left_root, right_root = right_root, left_root
        self.parent[right_root] = left_root
        if self.rank[left_root] == self.rank[right_root]:
            self.rank[left_root] += 1


def _build_pooled_groups(
    connection: sqlite3.Connection,
) -> tuple[list[AllocationGroup], dict[str, str]]:
    dsu = _DisjointSet()
    record_ids = []
    labels = []
    sources = []
    generators = []
    relation_owner: dict[str, int] = {}

    rows = connection.execute(
        """
        SELECT
            record_id,
            source_collection_id,
            source_unit_id,
            research_label,
            generated_cell_id,
            generator_family,
            relatedness_json
        FROM records
        WHERE inclusion_status = 'accepted'
        ORDER BY record_id
        """
    )
    for row in rows:
        (
            record_id,
            source_id,
            source_unit_id,
            label,
            cell_id,
            generator_family,
            relatedness_json,
        ) = row
        index = dsu.add()
        record_ids.append(record_id)
        labels.append(label)
        sources.append(source_id)
        generators.append(generator_family)
        relatedness = json.loads(relatedness_json)
        if cell_id is None:
            relation_keys = [f"public-unit\0{source_id}\0{source_unit_id}"]
            relation_keys.extend(
                f"public-related\0{source_id}\0{name}\0{value}"
                for name, value in sorted(relatedness.items())
                if value is not None
            )
        else:
            relation_keys = [f"generated-cell\0{cell_id}"]
            relation_keys.extend(
                f"generated-related\0{cell_id}\0{name}\0{relatedness[name]}"
                for name in ("campaign_id", "template_id")
                if relatedness[name] is not None
            )
        for key in relation_keys:
            owner = relation_owner.setdefault(key, index)
            dsu.union(index, owner)

    if not record_ids:
        raise ValueError("prepared corpus contains no accepted records")
    component_indices: dict[int, list[int]] = defaultdict(list)
    for index in range(len(record_ids)):
        component_indices[dsu.find(index)].append(index)

    groups = []
    record_to_group = {}
    for indices in component_indices.values():
        component_record_ids = tuple(sorted(record_ids[index] for index in indices))
        component_labels = {labels[index] for index in indices}
        if len(component_labels) != 1:
            raise ValueError("pooled leakage group is not label-pure")
        group_id = "pooled-group:" + hashlib.sha256(
            "\0".join(component_record_ids).encode("utf-8")
        ).hexdigest()
        source_counts = Counter(sources[index] for index in indices)
        generator_counts = Counter(
            generators[index]
            for index in indices
            if generators[index] is not None
        )
        group = AllocationGroup(
            group_id=group_id,
            label=next(iter(component_labels)),
            record_ids=component_record_ids,
            source_counts=tuple(sorted(source_counts.items())),
            generator_counts=tuple(sorted(generator_counts.items())),
        )
        groups.append(group)
        for record_id in component_record_ids:
            record_to_group[record_id] = group_id
    groups.sort(key=lambda group: group.group_id)
    if len(record_to_group) != len(record_ids):
        raise AssertionError("accepted record does not have exactly one pooled group")
    return groups, record_to_group


def _write_records(connection: sqlite3.Connection, path: Path) -> tuple[int, str]:
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    digest = hashlib.sha256()
    count = 0
    with os.fdopen(descriptor, "wb") as output:
        rows = connection.execute(
            """
            SELECT
                canonical_record_json,
                exact_content_key,
                near_duplicate_key,
                cluster_id,
                deduplication_disposition,
                representative_record_id,
                inclusion_status,
                exclusion_reason
            FROM records
            ORDER BY record_id
            """
        )
        for row in rows:
            (
                canonical_record_json,
                exact_key,
                near_key,
                cluster_id,
                disposition,
                representative,
                inclusion_status,
                exclusion_reason,
            ) = row
            if cluster_id is None or disposition is None:
                raise ValueError("final record has pending deduplication")
            record = json.loads(canonical_record_json)
            record["exact_content_key"] = exact_key
            record["near_duplicate_key"] = near_key
            record["deduplication"] = {
                "cluster_id": cluster_id,
                "disposition": disposition,
                "representative_record_id": representative,
            }
            record["inclusion_status"] = inclusion_status
            record["exclusion_reason"] = exclusion_reason
            if (
                inclusion_status == "accepted"
                and record["privacy_transform"]["review_status"] != "approved"
            ):
                raise ValueError("accepted record has no approved privacy review")
            encoded = _canonical_json_bytes(record)
            output.write(encoded)
            digest.update(encoded)
            count += 1
    return count, digest.hexdigest()


def _iter_cluster_reports(connection: sqlite3.Connection) -> Iterator[dict]:
    rows = connection.execute(
        """
        SELECT
            cluster_id,
            record_id,
            research_label,
            source_collection_id,
            exact_content_key,
            near_duplicate_key,
            deduplication_disposition,
            representative_record_id
        FROM records
        ORDER BY cluster_id, record_id
        """
    )
    for component in _iter_groups(rows, 0):
        cluster_id = component[0][0]
        if cluster_id is None:
            raise ValueError("deduplication report contains a pending cluster")
        representatives = {row[7] for row in component}
        if len(representatives) != 1:
            raise ValueError("deduplication cluster has multiple representatives")
        yield {
            "cluster_id": cluster_id,
            "labels": sorted({row[2] for row in component}),
            "members": [
                {
                    "disposition": row[6],
                    "exact_content_key": row[4],
                    "near_duplicate_key": row[5],
                    "record_id": row[1],
                    "representative_record_id": row[7],
                    "research_label": row[2],
                    "source_collection_id": row[3],
                }
                for row in component
            ],
            "representative_record_id": next(iter(representatives)),
        }


def _exclusion_counts(connection: sqlite3.Connection) -> dict:
    result: dict[str, dict[str, dict[str, int]]] = {}
    rows = connection.execute(
        """
        SELECT
            source_collection_id,
            research_label,
            exclusion_reason,
            COUNT(*)
        FROM records
        WHERE inclusion_status = 'excluded'
        GROUP BY source_collection_id, research_label, exclusion_reason
        ORDER BY source_collection_id, research_label, exclusion_reason
        """
    )
    for source_id, label, reason, count in rows:
        result.setdefault(source_id, {}).setdefault(label, {})[reason] = count
    return result


def _write_deduplication_report(
    connection: sqlite3.Connection,
    path: Path,
    *,
    input_candidate_files: list[dict],
    input_count: int,
    records_sha256: str,
    generated_cells: list[dict],
) -> str:
    counts = Counter(
        {
            reason: count
            for reason, count in connection.execute(
                """
                SELECT exclusion_reason, COUNT(*)
                FROM records
                WHERE exclusion_reason IS NOT NULL
                GROUP BY exclusion_reason
                """
            )
        }
    )
    retained_count = connection.execute(
        "SELECT COUNT(*) FROM records WHERE inclusion_status = 'accepted'"
    ).fetchone()[0]
    preexisting_excluded_count = connection.execute(
        "SELECT COUNT(*) FROM records WHERE preexisting_exclusion = 1"
    ).fetchone()[0]
    fields = {
        "cross_label_conflict_count": counts["cross-label-conflict"],
        "exclusions_by_source_label_reason": _exclusion_counts(connection),
        "generated_cell_excess_count": counts["generated-cell-excess"],
        "generated_cell_incomplete_count": counts["generated-cell-incomplete"],
        "generated_cells": generated_cells,
        "input_candidate_files": sorted(
            input_candidate_files,
            key=lambda item: item["path"],
        ),
        "input_count": input_count,
        "output_records_sha256": records_sha256,
        "preexisting_excluded_count": preexisting_excluded_count,
        "retained_count": retained_count,
        "same_label_duplicate_count": counts["same-label-duplicate"],
        "schema_version": DEDUPLICATION_REPORT_VERSION,
    }
    keys = sorted(set(fields) | {"clusters"})
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as output:
        output.write(b"{")
        for index, key in enumerate(keys):
            if index:
                output.write(b",")
            output.write(canonical_json(key).encode("utf-8"))
            output.write(b":")
            if key == "clusters":
                output.write(b"[")
                for cluster_index, cluster in enumerate(
                    _iter_cluster_reports(connection)
                ):
                    if cluster_index:
                        output.write(b",")
                    output.write(canonical_json(cluster).encode("utf-8"))
                output.write(b"]")
            else:
                output.write(canonical_json(fields[key]).encode("utf-8"))
        output.write(b"}\n")
    return sha256_file(path)


def _load_record_metadata(
    connection: sqlite3.Connection,
) -> dict[str, tuple[str, str, str | None, str | None]]:
    return {
        record_id: (label, source_id, generator_family, cell_id)
        for (
            record_id,
            label,
            source_id,
            generator_family,
            cell_id,
        ) in connection.execute(
            """
            SELECT
                record_id,
                research_label,
                source_collection_id,
                generator_family,
                generated_cell_id
            FROM records
            WHERE inclusion_status = 'accepted'
            ORDER BY record_id
            """
        )
    }


def _partitions_from_group_assignments(
    groups: Sequence[AllocationGroup],
    assignments: Mapping[str, str],
    partitions: Sequence[str],
) -> dict[str, list[str]]:
    result = {partition: [] for partition in partitions}
    for group in groups:
        result[assignments[group.group_id]].extend(group.record_ids)
    for partition in partitions:
        result[partition].sort()
    return result


def _supports(
    partitions: Mapping[str, Sequence[str]],
    metadata: Mapping[str, tuple[str, str, str | None, str | None]],
) -> dict:
    result = {
        "by_generator": {},
        "by_label": {},
        "by_source": {},
        "total": {},
    }
    for partition, record_ids in partitions.items():
        labels = Counter()
        sources = Counter()
        generators = Counter()
        for record_id in record_ids:
            label, source_id, generator_family, _cell_id = metadata[record_id]
            labels[label] += 1
            sources[source_id] += 1
            if generator_family is not None:
                generators[generator_family] += 1
        result["by_label"][partition] = dict(sorted(labels.items()))
        result["by_source"][partition] = dict(sorted(sources.items()))
        result["by_generator"][partition] = dict(sorted(generators.items()))
        result["total"][partition] = len(record_ids)
    return result


def _share_table(
    partitions: Mapping[str, Sequence[str]],
    metadata: Mapping[str, tuple[str, str, str | None, str | None]],
    targets: Mapping[str, Fraction] | None,
) -> dict:
    dimensions: dict[str, dict[str, str]] = {
        "label": {},
        "source": {},
        "generator": {},
    }
    for record_id, (label, source, generator, _cell) in metadata.items():
        dimensions["label"][record_id] = label
        dimensions["source"][record_id] = source
        if generator is not None:
            dimensions["generator"][record_id] = generator

    result = {"overall": {}, "by_generator": {}, "by_label": {}, "by_source": {}}
    all_ids = {record_id for ids in partitions.values() for record_id in ids}
    total = len(all_ids)
    for partition, record_ids in partitions.items():
        achieved = Fraction(len(record_ids), total)
        result["overall"][partition] = {
            "achieved": fraction_json(achieved),
            "target": (
                fraction_json(targets[partition])
                if targets is not None
                else None
            ),
        }

    for dimension, record_values in dimensions.items():
        output_key = f"by_{dimension}"
        values = sorted(set(record_values.values()))
        for value in values:
            eligible = {
                record_id
                for record_id, observed in record_values.items()
                if observed == value and record_id in all_ids
            }
            if not eligible:
                continue
            result[output_key][value] = {}
            for partition, record_ids in partitions.items():
                count = len(eligible.intersection(record_ids))
                result[output_key][value][partition] = {
                    "achieved": fraction_json(Fraction(count, len(eligible))),
                    "target": (
                        fraction_json(targets[partition])
                        if targets is not None
                        else None
                    ),
                }
    return result


def _validate_partition_lists(
    partitions: Mapping[str, Sequence[str]],
    required_labels: Sequence[str],
    metadata: Mapping[str, tuple[str, str, str | None, str | None]],
) -> list[dict]:
    seen = set()
    overlap = set()
    class_complete = True
    for partition, record_ids in partitions.items():
        if list(record_ids) != sorted(record_ids):
            raise ValueError(f"partition record IDs are not sorted: {partition}")
        overlap.update(seen.intersection(record_ids))
        seen.update(record_ids)
        observed = {metadata[record_id][0] for record_id in record_ids}
        class_complete = class_complete and set(required_labels).issubset(observed)
    checks = [
        {
            "check": "partitions_non_empty",
            "evidence": {name: len(ids) for name, ids in partitions.items()},
            "passed": all(partitions.values()),
        },
        {
            "check": "record_ids_do_not_overlap",
            "evidence": {"overlap_count": len(overlap)},
            "passed": not overlap,
        },
        {
            "check": "required_labels_present",
            "evidence": {"required_labels": list(required_labels)},
            "passed": class_complete,
        },
    ]
    if not all(check["passed"] for check in checks):
        failed = [check["check"] for check in checks if not check["passed"]]
        raise ValueError("partition hard checks failed: " + ", ".join(failed))
    return checks


def _partition_manifest(
    *,
    manifest_id: str,
    created_at: str,
    partitions: dict[str, list[str]],
    group_assignments: list[dict],
    records_sha256: str,
    source_registry_sha256: str,
    deduplication_report_sha256: str,
    metadata: Mapping[str, tuple[str, str, str | None, str | None]],
    required_labels: Sequence[str],
    target_ratios: object,
    share_targets: Mapping[str, Fraction] | None,
    allocation_algorithm_version: str,
    initial_score: tuple,
    final_score: tuple,
    cross_experiment_reuse: list[dict],
    checks: list[dict] | None = None,
    extra: Mapping[str, object] | None = None,
) -> dict:
    hard_checks = _validate_partition_lists(
        partitions,
        required_labels,
        metadata,
    )
    if checks:
        hard_checks.extend(checks)
    if not all(check.get("passed") for check in hard_checks):
        raise ValueError("partition manifest contains a failed hard check")
    manifest = {
        "allocation_algorithm_version": allocation_algorithm_version,
        "checks": hard_checks,
        "corpus_schema_version": CORPUS_SCHEMA_VERSION,
        "created_at": created_at,
        "cross_experiment_reuse": cross_experiment_reuse,
        "deduplication_report_sha256": deduplication_report_sha256,
        "final_score": score_json(final_score),
        "group_assignments": sorted(
            group_assignments,
            key=lambda item: item["group_id"],
        ),
        "initial_score": score_json(initial_score),
        "input_policy_version": INPUT_POLICY_VERSION,
        "label_map": list(LABELS),
        "manifest_id": manifest_id,
        "partitions": partitions,
        "records_sha256": records_sha256,
        "schema_version": PARTITION_MANIFEST_VERSION,
        "seed": {"base": SEED, "identity": manifest_id},
        "source_registry_sha256": source_registry_sha256,
        "supports": _supports(partitions, metadata),
        "target_and_achieved_shares": _share_table(
            partitions,
            metadata,
            share_targets,
        ),
        "target_ratios": target_ratios,
    }
    if extra:
        overlap = set(manifest).intersection(extra)
        if overlap:
            raise ValueError("partition extra fields replace core fields")
        manifest.update(extra)
    return manifest


def _reuse_rows(
    partitions: Mapping[str, Sequence[str]],
    pooled_roles: Mapping[str, str],
) -> list[dict]:
    return [
        {"pooled_role": pooled_roles[record_id], "record_id": record_id}
        for record_id in sorted(
            record_id for ids in partitions.values() for record_id in ids
        )
    ]


def _build_partition_artifacts(
    connection: sqlite3.Connection,
    output_directory: Path,
    *,
    created_at: str,
    records_sha256: str,
    source_registry_sha256: str,
    deduplication_report_sha256: str,
) -> dict[str, str]:
    groups, _record_to_group = _build_pooled_groups(connection)
    metadata = _load_record_metadata(connection)
    pooled_result = allocate_three_way(
        groups,
        identity="pooled",
        required_labels=LABELS,
    )
    pooled_partitions = _partitions_from_group_assignments(
        groups,
        pooled_result.assignments,
        PARTITIONS,
    )
    pooled_roles = {
        record_id: partition
        for partition, record_ids in pooled_partitions.items()
        for record_id in record_ids
    }
    pooled_manifest = _partition_manifest(
        manifest_id="pooled",
        created_at=created_at,
        partitions=pooled_partitions,
        group_assignments=[
            {
                "group_id": group_id,
                "partition": partition,
            }
            for group_id, partition in pooled_result.assignments.items()
        ],
        records_sha256=records_sha256,
        source_registry_sha256=source_registry_sha256,
        deduplication_report_sha256=deduplication_report_sha256,
        metadata=metadata,
        required_labels=LABELS,
        target_ratios={
            "test": {"denominator": 100, "numerator": 15},
            "train": {"denominator": 100, "numerator": 70},
            "validation": {"denominator": 100, "numerator": 15},
        },
        share_targets={
            "train": Fraction(70, 100),
            "validation": Fraction(15, 100),
            "test": Fraction(15, 100),
        },
        allocation_algorithm_version=GROUP_ALLOCATOR_VERSION,
        initial_score=pooled_result.initial_score,
        final_score=pooled_result.final_score,
        cross_experiment_reuse=[],
        checks=[
            {
                "check": "all_accepted_records_assigned_once",
                "evidence": {
                    "accepted_count": len(metadata),
                    "assigned_count": len(pooled_roles),
                },
                "passed": len(metadata) == len(pooled_roles),
            },
            {
                "check": "pooled_groups_do_not_cross_partitions",
                "evidence": {"group_count": len(groups)},
                "passed": True,
            },
        ],
    )
    pooled_path = output_directory / "pooled_partition_manifest.json"
    pooled_hash = _write_canonical_json(pooled_path, pooled_manifest)

    development_roles = {"train", "validation"}
    outer_public_groups = [
        group
        for group in groups
        if group.label in {LEGITIMATE_LABEL, LOWER_RESEMBLANCE_LABEL}
        and pooled_result.assignments[group.group_id] in development_roles
    ]
    outer_public_result = allocate_three_way(
        outer_public_groups,
        identity="outer-public",
        required_labels=(LEGITIMATE_LABEL, LOWER_RESEMBLANCE_LABEL),
    )
    outer_public_partitions = _partitions_from_group_assignments(
        outer_public_groups,
        outer_public_result.assignments,
        PARTITIONS,
    )
    outer_public_manifest = _partition_manifest(
        manifest_id="outer-public",
        created_at=created_at,
        partitions=outer_public_partitions,
        group_assignments=[
            {"group_id": group_id, "partition": partition}
            for group_id, partition in outer_public_result.assignments.items()
        ],
        records_sha256=records_sha256,
        source_registry_sha256=source_registry_sha256,
        deduplication_report_sha256=deduplication_report_sha256,
        metadata=metadata,
        required_labels=(LEGITIMATE_LABEL, LOWER_RESEMBLANCE_LABEL),
        target_ratios={
            "test": {"denominator": 100, "numerator": 15},
            "train": {"denominator": 100, "numerator": 70},
            "validation": {"denominator": 100, "numerator": 15},
        },
        share_targets={
            "train": Fraction(70, 100),
            "validation": Fraction(15, 100),
            "test": Fraction(15, 100),
        },
        allocation_algorithm_version=GROUP_ALLOCATOR_VERSION,
        initial_score=outer_public_result.initial_score,
        final_score=outer_public_result.final_score,
        cross_experiment_reuse=_reuse_rows(
            outer_public_partitions,
            pooled_roles,
        ),
        checks=[
            {
                "check": "pooled_final_test_excluded",
                "evidence": {"pooled_final_test_count": len(pooled_partitions["test"])},
                "passed": not set(pooled_partitions["test"]).intersection(
                    record_id
                    for ids in outer_public_partitions.values()
                    for record_id in ids
                ),
            }
        ],
    )
    outer_public_path = output_directory / "outer_public_manifest.json"
    outer_public_hash = _write_canonical_json(
        outer_public_path,
        outer_public_manifest,
    )

    generated_by_cell: dict[str, dict[str, list[str]]] = defaultdict(
        lambda: defaultdict(list)
    )
    for record_id, (
        _label,
        _source,
        generator_family,
        cell_id,
    ) in metadata.items():
        if (
            generator_family is not None
            and pooled_roles[record_id] in development_roles
        ):
            generated_by_cell[str(cell_id)][generator_family].append(record_id)
    for families in generated_by_cell.values():
        for record_ids in families.values():
            record_ids.sort()

    hashes = {
        "pooled_partition_manifest_sha256": pooled_hash,
        "outer_public_manifest_sha256": outer_public_hash,
    }
    public_assignment_rows = [
        {"group_id": group_id, "partition": partition}
        for group_id, partition in outer_public_result.assignments.items()
    ]
    for held_out in GENERATOR_FAMILIES:
        development_families = tuple(
            family for family in GENERATOR_FAMILIES if family != held_out
        )
        cell_groups = []
        held_out_ids = []
        for cell_id in sorted(generated_by_cell):
            families = generated_by_cell[cell_id]
            held_out_ids.extend(families.get(held_out, []))
            record_ids = tuple(
                sorted(
                    record_id
                    for family in development_families
                    for record_id in families.get(family, [])
                )
            )
            if not record_ids:
                continue
            generator_counts = tuple(
                (family, len(families.get(family, [])))
                for family in development_families
            )
            cell_groups.append(
                AllocationGroup(
                    group_id=cell_id,
                    label=HIGHER_RESEMBLANCE_LABEL,
                    record_ids=record_ids,
                    source_counts=((GUTIERREZ_SOURCE_ID, len(record_ids)),),
                    generator_counts=generator_counts,
                )
            )
        outer_result = allocate_outer_cells(
            cell_groups,
            fold_id=f"outer-{held_out}",
            generator_families=development_families,
        )
        generated_partitions = _partitions_from_group_assignments(
            cell_groups,
            outer_result.assignments,
            DEVELOPMENT_PARTITIONS,
        )
        fold_partitions = {
            "train": sorted(
                outer_public_partitions["train"]
                + generated_partitions["train"]
            ),
            "validation": sorted(
                outer_public_partitions["validation"]
                + generated_partitions["validation"]
            ),
            "test": sorted(outer_public_partitions["test"] + held_out_ids),
        }
        fold_record_ids = {
            record_id
            for ids in fold_partitions.values()
            for record_id in ids
        }
        held_out_in_development = [
            record_id
            for partition in ("train", "validation")
            for record_id in fold_partitions[partition]
            if metadata[record_id][2] == held_out
        ]
        generator_assignment_rows = [
            {
                "group_id": (
                    f"outer-development-cell:{held_out}:{group_id}"
                ),
                "partition": partition,
            }
            for group_id, partition in outer_result.assignments.items()
        ]
        generator_assignment_rows.extend(
            {
                "group_id": f"outer-heldout-cell:{held_out}:{cell_id}",
                "partition": "test",
            }
            for cell_id, families in sorted(generated_by_cell.items())
            if families.get(held_out)
        )
        fold_manifest = _partition_manifest(
            manifest_id=f"outer-{held_out}",
            created_at=created_at,
            partitions=fold_partitions,
            group_assignments=public_assignment_rows + generator_assignment_rows,
            records_sha256=records_sha256,
            source_registry_sha256=source_registry_sha256,
            deduplication_report_sha256=deduplication_report_sha256,
            metadata=metadata,
            required_labels=LABELS,
            target_ratios={
                "held_out_generated": {
                    "test": {"denominator": 1, "numerator": 1}
                },
                "non_held_out_generated": {
                    "train": {"denominator": 85, "numerator": 70},
                    "validation": {"denominator": 85, "numerator": 15},
                },
                "public": {
                    "test": {"denominator": 100, "numerator": 15},
                    "train": {"denominator": 100, "numerator": 70},
                    "validation": {"denominator": 100, "numerator": 15},
                },
            },
            share_targets=None,
            allocation_algorithm_version=OUTER_CELL_ALLOCATOR_VERSION,
            initial_score=outer_result.initial_score,
            final_score=outer_result.final_score,
            cross_experiment_reuse=_reuse_rows(fold_partitions, pooled_roles),
            checks=[
                {
                    "check": "pooled_final_test_excluded",
                    "evidence": {
                        "pooled_final_test_count": len(
                            pooled_partitions["test"]
                        )
                    },
                    "passed": not set(pooled_partitions["test"]).intersection(
                        fold_record_ids
                    ),
                },
                {
                    "check": "held_out_family_absent_from_development",
                    "evidence": {
                        "held_out_family": held_out,
                        "violating_record_count": len(held_out_in_development),
                    },
                    "passed": not held_out_in_development,
                },
                {
                    "check": "held_out_test_non_empty",
                    "evidence": {
                        "held_out_family": held_out,
                        "held_out_test_count": len(held_out_ids),
                    },
                    "passed": bool(held_out_ids),
                },
                {
                    "check": "at_least_two_non_held_out_cells",
                    "evidence": {"eligible_cell_count": len(cell_groups)},
                    "passed": len(cell_groups) >= 2,
                },
            ],
            extra={
                "held_out_generator_family": held_out,
                "outer_public_manifest_sha256": outer_public_hash,
                "pooled_manifest_sha256": pooled_hash,
            },
        )
        path = output_directory / f"outer_{held_out}_manifest.json"
        hashes[f"outer_{held_out}_manifest_sha256"] = _write_canonical_json(
            path,
            fold_manifest,
        )
    return hashes


_PREPARED_FILES = {
    "data_manifest.json",
    "deduplication_report.json",
    "outer_deepseek_manifest.json",
    "outer_gpt_manifest.json",
    "outer_llama_manifest.json",
    "outer_public_manifest.json",
    "pooled_partition_manifest.json",
    "records.jsonl",
}
_DATA_MANIFEST_FIELDS = {
    "corpus_schema_version",
    "deduplication_report_sha256",
    "generated_candidates_sha256",
    "generation_attempts_sha256",
    "input_policy_version",
    "label_map",
    "outer_deepseek_manifest_sha256",
    "outer_gpt_manifest_sha256",
    "outer_llama_manifest_sha256",
    "outer_public_manifest_sha256",
    "pooled_partition_manifest_sha256",
    "public_candidates_sha256",
    "records_sha256",
    "schema_version",
    "source_registry_sha256",
}


def _validate_records_artifact(path: Path) -> tuple[int, set[str]]:
    digest = hashlib.sha256()
    count = 0
    accepted = set()
    previous_id = None
    with path.open("rb") as source:
        for line_number, raw_line in enumerate(source, 1):
            digest.update(raw_line)
            try:
                row = json.loads(raw_line)
            except (UnicodeDecodeError, json.JSONDecodeError) as error:
                raise ValueError(
                    f"prepared record line {line_number} is invalid"
                ) from error
            if not isinstance(row, dict) or raw_line != _canonical_json_bytes(row):
                raise ValueError(
                    f"prepared record line {line_number} is not canonical"
                )
            if set(row) != _RECORD_FIELDS:
                raise ValueError("prepared record fields do not match the schema")
            record_id = validate_full_sha256(row.get("record_id"), "record_id")
            if previous_id is not None and record_id <= previous_id:
                raise ValueError("prepared records are not uniquely sorted")
            previous_id = record_id
            if row.get("record_schema_version") != RECORD_SCHEMA_VERSION:
                raise ValueError("prepared record schema is invalid")
            if row.get("label_rule_version") != LABEL_RULE_VERSION:
                raise ValueError("prepared record label rule is invalid")
            if row.get("research_label") not in LABELS:
                raise ValueError("prepared record label is invalid")
            privacy = row.get("privacy_transform")
            if (
                not isinstance(privacy, dict)
                or privacy.get("version") != PRIVACY_TRANSFORM_VERSION
                or privacy.get("required") is not True
                or privacy.get("review_status") != "approved"
                or privacy.get("actions")
                not in (
                    _privacy_actions(False),
                    _privacy_actions(True),
                )
            ):
                raise ValueError("prepared record privacy state is invalid")
            deduplication = row.get("deduplication")
            if (
                not isinstance(deduplication, dict)
                or deduplication.get("disposition") == "pending"
                or deduplication.get("cluster_id") is None
            ):
                raise ValueError("prepared record deduplication is pending")
            if row.get("exact_content_key") != classifier_input_sha256(
                row.get("subject"),
                row.get("body_text"),
                row.get("header_evidence"),
            ):
                raise ValueError("prepared record exact key does not recompute")
            if row.get("near_duplicate_key") != near_duplicate_key(
                row.get("subject"),
                row.get("body_text"),
                row.get("header_evidence"),
            ):
                raise ValueError("prepared record near key does not recompute")
            inclusion_status = row.get("inclusion_status")
            exclusion_reason = row.get("exclusion_reason")
            if inclusion_status == "accepted":
                if exclusion_reason is not None:
                    raise ValueError("accepted prepared record has an exclusion reason")
                accepted.add(record_id)
            elif inclusion_status == "excluded":
                if exclusion_reason not in _EXCLUSION_REASONS:
                    raise ValueError("excluded prepared record has an invalid reason")
            else:
                raise ValueError("prepared record has a non-final inclusion state")
            count += 1
    if count == 0:
        raise ValueError("prepared record artifact is empty")
    return count, accepted


def _validate_manifest_artifact(
    path: Path,
    *,
    expected_id: str,
    data_manifest: Mapping[str, object],
    accepted_record_ids: set[str],
) -> tuple[dict, set[str]]:
    manifest = _load_canonical_json(path, f"{expected_id} partition manifest")
    if manifest.get("schema_version") != PARTITION_MANIFEST_VERSION:
        raise ValueError(f"{expected_id} partition schema is invalid")
    if manifest.get("manifest_id") != expected_id:
        raise ValueError(f"{expected_id} partition identity is invalid")
    if manifest.get("records_sha256") != data_manifest["records_sha256"]:
        raise ValueError(f"{expected_id} records hash link is invalid")
    if (
        manifest.get("source_registry_sha256")
        != data_manifest["source_registry_sha256"]
    ):
        raise ValueError(f"{expected_id} source registry link is invalid")
    if (
        manifest.get("deduplication_report_sha256")
        != data_manifest["deduplication_report_sha256"]
    ):
        raise ValueError(f"{expected_id} deduplication link is invalid")
    if manifest.get("input_policy_version") != INPUT_POLICY_VERSION:
        raise ValueError(f"{expected_id} input policy is invalid")
    if manifest.get("corpus_schema_version") != CORPUS_SCHEMA_VERSION:
        raise ValueError(f"{expected_id} corpus schema is invalid")
    if manifest.get("label_map") != list(LABELS):
        raise ValueError(f"{expected_id} label map is invalid")
    checks = manifest.get("checks")
    if (
        not isinstance(checks, list)
        or not checks
        or any(check.get("passed") is not True for check in checks)
    ):
        raise ValueError(f"{expected_id} contains a failed hard check")

    partitions = manifest.get("partitions")
    if not isinstance(partitions, dict):
        raise ValueError(f"{expected_id} partitions are invalid")
    if set(partitions) != set(PARTITIONS):
        raise ValueError(f"{expected_id} does not contain all three partitions")
    observed = set()
    overlap = set()
    for partition, record_ids in partitions.items():
        if partition not in PARTITIONS:
            raise ValueError(f"{expected_id} has an invalid partition")
        if (
            not isinstance(record_ids, list)
            or not record_ids
            or record_ids != sorted(record_ids)
            or len(record_ids) != len(set(record_ids))
        ):
            raise ValueError(f"{expected_id} partition IDs are invalid")
        overlap.update(observed.intersection(record_ids))
        observed.update(record_ids)
    if overlap:
        raise ValueError(f"{expected_id} has overlapping record IDs")
    if not observed.issubset(accepted_record_ids):
        raise ValueError(f"{expected_id} references a non-accepted record")
    return manifest, observed


def _validate_prepared_directory(
    data_root: Path,
    prepared_directory: Path,
) -> dict:
    actual_files = {
        path.name for path in prepared_directory.iterdir() if path.is_file()
    }
    if actual_files != _PREPARED_FILES:
        raise ValueError("prepared artifact set is incomplete or contains extras")
    data_manifest_path = prepared_directory / "data_manifest.json"
    data_manifest = _load_canonical_json(data_manifest_path, "data manifest")
    if set(data_manifest) != _DATA_MANIFEST_FIELDS:
        raise ValueError("data manifest fields do not match v2")
    if data_manifest["schema_version"] != DATA_MANIFEST_VERSION:
        raise ValueError("data manifest schema is invalid")
    if data_manifest["corpus_schema_version"] != CORPUS_SCHEMA_VERSION:
        raise ValueError("data manifest corpus schema is invalid")
    if data_manifest["input_policy_version"] != INPUT_POLICY_VERSION:
        raise ValueError("data manifest input policy is invalid")
    if data_manifest["label_map"] != list(LABELS):
        raise ValueError("data manifest label map is invalid")
    if data_manifest["generation_attempts_sha256"] is not None:
        raise ValueError("generation attempts hash must be null")
    if (data_root / "staging/generation_attempts.jsonl").exists():
        raise ValueError("generation attempts artifact must be absent")

    links = {
        "source_registry_sha256": data_root / "manifests/source_registry.json",
        "public_candidates_sha256": data_root / "staging/public_candidates.jsonl",
        "generated_candidates_sha256": (
            data_root / "staging/generated_candidates.jsonl"
        ),
        "records_sha256": prepared_directory / "records.jsonl",
        "deduplication_report_sha256": (
            prepared_directory / "deduplication_report.json"
        ),
        "pooled_partition_manifest_sha256": (
            prepared_directory / "pooled_partition_manifest.json"
        ),
        "outer_public_manifest_sha256": (
            prepared_directory / "outer_public_manifest.json"
        ),
        "outer_gpt_manifest_sha256": (
            prepared_directory / "outer_gpt_manifest.json"
        ),
        "outer_deepseek_manifest_sha256": (
            prepared_directory / "outer_deepseek_manifest.json"
        ),
        "outer_llama_manifest_sha256": (
            prepared_directory / "outer_llama_manifest.json"
        ),
    }
    for field_name, path in links.items():
        expected = validate_full_sha256(data_manifest[field_name], field_name)
        if sha256_file(path) != expected:
            raise ValueError(f"data manifest hash mismatch: {field_name}")

    record_count, accepted_record_ids = _validate_records_artifact(
        prepared_directory / "records.jsonl"
    )
    pooled, pooled_ids = _validate_manifest_artifact(
        prepared_directory / "pooled_partition_manifest.json",
        expected_id="pooled",
        data_manifest=data_manifest,
        accepted_record_ids=accepted_record_ids,
    )
    if pooled_ids != accepted_record_ids:
        raise ValueError("pooled manifest does not assign every accepted record")
    pooled_test = set(pooled["partitions"]["test"])

    manifest_counts = {"pooled": len(pooled_ids)}
    for manifest_id, filename in (
        ("outer-public", "outer_public_manifest.json"),
        ("outer-gpt", "outer_gpt_manifest.json"),
        ("outer-deepseek", "outer_deepseek_manifest.json"),
        ("outer-llama", "outer_llama_manifest.json"),
    ):
        _manifest, observed = _validate_manifest_artifact(
            prepared_directory / filename,
            expected_id=manifest_id,
            data_manifest=data_manifest,
            accepted_record_ids=accepted_record_ids,
        )
        if pooled_test.intersection(observed):
            raise ValueError(f"{manifest_id} reuses pooled final-test records")
        manifest_counts[manifest_id] = len(observed)
    return {
        "accepted_record_count": len(accepted_record_ids),
        "data_manifest_sha256": sha256_file(data_manifest_path),
        "manifest_record_counts": manifest_counts,
        "record_count": record_count,
        "status": "valid",
    }


def build_artifacts(
    data_root: Path,
    repository_root: Path,
    *,
    created_at: str | None = None,
    validate_upstream: bool = True,
) -> dict:
    """Build and atomically publish the complete ignored T5 artifact set."""
    data_root = data_root.resolve()
    repository_root = repository_root.resolve()
    created_at = validate_timestamp(created_at or utc_now())
    prepared_directory = data_root / "prepared"
    if prepared_directory.exists():
        raise FileExistsError(
            f"formal prepared directory already exists: {prepared_directory}"
        )
    attempts_path = data_root / "staging/generation_attempts.jsonl"
    if attempts_path.exists():
        raise ValueError("G5-P2b requires generation_attempts.jsonl to be absent")

    if validate_upstream:
        from public_corpus_acquisition import validate_artifacts as validate_public
        from secondary_corpus_import import validate_artifacts as validate_generated

        validate_public(data_root, repository_root)
        validate_generated(data_root, repository_root)

    registry_path = data_root / "manifests/source_registry.json"
    public_path = data_root / "staging/public_candidates.jsonl"
    generated_path = data_root / "staging/generated_candidates.jsonl"
    source_entries, source_registry_hash = _validate_source_registry(
        registry_path,
        repository_root,
    )
    for required_path in (public_path, generated_path):
        if not required_path.is_file():
            raise FileNotFoundError(f"required T5 input is missing: {required_path}")

    run_id = uuid.uuid4().hex
    temporary_directory = data_root / f".prepared-t5-{run_id}"
    temporary_directory.mkdir(mode=0o700)
    work_database = data_root / "work" / f"t5-corpus-{run_id}.sqlite3"
    connection = _new_database(work_database)
    try:
        public_count, public_hash = _ingest_candidates(
            connection,
            public_path,
            source_entries=source_entries,
            expected_kind="public",
        )
        generated_count, generated_hash = _ingest_candidates(
            connection,
            generated_path,
            source_entries=source_entries,
            expected_kind="generated",
        )
        _resolve_deduplication(connection)
        generated_cells = _apply_generated_balance(connection)

        records_path = temporary_directory / "records.jsonl"
        record_count, records_hash = _write_records(connection, records_path)
        if record_count != public_count + generated_count:
            raise AssertionError("prepared record count does not reconcile")
        report_path = temporary_directory / "deduplication_report.json"
        report_hash = _write_deduplication_report(
            connection,
            report_path,
            input_candidate_files=[
                {
                    "path": "system/data/staging/generated_candidates.jsonl",
                    "sha256": generated_hash,
                },
                {
                    "path": "system/data/staging/public_candidates.jsonl",
                    "sha256": public_hash,
                },
            ],
            input_count=record_count,
            records_sha256=records_hash,
            generated_cells=generated_cells,
        )
        partition_hashes = _build_partition_artifacts(
            connection,
            temporary_directory,
            created_at=created_at,
            records_sha256=records_hash,
            source_registry_sha256=source_registry_hash,
            deduplication_report_sha256=report_hash,
        )
        status_counts = dict(
            connection.execute(
                """
                SELECT inclusion_status, COUNT(*)
                FROM records
                GROUP BY inclusion_status
                ORDER BY inclusion_status
                """
            )
        )
        exclusion_counts = {
            reason: count
            for reason, count in connection.execute(
                """
                SELECT exclusion_reason, COUNT(*)
                FROM records
                WHERE exclusion_reason IS NOT NULL
                GROUP BY exclusion_reason
                ORDER BY exclusion_reason
                """
            )
        }
    finally:
        connection.close()

    data_manifest = {
        "corpus_schema_version": CORPUS_SCHEMA_VERSION,
        "deduplication_report_sha256": report_hash,
        "generated_candidates_sha256": generated_hash,
        "generation_attempts_sha256": None,
        "input_policy_version": INPUT_POLICY_VERSION,
        "label_map": list(LABELS),
        "outer_deepseek_manifest_sha256": partition_hashes[
            "outer_deepseek_manifest_sha256"
        ],
        "outer_gpt_manifest_sha256": partition_hashes[
            "outer_gpt_manifest_sha256"
        ],
        "outer_llama_manifest_sha256": partition_hashes[
            "outer_llama_manifest_sha256"
        ],
        "outer_public_manifest_sha256": partition_hashes[
            "outer_public_manifest_sha256"
        ],
        "pooled_partition_manifest_sha256": partition_hashes[
            "pooled_partition_manifest_sha256"
        ],
        "public_candidates_sha256": public_hash,
        "records_sha256": records_hash,
        "schema_version": DATA_MANIFEST_VERSION,
        "source_registry_sha256": source_registry_hash,
    }
    data_manifest_hash = _write_canonical_json(
        temporary_directory / "data_manifest.json",
        data_manifest,
    )
    validation = _validate_prepared_directory(
        data_root,
        temporary_directory,
    )
    if prepared_directory.exists():
        raise FileExistsError(
            f"formal prepared directory appeared during build: {prepared_directory}"
        )
    temporary_directory.rename(prepared_directory)
    return {
        "created_at": created_at,
        "data_manifest_sha256": data_manifest_hash,
        "exclusion_counts": exclusion_counts,
        "generated_candidate_count": generated_count,
        "prepared_directory": str(prepared_directory),
        "public_candidate_count": public_count,
        "records_sha256": records_hash,
        "status": "built",
        "status_counts": status_counts,
        "validation": validation,
        "work_database": str(work_database),
    }


def validate_artifacts(
    data_root: Path,
    repository_root: Path,
    *,
    validate_upstream: bool = True,
) -> dict:
    """Validate published T5 artifacts and every linked full hash."""
    data_root = data_root.resolve()
    repository_root = repository_root.resolve()
    if validate_upstream:
        from public_corpus_acquisition import validate_artifacts as validate_public
        from secondary_corpus_import import validate_artifacts as validate_generated

        validate_public(data_root, repository_root)
        validate_generated(data_root, repository_root)
    _validate_source_registry(
        data_root / "manifests/source_registry.json",
        repository_root,
    )
    return _validate_prepared_directory(data_root, data_root / "prepared")


def _default_paths() -> tuple[Path, Path]:
    repository_root = Path(__file__).resolve().parents[2]
    return repository_root / "system/data", repository_root


def main(argv: list[str] | None = None) -> int:
    import argparse

    default_data_root, default_repository_root = _default_paths()
    parser = argparse.ArgumentParser(
        description="Build or validate the T5 prepared corpus",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    for command in ("build", "validate"):
        subparser = subparsers.add_parser(command)
        subparser.add_argument(
            "--data-root",
            type=Path,
            default=default_data_root,
        )
        subparser.add_argument(
            "--repository-root",
            type=Path,
            default=default_repository_root,
        )
        if command == "build":
            subparser.add_argument("--created-at")
    arguments = parser.parse_args(argv)
    if arguments.command == "build":
        result = build_artifacts(
            arguments.data_root,
            arguments.repository_root,
            created_at=arguments.created_at,
        )
    else:
        result = validate_artifacts(
            arguments.data_root,
            arguments.repository_root,
        )
    print(json.dumps(result, ensure_ascii=False, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
