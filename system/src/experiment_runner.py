# -*- coding: utf-8 -*-
"""Approved Part 2 experiment-runner boundaries and artifact primitives."""
from __future__ import annotations

import hashlib
import importlib.metadata
import json
import math
import os
import platform
import re
import subprocess
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from statistics import mean
from typing import Callable, Iterable, TypeVar

from classifier_input import (
    MODEL_TEXT_POLICY,
    SERIALISER_VERSION,
    TokenAllocation,
    classifier_input_sha256,
    derive_token_allocation,
    serialise_model_text,
    validate_header_evidence,
)
from corpus_preparation import LABELS as CORPUS_LABELS
from evaluate import validate_selected_policy


LABELS = list(CORPUS_LABELS)
PROTOCOL_ID = "fyp-part2-experiment-v3"
DATA_MANIFEST_VERSION = "fyp-data-manifest-v2"
CORPUS_SCHEMA_VERSION = "fyp-corpus-partition-v2"
CORPUS_RECORD_VERSION = "fyp-corpus-record-v1"
RUN_CONFIG_VERSION = "fyp-run-config-v1"
FREEZE_MANIFEST_VERSION = "fyp-freeze-manifest-v1"
FINAL_TEST_ACCESS_VERSION = "fyp-final-test-access-v1"

TRAINING_CONFIGS = {
    "TC-1": {
        "learning_rate": 2e-5,
        "epochs": 3,
        "batch_size": 16,
        "warmup_ratio": 0.10,
        "gradient_clip_norm": 1.0,
    },
    "TC-2": {
        "learning_rate": 5e-5,
        "epochs": 3,
        "batch_size": 16,
        "warmup_ratio": 0.10,
        "gradient_clip_norm": 1.0,
    },
}
TRAINING_SEEDS = (20260726, 20260727, 20260728)
TRAINING_PRECISIONS = ("fp32", "fp16")

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
RECORD_ID_FIELD = re.compile(rb'"record_id":"([0-9a-f]{64})","record_schema_version"')
_REVISION_RE = re.compile(r"^[0-9a-f]{40,64}$")
_DATA_MANIFEST_HASH_FIELDS = (
    "source_registry_sha256",
    "public_candidates_sha256",
    "generated_candidates_sha256",
    "records_sha256",
    "deduplication_report_sha256",
    "pooled_partition_manifest_sha256",
    "outer_public_manifest_sha256",
    "outer_gpt_manifest_sha256",
    "outer_deepseek_manifest_sha256",
    "outer_llama_manifest_sha256",
)
_CORE_FREEZE_LINKS = {
    "data_manifest",
    "run_config",
    "validation_report",
    "calibration",
}
_T = TypeVar("_T")


def validate_full_sha256(value: str, field_name: str) -> str:
    if not isinstance(value, str) or not _SHA256_RE.fullmatch(value):
        raise ValueError(f"{field_name} must be a full lowercase SHA-256")
    return value


def sha256_file(path: str | os.PathLike[str]) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as source:
        for chunk in iter(lambda: source.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def canonical_json_bytes(value: object) -> bytes:
    return (
        json.dumps(
            value,
            ensure_ascii=False,
            sort_keys=True,
            indent=2,
            allow_nan=False,
        )
        + "\n"
    ).encode("utf-8")


def write_json_exclusive(path: str | os.PathLike[str], value: object) -> str:
    path = os.fspath(path)
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(descriptor, "wb") as output:
            output.write(canonical_json_bytes(value))
    except BaseException:
        try:
            os.close(descriptor)
        except OSError:
            pass
        raise
    return sha256_file(path)


def validate_file_hash(
    path: str | os.PathLike[str],
    expected_sha256: str,
    field_name: str,
) -> None:
    validate_full_sha256(expected_sha256, field_name)
    actual = sha256_file(path)
    if actual != expected_sha256:
        raise ValueError(
            f"{field_name} mismatch: expected {expected_sha256}, got {actual}"
        )


def _read_json_object(path: str | os.PathLike[str]) -> dict:
    with open(path, encoding="utf-8") as source:
        value = json.load(source)
    if not isinstance(value, dict):
        raise ValueError(f"JSON artifact must be an object: {path}")
    return value


def _validate_label_map(label_map: object) -> None:
    if isinstance(label_map, list):
        resolved = label_map
    elif isinstance(label_map, dict):
        resolved = [
            label_map.get(str(index), label_map.get(index))
            for index in range(len(LABELS))
        ]
    else:
        raise ValueError("label_map must be an ordered list or indexed object")
    if resolved != LABELS:
        raise ValueError("label_map does not match the exact research labels")


def validate_data_manifest(path: str | os.PathLike[str]) -> tuple[dict, str]:
    manifest = _read_json_object(path)
    if manifest.get("schema_version") != DATA_MANIFEST_VERSION:
        raise ValueError("unsupported data manifest schema")
    for field_name in _DATA_MANIFEST_HASH_FIELDS:
        validate_full_sha256(manifest.get(field_name), field_name)
    if manifest.get("generation_attempts_sha256") is not None:
        raise ValueError(
            "generation_attempts_sha256 must be null for the G5-P2b route"
        )
    if manifest.get("input_policy_version") != SERIALISER_VERSION:
        raise ValueError("data manifest input policy does not match the serialiser")
    if manifest.get("corpus_schema_version") != CORPUS_SCHEMA_VERSION:
        raise ValueError("data manifest corpus schema does not match the runner")
    _validate_label_map(manifest.get("label_map"))
    return manifest, sha256_file(path)


@dataclass(frozen=True)
class DevelopmentRecord:
    record_id: str
    label: str
    subject: str
    body_text: str
    header_evidence: dict

    def serialise(self) -> str:
        return serialise_model_text(self.subject, self.body_text)


def load_development_records(
    path: str | os.PathLike[str],
) -> list[DevelopmentRecord]:
    """Load one explicit development file without discovering adjacent paths."""
    records: list[DevelopmentRecord] = []
    seen: set[str] = set()
    with open(path, encoding="utf-8") as source:
        for line_number, line in enumerate(source, 1):
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError as error:
                raise ValueError(
                    f"invalid JSON on line {line_number} of {path}"
                ) from error
            if not isinstance(row, dict):
                raise ValueError(f"record line {line_number} must be an object")
            if row.get("record_schema_version") != CORPUS_RECORD_VERSION:
                raise ValueError(f"record line {line_number} has wrong schema")
            record_id = validate_full_sha256(
                row.get("record_id"),
                f"record line {line_number} record_id",
            )
            if record_id in seen:
                raise ValueError(f"duplicate development record ID: {record_id}")
            seen.add(record_id)
            label = row.get("research_label")
            if label not in LABELS:
                raise ValueError(f"record line {line_number} has an invalid label")
            if row.get("inclusion_status") != "accepted":
                raise ValueError(f"record line {line_number} is not accepted")
            privacy = row.get("privacy_transform")
            if (
                not isinstance(privacy, dict)
                or privacy.get("review_status") != "approved"
            ):
                raise ValueError(
                    f"record line {line_number} has no approved privacy review"
                )
            subject = row.get("subject")
            body_text = row.get("body_text")
            if not isinstance(subject, str) or not isinstance(body_text, str):
                raise ValueError(
                    f"record line {line_number} subject and body must be text"
                )
            if not subject.strip() and not body_text.strip():
                raise ValueError(f"record line {line_number} has no classifier text")
            header_evidence = row.get("header_evidence")
            if not isinstance(header_evidence, dict):
                raise ValueError(
                    f"record line {line_number} header evidence must be an object"
                )
            validate_header_evidence(header_evidence)
            expected_content_key = classifier_input_sha256(
                subject,
                body_text,
                header_evidence,
            )
            if row.get("exact_content_key") != expected_content_key:
                raise ValueError(
                    f"record line {line_number} exact_content_key mismatch"
                )
            records.append(
                DevelopmentRecord(
                    record_id=record_id,
                    label=label,
                    subject=subject,
                    body_text=body_text,
                    header_evidence=dict(header_evidence),
                )
            )
    if not records:
        raise ValueError(f"development record file is empty: {path}")
    return records


def _validate_development_partitions(
    training: list[DevelopmentRecord],
    validation: list[DevelopmentRecord],
) -> None:
    overlap = {row.record_id for row in training}.intersection(
        row.record_id for row in validation
    )
    if overlap:
        raise ValueError(
            "record ID crosses train and validation: " + sorted(overlap)[0]
        )
    for name, records in (("train", training), ("validation", validation)):
        missing = set(LABELS) - {row.label for row in records}
        if missing:
            raise ValueError(
                f"{name} records are missing labels: " + ", ".join(sorted(missing))
            )


def validate_configuration(configuration: str, seed: int) -> dict:
    if configuration not in TRAINING_CONFIGS:
        raise ValueError(f"unsupported training configuration: {configuration}")
    if seed not in TRAINING_SEEDS:
        raise ValueError(f"unsupported training seed: {seed}")
    return dict(TRAINING_CONFIGS[configuration])


def validate_immutable_revision(revision: str) -> str:
    if not isinstance(revision, str) or not _REVISION_RE.fullmatch(revision):
        raise ValueError(
            "base-model revision must be a 40- to 64-character lowercase "
            "hexadecimal immutable revision"
        )
    return revision


def capture_environment() -> dict:
    package_names = (
        "torch",
        "transformers",
        "requests",
        "streamlit",
        "numpy",
        "scikit-learn",
        "psutil",
    )
    versions = {}
    for package_name in package_names:
        try:
            versions[package_name] = importlib.metadata.version(package_name)
        except importlib.metadata.PackageNotFoundError:
            versions[package_name] = None
    return {
        "python": platform.python_version(),
        "implementation": platform.python_implementation(),
        "platform": platform.platform(),
        "packages": versions,
    }


def _run_git(repo_root: str, *arguments: str) -> str:
    completed = subprocess.run(
        ["git", *arguments],
        cwd=repo_root,
        check=True,
        capture_output=True,
        text=True,
    )
    return completed.stdout.strip()


def capture_code_state(repo_root: str) -> dict:
    head = _run_git(repo_root, "rev-parse", "HEAD")
    branch = _run_git(repo_root, "branch", "--show-current")
    status = _run_git(repo_root, "status", "--porcelain=v1", "--untracked-files=all")
    return {
        "git_head": head,
        "git_branch": branch or None,
        "git_dirty": bool(status),
        "git_status_sha256": hashlib.sha256(
            (status + ("\n" if status else "")).encode("utf-8")
        ).hexdigest(),
    }


@dataclass(frozen=True)
class PreparedDevelopmentRun:
    training: list[DevelopmentRecord]
    validation: list[DevelopmentRecord]
    training_serialisations: list[str]
    validation_serialisations: list[str]
    token_allocation: TokenAllocation
    run_config: dict
    output_directory: str


def training_class_balance(labels: Iterable[str]) -> dict:
    """Dampen majority dominance with square-root inverse class frequency."""
    counts = Counter(labels)
    if set(counts) != set(LABELS):
        raise ValueError("class weighting requires all three research labels")
    normaliser = sum(counts.values()) / sum(math.sqrt(n) for n in counts.values())
    return {
        "method": "sqrt_inverse_frequency",
        "counts": {label: counts[label] for label in LABELS},
        "weights": {
            label: normaliser / math.sqrt(counts[label]) for label in LABELS
        },
    }


def prepare_development_run(
    *,
    data_manifest_path: str,
    training_path: str,
    validation_path: str,
    output_directory: str,
    configuration: str,
    seed: int,
    base_model_identifier: str,
    base_model_revision: str,
    tokenizer,
    repo_root: str,
    precision: str = "fp32",
    environment: dict | None = None,
    code_state: dict | None = None,
) -> PreparedDevelopmentRun:
    """Prepare immutable development artifacts before model training."""
    hyperparameters = validate_configuration(configuration, seed)
    if precision not in TRAINING_PRECISIONS:
        raise ValueError(f"unsupported training precision: {precision}")
    validate_immutable_revision(base_model_revision)
    if not base_model_identifier.strip():
        raise ValueError("base-model identifier is required")
    _manifest, data_manifest_sha256 = validate_data_manifest(data_manifest_path)

    training_sha256 = sha256_file(training_path)
    training = load_development_records(training_path)
    class_balance = training_class_balance(row.label for row in training)
    training_serialisations = [row.serialise() for row in training]
    token_allocation = derive_token_allocation(
        training_serialisations,
        tokenizer,
        tokenizer_identifier=base_model_identifier,
        tokenizer_revision=base_model_revision,
        training_records_sha256=training_sha256,
    )

    validation_sha256 = sha256_file(validation_path)
    validation = load_development_records(validation_path)
    _validate_development_partitions(training, validation)
    validation_serialisations = [row.serialise() for row in validation]

    os.makedirs(output_directory, mode=0o700, exist_ok=False)
    allocation_path = os.path.join(output_directory, "token_allocation.json")
    allocation_sha256 = write_json_exclusive(
        allocation_path,
        token_allocation.to_dict(),
    )
    run_config = {
        "schema_version": RUN_CONFIG_VERSION,
        "protocol_id": PROTOCOL_ID,
        "data_manifest_sha256": data_manifest_sha256,
        "development_inputs": {
            "training_sha256": training_sha256,
            "validation_sha256": validation_sha256,
            "training_count": len(training),
            "validation_count": len(validation),
        },
        "training_class_balance": class_balance,
        "token_allocation_sha256": allocation_sha256,
        "input_policy_version": SERIALISER_VERSION,
        "model_text_policy": MODEL_TEXT_POLICY,
        "base_model_identifier": base_model_identifier,
        "base_model_revision": base_model_revision,
        "configuration": configuration,
        "seed": seed,
        "precision": precision,
        "hyperparameters": hyperparameters,
        "resolved_environment": (
            environment if environment is not None else capture_environment()
        ),
        "code_state": (
            code_state if code_state is not None else capture_code_state(repo_root)
        ),
    }
    write_json_exclusive(
        os.path.join(output_directory, "run_config.json"),
        run_config,
    )
    return PreparedDevelopmentRun(
        training=training,
        validation=validation,
        training_serialisations=training_serialisations,
        validation_serialisations=validation_serialisations,
        token_allocation=token_allocation,
        run_config=run_config,
        output_directory=output_directory,
    )


def select_epoch(epoch_results: list[dict]) -> dict:
    if not epoch_results:
        raise ValueError("epoch selection requires results")
    seen: set[int] = set()
    for row in epoch_results:
        epoch = row.get("epoch")
        if not isinstance(epoch, int) or epoch <= 0 or epoch in seen:
            raise ValueError("epoch numbers must be unique positive integers")
        seen.add(epoch)
        for field_name in ("validation_macro_f1", "validation_nll"):
            value = row.get(field_name)
            if (
                isinstance(value, bool)
                or not isinstance(value, (int, float))
                or not math.isfinite(float(value))
            ):
                raise ValueError(f"epoch result is missing {field_name}")
    return min(
        epoch_results,
        key=lambda row: (
            -float(row["validation_macro_f1"]),
            float(row["validation_nll"]),
            int(row["epoch"]),
        ),
    )


def select_experiment(run_results: list[dict]) -> dict:
    """Apply the complete configuration and deployable-seed tie-break."""
    if any(run.get("status") == "development_pilot" for run in run_results):
        raise ValueError("pilot results cannot enter formal experiment selection")
    if len(run_results) != len(TRAINING_CONFIGS) * len(TRAINING_SEEDS):
        raise ValueError("experiment selection requires every configuration and seed")
    precisions = {run.get("precision", "fp32") for run in run_results}
    if len(precisions) != 1 or not precisions.issubset(TRAINING_PRECISIONS):
        raise ValueError("experiment selection requires one shared training precision")
    selected_runs = []
    seen = set()
    for run in run_results:
        configuration = run.get("configuration")
        seed = run.get("seed")
        validate_configuration(configuration, seed)
        identity = (configuration, seed)
        if identity in seen:
            raise ValueError("duplicate configuration and seed result")
        seen.add(identity)
        selected_runs.append(
            {
                "configuration": configuration,
                "seed": seed,
                "selected_epoch": select_epoch(run.get("epochs", [])),
            }
        )
    expected = {
        (configuration, seed)
        for configuration in TRAINING_CONFIGS
        for seed in TRAINING_SEEDS
    }
    if seen != expected:
        raise ValueError("experiment result set is incomplete")

    configuration_rows = []
    for configuration in TRAINING_CONFIGS:
        rows = [
            row for row in selected_runs
            if row["configuration"] == configuration
        ]
        configuration_rows.append(
            {
                "configuration": configuration,
                "mean_validation_macro_f1": mean(
                    row["selected_epoch"]["validation_macro_f1"] for row in rows
                ),
                "mean_validation_nll": mean(
                    row["selected_epoch"]["validation_nll"] for row in rows
                ),
                "learning_rate": TRAINING_CONFIGS[configuration]["learning_rate"],
            }
        )
    selected_configuration = min(
        configuration_rows,
        key=lambda row: (
            -row["mean_validation_macro_f1"],
            row["mean_validation_nll"],
            row["learning_rate"],
        ),
    )["configuration"]
    chosen_rows = [
        row for row in selected_runs
        if row["configuration"] == selected_configuration
    ]
    median_macro_f1 = sorted(
        row["selected_epoch"]["validation_macro_f1"] for row in chosen_rows
    )[1]
    selected_seed = min(
        row["seed"]
        for row in chosen_rows
        if row["selected_epoch"]["validation_macro_f1"] == median_macro_f1
    )
    return {
        "precision": next(iter(precisions)),
        "selection_order": [
            "epoch: macro_f1 desc, nll asc, epoch asc",
            "configuration: mean macro_f1 desc, mean nll asc, learning rate asc",
            "deployable seed: median macro_f1, seed asc",
        ],
        "selected_epoch_by_run": selected_runs,
        "configuration_summary": configuration_rows,
        "selected_configuration": selected_configuration,
        "selected_seed": selected_seed,
    }


def _safe_link_path(root: str, relative_path: str) -> str:
    if not isinstance(relative_path, str) or not relative_path:
        raise ValueError("artifact link path is required")
    if os.path.isabs(relative_path):
        raise ValueError("artifact link path must be relative")
    resolved_root = os.path.realpath(root)
    resolved = os.path.realpath(os.path.join(root, relative_path))
    if os.path.commonpath((resolved_root, resolved)) != resolved_root:
        raise ValueError("artifact link escapes the freeze directory")
    return resolved


def validate_freeze_manifest(
    freeze_manifest_path: str | os.PathLike[str],
    *,
    expected_schema: str = FREEZE_MANIFEST_VERSION,
) -> tuple[dict, str]:
    manifest = _read_json_object(freeze_manifest_path)
    if manifest.get("schema_version") != expected_schema:
        raise ValueError("unsupported freeze manifest schema")
    if manifest.get("state") != "model_policy_frozen":
        raise ValueError("freeze manifest is not in model_policy_frozen state")
    if manifest.get("input_policy_version") != SERIALISER_VERSION:
        raise ValueError("freeze manifest input policy mismatch")
    _validate_label_map(manifest.get("label_map"))
    if not str(manifest.get("approval_record", "")).strip():
        raise ValueError("freeze manifest has no approval record")
    temperature = manifest.get("temperature")
    if (
        isinstance(temperature, bool)
        or not isinstance(temperature, (int, float))
        or not math.isfinite(float(temperature))
        or temperature <= 0
    ):
        raise ValueError("freeze manifest has no valid temperature")
    selected_policy = manifest.get("selected_policy")
    if not isinstance(selected_policy, dict) or set(selected_policy) != {
        "legitimate_threshold",
        "phishing_threshold",
        "subclass_margin_threshold",
    }:
        raise ValueError("freeze manifest selected policy is invalid")
    validate_selected_policy(selected_policy)

    links = manifest.get("artifact_links")
    if not isinstance(links, dict) or not _CORE_FREEZE_LINKS.issubset(links):
        raise ValueError("freeze manifest is missing core artifact links")
    if not any(name.startswith("model:") for name in links):
        raise ValueError("freeze manifest has no model file link")
    if not any(name.startswith("tokenizer:") for name in links):
        raise ValueError("freeze manifest has no tokenizer file link")

    root = os.path.dirname(os.path.realpath(os.fspath(freeze_manifest_path)))
    for link_name, link in links.items():
        if not isinstance(link, dict) or set(link) != {"path", "sha256"}:
            raise ValueError(f"freeze artifact link is invalid: {link_name}")
        linked_path = _safe_link_path(root, link["path"])
        validate_file_hash(
            linked_path,
            link["sha256"],
            f"artifact_links.{link_name}.sha256",
        )
    return manifest, sha256_file(freeze_manifest_path)


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def authorise_final_test_load(
    *,
    freeze_manifest_path: str,
    test_manifest_path: str,
    expected_test_manifest_sha256: str,
    access_record_path: str,
    loader: Callable[[str], _T],
    freeze_schema: str = FREEZE_MANIFEST_VERSION,
    expected_freeze_sha256: str | None = None,
    outer_freeze_set_sha256: str | None = None,
) -> _T:
    """Validate and record first access before a caller can load test data."""
    _freeze, freeze_sha256 = validate_freeze_manifest(freeze_manifest_path, expected_schema=freeze_schema)
    if expected_freeze_sha256 is not None and freeze_sha256 != expected_freeze_sha256:
        raise ValueError("Freeze changed after preflight")
    validate_file_hash(
        test_manifest_path,
        expected_test_manifest_sha256,
        "test_manifest_sha256",
    )
    access_record = {
        "schema_version": FINAL_TEST_ACCESS_VERSION,
        "state": "final_test_opened",
        "opened_at": utc_now(),
        "freeze_manifest_sha256": freeze_sha256,
        "test_manifest_sha256": expected_test_manifest_sha256,
    }
    if outer_freeze_set_sha256 is not None:
        access_record["outer_freeze_set_sha256"] = outer_freeze_set_sha256
    write_json_exclusive(access_record_path, access_record)
    return loader(test_manifest_path)
