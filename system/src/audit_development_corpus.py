"""Measure label predictability from email headers on development data only."""
from __future__ import annotations

import argparse
import hashlib
import json
from dataclasses import dataclass
from pathlib import Path

import numpy as np
from sklearn.feature_extraction import DictVectorizer
from sklearn.linear_model import LogisticRegression

from classifier_input import DEFAULT_HEADER_EVIDENCE, serialise_model_text
from corpus_preparation import near_duplicate_key
from evaluate import per_class_metrics
from experiment_runner import LABELS, RECORD_ID_FIELD, training_class_balance, validate_data_manifest


DEVELOPMENT_SPLITS = ("train", "validation")


@dataclass
class DevelopmentAuditRows:
    labels: list[str]
    headers: list[dict]


def development_rows(prepared: Path, benign_panel: Path | None) -> tuple[dict, dict, dict]:
    manifest, manifest_hash = validate_data_manifest(prepared / "data_manifest.json")
    partition_bytes = (prepared / "pooled_partition_manifest.json").read_bytes()
    partition_hash = hashlib.sha256(partition_bytes).hexdigest()
    if partition_hash != manifest["pooled_partition_manifest_sha256"]:
        raise ValueError("pooled partition hash mismatch")
    partition = json.loads(partition_bytes)
    if (
        partition["manifest_id"] != "pooled"
        or partition["records_sha256"] != manifest["records_sha256"]
    ):
        raise ValueError("pooled partition does not identify the accepted corpus")
    selection = {}
    for split in DEVELOPMENT_SPLITS:
        for record_id in partition["partitions"][split]:
            if record_id in selection:
                raise ValueError("development partition contains a repeated record ID")
            selection[record_id] = split

    panel_report = {}
    panel_exact, panel_near = set(), set()
    if benign_panel is not None:
        panel_bytes = benign_panel.read_bytes()
        panel = json.loads(panel_bytes)
        if panel["schema_version"] != "fyp-benign-aigc-panel-v1":
            raise ValueError("unsupported benign panel schema")
        panel_rows = panel["records"]
        if not panel_rows or any(row["research_label"] != LABELS[0] for row in panel_rows):
            raise ValueError("benign panel must contain legitimate emails")
        for row in panel_rows:
            subject, body = row["subject"], row["body_text"]
            panel_exact.add(serialise_model_text(subject, body))
            panel_near.add(near_duplicate_key(subject, body, DEFAULT_HEADER_EVIDENCE))
        if len(panel_near) != len(panel_rows):
            raise ValueError("benign panel contains duplicate classifier text")
        panel_report = {
            "sha256": hashlib.sha256(panel_bytes).hexdigest(),
            "record_count": len(panel_rows),
            "exact_matches_in_development": 0,
            "near_matches_in_development": 0,
        }

    rows = {split: DevelopmentAuditRows([], []) for split in DEVELOPMENT_SPLITS}
    checksum = hashlib.sha256()
    with (prepared / "records.jsonl").open("rb") as records:
        for line in records:
            checksum.update(line)
            # Read the canonical row ID before decoding JSON. The shared
            # registry is scanned for integrity, with only development rows decoded.
            match = RECORD_ID_FIELD.search(line)
            if match is None:
                raise ValueError("record is missing its canonical identifier")
            split = selection.pop(match[1].decode("ascii"), None)
            if split is None:
                continue
            row = json.loads(line)
            if row["inclusion_status"] != "accepted" or row["research_label"] not in LABELS:
                raise ValueError("invalid development row in the prepared registry")
            rows[split].labels.append(row["research_label"])
            rows[split].headers.append(row["header_evidence"])
            if benign_panel is not None:
                subject, body = row["subject"], row["body_text"]
                panel_report["exact_matches_in_development"] += (
                    serialise_model_text(subject, body) in panel_exact
                )
                panel_report["near_matches_in_development"] += (
                    near_duplicate_key(subject, body, DEFAULT_HEADER_EVIDENCE) in panel_near
                )

    if selection or checksum.hexdigest() != manifest["records_sha256"]:
        raise ValueError("prepared registry hash or development membership mismatch")
    hashes = {
        "data_manifest_sha256": manifest_hash,
        "pooled_partition_manifest_sha256": partition_hash,
        "records_sha256": checksum.hexdigest(),
    }
    return rows, hashes, panel_report


def audit(prepared: Path, benign_panel: Path | None = None) -> dict:
    rows, hashes, panel_report = development_rows(prepared, benign_panel)
    training, validation = (rows[split] for split in DEVELOPMENT_SPLITS)
    y_train = np.array([LABELS.index(label) for label in training.labels])
    y_validation = np.array([LABELS.index(label) for label in validation.labels])
    majority = int(np.bincount(y_train, minlength=len(LABELS)).argmax())
    majority_pred = np.full_like(y_validation, majority)

    encoder = DictVectorizer()
    x_train = encoder.fit_transform(training.headers)
    x_validation = encoder.transform(validation.headers)
    baseline = LogisticRegression(class_weight="balanced", max_iter=500)
    baseline.fit(x_train, y_train)
    headers_pred = baseline.predict(x_validation)
    result = {
        "input_hashes": hashes,
        "training_class_balance": training_class_balance(training.labels),
        "validation_majority_only": per_class_metrics(y_validation, majority_pred, LABELS),
        "validation_headers_only": per_class_metrics(y_validation, headers_pred, LABELS),
    }
    if benign_panel is not None:
        result["benign_panel_overlap"] = panel_report
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prepared", type=Path, required=True)
    parser.add_argument("--benign-panel", type=Path)
    args = parser.parse_args()
    print(json.dumps(audit(args.prepared, args.benign_panel), indent=2, allow_nan=False))


if __name__ == "__main__":
    main()
