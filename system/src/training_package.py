"""Build and verify local training packages for the pooled and holdout experiments."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import tempfile
from collections import Counter
from contextlib import ExitStack
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile

from corpus_preparation import DEVELOPMENT_PARTITIONS, GENERATOR_FAMILIES
from experiment_runner import (
    LABELS,
    RECORD_ID_FIELD,
    TRAINING_CONFIGS,
    TRAINING_SEEDS,
    capture_code_state,
    sha256_file,
    validate_data_manifest,
    validate_file_hash,
    write_json_exclusive,
)

BASE_REVISION = "12040accade4e8a0f71eabdb258fecc2e7e948be"
T5_DATA_MANIFEST_SHA256 = "c52843a3954b58f3133de347b1a3cf55c6d8169059866ea13251bde19ab915a6"
PACKAGE_MANIFEST = "development_manifest.json"
POOLED_PACKAGE = "fyp-pooled-training-package-v1"
HOLDOUT_PACKAGE = "fyp-generator-holdout-training-package-v1"
HOLDOUT_CONFIGURATION = "TC-1"
HOLDOUT_SEED = 20260726
SOURCE_FILES = (
    "classifier_input.py",
    "corpus_preparation.py",
    "evaluate.py",
    "experiment_runner.py",
    "train.py",
    "training_package.py",
)
INPUT_FILES = ("data_manifest.json", "train.jsonl", "validation.jsonl")
LAUNCHER = "run-training.cmd"

WINDOWS_LAUNCHER = r"""@echo off
setlocal
cd /d "%~dp0"
if not defined FYP_PYTHON set "FYP_PYTHON=%USERPROFILE%\.venv-amd\Scripts\python.exe"
if not exist "%FYP_PYTHON%" (
    echo GPU virtual environment Python not found at "%FYP_PYTHON%"
    exit /b 1
)
"%FYP_PYTHON%" training_package.py run %*
exit /b %ERRORLEVEL%
"""


def _load_partition(prepared: Path, manifest: dict, fold: str) -> tuple[dict, str]:
    name = "pooled_partition_manifest" if fold == "pooled" else f"outer_{fold}_manifest"
    path = prepared / f"{name}.json"
    expected_hash = manifest[f"{name}_sha256"]
    validate_file_hash(path, expected_hash, "partition manifest")
    partition = json.loads(path.read_bytes())
    expected_id = "pooled" if fold == "pooled" else f"outer-{fold}"
    if partition["manifest_id"] != expected_id or partition["records_sha256"] != manifest["records_sha256"]:
        raise ValueError("Partition manifest does not identify the accepted record registry")
    return partition, expected_hash


def _export_development(prepared: Path, destination: Path, fold: str) -> tuple[dict, str]:
    data_manifest = prepared / "data_manifest.json"
    manifest, manifest_hash = validate_data_manifest(data_manifest)
    if manifest_hash != T5_DATA_MANIFEST_SHA256:
        raise ValueError("data manifest differs from the accepted T5 artifact")
    partition, partition_hash = _load_partition(prepared, manifest, fold)
    pooled_test_ids = set()
    if fold != "pooled":
        if (
            partition["held_out_generator_family"] != fold
            or partition["pooled_manifest_sha256"] != manifest["pooled_partition_manifest_sha256"]
            or partition["outer_public_manifest_sha256"] != manifest["outer_public_manifest_sha256"]
        ):
            raise ValueError("Holdout manifest does not match the registered family and partition lineage")
        pooled, _ = _load_partition(prepared, manifest, "pooled")
        pooled_test_ids = set(pooled["partitions"]["test"])
    records_path = prepared / "records.jsonl"

    partitions = partition["partitions"]
    development_ids = {}
    for split in DEVELOPMENT_PARTITIONS:
        ids = partitions[split]
        if not ids or ids != sorted(ids):
            raise ValueError(f"{split} IDs must be non-empty and sorted")
        for record_id in ids:
            if record_id in development_ids:
                raise ValueError("repeated record ID in development assignments")
            development_ids[record_id] = split
    if any(record_id in development_ids for record_id in partitions["test"]):
        raise ValueError("sealed test ID appears in a development assignment")
    if pooled_test_ids.intersection(development_ids):
        raise ValueError("Pooled final-test ID appears in holdout development")

    counters = {split: Counter() for split in DEVELOPMENT_PARTITIONS}
    generators = {split: Counter() for split in DEVELOPMENT_PARTITIONS}
    pending = {split: iter(partitions[split]) for split in DEVELOPMENT_PARTITIONS}
    registry_digest = hashlib.sha256()
    with ExitStack() as stack:
        outputs = {
            split: stack.enter_context((destination / f"{split}.jsonl").open("xb"))
            for split in DEVELOPMENT_PARTITIONS
        }
        for line in stack.enter_context(records_path.open("rb")):
            registry_digest.update(line)
            match = RECORD_ID_FIELD.search(line)
            if match is None:
                raise ValueError("invalid record registry ID field")
            record_id = match[1].decode("ascii")
            split = development_ids.pop(record_id, None)
            if split is None:
                continue
            row = json.loads(line)
            if row["record_id"] != record_id or record_id != next(pending[split], None):
                raise ValueError("Development record order differs from the frozen assignment")
            if row["inclusion_status"] != "accepted" or row["privacy_transform"]["review_status"] != "approved":
                raise ValueError("development record lacks corpus or privacy approval")
            counters[split][row["research_label"]] += 1
            if fold != "pooled" and row["generation"] is not None:
                family = row["generation"]["generator_family"]
                if family not in GENERATOR_FAMILIES or family == fold:
                    raise ValueError(f"Invalid generator family in {fold} development data")
                generators[split][family] += 1
            outputs[split].write(line)
    if development_ids or registry_digest.hexdigest() != manifest["records_sha256"]:
        raise ValueError("record registry changed or development IDs are missing")
    for split, counts in counters.items():
        if set(counts) != set(LABELS) or counts != partition["supports"]["by_label"][split]:
            raise ValueError(f"{split} class supports differ from the accepted assignment")
        if fold != "pooled" and generators[split] != partition["supports"]["by_generator"][split]:
            raise ValueError(f"{split} generator supports differ from the accepted assignment")
    shutil.copyfile(data_manifest, destination / "data_manifest.json")
    supports = {
        split: {"count": sum(counts.values()), "counts_by_label": dict(counts)}
        for split, counts in counters.items()
    }
    return supports, partition_hash


def build_package(prepared: Path, output: Path, fold: str = "pooled") -> None:
    if fold not in ("pooled", *GENERATOR_FAMILIES):
        raise ValueError("Unsupported training fold")
    if output.exists():
        raise FileExistsError(output)
    output.parent.mkdir(parents=True, exist_ok=True)
    source = Path(__file__).resolve().parent
    with tempfile.TemporaryDirectory(dir=output.parent, prefix=".training-package-") as tmp:
        staging = Path(tmp)
        staging.joinpath(LAUNCHER).write_bytes(WINDOWS_LAUNCHER.replace("\n", "\r\n").encode("ascii"))
        supports, partition_hash = _export_development(prepared, staging, fold)
        for name in SOURCE_FILES:
            shutil.copyfile(source / name, staging / name)
        info = {
            "schema_version": POOLED_PACKAGE,
            "windows_launcher": LAUNCHER,
            "supports": supports,
            "files": {
                name: sha256_file(staging / name)
                for name in (*SOURCE_FILES, *INPUT_FILES, LAUNCHER)
            },
            "source_git_state": capture_code_state(str(source.parents[1])),
        }
        if fold != "pooled":
            info.update({
                "schema_version": HOLDOUT_PACKAGE,
                "held_out_generator_family": fold,
                "partition_manifest_sha256": partition_hash,
            })
        write_json_exclusive(staging / PACKAGE_MANIFEST, info)
        archive_path = staging / "training.zip"
        with ZipFile(archive_path, "x", compression=ZIP_DEFLATED, compresslevel=3) as archive:
            for name in (*SOURCE_FILES, *INPUT_FILES, LAUNCHER, PACKAGE_MANIFEST):
                archive.write(staging / name, name)
        os.link(archive_path, output)
    print(f"{output}  SHA-256 {sha256_file(output)}")


def verify_package(directory: Path) -> dict:
    manifest = json.loads((directory / PACKAGE_MANIFEST).read_bytes())
    if manifest["schema_version"] not in (POOLED_PACKAGE, HOLDOUT_PACKAGE):
        raise ValueError("Unsupported training package")
    files = manifest["files"]
    if set(files) != set((*SOURCE_FILES, *INPUT_FILES, LAUNCHER)):
        raise ValueError("training package file list mismatch")
    if files["data_manifest.json"] != T5_DATA_MANIFEST_SHA256:
        raise ValueError("training package does not use the accepted T5 manifest")
    for name, expected in files.items():
        validate_file_hash(directory / name, expected, name)
    if manifest["schema_version"] == HOLDOUT_PACKAGE:
        family = manifest["held_out_generator_family"]
        if family not in GENERATOR_FAMILIES:
            raise ValueError("Unsupported held-out generator family")
        data_manifest, _ = validate_data_manifest(directory / "data_manifest.json")
        if manifest["partition_manifest_sha256"] != data_manifest[f"outer_{family}_manifest_sha256"]:
            raise ValueError("Holdout package partition hash differs from the accepted manifest")
    return manifest


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    build = commands.add_parser("build")
    build.add_argument("--prepared", type=Path, required=True)
    build.add_argument("--out", type=Path, required=True)
    build.add_argument("--fold", choices=("pooled", *GENERATOR_FAMILIES), default="pooled")
    run = commands.add_parser("run")
    run.add_argument("--configuration", choices=tuple(TRAINING_CONFIGS), default="TC-1")
    run.add_argument("--seed", choices=TRAINING_SEEDS, type=int, default=TRAINING_SEEDS[0])
    run.add_argument("--verify-only", action="store_true")
    args = parser.parse_args()
    if args.command == "build":
        build_package(args.prepared, args.out, args.fold)
        return

    directory = Path(__file__).resolve().parent
    manifest = verify_package(directory)
    is_holdout = manifest["schema_version"] == HOLDOUT_PACKAGE
    if is_holdout and (args.configuration, args.seed) != (HOLDOUT_CONFIGURATION, HOLDOUT_SEED):
        parser.error(f"Holdout training requires {HOLDOUT_CONFIGURATION} and seed {HOLDOUT_SEED}")
    print("Training package integrity verified.", flush=True)
    if args.verify_only:
        return
    from train import run as train_run

    output = directory / "runs" / args.configuration / str(args.seed)
    args.precision = "fp16"
    args.pilot = False
    args.data_manifest, args.train, args.validation = (
        str(directory / name) for name in INPUT_FILES
    )
    args.out = str(output)
    args.base_model = "distilbert-base-uncased"
    args.base_model_revision = BASE_REVISION
    args.repo_root = str(directory)
    args.recorded_code_state = {
        **manifest["source_git_state"],
        "source_file_sha256": {name: manifest["files"][name] for name in SOURCE_FILES},
        "development_manifest_sha256": sha256_file(directory / PACKAGE_MANIFEST),
    }
    if is_holdout:
        args.recorded_code_state.update({
            "held_out_generator_family": manifest["held_out_generator_family"],
            "partition_manifest_sha256": manifest["partition_manifest_sha256"],
        })
    result = train_run(args)
    selected = result["selected_epoch"]
    print(f"Selected epoch {selected['epoch']}. Results saved to {output / 'run_result.json'}")


if __name__ == "__main__":
    main()
