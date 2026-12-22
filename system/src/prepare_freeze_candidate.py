"""Prepare validation-only artifacts for owner review."""
from __future__ import annotations

import argparse
from dataclasses import asdict
import json
from pathlib import Path
import shutil
from zipfile import ZipFile

import numpy as np

from classifier_input import SERIALISER_VERSION, TokenAllocation
from evaluate import POLICY_THRESHOLD_FIELDS, evaluate_validation
from experiment_runner import (
    LABELS,
    TRAINING_CONFIGS,
    TRAINING_SEEDS,
    _read_json_object,
    load_development_records,
    select_experiment,
    sha256_file,
    utc_now,
    validate_data_manifest,
    validate_file_hash,
    write_json_exclusive,
)


def prepare(returned: Path, package: Path, out: Path) -> None:
    results = []
    result_paths = []
    for configuration, parameters in TRAINING_CONFIGS.items():
        for seed in TRAINING_SEEDS:
            path = returned / configuration / str(seed) / "run_result.json"
            result = _read_json_object(path)
            if (result["configuration"], result["seed"]) != (configuration, seed):
                raise ValueError(f"Run identity mismatch: {path}")
            if [row["epoch"] for row in result["epochs"]] != list(range(1, parameters["epochs"] + 1)):
                raise ValueError(f"Incomplete epoch sequence: {path}")
            results.append(result)
            result_paths.append(path)
    selection = select_experiment(results)
    out.mkdir(mode=0o700, parents=True)
    for result, path in zip(results, result_paths):
        config_path = path.with_name("run_config.json")
        validate_file_hash(config_path, result["run_config_sha256"], "run configuration")
        config = _read_json_object(config_path)
        for key in ("configuration", "seed", "precision", "protocol_id"):
            if config[key] != result[key]:
                raise ValueError(f"Run configuration mismatch on {key}: {path}")
        if config["hyperparameters"] != TRAINING_CONFIGS[result["configuration"]]:
            raise ValueError(f"Unregistered hyperparameters: {path}")
        for name, digest in result["candidate_model_files"].items():
            if Path(name).name != name:
                raise ValueError(f"Invalid model file name: {name}")
            validate_file_hash(path.parent / "candidate_model" / name, digest, "candidate model")
        selection_row = next(
            row for row in selection["selected_epoch_by_run"]
            if (row["configuration"], row["seed"]) == (result["configuration"], result["seed"])
        )
        if selection_row["selected_epoch"] != result["selected_epoch"]:
            raise ValueError(f"Recorded best epoch differs from selected epoch: {path}")
    winner = returned / selection["selected_configuration"] / str(selection["selected_seed"])
    config = _read_json_object(winner / "run_config.json")
    for path in result_paths:
        peer = _read_json_object(path.with_name("run_config.json"))
        for key in ("data_manifest_sha256", "development_inputs", "base_model_revision", "input_policy_version"):
            if peer[key] != config[key]:
                raise ValueError(f"Matrix does not share {key}: {path}")
    selection["run_results"] = [
        {"configuration": row["configuration"], "seed": row["seed"], "sha256": sha256_file(path),
         "run_config_sha256": row["run_config_sha256"], "epochs": row["epochs"]}
        for row, path in zip(results, result_paths)
    ]
    with ZipFile(package) as source:
        for name in ("data_manifest.json", "validation.jsonl"):
            with source.open(name) as incoming, (out / name).open("xb") as destination:
                shutil.copyfileobj(incoming, destination)
    shutil.copyfile(winner / "run_config.json", out / "run_config.json")
    shutil.copyfile(winner / "run_result.json", out / "run_result.json")
    shutil.copytree(winner / "candidate_model", out / "candidate_model")
    verify_inputs(out)
    write_json_exclusive(out / "selection.json", selection)
    print(f"Selected {selection['selected_configuration']} / {selection['selected_seed']}", flush=True)


def verify_inputs(root: Path) -> tuple[dict, dict]:
    result = _read_json_object(root / "run_result.json")
    validate_file_hash(root / "run_config.json", result["run_config_sha256"], "run config")
    config = _read_json_object(root / "run_config.json")
    _, manifest_hash = validate_data_manifest(root / "data_manifest.json")
    if manifest_hash != config["data_manifest_sha256"]:
        raise ValueError("Selected model does not belong to the supplied data manifest")
    validate_file_hash(root / "validation.jsonl", config["development_inputs"]["validation_sha256"], "validation input")
    for name, digest in result["candidate_model_files"].items():
        if Path(name).name != name:
            raise ValueError(f"Invalid model file name: {name}")
        validate_file_hash(root / "candidate_model" / name, digest, "candidate model")
    validate_file_hash(root / "candidate_model/token_allocation.json", config["token_allocation_sha256"], "token allocation")
    return config, result


def infer(root: Path, device: str) -> None:
    import torch
    import transformers
    from torch.utils.data import DataLoader
    from transformers import AutoModelForSequenceClassification, AutoTokenizer
    from train import EmailDataset, collect_logits

    config, result = verify_inputs(root)
    records = load_development_records(root / "validation.jsonl")
    if len(records) != config["development_inputs"]["validation_count"]:
        raise ValueError("Unexpected validation count")
    model_dir = root / "candidate_model"
    model = AutoModelForSequenceClassification.from_pretrained(model_dir, local_files_only=True, use_safetensors=True)
    if [model.config.id2label[index] for index in range(len(LABELS))] != LABELS:
        raise ValueError("Model label order differs from the protocol")
    tokenizer = AutoTokenizer.from_pretrained(model_dir, local_files_only=True)
    allocation = TokenAllocation(**_read_json_object(model_dir / "token_allocation.json"))
    print(f"Encoding {len(records)} validation records", flush=True)
    data = EmailDataset([row.serialise() for row in records], [row.label for row in records], tokenizer, allocation)
    print(f"Computing FP32 logits on {device}", flush=True)
    logits, labels = collect_logits(model.to(device), DataLoader(data, batch_size=config["hyperparameters"]["batch_size"]), device)
    output = root / "inference"
    output.mkdir(mode=0o700)
    for name, values in (("validation_logits.npy", logits), ("validation_labels.npy", labels)):
        with (output / name).open("xb") as handle:
            np.save(handle, values, allow_pickle=False)
    write_json_exclusive(output / "validation_output_manifest.json", {
        "schema_version": "fyp-validation-output-v1",
        "validation_records_sha256": config["development_inputs"]["validation_sha256"],
        "run_result_sha256": sha256_file(root / "run_result.json"),
        "run_config_sha256": result["run_config_sha256"],
        "candidate_model_files": result["candidate_model_files"],
        "label_map": LABELS,
        "record_order": "validation.jsonl",
        "environment": {"torch": str(torch.__version__), "transformers": transformers.__version__,
                        "device": device, "gpu": torch.cuda.get_device_name() if device == "cuda" else None},
        "arrays": {name: {"sha256": sha256_file(output / name), "shape": list(values.shape),
                          "dtype": values.dtype.name}
                   for name, values in (("validation_logits.npy", logits), ("validation_labels.npy", labels))},
    })
    print("Validation inference complete", flush=True)


def finalise(root: Path) -> None:
    config, result = verify_inputs(root)
    selection = _read_json_object(root / "selection.json")
    if (selection["selected_configuration"], selection["selected_seed"]) != (result["configuration"], result["seed"]):
        raise ValueError("Selection does not identify the supplied candidate")
    inference = root / "inference"
    outputs = _read_json_object(inference / "validation_output_manifest.json")
    expected_identity = {
        "schema_version": "fyp-validation-output-v1",
        "validation_records_sha256": config["development_inputs"]["validation_sha256"],
        "run_result_sha256": sha256_file(root / "run_result.json"),
        "run_config_sha256": result["run_config_sha256"],
        "candidate_model_files": result["candidate_model_files"],
        "label_map": LABELS,
        "record_order": "validation.jsonl",
    }
    if any(outputs[key] != value for key, value in expected_identity.items()):
        raise ValueError("Inference output identity mismatch")
    arrays = []
    for name in ("validation_logits.npy", "validation_labels.npy"):
        metadata = outputs["arrays"][name]
        validate_file_hash(inference / name, metadata["sha256"], name)
        array = np.load(inference / name, allow_pickle=False)
        if list(array.shape) != metadata["shape"] or array.dtype.name != metadata["dtype"]:
            raise ValueError(f"Invalid array metadata: {name}")
        arrays.append(array)
    logits, labels = arrays
    records = load_development_records(root / "validation.jsonl")
    expected_labels = np.array([LABELS.index(row.label) for row in records], dtype=np.int64)
    if (logits.shape != (len(records), len(LABELS)) or logits.dtype != np.float32
            or not np.isfinite(logits).all() or labels.dtype != np.int64
            or not np.array_equal(labels, expected_labels)):
        raise ValueError("Validation logits or label order mismatch")
    report = evaluate_validation(logits, labels, LABELS)
    if report.metrics_uncalibrated["confusion_matrix"] != result["selected_epoch"]["validation_metrics"]["confusion_matrix"]:
        raise ValueError("Recomputed argmax confusion matrix differs from the stored epoch")

    def link(path: str) -> dict:
        return {"path": path, "sha256": sha256_file(root / path)}

    output_link = link("inference/validation_output_manifest.json")
    report_hash = write_json_exclusive(root / "validation_report.json", {
        "schema_version": "fyp-validation-report-v1",
        "selection": selection,
        "selected_run": link("run_config.json"),
        "validation_output": output_link,
        **asdict(report),
    })
    thresholds = {name: report.selected_policy[name] for name in POLICY_THRESHOLD_FIELDS}
    write_json_exclusive(root / "calibration.json", {
        "schema_version": "fyp-calibration-v1",
        "validation_records_sha256": outputs["validation_records_sha256"],
        "validation_output": output_link,
        "validation_report": {"path": "validation_report.json", "sha256": report_hash},
        "temperature_objective": report.temperature_objective,
        "temperature": report.temperature,
        "relative_costs": report.selected_policy["relative_costs"],
        "selected_policy": thresholds,
        "selection_trace": report.selection_trace,
        "sensitivity": report.sensitivity,
    })
    links = {name: link(path) for name, path in (
        ("data_manifest", "data_manifest.json"), ("run_config", "run_config.json"),
        ("run_result", "run_result.json"), ("validation_report", "validation_report.json"),
        ("validation_output", "inference/validation_output_manifest.json"), ("calibration", "calibration.json"),
    )}
    for name in result["candidate_model_files"]:
        kind = "tokenizer" if name.startswith("tokenizer") else "model"
        links[f"{kind}:{name}"] = link(f"candidate_model/{name}")
    write_json_exclusive(root / "freeze_candidate.json", {
        "schema_version": "fyp-freeze-candidate-v1",
        "state": "pending_owner_approval",
        "created_at_utc": utc_now(),
        "label_map": LABELS,
        "input_policy_version": SERIALISER_VERSION,
        "base_model_revision": config["base_model_revision"],
        "configuration": result["configuration"],
        "seed": result["seed"],
        "epoch": result["selected_epoch"]["epoch"],
        "temperature": report.temperature,
        "selected_policy": thresholds,
        "artifact_links": links,
    })
    print(f"Pending owner review: {root / 'freeze_candidate.json'}", flush=True)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    prepare_parser = commands.add_parser("prepare")
    for name in ("returned", "package", "out"):
        prepare_parser.add_argument(f"--{name}", type=Path, required=True)
    infer_parser = commands.add_parser("infer")
    infer_parser.add_argument("root", type=Path)
    infer_parser.add_argument("--device", choices=("cpu", "cuda"), required=True)
    finalise_parser = commands.add_parser("finalise")
    finalise_parser.add_argument("root", type=Path)
    args = parser.parse_args()
    if args.command == "prepare":
        prepare(args.returned, args.package, args.out)
    elif args.command == "infer":
        infer(args.root, args.device)
    else:
        finalise(args.root)


if __name__ == "__main__":
    main()
