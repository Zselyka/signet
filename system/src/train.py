# -*- coding: utf-8 -*-
"""Run one approved train/validation DistilBERT experiment.

This command has no final-test argument and does not discover adjacent files.
Cross-run selection, calibration, freezing and final evaluation are separate
later commands.
"""
from __future__ import annotations

import argparse
import copy
import json
import os
import random
import sys
import time
from pathlib import Path

import numpy as np
import torch
from torch.utils.data import DataLoader, Dataset
from transformers import (
    AutoModelForSequenceClassification,
    AutoTokenizer,
    get_linear_schedule_with_warmup,
)

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from classifier_input import encode_with_token_allocation  # noqa: E402
from evaluate import (  # noqa: E402
    negative_log_likelihood,
    per_class_metrics,
    softmax,
)
from experiment_runner import (  # noqa: E402
    LABELS,
    TRAINING_CONFIGS,
    TRAINING_PRECISIONS,
    TRAINING_SEEDS,
    prepare_development_run,
    select_epoch,
    sha256_file,
    write_json_exclusive,
)


BASE_MODEL = "distilbert-base-uncased"
LABEL_TO_ID = {label: index for index, label in enumerate(LABELS)}


class EmailDataset(Dataset):
    def __init__(self, serialisations, labels, tokenizer, token_allocation):
        keys = ("input_ids", "attention_mask")
        self.encodings = {
            key: torch.empty((len(serialisations), token_allocation.max_length), dtype=torch.long)
            for key in keys
        }
        for index, serialised in enumerate(serialisations):
            encoded = encode_with_token_allocation(serialised, tokenizer, token_allocation)
            for key in keys:
                self.encodings[key][index] = torch.tensor(encoded[key], dtype=torch.long)
        self.labels = torch.tensor(
            [LABEL_TO_ID[label] for label in labels],
            dtype=torch.long,
        )

    def __len__(self):
        return len(self.labels)

    def __getitem__(self, index):
        item = {
            key: value[index]
            for key, value in self.encodings.items()
        }
        item["labels"] = self.labels[index]
        return item


def set_seed(seed: int) -> None:
    random.seed(seed)
    np.random.seed(seed)
    torch.manual_seed(seed)
    torch.cuda.manual_seed_all(seed)


def collect_logits(model, loader, device):
    model.eval()
    logits = []
    labels = []
    with torch.inference_mode():
        for source_batch in loader:
            batch = dict(source_batch)
            y_true = batch.pop("labels")
            model_inputs = {
                key: value.to(device)
                for key, value in batch.items()
            }
            logits.append(model(**model_inputs).logits.cpu().numpy())
            labels.append(y_true.numpy())
    return np.concatenate(logits), np.concatenate(labels)


def _artifact_hashes(root: str) -> dict[str, str]:
    hashes = {}
    for directory, subdirectories, filenames in os.walk(root):
        subdirectories.sort()
        for filename in sorted(filenames):
            path = os.path.join(directory, filename)
            relative = os.path.relpath(path, root).replace(os.sep, "/")
            hashes[relative] = sha256_file(path)
    return hashes


def run(args: argparse.Namespace) -> dict:
    device = "cuda" if torch.cuda.is_available() else "cpu"
    precision = getattr(args, "precision", "fp32")
    pilot = getattr(args, "pilot", False)
    mixed_precision = precision == "fp16"
    if mixed_precision and device != "cuda":
        raise RuntimeError("FP16 training requires a GPU accessible to PyTorch")
    set_seed(args.seed)
    if device == "cuda":
        torch.cuda.reset_peak_memory_stats()
    tokenizer = AutoTokenizer.from_pretrained(
        args.base_model,
        revision=args.base_model_revision,
        local_files_only=True,
    )
    prepared = prepare_development_run(
        data_manifest_path=args.data_manifest,
        training_path=args.train,
        validation_path=args.validation,
        output_directory=args.out,
        configuration=args.configuration,
        seed=args.seed,
        base_model_identifier=args.base_model,
        base_model_revision=args.base_model_revision,
        tokenizer=tokenizer,
        repo_root=args.repo_root,
        precision=precision,
        code_state=(
            {
                "source_file_sha256": {
                    path.name: sha256_file(path)
                    for path in sorted(Path(__file__).resolve().parent.glob("*.py"))
                },
            }
            if pilot else getattr(args, "recorded_code_state", None)
        ),
    )
    hyperparameters = TRAINING_CONFIGS[args.configuration]
    model = AutoModelForSequenceClassification.from_pretrained(
        args.base_model,
        revision=args.base_model_revision,
        num_labels=len(LABELS),
        id2label={
            index: label for index, label in enumerate(LABELS)
        },
        label2id={
            label: index for index, label in enumerate(LABELS)
        },
        local_files_only=True,
    ).to(device)

    print("Encoding training and validation records", flush=True)
    train_dataset = EmailDataset(
        prepared.training_serialisations,
        [row.label for row in prepared.training],
        tokenizer,
        prepared.token_allocation,
    )
    validation_dataset = EmailDataset(
        prepared.validation_serialisations,
        [row.label for row in prepared.validation],
        tokenizer,
        prepared.token_allocation,
    )
    train_loader = DataLoader(
        train_dataset,
        batch_size=hyperparameters["batch_size"],
        shuffle=True,
    )
    validation_loader = DataLoader(
        validation_dataset,
        batch_size=hyperparameters["batch_size"],
    )
    optimiser = torch.optim.AdamW(
        model.parameters(),
        lr=hyperparameters["learning_rate"],
    )
    scaler = torch.amp.GradScaler("cuda", enabled=mixed_precision, init_scale=1024.0)
    weights = prepared.run_config["training_class_balance"]["weights"]
    loss_function = torch.nn.CrossEntropyLoss(
        weight=torch.tensor([weights[label] for label in LABELS], device=device),
        reduction="none",
    )
    total_steps = len(train_loader) * hyperparameters["epochs"]
    warmup_steps = int(hyperparameters["warmup_ratio"] * total_steps)
    scheduler = get_linear_schedule_with_warmup(
        optimiser,
        warmup_steps,
        total_steps,
    )

    epoch_results = []
    selected_state = None
    selected_epoch_number = None
    optimiser.zero_grad(set_to_none=True)
    print(f"Training on {device} with {precision}", flush=True)
    for epoch in range(1, hyperparameters["epochs"] + 1):
        model.train()
        running_loss = 0.0
        skipped_updates = 0
        training_started = time.perf_counter()
        for batch in train_loader:
            model_inputs = {
                key: value.to(device)
                for key, value in batch.items()
            }
            labels = model_inputs.pop("labels")
            with torch.autocast(
                device_type=device, dtype=torch.float16, enabled=mixed_precision
            ):
                logits = model(**model_inputs).logits
                loss = loss_function(logits, labels).mean()
            scaler.scale(loss).backward()
            previous_scale = scaler.get_scale()
            scaler.unscale_(optimiser)
            torch.nn.utils.clip_grad_norm_(
                model.parameters(),
                hyperparameters["gradient_clip_norm"],
                error_if_nonfinite=not mixed_precision,
            )
            scaler.step(optimiser)
            scaler.update()
            if scaler.get_scale() < previous_scale:
                skipped_updates += 1
            else:
                scheduler.step()
                running_loss += float(loss.item())
            optimiser.zero_grad(set_to_none=True)
        completed_updates = len(train_loader) - skipped_updates
        if not completed_updates:
            raise RuntimeError(f"FP16 overflow skipped every optimiser update in epoch {epoch}")
        training_seconds = time.perf_counter() - training_started

        validation_logits, validation_y = collect_logits(
            model,
            validation_loader,
            device,
        )
        validation_probs = softmax(validation_logits)
        validation_metrics = per_class_metrics(
            validation_y,
            validation_probs.argmax(axis=1),
            LABELS,
        )
        epoch_results.append(
            {
                "epoch": epoch,
                "mean_training_loss": running_loss / completed_updates,
                "skipped_optimiser_updates": skipped_updates,
                "training_seconds": training_seconds,
                "mean_seconds_per_update": training_seconds / completed_updates,
                "validation_macro_f1": validation_metrics["macro_f1"],
                "validation_nll": negative_log_likelihood(
                    validation_probs,
                    validation_y,
                ),
                "validation_metrics": validation_metrics,
            }
        )
        print(
            f"Epoch {epoch}: {completed_updates} updates, "
            f"{training_seconds / completed_updates:.3f} seconds/update, "
            f"{skipped_updates} skipped, validation macro-F1 {validation_metrics['macro_f1']:.4f}",
            flush=True,
        )
        if not pilot and select_epoch(epoch_results)["epoch"] == epoch:
            selected_state = copy.deepcopy(
                {
                    name: tensor.detach().cpu()
                    for name, tensor in model.state_dict().items()
                }
            )
            selected_epoch_number = epoch

    if pilot:
        result = {
            "status": "development_pilot",
            "precision": precision,
            "run_config_sha256": sha256_file(os.path.join(args.out, "run_config.json")),
            "device": torch.cuda.get_device_name() if device == "cuda" else device,
            "cuda": torch.version.cuda,
            "hip": torch.version.hip,
            "peak_allocated_mib": (
                round(torch.cuda.max_memory_allocated() / 2**20) if device == "cuda" else None
            ),
            "peak_reserved_mib": (
                round(torch.cuda.max_memory_reserved() / 2**20) if device == "cuda" else None
            ),
            "epochs": epoch_results,
        }
        write_json_exclusive(os.path.join(args.out, "pilot_result.json"), result)
        return result

    selected_epoch = select_epoch(epoch_results)
    if (
        selected_state is None
        or selected_epoch_number != selected_epoch["epoch"]
    ):
        raise RuntimeError("selected epoch state was not retained")
    model.load_state_dict(selected_state)
    candidate_model_directory = os.path.join(args.out, "candidate_model")
    model.save_pretrained(candidate_model_directory)
    tokenizer.save_pretrained(candidate_model_directory)
    write_json_exclusive(
        os.path.join(candidate_model_directory, "token_allocation.json"),
        prepared.token_allocation.to_dict(),
    )
    result = {
        "schema_version": "fyp-development-run-result-v1",
        "protocol_id": prepared.run_config["protocol_id"],
        "run_config_sha256": sha256_file(
            os.path.join(args.out, "run_config.json")
        ),
        "configuration": args.configuration,
        "seed": args.seed,
        "device": device,
        "gpu_name": torch.cuda.get_device_name() if device == "cuda" else None,
        "peak_reserved_mib": (
            round(torch.cuda.max_memory_reserved() / 2**20) if device == "cuda" else None
        ),
        "precision": precision,
        "epochs": epoch_results,
        "selected_epoch": selected_epoch,
        "candidate_model_files": _artifact_hashes(
            candidate_model_directory
        ),
        "status": "development_candidate_not_frozen",
    }
    write_json_exclusive(
        os.path.join(args.out, "run_result.json"),
        result,
    )
    return result


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--data-manifest", required=True)
    parser.add_argument("--train", required=True)
    parser.add_argument("--validation", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument(
        "--configuration",
        required=True,
        choices=tuple(TRAINING_CONFIGS),
    )
    parser.add_argument(
        "--seed",
        required=True,
        type=int,
        choices=TRAINING_SEEDS,
    )
    parser.add_argument("--base-model", default=BASE_MODEL)
    parser.add_argument("--precision", choices=TRAINING_PRECISIONS, default="fp32")
    parser.add_argument("--pilot", action="store_true", help="Save diagnostics without model weights.")
    parser.add_argument("--base-model-revision", required=True)
    parser.add_argument(
        "--repo-root",
        default=os.path.dirname(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        ),
    )
    return parser.parse_args(argv)


def main() -> None:
    result = run(parse_args())
    if result["status"] == "development_pilot":
        print(json.dumps(result, indent=2))
        return
    selected = result["selected_epoch"]
    print(
        "development candidate saved; "
        f"epoch={selected['epoch']} "
        f"validation_macro_f1={selected['validation_macro_f1']:.4f} "
        f"validation_nll={selected['validation_nll']:.4f}"
    )
    print("No final-test data was accessed and no model policy was frozen.")


if __name__ == "__main__":
    main()
