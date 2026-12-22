"""Measure DistilBERT training time and memory on synthetic token batches."""

import argparse
import json
import platform
import statistics
import time

import torch
from transformers import AutoModelForSequenceClassification, __version__ as transformers_version


BASE_MODEL = "distilbert-base-uncased"
BASE_REVISION = "12040accade4e8a0f71eabdb258fecc2e7e948be"
BATCH_SIZE = 16
SEQUENCE_LENGTH = 512


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--device", choices=("cuda", "cpu"), default="cuda")
    parser.add_argument("--precision", choices=("fp32", "fp16"), default="fp32")
    parser.add_argument("--micro-batch", type=int, choices=(1, 2, 4, 8, 16), default=BATCH_SIZE)
    parser.add_argument("--warmup", type=int, default=5)
    parser.add_argument("--steps", type=int, default=25)
    parser.add_argument("--offline", action="store_true", help="Load the base model from cache.")
    args = parser.parse_args()
    if args.warmup < 0 or args.steps < 1:
        parser.error("--warmup must be non-negative and --steps must be positive")
    use_gpu = args.device == "cuda"
    if use_gpu and not torch.cuda.is_available():
        parser.error(
            f"PyTorch cannot access a GPU (torch {torch.__version__}, "
            f"CUDA {torch.version.cuda}, HIP {torch.version.hip}). "
            "Check the driver and GPU-enabled PyTorch installation."
        )
    mixed_precision = args.precision == "fp16"
    if mixed_precision and not use_gpu:
        parser.error("The FP16 benchmark requires a GPU")

    torch.manual_seed(20260726)
    device = torch.device(args.device)
    if use_gpu:
        torch.cuda.reset_peak_memory_stats(device)
    model = AutoModelForSequenceClassification.from_pretrained(
        BASE_MODEL, revision=BASE_REVISION, num_labels=3, local_files_only=args.offline,
    ).to(device)
    model.train()
    optimiser = torch.optim.AdamW(model.parameters(), lr=2e-5)
    loss_fn = torch.nn.CrossEntropyLoss(weight=torch.ones(3, device=device), reduction="none")
    scaler = torch.amp.GradScaler("cuda", enabled=mixed_precision, init_scale=1024.0)
    accumulation_steps = BATCH_SIZE // args.micro_batch
    input_ids = torch.randint(
        model.config.vocab_size, (BATCH_SIZE, SEQUENCE_LENGTH), dtype=torch.long,
    )
    attention_mask = torch.ones_like(input_ids)
    attention_mask[1::2, -1] = 0
    labels = torch.arange(BATCH_SIZE) % 3
    batches = list(zip(
        input_ids.split(args.micro_batch),
        attention_mask.split(args.micro_batch),
        labels.split(args.micro_batch),
    ))

    times = []
    skipped_updates = 0
    for step in range(args.warmup + args.steps):
        start = time.perf_counter()
        optimiser.zero_grad(set_to_none=True)
        for ids, mask, targets in batches:
            ids, mask, targets = ids.to(device), mask.to(device), targets.to(device)
            with torch.autocast(device_type=device.type, dtype=torch.float16, enabled=mixed_precision):
                logits = model(input_ids=ids, attention_mask=mask).logits
                loss = loss_fn(logits, targets).mean() / accumulation_steps
            scaler.scale(loss).backward()
        scale = scaler.get_scale()
        scaler.unscale_(optimiser)
        torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0, error_if_nonfinite=not mixed_precision)
        scaler.step(optimiser)
        scaler.update()
        if use_gpu:
            torch.cuda.synchronize(device)
        if step >= args.warmup:
            times.append(time.perf_counter() - start)
            skipped_updates += scaler.get_scale() < scale
    if skipped_updates:
        raise RuntimeError(f"FP16 overflow skipped {skipped_updates} measured optimiser updates")

    result = {
        "device": torch.cuda.get_device_name(device) if use_gpu else "CPU",
        "python": platform.python_version(),
        "torch": torch.__version__,
        "cuda": torch.version.cuda,
        "hip": torch.version.hip,
        "transformers": transformers_version,
        "model_revision": BASE_REVISION,
        "precision": args.precision,
        "tokens": SEQUENCE_LENGTH,
        "effective_batch": BATCH_SIZE,
        "micro_batch": args.micro_batch,
        "accumulation_steps": accumulation_steps,
        "warmup_steps": args.warmup,
        "measured_steps": len(times),
        "mean_seconds_per_update": round(statistics.mean(times), 4),
        "median_seconds_per_update": round(statistics.median(times), 4),
    }
    if use_gpu:
        result.update(
            total_gpu_mib=round(torch.cuda.get_device_properties(device).total_memory / 2**20),
            peak_allocated_mib=round(torch.cuda.max_memory_allocated(device) / 2**20),
            peak_reserved_mib=round(torch.cuda.max_memory_reserved(device) / 2**20),
        )
    print(json.dumps(result, indent=2, allow_nan=False))


if __name__ == "__main__":
    main()
