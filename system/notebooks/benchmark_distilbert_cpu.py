# -*- coding: utf-8 -*-
"""CPU inference benchmark for DistilBERT on the development machine.

Addresses the Table 19 limitation: "The feasibility of running the classifier
... on common local hardware has not been evaluated ... can only be addressed
through specific measurements."

Measures model load time, single-message latency (batch 1) at three sequence
lengths, and small-batch throughput, using distilbert-base-uncased with a
3-class sequence-classification head (untrained head - identical compute cost
to the fine-tuned model). Run: py benchmark_distilbert_cpu.py
"""
import json
import os
import platform
import statistics
import time

import psutil
import torch
from transformers import AutoModelForSequenceClassification, AutoTokenizer

MODEL = "distilbert-base-uncased"
SAMPLE = (
    "Dear customer, we detected unusual sign-in activity on your account. "
    "To avoid suspension you must verify your details within 24 hours by "
    "opening the secure link below and confirming your password and billing "
    "information. Failure to comply will result in permanent closure. "
) * 8  # long enough to fill 512 tokens when repeated


def bench(fn, warmup=3, runs=30):
    for _ in range(warmup):
        fn()
    times = []
    for _ in range(runs):
        t0 = time.perf_counter()
        fn()
        times.append(time.perf_counter() - t0)
    return {
        "mean_ms": round(statistics.mean(times) * 1000, 1),
        "p50_ms": round(statistics.median(times) * 1000, 1),
        "p95_ms": round(sorted(times)[int(len(times) * 0.95) - 1] * 1000, 1),
    }


def main():
    proc = psutil.Process()
    rss0 = proc.memory_info().rss

    t0 = time.perf_counter()
    tok = AutoTokenizer.from_pretrained(MODEL)
    model = AutoModelForSequenceClassification.from_pretrained(MODEL, num_labels=3)
    model.eval()
    load_s = time.perf_counter() - t0
    rss_model = proc.memory_info().rss

    results = {
        "machine": {
            "cpu": platform.processor(),
            "physical_cores": psutil.cpu_count(logical=False),
            "logical_cores": psutil.cpu_count(logical=True),
            "ram_gb": round(psutil.virtual_memory().total / 2**30, 1),
            "os": platform.platform(),
            "python": platform.python_version(),
            "torch": torch.__version__,
            "torch_threads": torch.get_num_threads(),
        },
        "model": MODEL,
        "load_time_s": round(load_s, 1),
        "model_ram_mb": round((rss_model - rss0) / 2**20),
        "latency": {},
        "throughput": {},
    }

    with torch.inference_mode():
        for seq_len in (128, 256, 512):
            enc = tok(SAMPLE, truncation=True, max_length=seq_len,
                      padding="max_length", return_tensors="pt")
            results["latency"][f"seq{seq_len}_batch1"] = bench(lambda: model(**enc))

        for batch in (8, 16):
            enc = tok([SAMPLE] * batch, truncation=True, max_length=256,
                      padding="max_length", return_tensors="pt")
            r = bench(lambda: model(**enc), warmup=2, runs=10)
            r["emails_per_s"] = round(batch / (r["mean_ms"] / 1000), 1)
            results["throughput"][f"seq256_batch{batch}"] = r

    results["peak_ram_mb"] = round(proc.memory_info().rss / 2**20)
    out = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                       "benchmark_distilbert_cpu_results.json")
    with open(out, "w") as f:
        json.dump(results, f, indent=2)
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
