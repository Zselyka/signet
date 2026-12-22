# Signet — Offline Phishing Detection & AI-Text Resemblance Analysis System

<!-- gkh-badges -->
[![CI](https://github.com/Zselyka/signet/actions/workflows/ci.yml/badge.svg)](https://github.com/Zselyka/signet/actions/workflows/ci.yml) [![Release](https://img.shields.io/github/v/release/Zselyka/signet?style=flat-square&color=1F4E79)](https://github.com/Zselyka/signet/releases) [![License: MIT](https://img.shields.io/badge/License-MIT-374151.svg?style=flat-square)](./LICENSE) ![Python](https://img.shields.io/badge/Python-3.12%20%7C%20DistilBERT%20%7C%20Ollama-3776AB?style=flat-square) [![Writeup](https://img.shields.io/badge/Case%20Study-khgan.com-1F4E79?style=flat-square)](https://khgan.com/writing/signet-offline-phishing-ai-resemblance/)

> **Companion Technical Case Study**: [Signet — Offline Phishing & AI-Text Resemblance Architecture](https://khgan.com/writing/signet-offline-phishing-ai-resemblance/) · **Security Policy**: [`SECURITY.md`](./SECURITY.md)

**Signet** is a locally deployable, privacy-preserving email triage system built for my B.Sc. (Hons) Computer Science (Cybersecurity) Final Year Project at Asia Pacific University (APU). It analyzes pasted emails and RFC 5322 `.eml` files entirely on localhost—zero cloud AI APIs, zero outbound telemetry, and cryptographic verdict invariance.

---

## Architecture: Two-Stage Offline Pipeline

```text
  Pasted Text / .eml Upload / Gmail & Outlook Web (Chrome MV3 Shadow DOM)
                                  │
                                  ▼
   ┌────────────────────────────────────────────────────────────────────┐
   │  Stage 1 — Frozen Fine-Tuned DistilBERT (TC-1, Offline CPU/FP32)   │
   │  • 13-file SHA-256 freeze_manifest.json verified at startup        │
   │  • Temperature Scaling (T = 1.20, ECE -58.5%)                      │
   │  • Asymmetric cost policy: legit >= 0.80 | phish >= 0.50 | abst.   │
   │  • Non-Latin script guard -> uncertain/manual review               │
   └──────────────────────────────┬─────────────────────────────────────┘
                                  │  Verdict FROZEN + SHA-256 sealed
                                  ▼
   ┌────────────────────────────────────────────────────────────────────┐
   │  Stage 2 — Optional Local Llama 3.1 8B Commentary (Ollama)         │
   │  • Strictly bound to 127.0.0.1:11434 (proxy-stripped, no redirect) │
   │  • Defensive grounded prompt (0% refusal across warm benchmarks)   │
   │  • Cannot mutate Stage 1 verdict or claim DistilBERT internals     │
   └────────────────────────────────────────────────────────────────────┘
```

> **Epistemic Boundary**: *AI-text resemblance* reflects statistical similarity to corpus proxy groups and is **never** proof of human vs. LLM authorship. `uncertain/manual review` is an operating-threshold abstention outcome—not a fourth predicted class—and all three calibrated probabilities remain visible.

---

## Verified Evaluation Highlights

### 1. Sealed Pooled Test & Leave-One-Generator-Out Transfer (`242,076` Deduplicated Emails)

Trained on `169,231` / validated on `36,493` / evaluated once on sealed splits (`TC-1`, seed `20260726`, subject+body-only Protocol v3):

| Evaluation Split | Test `n` | Policy Macro-F1 | Higher-Resemblance Recall | Lower-Resemblance Recall | Binary ROC-AUC | Manual Reviews |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Pooled Sealed Test** (`T = 1.20`) | `36,352` | **`0.9808`** | **`99.72%`** (`359/360`) | `93.63%` (`191/204`) | **`0.9998`** | `2` (`99.99%` cov.) |
| **Holdout: Unseen GPT-4.1** (`T = 1.75`) | `31,274` | `0.9877` | **`99.58%`** (`478/480`) | `95.64%` (`351/367`) | `0.99996` | `4` |
| **Holdout: Unseen DeepSeek 3.2** (`T = 2.00`) | `31,274` | `0.9791` | **`95.83%`** (`460/480`) | `94.55%` (`347/367`) | `0.9998` | `20` |
| **Holdout: Unseen Llama 3.3 70B** (`T = 1.45`) | `31,274` | `0.9848` | **`99.17%`** (`476/480`) | `95.37%` (`350/367`) | `0.9998` | `0` |

- **Probability Calibration**: Validation-fitted Temperature Scaling reduced pooled test ECE by **58.5%** (`0.000473 -> 0.000196`) and `outer-deepseek` test ECE by **72.8%** (`0.001358 -> 0.000369`), while `0.95` abstention cut silent DeepSeek misses from `15` to `6`.
- **Recent Real-Time Offline Evaluation (`n = 12` emails)**: **`100.0%` covered phishing recall (`5/5`, zero false negatives)**, 1 borderline advance-fee scam safely routed to `uncertain/manual review` (`P(legit) = 0.5249 < 0.80`), `479 ms` median Stage 1 latency, `12/12` SHA-256 verdict invariance verified, and candidly reported temporal-shift false positives (`3/6` modern automated Gmail notifications vs. early-2000s legitimate corpora).

### 2. Dual-Host Hardened Offline Docker Deployment (`read_only` + `cap_drop: [ALL]`)

| Host Architecture | Stage 1 Median / p95 (CPU) | Stage 2 Warm Median (Llama 3.1 8B Q2_K) | Combined Footprint |
| :--- | :---: | :---: | :---: |
| **Linux ARM64 (4 OCPU)** | `820.9 ms` / `902.1 ms` | `8.55 s` (`2.55 tok/s`, `0` refusals) | `6.24 GiB` inspected |
| **Windows 11 Pro x64 (12 threads)** | **`279.2 ms`** / `300.4 ms` | **`2.97 s`** (`10.80 tok/s`, `0` refusals) | `12.95 GiB` inspected |

### 3. Three Surfaces & `234/234` Automated Verification Tests

- **Core Streamlit Analyst Workbench** (`system/src/app.py`) — Warm-graphite dark analyst UI, pasted text + `.eml` header forensics, telemetry disabled.
- **Signet Desktop Workbench (Electron `43.9.0`)** (`system/desktop/`) — 6 views (`Triage`, RAM-only `History`, `Extension`, `Environment`, redacted `Logs`, `Settings`), defanged link inspector, SHA-256 invariance proof disclosure.
- **Chrome Manifest V3 Webmail Extension** (`system/extension/chrome-mv3/`) — Closed Shadow DOM triage bar for Gmail & Outlook Web with active-container sender binding, authenticated `127.0.0.1` loopback bridge (`SIGNET1:` 1-click pairing).

---

## Quick Start (Linux / macOS / Windows 11)

### 1. Fetch & SHA-256 Verify Frozen TC-1 Weights (`255 MiB`)

The `model.safetensors` weight file is distributed as a verified [`v1.0.0` GitHub Release asset](https://github.com/Zselyka/signet/releases/tag/v1.0.0) so cloning stays lightweight (~5 MiB):

```bash
python3 scripts/fetch_frozen_weights.py
```

### 2. Run the Offline Streamlit Workbench

```bash
python3 -m venv system/.venv
system/.venv/bin/python -m pip install -r system/requirements.txt

PHISHING_FREEZE_MANIFEST=system/data/deployment/classifier/freeze_manifest.json HF_HUB_OFFLINE=1 TRANSFORMERS_OFFLINE=1 system/.venv/bin/python -m streamlit run system/src/app.py
```

### 3. Optional: Local Llama Commentary, Electron Desktop, Chrome MV3 & Offline Docker

- **Local Llama Commentary**: Install [Ollama](https://ollama.com/), pull `ollama pull llama3.1:8b-instruct-q2_K`, and enable **Local Llama commentary** in the UI.
- **Windows 11 One-Click Launchers**: Run `1-Setup-Windows11.cmd` through `5-Run-Tests.cmd` (see [`system/win11/README_WINDOWS11.md`](./system/win11/README_WINDOWS11.md)).
- **Hardened 3-Container Offline Docker Stack**: See [`system/docker/README.md`](./system/docker/README.md) (`app` + `ollama` + `nginx`, `internal: true` analysis network).
- **Synthetic Demo Fixtures**: Test immediately with RFC 2606 `.eml` files in [`deliverables/demo-pack/`](./deliverables/demo-pack/).

---

## Repository Structure

| Path | Description |
| :--- | :--- |
| `system/src/` | Core classifier (`classifier.py`), verdict-freezing pipeline (`pipeline.py`), bounded `.eml` parser (`email_input.py`), loopback Ollama client (`commentary.py`), training/calibration/evaluation runners, and Streamlit workbench (`app.py`) |
| `system/data/deployment/classifier/` | Frozen TC-1 tokenizer, config, calibration (`T = 1.20`), run provenance, and 13-file SHA-256 `freeze_manifest.json` |
| `system/docker/` | Hardened 3-container offline Docker Compose stack (`read_only`, `cap_drop: [ALL]`, isolated internal network) & dual-host benchmark harness |
| `system/desktop/` | Electron `43.9.0` desktop workbench, preflight diagnostics, and 35 automated tests |
| `system/extension/` | Chrome Manifest V3 extension (Gmail & Outlook Web) + stdlib authenticated `127.0.0.1` loopback bridge + 31 security/DOM tests |
| `system/tests/` | Automated unit, integration, UI, calibration, corpus-preparation, and deployment regression test suites |
| `scripts/fetch_frozen_weights.py` | Downloads & SHA-256 verifies `model.safetensors` from Release `v1.0.0` |
| `tools/run_realtime_email_eval.py` | Offline real-time email evaluation harness |
| `deliverables/demo-pack/` | Synthetic RFC 2606 `.eml` fixtures & borderline abstention paste snippets |
