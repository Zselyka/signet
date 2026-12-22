# Real-Time Email Offline Evaluation Guide

This folder contains the metadata template and instructions for running an offline accuracy test on at least 10 genuine recent emails using the frozen `TC-1` DistilBERT analysis pipeline (`tools/run_realtime_email_eval.py`).

No personal emails, raw message contents, or fabricated evaluation outcomes are stored in this repository.

## Methodological Scope and Label Policy

External real-time emails do not carry a verifiable ground-truth AI authorship label. Accuracy is therefore evaluated strictly on the binary phishing versus legitimate dimension:

- `legitimate email` maps to predicted binary `legitimate`.
- `phishing with lower AI-text resemblance` maps to predicted binary `phishing`.
- `phishing with higher AI-text resemblance` maps to predicted binary `phishing`.
- `uncertain/manual review` is an abstention outcome, not a fourth class.

The harness reports both covered accuracy (`(TP + TN) / covered`, excluding abstentions) and strict overall accuracy (`(TP + TN) / valid`, conservatively treating abstentions as not correct), alongside observational counts of all three exact research labels. AI-text resemblance reflects similarity to training groups and is not proof of authorship.

## Recommended Sample Selection

1. Collect at least 10 genuine recent emails received outside the repository training pipeline.
2. Aim for a balanced mix where available, for example 5 or more legitimate emails (university notices, receipts, newsletters, project correspondence) and 5 or more genuine phishing or spam lure emails (credential-reset lures, parcel delivery scams, fake invoice notices).
3. Use predominantly English emails for the primary accuracy check. Predominantly non-Latin script messages are intentionally routed to `uncertain/manual review` by the English-only pipeline guard.
4. Exclude all messages drawn from Enron, Nazario, Gutierrez, other benchmark corpora, or the synthetic files under `deliverables/demo-pack/`.

## Step 1: Export Genuine Emails Locally

Save each email as `.eml` (preferred, preserves full MIME headers for optional Stage-2 commentary observations) or as a UTF-8 `.txt` file (with an optional `Subject:` header on the first line):

- **Gmail (web):** Open the email, open the three-dot menu, choose **Show original**, and click **Download original** to save a `.eml` file.
- **Outlook / Thunderbird:** Open or select the email and save or export it in `.eml` format.
- **Plain-text fallback (`.txt`):** Create a UTF-8 text file beginning with `Subject: <subject line>` on the first line followed by the message body on subsequent lines.


## Step 2: Prepare `labels.csv`

Copy [labels.template.csv](labels.template.csv) to `system/data/incoming/realtime_eval/labels.csv`, then delete and replace the two synthetic RFC 2606 placeholder rows (`EXAMPLE-01` and `EXAMPLE-02`) with one row per genuine email (`RT-01`, `RT-02`, and so on). The harness refuses to run if any `EXAMPLE-*` identifier or `REPLACE_ME_*` filename remains.

Required columns (do not add extra columns such as sender addresses):

| Column | Rule | Example |
| --- | --- | --- |
| `sample_id` | Unique short ASCII identifier (letters, digits, `.`, `_`, `-`; avoid 8+ digit runs or date-numeric IDs) | `RT-01` |
| `filename` | Relative path to `.eml` or `.txt` inside `--input-dir` (no `..` traversal or symlinks) | `rt01_notice.eml` |
| `received_date` | Valid ISO calendar date (`YYYY-MM-DD`) | `2026-12-11` |
| `source_category` | Generic anonymised provenance description | `Personal inbox: university notice` |
| `true_binary_label` | Strictly `legitimate` or `phishing` (case-insensitive) | `legitimate` |
| `redacted_subject_summary` | Short author-written anonymised topic summary containing no names, addresses, links, or ID numbers | `Semester exam timetable update` |

## Step 3: Run the Offline Evaluation

By default the script auto-detects the frozen deployment manifest at `system/data/deployment/classifier/freeze_manifest.json` (verified by SHA-256 against all pinned artefact links, temperature `1.20`, thresholds `0.80 / 0.50 / 0.00`).

### Stage-1 classifier pass (recommended default, fast, fully offline)

Linux / WSL (from repository root):

```bash
system/.venv/bin/python tools/run_realtime_email_eval.py \
  --labels-csv system/data/incoming/realtime_eval/labels.csv \
  --input-dir system/data/incoming/realtime_eval \
  --output-dir system/data/work/realtime_eval_out \
  --strict-min-samples
```

Windows PowerShell (from repository root):

```powershell
system\.venv\Scripts\python.exe tools\run_realtime_email_eval.py `
  --labels-csv system\data\incoming\realtime_eval\labels.csv `
  --input-dir system\data\incoming\realtime_eval `
  --output-dir system\data\work\realtime_eval_out `
  --strict-min-samples
```

### Stage-1 plus Stage-2 local Ollama commentary

Ensure the local Ollama loopback service (`http://localhost:11434`) is running with the intended local model tag (for example `llama3.1:8b-instruct-q2_K`, which matches `system/data/deployment/ollama/`, or `llama3.1:8b`), then pass `--with-commentary`:

```bash
system/.venv/bin/python tools/run_realtime_email_eval.py \
  --labels-csv system/data/incoming/realtime_eval/labels.csv \
  --input-dir system/data/incoming/realtime_eval \
  --output-dir system/data/work/realtime_eval_out \
  --with-commentary \
  --commentary-model llama3.1:8b-instruct-q2_K \
  --strict-min-samples
```

Useful optional flags:

- `--manifest <path>`: specify an explicit `freeze_manifest.json` path (otherwise `PHISHING_FREEZE_MANIFEST` or `system/data/deployment/classifier/freeze_manifest.json` is used).
- `--min-samples <n>`: override the minimum valid sample threshold (default `10`). Without `--strict-min-samples`, runs below the threshold still emit outputs with `meets_min_samples: false` and a clear warning banner.

## Generated Outputs

Running the command writes three privacy-redacted files into `--output-dir`:

1. `realtime_eval_summary.json`: machine-readable audit record with provenance metadata (UTC timestamp, manifest SHA-256, labels CSV SHA-256, temperature, thresholds), confusion matrix, covered and strict overall accuracy, latency summary, observational three-class counts, and per-sample records anchored by `file_sha256`.
2. `realtime_eval_results.csv`: flat per-sample evaluation table without raw email contents or filenames.
3. `realtime_eval_table.md`: thesis-ready Markdown tables formatted in British English with `%`, `email`, exact label names, privacy notice, and provenance footer.

## Privacy and Fail-Closed Safeguards

- The harness disables Hugging Face network access (`HF_HUB_OFFLINE=1`, `TRANSFORMERS_OFFLINE=1`, `HF_HUB_DISABLE_TELEMETRY=1`) and performs no outbound calls. When `--with-commentary` is enabled, `system/src/commentary.py` enforces a loopback-only Ollama endpoint.
- The script fails closed if the freeze manifest is missing or tampered with, if the classifier is in untrained placeholder mode, if a frozen Stage-1 classification SHA-256 changes during commentary, or if `labels.csv` contains invalid labels, duplicate IDs, unexpected columns, template placeholder rows, symlinks, or path traversal outside `--input-dir`.
- Raw email bodies, headers (`Subject`, `From`, `To`, `Reply-To`), links, sender addresses, and original filenames are never written to any output artefact. Each `source_category` and `redacted_subject_summary` entry is additionally scrubbed for email addresses, URLs, IPv4 addresses, Malaysian NRIC patterns (`######-##-####`), and digit strings of 8 or more digits (while preserving ISO dates `YYYY-MM-DD`).
- Always review the generated Markdown, CSV, and JSON files manually before inserting figures into the thesis or copying redacted outputs outside `system/data/work/`, to confirm that no personal names or organisation identifiers remain in your authored summaries.

## Running the Unit Tests

```bash
system/.venv/bin/python system/tests/test_realtime_eval.py
```

## Completed Evaluation Run (2026-12-13)

A strictly offline 12-email real-time evaluation was completed on `2026-12-13T05:49:59Z` using the frozen `TC-1` manifest (`T = 1.20`, thresholds `0.80 / 0.50 / 0.00`) and local loopback `llama3.1:8b` commentary (`RT-01`–`RT-06` legitimate from user-authorised Gmail inbox, Nov–Dec 2026; `RT-07`–`RT-12` phishing from independent public honeypot `rf-peixoto/phishing_pot` commit `9bd4695f98`, Oct 2026, `CC-BY-NC-4.0`).

- **Results:** `12/12` valid evaluated (`0` errors), `91.7%` coverage (`11` covered, `1` abstained to `uncertain/manual review`), **72.7%** covered binary accuracy (`8/11`; `TP=5, TN=3, FP=3, FN=0`), **66.7%** strict overall binary accuracy (`8/12`), **100.0%** covered phishing recall (`5/5`), **62.5%** covered phishing precision (`5/8`), **50.0%** covered legitimate specificity (`3/6`), median Stage-1 latency `479.0 ms`, and `12/12` local Llama commentary runs with verified SHA-256 frozen-verdict invariance.
- **Redacted outputs archived here (zero raw email text, headers, addresses, links, or original filenames):**
  - [realtime_eval_summary.json](realtime_eval_summary.json) (SHA-256 `ed497394a78c84534205fae49f4754e2bbc4b17270ff8eaf960bbed40025f185`)
  - [realtime_eval_results.csv](realtime_eval_results.csv) (SHA-256 `4959b576d6389886ec3b98c471c3ff92c67b57a0760efe053f008837e843055d`)
  - [realtime_eval_table.md](realtime_eval_table.md) (SHA-256 `7a2c6c3d2c5c0be845190ae1783b430c1a01f5aeefcae0fa7df88266450f8017`)

