# system/ — FYP Part 2 implementation

**Status (2026-12-04).** The pooled classifier and all three generator holdouts
have completed evaluation. The dark warm-graphite Streamlit analyst workbench
loads the frozen pooled model and decision policy directly from its verified
manifest (**168/168** core tests across 10 suites including **18/18** UI tests,
plus **66/66** post-core Signet tests across **31/31** bridge and **35/35**
desktop tests = **234/234** non-overlapping automated tests passing, alongside
headless Chromium visual/offline QA). Wave 1 audit remediation hardened empty,
whitespace-only, media-only, and corrupt-base64 `.eml` rejection, loopback proxy
isolation and backslash URL blocking in `commentary.py`, non-Latin script
abstention (`uncertain/manual review` preserving all three class probabilities),
Streamlit `Clear` / active-tab binding / source badge / validation-error cache
reset controls, Extension and Desktop stale-verdict resets, Outlook Web active
container sender binding, and Electron `43.9.0` pinned via
`system/desktop/package-lock.json`. Starting without model configuration opens
the prototype and displays a warning.

records the verified input routes, header evidence, manual review and
commentary failure handling.

T12 offline Docker deployment passed on Linux ARM64 and Windows 11, and was
re-verified on Linux ARM64 after the UI redesign with live local Q2_K
commentary. T13 dual-host offline Docker resource measurements (Linux ARM64 and
Windows 11 Pro x64) and the reproducible Part 2 evidence package
(`deliverables/part2-evidence/`, 81 upstream artefacts verified) are complete.

The 2026-11-23 development audit added training-only class weights and made
DistilBERT input subject/body-only across both input routes. See the

Architecture follows thesis Chapter 2.1.3.4 / Figure 10 and Chapter 2.3:

- **Classifier**: DistilBERT with probabilities for `legitimate email`,
  `phishing with lower AI-text resemblance` and
  `phishing with higher AI-text resemblance`. The decision policy combines
  the phishing probabilities, applies separate legitimate and phishing
  thresholds, then requires a conditional subclass margin. Any unmet
  condition produces `uncertain/manual review`.
- **Commentary**: self-hosted Llama via Ollama (localhost:11434) selects up to
  two observations and one safety step for the frozen verdict. The app
  validates the selection and renders the explanation locally.
- **Interface**: Streamlit with usage telemetry disabled; pasted text or a
  bounded `.eml` upload; verdict, operating confidence, all three
  probabilities, overall phishing probability, thresholds, commentary and
  limitations are presented as separate blocks.
- **Packaging**: Docker Compose for offline local use. See the
  [deployment instructions](docker/README.md).
- **Stack**: Python records, Hugging Face Transformers + PyTorch, requests,
  Streamlit, NumPy and scikit-learn. The approved implementation protocol does
  not add pandas without a concrete need and separate dependency approval.

## Layout

| Path | Contents |
|------|----------|
| `src/email_input.py` | bounded pasted-text and `.eml` parsing into `EmailEvidence` (Figure 1 scope: header evidence only from `.eml`) |
| `src/classifier_input.py` | corpus and classifier serialisation, v1 staging reconstruction, and train-only token allocation |
| `src/audit_development_corpus.py` | pooled development class balance, majority baseline and header-only baseline |
| `src/experiment_runner.py` | explicit development loaders, registered configurations, full-hash artifacts, deterministic selection and sealed-test guard |
| `src/train.py` | one-configuration and one-seed train/validation development runner |
| `src/evaluate.py` | validation-only calibration and policy selection plus frozen-policy reporting |
| `src/public_corpus_acquisition.py` | offline T3 registry/candidate builder and full-artifact validator |
| `src/secondary_corpus_import.py` | pinned, non-extracting T4 Gutierrez importer and full-reconstruction validator |
| `src/corpus_preparation.py` | disk-backed T5 privacy finalisation, global deduplication, balance, frozen partition builder and full-reconstruction validator |
| `src/classifier.py` | `DistilBertClassifier` — 3 probabilities, temperature, two operating thresholds, subclass margin, abstention, `trained` flag |
| `src/commentary.py` | Ollama client, defensive prompt template, refusal detection |
| `src/pipeline.py` | stage order that enforces the commentary hard boundary |
| `src/app.py` | Streamlit interface |
| `src/cli_demo.py` | one-command end-to-end demo |
| `tests/` | automated pipeline, UI, data/evaluation, experiment-runner, acquisition, secondary-import, corpus-preparation, T13 benchmark and evidence-package tests |
| `extension/` | post-core Signet Chrome Manifest V3 extension (native Gmail & Outlook Web closed Shadow DOM triage bar with active-container sender binding + `SIGNET1:` 1-Click Quick Pair popup with stale-verdict resets), persistent `workbench_config.py`, and stdlib-only authenticated `127.0.0.1` loopback bridge (outside `T0`–`T13` core scope; 31 security and DOM tests) |
| `desktop/` | post-core Signet Electron `43.9.0` (locked via `package-lock.json`) unified desktop workbench (6 views: `Triage`, live RAM-only `History`, `Extension`, `Environment`, live redacted `Logs`, and `Settings`; dual Dark/Light/System theme, collapsible sidebar, stale-verdict resets, static defanged link inspector, SHA-256 invariance proof disclosure, fresh-machine `preflight.py`, zero-config Demo Browser launcher, and Envelope + Seal brand assets; 35 automated tests) |
| `notebooks/` | hardware benchmark script + results |
| `data/` | tracked catalogue plus ignored raw, staging, formal prepared and reconstruction artifacts |

## Run the frozen classifier

```bash
export PHISHING_FREEZE_MANIFEST="$PWD/system/data/training/t7-pooled-2026-11-23/freeze_manifest.json"
system/.venv/bin/python -m streamlit run system/src/app.py
```

Run from the repository root. In PowerShell, use
`$env:PHISHING_FREEZE_MANIFEST = (Resolve-Path 'system/data/training/t7-pooled-2026-11-23/freeze_manifest.json').Path`
and launch `python -m streamlit run system/src/app.py` in the project
environment. Keep the manifest and all linked files in their original relative
locations. The app checks the linked SHA-256 digests at startup and loads the
frozen token allocation, calibration temperature and decision thresholds.

Install dependencies with `python -m pip install -r system/requirements.txt`
when preparing a fresh environment. Local commentary requires Ollama and the
preinstalled `llama3.1:8b` model. The same manifest setting works with
`python system/src/cli_demo.py` for the headless demo.
The interface displays the classification as soon as it is ready. When
**Include local Llama commentary** is selected, progress appears under the
classification while Ollama generates the explanation. The commentary
request allows up to 180 seconds of waiting for the response, including a
cold model load. Clear the checkbox to skip commentary.
The app disables Streamlit file watching to avoid importing unrelated
Transformers modules while serving the interface. Restart Streamlit after
changing the source.

To preflight a training GPU, run the standalone benchmark with a GPU-enabled
PyTorch installation from the repository root:

```
python system/notebooks/benchmark_distilbert_training.py
```

The default is FP32, batch 16 and 512 tokens. The benchmark downloads the
pinned base model on first use and uses synthetic tokens. It reports peak
device memory and steady optimiser update time. Use `--offline` for a
cached model. The benchmark accepts `--precision fp16` for a mixed-precision
trial. If needed, add `--micro-batch 4` to benchmark the effective batch of
16 through accumulation. For GPU development runs, `src/train.py`
accepts `--precision fp16` with the registered batch size of 16.
To measure training on a bounded development sample, `src/train.py --pilot`
reports epoch timing, skipped optimiser updates and peak GPU memory in
`pilot_result.json`.

To prepare the pooled development experiment for the Windows desktop:

```
python system/src/training_package.py build --prepared system/data/prepared --out system/data/training/rx6700xt-pooled-training.zip
```

Extract the ZIP on the desktop and run `run-training.cmd` using the AMD
environment from the pilot. The launcher verifies the package hashes and
defaults to `TC-1`, seed `20260726` and FP16. Use
`--configuration` and `--seed` for other registered combinations.
Each completed run publishes `run_result.json` and
`candidate_model/` under `runs/<configuration>/<seed>/`.

For a generator-holdout package, add `--fold gpt`, `--fold deepseek`
or `--fold llama` to the build command and give each archive its own
output path. Extract each archive to its own directory. Run
`run-training.cmd` there for TC-1, seed `20260726` in FP16. The launcher
defaults to the AMD virtual environment. In a Windows command prompt,
the NVIDIA laptop can set
`set "FYP_PYTHON=%USERPROFILE%\.venv-gpu\Scripts\python.exe"` before launching.
Keep the fold name with each returned run directory. Each archive contains
only its own training and validation records. The three fold policies must
be frozen before opening any outer test. See the

The validation-only candidate command consumes all six registered run
directories and the development package. It verifies the model and input
hashes, reproduces experiment selection and fits calibration on validation
logits. Use a new output directory for each candidate preparation.

```bash
python system/src/prepare_freeze_candidate.py prepare --returned system/data/training/returned --package system/data/training/rx6700xt-pooled-training-2026-11-23.zip --out system/data/training/t7-candidate
python system/src/prepare_freeze_candidate.py infer system/data/training/t7-candidate --device cuda
python system/src/prepare_freeze_candidate.py finalise system/data/training/t7-candidate
```

Use `--device cpu` on a CPU-only host. The resulting
`freeze_candidate.json` is for owner review. The experiment protocol
requires approval of that candidate before the operative freeze.

After owner approval, use `final_evaluation.py freeze` with the
candidate directory, its reviewed SHA-256 and the owner's approval
wording. The `run` subcommand takes the freeze directory and
`--prepared` pointing to the frozen corpus directory. It validates the
freeze and records test access before reading the pooled test records.
The evaluation and completion record are written alongside the freeze.

For the generator holdouts, pass the approved freeze set and its full SHA-256
from the evidence ledger to the local evaluator.

```bash
python system/src/final_evaluation.py run-outer path/to/outer_freeze_set.json --prepared system/data/prepared --freeze-set-sha256 <approved-digest>
```

Use `--verify-only` to check all three model, approval and partition chains
before opening any test. The evaluator runs each pending fold in order, writes
its access record before reading the test records and verifies existing
completed reports before skipping them.

Tests (from the repo root; 2 live commentary tests skip if Ollama is not running):

```bash
system/.venv/bin/python -m unittest discover -s system/tests -p 'test_*.py' -v
system/.venv/bin/python system/extension/test_bridge.py
system/.venv/bin/python system/desktop/test_workbench.py
system/.venv/bin/python system/src/public_corpus_acquisition.py validate
system/.venv/bin/python system/src/secondary_corpus_import.py validate
system/.venv/bin/python system/src/corpus_preparation.py validate
```

## Current automated verification (2026-12-04)

- **Core `system/tests/` (10 suites, 168/168 passed):**
  - `test_pipeline.py`: 33 passed (including empty/whitespace/media-only/strict-base64 `.eml` rejection, non-Latin script abstention preserving all three probabilities, loopback proxy isolation, and 2 live local Ollama tests).
  - `test_app_ui.py`: 18 passed (including `Clear` controls, active-tab binding, source badge, and validation-error cache clearing).
  - `test_data_and_eval.py`: 23 passed.
  - `test_experiment_runner.py`: 22 passed (including synthetic training smoke and sealed-test guards).
  - `test_public_corpus_acquisition.py`: 12 passed.
  - `test_secondary_corpus_import.py`: 6 passed.
  - `test_corpus_preparation.py`: 17 passed (including two byte-identical synthetic constructions and independent validator).
  - `test_benchmark_deployment.py`: 25 passed.
  - `test_evidence_package.py`: 6 passed.
  - `test_commentary_selection.py`: 6 passed (including loopback proxy isolation and backslash URL rejection).
- **Post-core Signet companion suites (2 suites, 66/66 passed, outside core `T0`–`T13` scope):**
  - `system/extension/test_bridge.py`: 31 passed (bridge security, stale-verdict resets, and 12 Node.js Outlook DOM sender-binding scenarios).
  - `system/desktop/test_workbench.py`: 35 passed (Electron `43.9.0` lockfile checks, workbench state resets, and renderer contracts).
- **Grand total (12 non-overlapping suites): 234/234 passed.**
- Complete public ignored-artifact validation: 10 T3-owned sources plus one
  T4 extension, 522,069 public candidate rows,
  of which 521,967 remain candidates and 102 are explicit format/size
  exclusions.
- Complete T4 reconstruction: 4,986 source rows, fifteen model-theme cells
  and 1,800 canonical candidates. Every cell contains 120 candidates and each
  of the three local header profiles occurs 40 times per cell.
- Complete T5 reconstruction: 523,869 records, 242,076 accepted and 281,793
  excluded. The pooled manifest contains 169,231 train, 36,493 validation and
  36,352 test records. GPT, DeepSeek and Llama outer manifests each isolate
  480 held-out-family records in test and zero in development.
- Coverage includes exact labels, the two-level decision policy, non-Latin
  script abstention, all promised split boundaries, per-class policy coverage,
  untouched-test reporting, model-artifact validation, offline model loading,
  controlled `.eml` and strict base64 rejection, loopback proxy isolation,
  stale-verdict resets, and explicit commentary failures.

The 2026-07-26 live Ollama benchmark remains in

The T3 to T5 counts are acquisition and corpus-construction evidence, not
empirical model results. The accepted class supports are strongly imbalanced:
238,602 legitimate, 1,674 lower-resemblance phishing and 1,800
higher-resemblance phishing records. T4 used open secondary data from Gutierrez
et al. (2026b) and made no external generation call; Chapters 3 to 6 of the
active thesis document this approved secondary-corpus route.

## Local analysis boundary

- `classifier.py` uses an installed model directory or existing local Hugging
  Face cache with `local_files_only=True`.
- `commentary.py` rejects non-loopback endpoints and malformed backslash URLs,
  disables environment proxies (`HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`) and
  redirects, and remains fixed at `localhost:11434`.
- The root and `system/.streamlit/config.toml` files bind Streamlit to
  `127.0.0.1`, disable usage telemetry and limit uploads to 5 MB for both
  documented launch directories.
- `email_input.py` independently enforces byte, MIME-part, nesting-depth,
  aggregate-text, per-header, non-empty visible-text (rejecting empty,
  whitespace-only, and media-only `.eml` payloads), and strict base64 decoding
  limits, returning controlled `InputValidationError` states.
- `pipeline.py` routes predominantly non-Latin script inputs to
  `uncertain/manual review` (`decision_reason="unsupported_non_english_script"`)
  while preserving all three calibrated class probabilities.
- Live URLs and attachment content are never fetched by the analysis path.

## Design constraints carried from the thesis (do not relax silently)

The normative Part 2 experiment rules are in
that protocol remains pending work rather than a second approved contract.

1. Commentary can never alter classification — the verdict is computed and
   frozen before the commentary stage runs.
2. Probabilities for all three classes are always displayed. The legitimate
   threshold, phishing threshold and subclass margin are visible. An unmet
   condition becomes `uncertain/manual review`.
3. "AI-text resemblance" is similarity to the training group, never a claim
   about authorship.
4. The configured analysis path uses local model files and makes no external
   content calls. Commentary is restricted to loopback Ollama.
5. Live URL inspection, attachment content and malware behaviour are out of
   scope; the parser records their presence and states they are not analysed.
6. Evaluation must report per-class and macro metrics, a confusion matrix,
   calibration diagnostics and abstention coverage; dataset splits must be
   group-aware and deduplicated (Milestone 2).
7. The commentary prompt must keep its defensive framing — a naive
   "explain this phishing email" prompt triggers model refusals (measured;
