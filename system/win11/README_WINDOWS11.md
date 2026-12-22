# Windows 11 Deployment and User Guide

**Project:** Phishing Email Detection and AI-Text Resemblance Classification using Deep Learning and Self-Hosted Language Models  
**Author:** Gan Kai Hong ([khgan.com](https://khgan.com))  
**Programme:** BSc (Hons) Computer Science (Cybersecurity), Asia Pacific University of Technology & Innovation (APU)

---

## 1. Overview and Package Contents

This portable Windows 11 package runs the complete locally deployable phishing-email analysis system on a fresh Windows 11 computer. It combines a pre-packaged, fine-tuned **DistilBERT** three-class classifier (`TC-1`) for Stage 1 classification with optional self-hosted **Meta Llama 3.1** commentary through a local **Ollama** service for Stage 2 advisory explanation. All email analysis runs on loopback (`127.0.0.1`) with no cloud API calls, no outbound telemetry, and no persistent storage of analysed email text.

### Core Evaluated Prototype vs Post-Core Optional Extensions

To keep academic evaluation boundaries clear, the archive distinguishes two tiers that share the exact same frozen `TC-1` classifier and local Ollama pipeline:

1. **Core Evaluated Prototype (Thesis Chapters 4 and 5, Milestones `T0` to `T13`, UAT `Table 25` and `Table 26`):**
   - **Core Streamlit Analyst Workbench** (`2-Launch-Streamlit-Core.cmd`, `http://127.0.0.1:8501`)
   - **Hardened Offline 3-Container Docker Stack** (`4-Docker-Offline.cmd`, `http://127.0.0.1:8501`)
2. **Post-Core Optional Extensions (developed alongside final core packaging, outside automated core `T0` to `T13` verification, sealed classifier evaluation, and offline Docker benchmarks, and evaluated jointly with the core Streamlit prototype during the unified December 2026 three-surface UAT sessions in Chapter 5, Section 5.3.2 / `Table 26` with no isolated per-surface sub-scores recorded):**
   - **Signet Electron `43.9.0` Desktop Workbench** (`3-Launch-Signet-Desktop.cmd` and compatible alias `Launch-Signet.cmd`)
   - **Signet Chrome Manifest V3 Webmail Extension** (`system/extension/chrome-mv3/`, for Gmail and Outlook Web)

### Extracted Folder Contents

Extract the ZIP archive to **`C:\Signet-FYP\`**. The extracted root contains:

| Path | Purpose |
| --- | --- |
| `README_WINDOWS11.md` | Complete Windows 11 setup, operation, testing, and troubleshooting manual (this document). |
| `QUICKSTART_WINDOWS11.txt` | One-page plain-text quick start guide formatted for Windows Notepad (ASCII, CRLF). |
| `BUNDLE_MANIFEST.json` | Package inventory and SHA-256 checksums for the 14-file frozen classifier bundle. |
| `1-Setup-Windows11.cmd` | One-click first-time setup (path check, CPU Python virtual environment, offline 13-link classifier SHA-256 verification, optional Electron setup, optional Ollama `llama3.1:8b-instruct-q2_K` pull). |
| `2-Launch-Streamlit-Core.cmd` | Launches the core Streamlit analyst workbench at `http://127.0.0.1:8501` (recommended first test and UAT interface). |
| `3-Launch-Signet-Desktop.cmd` | Launches the unified Signet Electron desktop workbench, authenticated loopback bridge (`127.0.0.1:8511`), and Chrome extension pairing hub. |
| `Launch-Signet.cmd` | Compatible root alias that invokes the same Signet Desktop launcher. |
| `4-Docker-Offline.cmd` | Prepares and runs the hardened offline 3-container Docker Compose stack (Thesis Sections 4.3.4 and 5.3.6) at `http://127.0.0.1:8501`. |
| `5-Run-Tests.cmd` | Executes the 6 core and Signet automated regression test suites. |
| `samples/uat_paste_samples.txt` | Four RFC 2606 safe synthetic paste-in emails verified against the frozen `TC-1` classifier. |
| `samples/uat_sample_handover.eml` | One RFC 5322 multipart `.eml` fixture verified against frozen `TC-1` (includes `Reply-To` mismatch, `Authentication-Results`, and a harmless `.txt` placeholder attachment). |
| `system/data/deployment/classifier/` | Pre-packaged, 13-link SHA-256 verified frozen `TC-1` DistilBERT classifier (14 files, `258.3 MiB` / ~259 MiB, `freeze_manifest.json` SHA-256 `f59e3c311e90041e43dd2ae8ec218b75852dc2316c4ba25e95be48584500b3d4`, `T = 1.20`, thresholds `0.80 / 0.50 / 0.00`). |
| `system/extension/chrome-mv3/` | Unpacked Chrome Manifest V3 extension directory for Gmail and Outlook Web. |

### What Is Intentionally Excluded

- **No raw email corpora:** Public and secondary research datasets used during training and evaluation are excluded for privacy, redistribution ethics, and archive hygiene. Only the fine-tuned frozen `TC-1` weights are bundled.
- **No 3.0 GB Meta Llama weights:** The local Llama weights (`llama3.1:8b-instruct-q2_K`, `3.03 GiB` on disk) are governed separately by the **Meta Llama 3.1 Community License** and are fetched directly through Ollama on your machine rather than redistributed inside this ZIP archive.
- **No credentials or tokens:** Bridge authentication tokens are generated locally on first launch inside a user-private configuration folder.

---

## 2. System Requirements and Windows 11 Extraction Rules

### Critical Extraction Rule: Local NTFS Path Only

Extract the archive directly to a short folder on a local NTFS drive, such as:

```text
C:\Signet-FYP\
```

**Do NOT extract this archive into any of the following locations:**

- OneDrive folders (`C:\Users\<name>\OneDrive\...`) or a OneDrive-synced `Desktop` or `Documents` folder
- Mapped network shares (`\\server\share\...`)
- Network-mounted virtual drives (FUSE / cloud-mounted drive letters)
- Very deep nested directories

**Why this matters on Windows 11:** OneDrive file locking and cloud placeholder files interrupt Python virtual environment creation, `node_modules` installation, and read-only file hashing. In addition, Docker Desktop on Windows 11 (WSL 2 backend) cannot bind-mount WinFsp/rclone or cloud-synced paths, which causes container startup to fail with exit code `125` (confirmed during Part 2 T12 verification).

### Hardware Recommendations

| Usage Profile | RAM | CPU & Storage | Notes |
| --- | --- | --- | --- |
| **Stage 1 Classification Only** (DistilBERT, commentary OFF) | **8 GB minimum** | Any 64-bit x64 CPU, ~3 GB free disk | Runs locally on CPU in under one second per warm email (`279.2 ms` median measured on the verified Windows 11 host). No GPU or Ollama required. |
| **Full Local Pipeline: Native Python + Ollama** (Stage 1 + Stage 2 commentary) | **16 GB+ recommended** | 6+ CPU cores, ~6 GB free disk | Use `llama3.1:8b-instruct-q2_K` (`3.03 GiB` on disk, `3.4 GB` Ollama CPU runner plus `~0.7 GiB` for DistilBERT and Streamlit). |
| **Hardened Offline 3-Container Docker Stack** (Mode C) | **16 GB+ recommended** | 6+ CPU cores, **~15 GB free disk** | Verified Windows 11 `amd64` combined footprint is `12.95 GiB` (`9.97 GiB` Docker images + `258.3 MiB` classifier + `3.03 GiB` Ollama `q2_K` store). |

*Thesis benchmark reference:* Part 2 T13 Windows 11 Pro x64 verification was measured on a physical machine with `31.92 GiB` RAM and a 6-core / 12-thread CPU (AMD Ryzen 5 5600X). On `16 GB` Windows 11 machines, selecting `llama3.1:8b-instruct-q2_K` keeps CPU memory usage comfortable while preserving grounded Stage 2 commentary.

### Required and Optional Software

Install the required tools before running `1-Setup-Windows11.cmd`. You can install them via the official installers or Windows Package Manager (`winget`) in PowerShell:

| Software | Requirement | Purpose | Official Download / `winget` Command |
| --- | --- | --- | --- |
| **Python 3.10 to 3.14 (64-bit)** | **Required** | Core Streamlit workbench, Signet local bridge, SHA-256 verification, automated tests. Python 3.11 or 3.12 is recommended (Python 3.14 is also supported via automatic prebuilt binary wheels). **Tick "Add python.exe to PATH"** during installation. | [python.org/downloads](https://www.python.org/downloads/)<br>`winget install Python.Python.3.12` |
| **Ollama for Windows** | **Strongly recommended** | Optional Stage 2 local Llama commentary on `localhost:11434`. Stage 1 DistilBERT works without it. | [ollama.com/download/windows](https://ollama.com/download/windows)<br>`winget install Ollama.Ollama`<br>Then pull: `ollama pull llama3.1:8b-instruct-q2_K` (recommended for 16 GB hosts) or `ollama pull llama3.1:8b` |
| **Node.js (LTS)** | **Optional** (Mode B only) | Runs the Signet Electron desktop shell (`3-Launch-Signet-Desktop.cmd`). | [nodejs.org](https://nodejs.org/)<br>`winget install OpenJS.NodeJS.LTS` |
| **Docker Desktop for Windows** | **Optional** (Mode C only) | Runs the hardened offline 3-container Docker Compose stack (`4-Docker-Offline.cmd`). Must use **Linux containers** with the **WSL 2** backend. | [docker.com/products/docker-desktop](https://www.docker.com/products/docker-desktop/)<br>`winget install Docker.DockerDesktop` |
| **Chrome, Chromium, or Edge** | **Optional** (Extension only) | Needed to load `system\extension\chrome-mv3\` for Gmail and Outlook Web triage. Any modern browser works for Mode A and Mode C. | Standard Windows 11 browser |

---

## 3. Step 1: One-Click First-Time Setup (`1-Setup-Windows11.cmd`)

An internet connection is required **only once** during setup to download Python wheels, optional Electron packages, and the local Ollama model. After setup completes, email classification and local commentary require no internet connection.

### Recommended Method: Double-Click `1-Setup-Windows11.cmd`

Open `C:\Signet-FYP\` in File Explorer and double-click **`1-Setup-Windows11.cmd`**. If Windows Defender SmartScreen displays *"Windows protected your PC"*, click **More info** and then **Run anyway**.

The setup script performs five steps automatically:

1. **Path and interpreter verification:** Confirms the folder is on a local drive (warning against OneDrive, network, or FUSE paths) and locates a genuine Python 3.10 to 3.14 interpreter rather than the Microsoft Store stub.
2. **CPU Python virtual environment (`system\.venv`):** Creates `system\.venv` and installs the CPU build of PyTorch together with `transformers`, `streamlit`, `requests`, `numpy`, `scikit-learn`, and `psutil`. Installing CPU-only PyTorch avoids multi-gigabyte CUDA downloads and prevents Windows paging-file errors.
3. **Offline 13-link SHA-256 classifier check:** Verifies `system\data\deployment\classifier\freeze_manifest.json` (`f59e3c311e90041e43dd2ae8ec218b75852dc2316c4ba25e95be48584500b3d4`) and all 13 linked weight, tokeniser, calibration, and approval files offline.
4. **Optional Electron desktop dependencies:** If Node.js and `npm.cmd` are installed, prepares `system\desktop\node_modules` (locked to Electron `43.9.0` via `system\desktop\package-lock.json`) so Mode B (`3-Launch-Signet-Desktop.cmd`) can start immediately.
5. **Optional Ollama model download:** If Ollama is installed, offers to pull `llama3.1:8b-instruct-q2_K` (`~3.03 GiB`) so local Stage 2 commentary is ready out of the box.

### Manual PowerShell Alternative (If `.cmd` Files Are Blocked by Policy)

If a managed university or corporate PC restricts double-clicking `.cmd` scripts, open **Windows PowerShell** and run the equivalent commands manually:

```powershell
cd C:\Signet-FYP

# 1. Create the virtual environment (use py -3.12, py -3.11, py -3.10, or python)
py -3.12 -m venv system\.venv

# 2. Install CPU-only PyTorch and runtime dependencies
system\.venv\Scripts\python.exe -m pip install --upgrade pip
system\.venv\Scripts\python.exe -m pip install --extra-index-url https://download.pytorch.org/whl/cpu -r system\requirements.txt

# 3. Verify all 13 linked classifier artefacts offline via SHA-256
$env:PHISHING_FREEZE_MANIFEST = (Resolve-Path "system\data\deployment\classifier\freeze_manifest.json").Path
system\.venv\Scripts\python.exe system\desktop\preflight.py --verify-manifest-sha

# 4. Optional: install Electron 43.9.0 desktop dependencies (Mode B only)
Push-Location system\desktop
npm.cmd install
Pop-Location

# 5. Optional: pull the recommended local Llama model for Stage 2 commentary
ollama pull llama3.1:8b-instruct-q2_K
ollama list
```

---

## 4. Step 2: Choose Your Run Mode (3 Complete Paths)

| Mode | Launcher | Address / Shell | Best Used For |
| --- | --- | --- | --- |
| **Mode A: Core Streamlit Workbench** | `2-Launch-Streamlit-Core.cmd` | `http://127.0.0.1:8501` | **Recommended first test**, examiner viva, and Chapter 5 UAT (`Table 25` / `Table 26`). |
| **Mode B: Signet Desktop + Chrome Extension** | `3-Launch-Signet-Desktop.cmd` (or `Launch-Signet.cmd`) | Electron app + `127.0.0.1:8511` | Post-core unified desktop `.eml` triage, RAM-only session history, and live Gmail / Outlook Web triage. |
| **Mode C: Hardened Offline 3-Container Docker** | `4-Docker-Offline.cmd` | `http://127.0.0.1:8501` | Reproducing the Thesis Section 4.3.4 / 5.3.6 air-gapped 3-container deployment architecture. |

---

### Mode A: Core Streamlit Workbench (Recommended First Test and UAT)

1. Double-click **`2-Launch-Streamlit-Core.cmd`**.
2. Wait a few seconds for the frozen `TC-1` classifier to load, then open **`http://127.0.0.1:8501`** (your default browser normally opens automatically).
3. Confirm the top instrument bar displays:

```text
Signet     TC-1 · T 1.20 · Thresholds 0.80 / 0.50 / 0.00 · Local
```

#### Interface Layout and Controls

- **Left column (Input card):**
  - **Paste email** tab: Paste plain text (with an optional `Subject:` first line), click **Load example** to populate the built-in urgent supplier-invoice sample (matching Test Email 2), click **Clear** to reset the input and prior verdict, and click **Analyse**.
  - **Upload .eml** tab: Choose a `.eml` file (maximum `5 MB`), click **Clear** to reset the uploaded file and prior verdict, and click **Analyse .eml** to extract the subject, body, and RFC 5322 sender headers. Empty, whitespace-only, media-only, or invalid-base64 `.eml` files raise a controlled validation error and immediately clear any prior result.
  - **Local Llama commentary** checkbox: Enabled by default. Untick it to skip Ollama and display `Commentary disabled.` with instant Stage 1 results.
  - **Collapsed `Desktop bridge status` expander:** Situated quietly beneath the input card in the left column. It provides a read-only readout of the optional local bridge port (`127.0.0.1:8511`) and extension pin status. Both the shared `Signet` title in the top bar and this collapsed read-only box are companion indicators and **do not affect core Streamlit classification** (in the completed December 2026 in-person UAT sessions reported in Chapter 5, Section 5.3.2, all three testers evaluated Streamlit together with the Signet desktop and Chrome extension surfaces with no isolated per-surface sub-scores recorded).
- **Right column (Analysis cards):**
  - **Classifier result:** Displays the active source badge (`Pasted email` or `.eml` filename) bound to the current input tab, the verdict banner (green for `legitimate email`, red for either phishing subclass, amber for `uncertain/manual review`), the telemetry line (`Confidence`, `Overall phishing`, `Subclass margin`, and latency in `ms`), all three class probability bars, and the permanent non-authorship footnote.
  - **Commentary:** Runs asynchronously below the frozen verdict and displays the Ollama model name, latency, generation rate (`tok/s`), and `advisory only` label. If Ollama is not running or exceeds the 180-second timeout, a warning banner shows `<error>. Classification unchanged.` while keeping the DistilBERT verdict intact.
  - **Evidence tabs (`Message`, `Headers`, `Scope`):** Fixed tab order across pasted and `.eml` inputs. Inspect **Message** for the HTML-escaped preview and static defanged links, **Headers** for `From`, `Reply-To` mismatch warnings, unverified `Authentication-Results`, hop count, and attachment out-of-scope notes, and **Scope** for the permanent system boundaries.

#### Manual PowerShell Launch (Mode A)

```powershell
cd C:\Signet-FYP
$env:PHISHING_FREEZE_MANIFEST = (Resolve-Path "system\data\deployment\classifier\freeze_manifest.json").Path
$env:PHISHING_OLLAMA_MODEL = "llama3.1:8b-instruct-q2_K"   # or "llama3.1:8b" if you pulled the 4-bit tag
system\.venv\Scripts\python.exe -m streamlit run system\src\app.py
```

Press `Ctrl+C` in the terminal window to stop the server.

---

### Mode B: Signet Desktop Workbench and Chrome MV3 Extension

*Prerequisite:* Node.js (LTS) installed and `npm.cmd install` completed inside `system\desktop\` (installing Electron `43.9.0` locked by `package-lock.json`, handled automatically by `1-Setup-Windows11.cmd` or on first launch).

1. Double-click **`3-Launch-Signet-Desktop.cmd`** (or the compatible alias **`Launch-Signet.cmd`**).
2. Confirm the sidebar footer turns green (**Engine ready**) and reports `TC-1 · T=1.20 · 0.80/0.50/0.00`.
3. Press **`Ctrl+B`** at any time to collapse or expand the left navigation rail.

#### The 6 Signet Desktop Views

1. **Triage (`Ctrl+1`):** Two-column desktop triage workspace for pasted emails, built-in synthetic fixtures, and global drag-and-drop or file-picker `.eml` files (max `5 MB`). Shows all three class probabilities, an expandable Stage 1 `SHA-256 verified` invariance proof, one-click redaction-safe **Copy summary**, asynchronous Llama commentary, SMTP header and static defanged URL inspection, raw message view, and scope limitations.
2. **History (`Ctrl+2`):** RAM-only feed holding up to 16 recent analyses from the active session (covering both desktop and paired Chrome extension runs), paired with an inspector pane and clear-session control. Analysed messages are never saved to disk.
3. **Extension (`Ctrl+3`):** Pairing hub for the Chrome MV3 companion. Displays the masked 1-Click Pairing Code (`SIGNET1:8511:<token>`), **Copy pairing code**, **Rotate secret**, automatic extension ID detection with **Pin detected ID**, **Open extension folder**, and the **Demo browser** launcher (`Outlook Web`, `Gmail`, or `Extensions page`).
4. **Environment:** Local preflight console powered by `system\desktop\preflight.py`. Checks Python, runtime packages, frozen `TC-1` manifest integrity (**Verify SHA-256**), Ollama reachability, installed `llama3.1:8b*` models, loopback ports, and extension status.
5. **Logs:** Real-time redacted 400-line in-memory diagnostic console across `bridge`, `ollama`, `pairing`, `security`, and `system`, with filtering and token-stripped `.log` export.
6. **Settings:** Non-secret preferences (`System`, `Light`, or `Dark` appearance mode, optional close-to-tray behaviour, approved `llama3.1:8b*` commentary model selection, commentary default, loopback bridge port `8511`, and read-only frozen `TC-1` policy parameters).

#### 5-Step Chrome MV3 Extension Loading and 1-Click `SIGNET1:` Pairing

1. Open Google Chrome (or Chromium / Microsoft Edge) and navigate to **`chrome://extensions`**.
2. Enable **Developer mode** using the toggle in the top-right corner.
3. Click **Load unpacked**, browse to **`C:\Signet-FYP\system\extension\chrome-mv3`**, select that folder, and pin **Signet** to your browser toolbar.
4. In Signet Desktop, open the **Extension** view and click **Copy pairing code**. In Chrome, click the **Signet** toolbar icon, open **Settings**, paste the `SIGNET1:8511:...` code into **Quick pair from Signet Desktop**, click **Pair bridge**, and then click **Test connection** to confirm `Connected`. Back in Signet Desktop, click **Pin detected ID** so the loopback bridge accepts only your exact Chrome extension ID.
5. Open any message in **Gmail** (`https://mail.google.com`) or **Outlook Web** (`https://outlook.live.com`, `https://outlook.office.com`, `https://outlook.office365.com`, or `https://outlook.cloud.microsoft`) and click **Analyse** on the compact Signet bar rendered above the message body (or open the toolbar popup and click **Extract & analyse**).
   - *Zero-Config Demo Browser shortcut:* In Signet Desktop's **Extension** view, choose **Outlook Web** or **Gmail** and click **Launch demo browser**. Signet opens an isolated browser profile with the extension pre-loaded and copies the pairing code for immediate testing.
   - *Webmail scope note:* Browser DOM extraction reads visible subject and body text only and excludes raw SMTP and `Authentication-Results` headers. Upload the full `.eml` file in Signet Desktop or the core Streamlit app whenever SMTP header inspection is needed.

#### Window Lifecycle and System Tray Behaviour

- **Default exit (`Close to tray` OFF):** Closing the main Signet window (`×`) terminates all managed local services (`bridge.py` and optional Streamlit), removes the System Tray icon, and exits immediately with no leftover background processes.
- **Minimise for active webmail triage:** Minimising Signet keeps the window in the taskbar and keeps the authenticated loopback bridge running so Gmail and Outlook Web triage continues uninterrupted.
- **Optional Close to tray (`Settings`):** If you enable close-to-tray in **Settings**, clicking `×` hides Signet to the System Tray. To stop all services later, right-click the Signet tray icon and click **Quit Signet (Stop Local Services)**.

---

### Mode C: Hardened Offline 3-Container Docker Stack (Thesis Sections 4.3.4 and 5.3.6)

*Prerequisites:* Docker Desktop for Windows running in **Linux containers (WSL 2 backend)** mode, and archive extracted on a local NTFS drive (`C:\Signet-FYP\`).

This mode reproduces the hardened Part 2 architecture: `app` (Streamlit + frozen DistilBERT) runs on an internal isolated Docker network, `ollama` shares `app`'s network namespace on container loopback (`127.0.0.1:11434`), and `web` (Nginx) publishes only `127.0.0.1:8501`. All three containers run with read-only root filesystems, dropped Linux capabilities, read-only bind mounts for `/classifier` and `/models`, and persistent container logging disabled (`driver: "none"`).

#### Using `4-Docker-Offline.cmd`

1. **Step 1 (Prepare once while online, Option `[1]`):**  
   Double-click **`4-Docker-Offline.cmd`** and select **`[1] Prepare images & Ollama model (online once)`**. This builds `fyp-phishing-app:local`, pulls `ollama/ollama:0.32.5` and `nginx:1.28-alpine`, and downloads `llama3.1:8b-instruct-q2_K` into `C:\Signet-FYP\system\data\deployment\ollama\`.
2. **Step 2 (Disconnect completely and start offline, Option `[2]`):**  
   You may now switch off Wi-Fi or unplug Ethernet completely. Run **`4-Docker-Offline.cmd`** and select **`[2] Start fully OFFLINE stack (:8501)`**. This starts the three containers with `--no-build --pull never` and opens **`http://127.0.0.1:8501`** once healthy.
3. **Step 3 (Check status or stop, Options `[3]` and `[4]`):**  
   Select **`[3] Check status`** to inspect running containers and health, or **`[4] Stop containers`** (equivalent to `docker compose -f system\docker\compose.yaml down`). Your local images and downloaded Ollama model remain cached for future offline runs. Select **`[5] Exit`** to leave the menu.

#### Manual PowerShell Equivalent Commands (Mode C)

**Prepare once (while online):**

```powershell
cd C:\Signet-FYP
$env:FYP_CLASSIFIER_DIR = (Resolve-Path "system\data\deployment\classifier").Path
$env:FYP_OLLAMA_MODELS = Join-Path (Get-Location) "system\data\deployment\ollama"
New-Item -ItemType Directory -Path $env:FYP_OLLAMA_MODELS -Force | Out-Null

docker compose -f system\docker\compose.yaml build app
docker compose -f system\docker\compose.yaml pull ollama web

docker run --rm -d --name fyp-ollama-prepare `
  --mount "type=bind,source=$env:FYP_OLLAMA_MODELS,target=/models" `
  -e OLLAMA_MODELS=/models ollama/ollama:0.32.5

# If the container is still starting, wait 2 seconds and re-run ollama list
docker exec fyp-ollama-prepare ollama list
docker exec fyp-ollama-prepare ollama pull llama3.1:8b-instruct-q2_K
docker stop fyp-ollama-prepare
```

**Start completely offline (after disconnecting Wi-Fi / Ethernet):**

```powershell
cd C:\Signet-FYP
$env:FYP_CLASSIFIER_DIR = (Resolve-Path "system\data\deployment\classifier").Path
$env:FYP_OLLAMA_MODELS = (Resolve-Path "system\data\deployment\ollama").Path

docker compose -f system\docker\compose.yaml up -d --no-build --pull never
docker compose -f system\docker\compose.yaml ps
docker compose -f system\docker\compose.yaml exec ollama ollama list
```

Open **`http://127.0.0.1:8501`**. To stop and remove the containers when finished:

```powershell
docker compose -f system\docker\compose.yaml down
```

---

## 5. Step 3: Try the Included Safe Synthetic Test Samples (`samples/`)

**Privacy rule:** Never paste or upload personal, university, or workplace emails when testing or demonstrating the system. All five included fixtures are fictional synthetic messages using reserved RFC 2606 domains (`example.com`, `example.net`, `example.org`, and `example.invalid`).

**First-run warm-up tip:** On CPU-only hardware, the very first request with **Local Llama commentary** enabled loads the GGUF model from disk and takes roughly `30` to `60` seconds (`34.02 s` measured on the verified Windows 11 host). Subsequent warm commentary runs finish in roughly `3` to `6` seconds (`2.97 s` median). The Stage 1 DistilBERT verdict always appears immediately before commentary finishes.

### Verified Frozen `TC-1` Expected Outputs (All 5 Samples)

All outputs below were verified against the bundled frozen `TC-1` manifest (`T = 1.20`, thresholds `0.80 / 0.50 / 0.00`). Copy only the text between `--- COPY START ---` and `--- COPY END ---` from `samples\uat_paste_samples.txt` for Emails 1 to 4, and upload `samples\uat_sample_handover.eml` directly for Step 5.

| Sample & Input Route | Commentary Toggle | Expected Frozen `TC-1` Verdict | Verified Calibrated Probabilities | Expected Cues, Headers, and UI Checks |
| --- | --- | --- | --- | --- |
| **Email 1** (`samples\uat_paste_samples.txt`)<br>Routine workplace update (`Subject: Quarterly figures discussion`)<br>*Route:* **Paste email** | **OFF** (unticked) | `legitimate email` | `p_legit = 0.9997` (UI `1.00`)<br>`p_lower = 0.0003` (`0.00`)<br>`p_higher = 0.0000` (`0.00`) | `observations = {}`. Instant green verdict with `Commentary disabled.` notice and no commentary wait. |
| **Email 2** (`samples\uat_paste_samples.txt` or **Load example** button)<br>Urgent supplier invoice (`INV-2291`)<br>*Route:* **Paste email** | **ON** (ticked) | `phishing with lower AI-text resemblance` | `p_phish = 0.9979` (`1.00`)<br>`p_lower = 0.9977` (`1.00`)<br>`p_legit = 0.0021` (`0.00`)<br>`p_higher = 0.0002` (`0.00`) | 2 rule cues detected (`1`: urgency in subject, `2`: payment/invoice/updated banking details). Llama commentary highlights urgency and invoice/payment cues plus trusted-contact verification or payment advice (`advisory only`). |
| **Email 3** (`samples\uat_paste_samples.txt`)<br>Polished payroll direct-deposit verification lure<br>*Route:* **Paste email** | **ON** (ticked) | `phishing with higher AI-text resemblance` | `p_phish = 1.0000` (`1.00`)<br>`p_higher = 0.9999` (`1.00`)<br>`p_lower = 0.0001` (`0.00`)<br>`p_legit = 0.0000` (`0.00`) | 1 rule cue detected (`2`: payment wording). Commentary notes payment wording and advisory safety step beneath the permanent non-authorship footnote. |
| **Email 4** (`samples\uat_paste_samples.txt`)<br>Single line verbatim with **no `Subject:` line**:<br>`Please confirm the change to your account.`<br>*Route:* **Paste email** | **ON** (ticked) | `uncertain/manual review`<br>*(abstention outcome, never a fourth class)* | `p_legit = 0.7029` (`0.70`)<br>`p_lower = 0.2967` (`0.30`)<br>`p_higher = 0.0004` (`0.00`)<br>`p_phish = 0.2971` (`0.30`) | Decision reason: `no_operating_threshold_met`. Amber warning explains neither `0.80` legitimate nor `0.50` overall phishing was met. `observations = {}`. |
| **Step 5** (`samples\uat_sample_handover.eml`)<br>Pre-built RFC 5322 multipart `.eml` file<br>*Route:* **Upload .eml** (do **not** paste) | **ON** (ticked) | `phishing with higher AI-text resemblance` | `p_phish = 0.9999` (`1.00`)<br>`p_higher = 0.9990` (`1.00`)<br>`p_lower = 0.0009` (`0.00`)<br>`p_legit = 0.0001` (`0.00`) | **All 4 English-scope commentary cues detected** (`1`: subject urgency, `2`: payment/invoice/updated details, `3`: `Reply-To` differs from `From`, `4`: unverified `Authentication-Results`, out of 5 deterministic cues where cue `5` is the predominantly non-Latin script notice). Llama selects up to two cues plus advisory safety advice. See `.eml` inspection checklist below. |

#### Step 5 `.eml` Inspection Checklist (`samples\uat_sample_handover.eml`)

When you upload `samples\uat_sample_handover.eml` and click **Analyse .eml**, the **Headers** tab opens first automatically and confirms four key safeguards:

1. **Sender address:** `From: Payroll Support <payroll@example.com>`
2. **Reply-To mismatch badge:** `Reply-To: external-desk@example.net` with an amber badge stating `Reply address differs from sender address.`
3. **Unverified authentication caveat:** `Authentication-Results: mx.example.org; spf=fail; dkim=none; dmarc=fail` paired with the explicit note `Supplied by the message. Verification was not performed.`
4. **Attachment out-of-scope notice:** `Input notes: attachments present but not analysed (out of scope)` for the harmless placeholder file `payroll-update-notes.txt`. Attachments are never opened, extracted, or executed.

---

## 6. Step 4: Verify Integrity and Run Automated Tests (`5-Run-Tests.cmd`)

### Offline Classifier Integrity Verification

At any time, you can verify the 14-file frozen classifier bundle (`freeze_manifest.json` digest `f59e3c311e90041e43dd2ae8ec218b75852dc2316c4ba25e95be48584500b3d4` and all 13 linked artefacts listed in `BUNDLE_MANIFEST.json`) offline from PowerShell:

```powershell
cd C:\Signet-FYP
$env:PHISHING_FREEZE_MANIFEST = (Resolve-Path "system\data\deployment\classifier\freeze_manifest.json").Path
system\.venv\Scripts\python.exe system\desktop\preflight.py --verify-manifest-sha
```

You can also click **Verify SHA-256** inside the **Environment** tab of Signet Desktop.

### Automated Regression Suite (`5-Run-Tests.cmd`)

Double-click **`5-Run-Tests.cmd`** to execute all 6 core and Signet automated test suites (`162` tests in total):

| # | Test Suite | Tests | Scope Covered |
| --- | --- | ---: | --- |
| 1 | `system/tests/test_pipeline.py` | 33 | Pasted-text and bounded `.eml` parsing (including empty/whitespace/media-only and strict base64 rejection), header caveats, two-level decision policy, non-Latin script abstention preserving all three probabilities, offline model loading, loopback proxy isolation, commentary failure handling, and 2 live Ollama integration tests. |
| 2 | `system/tests/test_app_ui.py` | 18 | Streamlit startup, frozen verdict display before commentary timeout, `.eml` header rendering, abstention banners, `Clear` controls, active-tab binding, source badges, validation-error cache reset, HTML escaping, and security/theme settings. |
| 3 | `system/tests/test_data_and_eval.py` | 23 | Exact and near deduplication, group-aware split invariants, temperature scaling, relative-cost policy selection, and frozen evaluation safeguards. |
| 4 | `system/tests/test_experiment_runner.py` | 22 | Training class weights, token allocation, development-only boundaries, candidate approval binding, sealed-test access guards, and tampered artefact rejection. |
| 5 | `system/extension/test_bridge.py` | 31 | Loopback-only binding, DNS rebinding `Host` rejection, `Origin` and pinned extension ID enforcement, constant-time token auth, payload limits, fail-closed `SHA-256` verdict invariance, closed Shadow DOM isolation, stale-verdict resets, 12 Node.js Outlook DOM sender-binding scenarios, and MV3 least-privilege manifest verification. |
| 6 | `system/desktop/test_workbench.py` | 35 | Desktop origin allowlist, Electron `43.9.0` lockfile check, `0o600` persistent config, `SIGNET1:` pairing codes, RAM-only unified history, `.eml` classification invariance, stale-verdict resets on manual edits/mode switches/new files, `preflight.py` manifest fallback & tamper detection, and zero-secret log redaction. |

**Expected behaviour when Ollama is stopped:** The 2 live commentary tests inside `system/tests/test_pipeline.py` (`test_commentary_is_grounded_and_not_refused` and `test_pipeline_end_to_end`) automatically report `skipped (Ollama not running)`, while the remaining `160` tests pass. When Ollama is running with a loaded `llama3.1:8b*` model, all `162` tests execute and pass.

*Fresh offline PC note for `test_pipeline.py`:* Runtime analysis uses the bundled frozen `TC-1` classifier directly with no external downloads. However, a few untrained-head unit tests inside `test_pipeline.py` expect the base `distilbert-base-uncased` cache to be present locally. You can also run `system\.venv\Scripts\python.exe system\tests\test_commentary_selection.py` (`6` tests) to verify grounded commentary selection and proxy isolation offline. (Across all 12 repository test suites, 168 core + 66 post-core = 234 tests pass.)

If Node.js is installed, you can also run the Signet Desktop JavaScript syntax check:

```powershell
npm.cmd --prefix C:\Signet-FYP\system\desktop run test:syntax
```

---

## 7. Privacy, Offline Guarantees, and Research Safeguards

Every run mode in this archive enforces the thesis research and safety contract:

- **Three exact classification labels:**
  - `legitimate email`
  - `phishing with lower AI-text resemblance`
  - `phishing with higher AI-text resemblance`
- **Abstention outcome, never a fourth class:** `uncertain/manual review` is an abstention outcome triggered when calibrated probabilities do not satisfy the legitimate threshold (`>= 0.80`), the overall phishing threshold (`>= 0.50`), or the conditional subclass margin (`>= 0.00`), or when an input is written predominantly in a non-Latin script outside English training scope. All three class probabilities are always shown.
- **Not proof of authorship:** "AI-text resemblance" reflects textual similarity to the controlled research training groups. It is never proof that an AI system or a human wrote an email. Paraphrased text can evade detection, and formal or second-language English writing may receive higher resemblance scores.
- **Hard Stage 1 / Stage 2 boundary:** DistilBERT classification runs and freezes before Llama commentary begins. Local Llama selects up to two grounded observations from supplied message evidence plus one defensive safety step. Llama commentary **never alters the DistilBERT verdict** and **never explains DistilBERT internals**.
- **Local-only analysis boundary:**
  - All interfaces bind exclusively to loopback (`127.0.0.1:8501`, `127.0.0.1:8511`, `localhost:11434`).
  - Hugging Face offline flags (`HF_HUB_OFFLINE=1`, `TRANSFORMERS_OFFLINE=1`, `HF_HUB_DISABLE_TELEMETRY=1`) and disabled Streamlit usage telemetry prevent external traffic during analysis.
  - Live URLs are never fetched, remote images are never downloaded, and email attachments are never opened or executed.
  - Analysed email bodies are not written to disk. Streamlit keeps state only in active session RAM, Docker mounts `/classifier` and `/models` read-only with `logging: driver: none`, and Signet Desktop's History view holds at most 16 entries in RAM until exit.

---

## 8. Windows 11 Troubleshooting Guide

### 1. `OSError: The paging file is too small for this operation to complete. (os error 1455)`

**Cause:** Loading PyTorch DLLs (particularly if a GPU/CUDA wheel was installed accidentally) or running Ollama together with other applications when the Windows virtual memory paging file is disabled or too small.

**Solution:**
1. Confirm you installed CPU-only PyTorch using `1-Setup-Windows11.cmd` (or `--extra-index-url https://download.pytorch.org/whl/cpu`) and pulled the lightweight `llama3.1:8b-instruct-q2_K` model rather than a larger quantisation.
2. Increase the Windows 11 Virtual Memory Paging File:
   - Press **`Win + R`**, type **`sysdm.cpl`**, and press Enter.
   - Open the **Advanced** tab and click **Settings...** under **Performance**.
   - Open the **Advanced** tab and click **Change...** under **Virtual memory**.
   - Either tick **Automatically manage paging file size for all drives**, or untick it, select **`C:`**, select **Custom size**, enter **Initial size: `8192`** MB and **Maximum size: `16384`** MB (for a 16 GB machine), and click **Set**.
   - Click **OK** on all windows and **restart Windows 11**.

### 2. Windows Defender SmartScreen (`"Windows protected your PC"`) or PowerShell `ExecutionPolicy`

- **SmartScreen popup on `.cmd` scripts:** Because ZIP files downloaded from the internet carry a Windows Mark-of-the-Web flag, SmartScreen may prompt before running `.cmd` files. Click **More info** and then **Run anyway**. To unblock all scripts at once, open PowerShell and run:
  ```powershell
  Unblock-File -Path C:\Signet-FYP\*.cmd
  ```
- **PowerShell script execution disabled (`running scripts is disabled on this system`):** Run PowerShell scripts with a process-scoped bypass:
  ```powershell
  Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
  ```
  Or invoke a specific script directly with `powershell -ExecutionPolicy Bypass -File system\desktop\scripts\launch-windows.ps1`.

### 3. Docker Bind-Mount Failure (Exit Code `125` or Mount Error)

**Cause:** The archive was extracted inside OneDrive, a network share, or a network-mounted virtual drive, or Docker Desktop is set to Windows containers instead of Linux containers.

**Solution:**
1. Move the entire extracted folder to a local NTFS path such as **`C:\Signet-FYP\`**.
2. Open Docker Desktop, confirm it is running with **WSL 2** enabled and **Linux containers** active (not Windows containers).
3. Re-run `4-Docker-Offline.cmd`.

### 4. Ollama Cold-Start Delay (30 to 60 Seconds), Timeout, or Service Not Running

**Cause:** The first commentary request after booting or starting Ollama loads `llama3.1:8b-instruct-q2_K` (`3.03 GiB`) into CPU memory. On CPU hosts this initial load typically takes `30` to `60` seconds (`34.02 s` measured on the verified host), while later warm requests finish in `3` to `6` seconds.

**Solution:**
- Run one warm-up check with **Load example** before live demonstrations or UAT sessions.
- Verify the Ollama icon is active in the Windows System Tray, or run `ollama list` in PowerShell. If Ollama is stopped, start the Ollama desktop app or run `ollama serve` in a separate terminal.
- Confirm `llama3.1:8b-instruct-q2_K` (or `llama3.1:8b`) appears in `ollama list`.
- Remember: **Stage 1 DistilBERT classification always completes and displays first**, even if Ollama is stopped or times out after 180 seconds.

### 5. Port `8501` or `8511` Already in Use

Check which process is bound to the port in PowerShell:

```powershell
netstat -ano | findstr ":8501 :8511"
tasklist /FI "PID eq <PID>"
```

To run on a free alternate port:
- **Docker Compose (Mode C):** Set `$env:FYP_PORT = "8502"` before starting, then open `http://127.0.0.1:8502`.
- **Core Streamlit (Mode A):** Run `system\.venv\Scripts\python.exe -m streamlit run system\src\app.py --server.port 8502`.
- **Signet Desktop bridge (Mode B):** Change the bridge port (for example to `8512`) inside Signet **Settings**, restart the local engine from the tray or window, and re-pair the Chrome extension using the updated `SIGNET1:` code.

### 6. `python` Opens the Microsoft Store (`Microsoft\WindowsApps\python.exe` Stub)

**Cause:** Windows 11 ships with placeholder App Execution Aliases that intercept `python` and `python3` before real installations.

**Solution:**
1. Open Windows **Settings -> Apps -> Advanced app settings -> App execution aliases**.
2. Switch **OFF** both `App Installer (python.exe)` and `App Installer (python3.exe)`.
3. If Python 3.10 to 3.14 is not yet installed, install Python 3.12 from [python.org/downloads](https://www.python.org/downloads/) with **"Add python.exe to PATH"** ticked.
4. Open a fresh PowerShell window and run `where.exe python` to confirm it points to your real Python installation (not `WindowsApps`).

### 7. MinGW-W64 NumPy Warning and Crash (`exit code -1073741819` / `0xC0000005`) on Python 3.14

**Cause:** On Python 3.14 (`cp314`), pinned `numpy==2.2.6` has no official Windows wheel. If `pip` falls back to compiling `numpy` from source using MinGW-W64, NumPy warns that MINGW-W64 builds on 64-bit Windows are experimental and crashes with access violation `-1073741819`.

**Solution:** `1-Setup-Windows11.cmd` passes `--only-binary=:all:` so source compilation is never attempted and automatically selects official prebuilt Windows wheels for Python 3.14. If an older `.venv` already contains a MinGW-built NumPy wheel, replace it in one PowerShell command from the package root, then re-run `1-Setup-Windows11.cmd`:

```powershell
.\system\.venv\Scripts\python.exe -m pip install --only-binary=:all: --upgrade --force-reinstall numpy
```

### 8. Ensuring Clean Shutdown With No Leftover Background Processes

- **Mode A (Streamlit):** Press `Ctrl+C` in the launcher console window (or close that console window).
- **Mode B (Signet Desktop):** Close the main window (`×`) when `Close to tray` is disabled, or right-click the Signet System Tray icon and choose **Quit Signet (Stop Local Services)**.
- **Mode C (Docker):** Select **`[4] Stop containers`** in `4-Docker-Offline.cmd` or run `docker compose -f system\docker\compose.yaml down` and confirm `docker ps` shows no `fyp-phishing` containers.
- **Quick verification:** Run `netstat -ano | findstr ":8501 :8511"` in PowerShell. No `LISTENING` lines should remain for the stopped services.

### 9. Missing Electron Runtime or Offline Launch Before Running Setup

Mode B (`3-Launch-Signet-Desktop.cmd`) requires `system\desktop\node_modules\electron` (Electron `43.9.0`, locked by `package-lock.json`) to be installed once while online via `1-Setup-Windows11.cmd` (or `npm.cmd install` inside `system\desktop\`). If you are already offline and have not installed Node.js or Electron yet, use **Mode A (`2-Launch-Streamlit-Core.cmd`)**, which needs only the prepared Python virtual environment (`system\.venv`) and has no Node.js dependency.

---

## 9. Third-Party Licences and Acknowledgements

- **Python runtime and machine-learning libraries:** Python (PSF Licence), PyTorch CPU build (BSD-3-Clause), Hugging Face Transformers (Apache 2.0), Streamlit (Apache 2.0), NumPy (BSD-3-Clause), scikit-learn (BSD-3-Clause), requests (Apache 2.0), and psutil (BSD-3-Clause).
- **Base transformer weights:** `distilbert-base-uncased` by Hugging Face (Apache 2.0), fine-tuned locally as the frozen `TC-1` research classifier.
- **Self-hosted commentary language model:** **Meta Llama 3.1** (`llama3.1:8b-instruct-q2_K` / `llama3.1:8b`), obtained separately via Ollama and governed by the [Meta Llama 3.1 Community License](https://ollama.com/library/llama3.1:8b).
- **Optional container tooling (Mode C):** **Docker Desktop** is governed by the [Docker Subscription Service Agreement](https://www.docker.com/legal/docker-subscription-service-agreement/). Container base images used are `ollama/ollama:0.32.5` (MIT) and `nginx:1.28-alpine` (2-clause BSD).
- **Optional desktop runtime (Mode B):** **Node.js** (MIT) and **Electron** (MIT).
- **Academic context:** Developed as part of the BSc (Hons) Computer Science (Cybersecurity) Final Year Project (Open-Access B.Sc. Hons Cybersecurity Dissertation) at Asia Pacific University of Technology & Innovation (APU).
