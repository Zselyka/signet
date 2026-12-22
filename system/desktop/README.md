# Signet Desktop Workbench

Signet is the unified local desktop and browser triage workbench for the locally deployable phishing-email analysis tool. It wraps the frozen Part 2 DistilBERT classification pipeline, optional local Llama commentary via Ollama, and the authenticated loopback bridge for the Chrome MV3 companion extension inside a single desktop shell.

## Research and safety invariants

Signet preserves the core Part 2 research contract without alteration:

- Three exact classification labels are always preserved:
  - `legitimate email`
  - `phishing with lower AI-text resemblance`
  - `phishing with higher AI-text resemblance`
- `uncertain/manual review` is strictly an abstention outcome, never a fourth class.
- AI-text resemblance measures similarity to the corresponding research training group and is never proof of authorship.
- Stage 1 DistilBERT classification runs and freezes before Stage 2 Llama commentary starts. The Main Process checks `verdict_invariant === true` and verifies the 64-character `classification_sha256` digest in constant time before passing commentary to the renderer.
- Analysis stays strictly local on `127.0.0.1`. Live URLs, remote images, and attachment payloads are never fetched or executed.

## Architecture

```text
+-------------------------------------------------------------------+
| Electron Desktop Shell (system/desktop/)                          |
|  - main.js: single-instance supervisor, System Tray, strict IPC   |
|  - preload.js: minimal contextBridge API (window.signet)          |
|  - renderer/: sandboxed Hermès Orange UI (zero innerHTML)         |
+---------------------------+---------------------------------------+
                            | Loopback HTTP (127.0.0.1:<port>)
                            | Origin: signet-desktop://app
                            | X-FYP-Token: <per-user 0o600 secret>
                            v
+-------------------------------------------------------------------+
| Managed Local Bridge (system/extension/bridge.py)                 |
|  - Loads frozen TC-1 DistilBERT manifest (PHISHING_FREEZE_MANIFEST)|
|  - Serves /api/v1/health, /classify, /classify-eml, /commentary   |
|  - Serves /api/v1/history and /history/clear (RAM-only, desktop)  |
|  - Also serves paired Chrome MV3 extension in Gmail / Outlook Web |
+---------------------------+---------------------------------------+
                            | Loopback HTTP (127.0.0.1:11434)
                            v
+-------------------------------------------------------------------+
| Local Ollama Service (optional Stage 2 commentary)                |
+-------------------------------------------------------------------+
```

### Desktop views and shell controls

Signet provides a 6-view desktop shell tailored for local triage, diagnostics, and configuration:

1. **Triage**: Two-column analyst workspace supporting pasted emails, curated 5-scenario Viva fixtures (including an in-memory sample `.eml`), and global drag-and-drop or native-dialog `.eml` files (max 5 MB). Displays the exact verdict, abstention reason when applicable, all three class probabilities, monospace telemetry with an expandable Stage 1 `SHA-256 verified` invariance proof, one-click redaction-safe `Copy summary`, optional asynchronous Llama commentary, SMTP header and static defanged URL inspection, raw message view, and permanent limitations.
2. **History**: RAM-only session history listing up to 16 recent analyses from the active local bridge session (covering both desktop and paired Chrome extension runs) with an embedded master-detail forensic inspector, on-demand Stage 2 commentary, and a clear-session control. No analysed email bodies are written to disk.
3. **Extension**: Pairing hub for the Chrome MV3 companion. Displays the masked 1-Click Pairing Code (`SIGNET1:<port>:<token>`), secret rotation, automatic detection and 1-click pinning of connected Chrome extension IDs, and a Zero-Config Demo Browser launcher with an isolated profile directory.
4. **Environment**: Fresh-machine preflight console powered by `system/desktop/preflight.py`. Checks Python, runtime packages, the frozen TC-1 classifier manifest (with optional SHA-256 verification), local Ollama availability, installed Llama 3.1 models, the local bridge, and the optional Part 2 Streamlit reference app (`127.0.0.1:8501`), with inline repair actions.
5. **Logs**: Real-time redacted diagnostic console backed by a 400-line in-memory ring buffer categorised across `bridge`, `ollama`, `pairing`, `security`, and `system`. Supports live streaming, category filtering, clipboard copy, clearing, and native UTF-8 `.log` export with tokens and pairing codes strictly stripped.
6. **Settings**: Non-secret workbench preferences persisted atomically with `0o600` permissions in `ui-prefs.json` inside Electron `userData` (`System`/`Light`/`Dark` appearance mode, optional close-to-tray behaviour, approved `llama3.1:8b*` commentary model selection, and commentary default), alongside loopback bridge port configuration and read-only frozen TC-1 policy parameters.

Shell usability details:

- **Seamless frameless chrome and native theme sync**: Signet uses a hidden title bar (`titleBarStyle: "hidden"`) paired with Electron `titleBarOverlay` and `nativeTheme` synchronisation across `System`, `Light`, and `Dark` modes. Changing the appearance mode in Signet or switching the Windows or macOS operating system theme dynamically updates the native window caption controls and persists non-secret preferences in `ui-prefs.json` inside the Electron `userData` directory.
- **Collapsible navigation sidebar**: Press `Ctrl+B` on Windows and Linux (or `Cmd+B` on macOS), or use the sidebar toggle control, to collapse or expand the navigation rail while inspecting long messages.

## Fresh-machine launch

### Windows 11 (recommended)

Double-click `Launch-Signet.cmd` in the repository root. The PowerShell launcher (`system/desktop/scripts/launch-windows.ps1`) performs four checks automatically:

1. Verifies Node.js (LTS) and `npm` are installed, printing installation links if absent.
2. Runs `npm install` inside `system/desktop/` automatically on first launch if Electron is not yet downloaded.
3. Checks `system/.venv/Scripts/python.exe` and offers automatic virtual environment creation when missing.
4. Starts Electron detached with a hidden console window so no spare terminal remains open.

### Linux and macOS

Run the POSIX launcher from the repository root:

```bash
./launch-signet.sh
```

Pass `--foreground` to keep stdout attached for troubleshooting.

### Manual developer commands

From `system/desktop/`:

```bash
npm run test:syntax
npm start
```

## Security model

- **Process isolation**: The renderer runs with `contextIsolation: true`, `nodeIntegration: false`, `sandbox: true`, `webSecurity: true`, and `allowRunningInsecureContent: false`.
- **Navigation and permission lock-down**: `will-navigate` and `will-redirect` permit only the bundled `renderer/index.html` file URL. Popup windows (`setWindowOpenHandler`) and browser permission requests are unconditionally denied.
- **Content Security Policy**: `default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'none'; object-src 'none'`. Zero CDN assets, zero remote fonts, and zero outbound telemetry.
- **Zero DOM injection**: Renderer markup is constructed exclusively with `document.createElement` and `textContent`. Neither `innerHTML` nor `eval` is used anywhere.
- **Command execution hardening**: Every child process call uses `execFile` or `spawn` with `shell: false` and explicit argument arrays. Allowlists restrict Demo Browser targets, Llama model names, and Streamlit actions.
- **Loopback authentication and secret hygiene**: Bridge tokens are stored in user-private `0o600` configuration outside Git via `system/extension/workbench_config.py`. All bridge tokens and pairing codes are stripped from the 400-line in-memory log ring buffer before display, clipboard copy, or log export.
- **Fail-closed invariance**: Commentary requests in `main.js` validate both `verdict_invariant === true` and constant-time equality of `classification_sha256` against the Stage 1 digest. Any mismatch causes commentary to be rejected while leaving the frozen DistilBERT result intact.

## Window lifecycle and System Tray

Signet keeps local service ownership explicit for both desktop `.eml` triage and live webmail analysis:

- By default (`closeToTray: false`), closing the main Signet window (`×`) cleanly terminates all managed local services (`bridge.py` and optional Streamlit), destroys the System Tray icon, and exits Signet immediately. No hidden background engine remains running after you close the window.
- Enabling the optional close-to-tray preference in **Settings** (`closeToTray: true`) hides the window to the System Tray when closing (`×`) so the authenticated local bridge remains active for Chrome extension webmail triage.
- Minimising the Signet window keeps Signet and the authenticated local bridge active in the taskbar and System Tray so Gmail and Outlook Web triage through the Chrome extension continues uninterrupted.
- The System Tray menu provides quick access to `Open Signet`, `Copy Extension Pairing Code`, `Launch Demo Browser (Pre-loaded Extension)`, `Open Part 2 Streamlit App (:8501)`, `Restart Local Engine`, and `Quit Signet (Stop Local Services)`.
- Selecting `Quit Signet (Stop Local Services)` in the tray menu also terminates all managed child processes cleanly before exiting.

## Portable Windows packaging notes

`package.json` includes an `electron-builder` configuration (`npm run pack:win`) targeting a portable Windows x64 executable using `assets/signet.ico`.

By default, `extraResources` includes only lightweight desktop metadata (`preflight.py`) rather than bundling Python virtual environments, model weights, or corpora into the `.exe`. To build a fully self-contained offline distribution outside this research repository, extend `build.extraResources` in `package.json` to bundle `../extension/bridge.py`, `../extension/workbench_config.py`, `../extension/chrome-mv3`, `../src`, an embedded Python runtime, and the verified freeze manifest directory, then update path resolution in `main.js` to consult `process.resourcesPath` when `app.isPackaged` is true.

## Viva demonstration walkthrough

1. **Launch cleanly**: Double-click `Launch-Signet.cmd`. Confirm the sidebar footer turns green (`Engine ready`) showing `TC-1 · T=1.20 · 0.80/0.50/0.00`.
2. **Environment proof**: Open the **Environment** tab and click **Verify SHA-256** to confirm the frozen classifier weights, Python runtime, and local Ollama service pass integrity checks.
3. **Desktop triage (text and `.eml`)**: Switch to **Triage**, open **Load example** to load a synthetic text or `.eml` fixture, and run **Analyse**. Point out that Stage 1 freezes immediately with all three probabilities, telemetry, and the expandable `SHA-256 verified` invariance proof before Stage 2 Llama commentary arrives labelled `advisory only`. Inspect the **Headers** tab (`Reply-To` mismatch, display-name check, static defanged URLs, and `Authentication-Results` caveat).
4. **Browser webmail pairing**: Open the **Extension** tab, select **Outlook Web** or **Gmail**, and click **Launch Demo Browser (Pre-loaded Extension)**. Paste the automatically copied 1-Click Pairing Code into extension Settings and triage a live webmail message.
5. **Minimised webmail triage and clean shutdown**: Minimise the Signet window to confirm webmail triage continues uninterrupted while the tray icon stays active, then close the Signet window or choose **Quit Signet (Stop Local Services)** from the tray menu to stop all managed local services cleanly.
