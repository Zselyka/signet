# Signet Post-Core Chrome Extension (Manifest V3) and Loopback Bridge

## Post-Core Scope Boundary

This directory contains the optional browser-triage subsystem of **Signet** (Chrome Manifest V3 extension and authenticated `127.0.0.1` loopback bridge). Mailbox integration is kept separate from the core evaluated Streamlit and offline Docker prototype under `system/src/` and `system/docker/`.

This subsystem adds zero new Python dependencies and makes zero edits to core inference modules (`system/src/{pipeline,classifier,commentary,email_input}.py`), `system/docker/`, or any frozen training artefact. It reuses the exact frozen `Pipeline` (`TC-1`, calibration temperature `T = 1.20`, operating thresholds `0.80 / 0.50 / 0.00`) and local loopback Ollama commentary stage through an authenticated `127.0.0.1` HTTP bridge, paired seamlessly with the **Signet Desktop** shell under `system/desktop/`.

## Directory Layout

| Path | Role |
|---|---|
| `bridge.py` | Pure Python 3.10+ stdlib `ThreadingHTTPServer` bound exclusively to `127.0.0.1` (supports text and `.eml` classification, persistent config, and opt-in Signet Desktop origin) |
| `workbench_config.py` | Pure stdlib persistent user-private config outside Git (`0600` POSIX permissions, `SIGNET1:` 1-Click Pairing Codes, token rotation, extension ID pinning) |
| `test_bridge.py` | Automated security, schema, verdict-invariance, and static MV3 test suite (26 tests) |
| `chrome-mv3/manifest.json` | Manifest V3 declaration for **Signet** with least-privilege permissions (`activeTab`, `scripting`, `storage`), `host_permissions` limited strictly to `http://127.0.0.1/*`, service worker `background.js`, and `inmail.js` scoped strictly to the five official Gmail and Outlook Web origins |
| `chrome-mv3/background.js` | Isolated MV3 service worker that holds the session token, validates message senders, calls `http://127.0.0.1:<port>/api/v1/*` via `POST`, and verifies `verdict_invariant` and `classification_sha256` fail-closed |
| `chrome-mv3/inmail.js` | Native Gmail and Outlook Web triage bar rendered inside a closed Shadow DOM above the active message body (manual click by default, optional opt-in auto-analysis) |
| `chrome-mv3/extractors.js` | User-triggered, read-only active-tab extractor used by the toolbar popup |
| `chrome-mv3/popup.html` | Compact `420px` flat Signet inspection popup, `SIGNET1:` 1-Click Quick Pair Settings panel, and Open Dashboard action |
| `chrome-mv3/popup.css` | Offline local stylesheet matching the warm-graphite and `#F37021` design tokens |
| `chrome-mv3/popup.js` | DOM-safe popup controller with two-stage classification, `SIGNET1:` pairing-code parsing, and Settings persistence |
| `chrome-mv3/icons/` | Static geometric Signet Envelope + Seal PNG icons (`16x16`, `48x48`, `128x128`) |

## Native Gmail and Outlook Web Architecture

When you open an email in Gmail (`https://mail.google.com/*`) or Outlook Web (`https://outlook.live.com/*`, `https://outlook.office.com/*`, `https://outlook.office365.com/*`, `https://outlook.cloud.microsoft/*`), `inmail.js` mounts a single compact triage bar directly above the visible message body inside a closed Shadow DOM (`attachShadow({ mode: "closed" })`).

- **Token isolation via MV3 service worker**: `inmail.js` never accesses `chrome.storage`, never receives the session token, and never calls `fetch` or `XMLHttpRequest`. Every classification and commentary request passes through `chrome.runtime.sendMessage` to `background.js`, which verifies `sender.id === chrome.runtime.id` and the exact sender origin before posting to `http://127.0.0.1:<port>/api/v1/*`. Because the request originates from the extension service worker, Chrome always attaches `Origin: chrome-extension://<id>` and avoids HTTPS-to-HTTP mixed-content blocks on webmail pages.
- **Manual trigger by default**: Opening a message displays only the compact host-adaptive idle bar (`Signet` and `Analyse`, matching light or dark webmail backgrounds) and sends zero bridge requests until you click **Analyse**.
- **Opt-in local auto-analysis**: In the toolbar popup **Settings** panel, you can opt into **Auto-analyse opened Gmail and Outlook Web messages (local only)** (default off). Auto-analysis deduplicates by message content fingerprint after successful classification so the same email is never scanned twice and runs fast Stage 1 DistilBERT classification first. A subordinate toggle, **Include local Llama commentary during auto-analysis** (default off and disabled unless auto-analysis is enabled), controls whether local Llama commentary runs automatically or waits for an on-demand click on **Run commentary**.

## Security Threat Model

| Threat | Mitigation Implemented |
|---|---|
| Remote or LAN exposure of the local classifier | `validate_bind_host()` permits exclusively `"127.0.0.1"` and rejects `0.0.0.0`, LAN IPs, `localhost`, and hostnames. Each request also verifies the peer address is `127.0.0.1`. |
| DNS rebinding against `127.0.0.1` | Every request must present an exact single `Host` header equal to `127.0.0.1:<port>`. Missing, duplicated, or mismatched `Host` headers receive HTTP `403` with zero CORS allow headers. |
| Malicious web-page CSRF and cross-origin reads | Every request (including `OPTIONS` preflight) must present a single `Origin` matching `^chrome-extension://[a-p]{32}$`. When `--allowed-extension-id` or `FYP_EXTENSION_ID` is set, only that exact pinned extension ID is accepted. All `http://`, `https://`, `file://`, `null`, and missing origins receive HTTP `403` with zero `Access-Control-Allow-Origin` header. |
| Session token exposure inside webmail pages | `bridgeToken` is read exclusively by `background.js` and `popup.js`. The injected `inmail.js` content script never reads storage, never receives the token, and receives only non-secret booleans from `FYP_GET_INMAIL_PREFS`. |
| Webmail page CSS or script tampering with verdicts | `inmail.js` renders inside a closed Shadow DOM using `createElement` and `textContent` only (zero `innerHTML`, zero `eval`, zero external URLs). `background.js` validates sender identity and top-frame origin on every message. |
| Unauthorised local processes or extensions | Every `/api/v1/*` request requires `X-FYP-Token` validated in constant time with `hmac.compare_digest`. By default the bridge generates a fresh 256-bit token (`secrets.token_urlsafe(32)`) on every launch and enforces a minimum length of 32 printable ASCII characters. |
| Oversized payloads and request smuggling | Requests with `Transfer-Encoding` are rejected (`400`). `Content-Length` is validated before reading the body, capping payloads strictly at `220,000` bytes (`413`) and rejecting >10-digit header values before integer conversion. `Content-Type` must be `application/json` (`415`), deeply nested or non-standard JSON (`NaN`, `Infinity`) returns `400`, and strict JSON key allowlists reject unknown fields (`400`). |
| Over-privileged browser extension | Manifest V3 declares only `activeTab`, `scripting`, and `storage`, `host_permissions` strictly limited to `http://127.0.0.1/*`, and `content_scripts` matched strictly to the five official Gmail and Outlook Web origins. There is no `<all_urls>`, no `cookies`, no `webRequest`, and no OAuth inbox access. |
| Local data persistence of analysed emails | Completed `AnalysisResult` objects live only in a thread-safe, RAM-only LRU cache (maximum 16 entries) that clears when the bridge stops. `chrome.storage.local` stores only the local port, session token, and two non-secret opt-in boolean flags, never email text or verdicts. |
| Commentary mutating the classifier verdict | Stage 1 (`POST /api/v1/classify`) freezes the DistilBERT `AnalysisResult`, computes `classification_sha256`, and returns an opaque `analysis_id`. Stage 2 (`POST /api/v1/commentary`) accepts only `analysis_id`, runs `Pipeline.explain()` on the frozen server-side result, recomputes `classification_sha256`, and fails closed (`500` in the bridge and error rejection in `background.js`) if the digest or `verdict_invariant` check fails. |

## Research Contract and Limitations

- The extension preserves the exact three research labels (`legitimate email`, `phishing with lower AI-text resemblance`, and `phishing with higher AI-text resemblance`) and surfaces `uncertain/manual review` strictly as a threshold abstention outcome with its exact decision reason.
- AI-text resemblance reflects similarity to the controlled research training groups and is never proof of authorship.
- Webmail DOM extraction captures visible subject and body text only and excludes raw SMTP and `Authentication-Results` headers. Upload the full `.eml` file in Signet Desktop or the Streamlit workbench (`system/src/app.py`) whenever header inspection is required.
- Live URLs and attachment payloads are never fetched or opened.

## Setup Instructions

### 1. Start the Local Authenticated Bridge

Run from the repository root with the frozen `TC-1` manifest configured.

Linux or macOS (Bash):

```bash
export PHISHING_FREEZE_MANIFEST="$PWD/system/data/training/t7-pooled-2026-11-23/freeze_manifest.json"
system/.venv/bin/python system/extension/bridge.py --port 8511
```

Windows 11 (PowerShell):

```powershell
$env:PHISHING_FREEZE_MANIFEST = (Resolve-Path "system/data/training/t7-pooled-2026-11-23/freeze_manifest.json").Path
system\.venv\Scripts\python.exe system\extension\bridge.py --port 8511
```

On startup, `bridge.py` prints the loopback URL (`http://127.0.0.1:8511`), classifier mode, extension ID pinning status, and a freshly generated one-time session token. Keep the terminal window open while using the extension.

### 2. Load the Unpacked Extension in Chrome

1. Open `chrome://extensions` in Google Chrome or Chromium.
2. Enable **Developer mode** in the top-right corner.
3. Click **Load unpacked** and select `system/extension/chrome-mv3/`.
4. Pin **Signet** to the browser toolbar for quick access.

### 3. Pin the Extension ID (Recommended)

1. Click the extension toolbar icon and open **Settings**.
2. Click **Copy ID** next to **Extension ID (for pinning)** (a 32-character lowercase string using letters `a` to `p`).
3. Restart `bridge.py` with `--allowed-extension-id` set to that exact ID:

```bash
export PHISHING_FREEZE_MANIFEST="$PWD/system/data/training/t7-pooled-2026-11-23/freeze_manifest.json"
system/.venv/bin/python system/extension/bridge.py --port 8511 --allowed-extension-id <32-char-extension-id>
```

You may also supply the pinned ID via the `FYP_EXTENSION_ID` environment variable and a custom token (at least 32 printable ASCII characters) via `--token` or `FYP_BRIDGE_TOKEN`.

### 4. Configure the Extension Settings

1. Click the extension icon and open **Settings**.
2. Confirm the loopback port (`8511`).
3. Paste the session token printed by `bridge.py` into **Session token**.
4. Leave **Auto-analyse opened Gmail and Outlook Web messages (local only)** off for manual click triage, or enable it if you prefer automatic Stage 1 triage when opening messages.
5. Click **Save**, then click **Test connection**.
6. Confirm the status readout displays `Connected`, the frozen model mode, `T=1.20`, thresholds `0.80/0.50/0.00`, and `pinned ID`.

## Running the Automated Verification Suite

Run from the repository root (requires no model weights or running Ollama instance):

```bash
system/.venv/bin/python system/extension/test_bridge.py
```

## Viva Live Demonstration Walkthrough

1. **Confirm core separation and security posture**: Show `chrome://extensions` (only `activeTab`, `scripting`, `storage`, `http://127.0.0.1/*`, and the five official Gmail and Outlook Web content-script patterns) and run `system/.venv/bin/python system/extension/test_bridge.py` to demonstrate automated rejection of non-loopback binds, DNS rebinding `Host` headers, malicious web origins, invalid tokens, oversized payloads, and verdict tampering.
2. **Start the bridge with pinned extension ID**: Launch `bridge.py` with `PHISHING_FREEZE_MANIFEST` and `--allowed-extension-id`, paste the session token into **Settings**, and click **Test connection**.
3. **Demonstrate native in-mailbox triage**: Open a test message in Gmail or Outlook Web. Point out the compact dark-graphite and Hermès Orange bar mounted directly above the message body inside a closed Shadow DOM with zero automatic requests by default. Click **Analyse** and show that the frozen DistilBERT verdict, operating confidence, all three class probabilities, and thresholds render immediately, while local Llama commentary loads asynchronously below without altering the verdict.
4. **Demonstrate opt-in auto-analysis, graceful failure, and caveats**: Toggle **Auto-analyse opened Gmail and Outlook Web messages (local only)** in **Settings**, open a second message to demonstrate fast Stage 1 auto-triage with an on-demand **Run commentary** button, and stop Ollama briefly to show the frozen verdict remains unaffected under commentary unavailability. Highlight the bottom caveats reminding the user that AI-text resemblance reflects training-group similarity, never proof of authorship and that raw SMTP header inspection requires uploading the `.eml` file in Signet Desktop or the Streamlit workbench.
