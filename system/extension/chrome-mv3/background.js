/* Manifest V3 Service Worker for Signet local phishing email analysis.
 *
 * Security invariants:
 * - Sole holder of bridgeToken from chrome.storage.local and never discloses
 *   bridgeToken to webmail content scripts or error messages.
 * - Validates every runtime message sender against chrome.runtime.id and an
 *   exact allowlist of the extension popup plus the five official Gmail and
 *   Outlook Web origins.
 * - Sends all network requests exclusively via POST to
 *   http://127.0.0.1:<port>/api/v1/* so Chrome always attaches
 *   Origin: chrome-extension://<id> without webmail mixed-content issues.
 * - Enforces per-endpoint AbortController timeouts and validates exact
 *   research labels, 64-char SHA-256 digests, and fail-closed verdict
 *   invariance on commentary responses.
 */
(() => {
  "use strict";

  const DEFAULT_PORT = 8511;
  const MIN_PORT = 1024;
  const MAX_PORT = 65535;
  const SW_KEEPALIVE_INTERVAL_MS = 20000;
  const SHA256_HEX_RE = /^[0-9a-f]{64}$/;

  const TIMEOUTS_MS = Object.freeze({
    "/api/v1/health": 15000,
    "/api/v1/classify": 30000,
    "/api/v1/commentary": 190000
  });

  const LEGITIMATE_LABEL = "legitimate email";
  const LOWER_RESEMBLANCE_LABEL = "phishing with lower AI-text resemblance";
  const HIGHER_RESEMBLANCE_LABEL = "phishing with higher AI-text resemblance";
  const UNCERTAIN_OUTCOME = "uncertain/manual review";

  const LABELS = [
    LEGITIMATE_LABEL,
    LOWER_RESEMBLANCE_LABEL,
    HIGHER_RESEMBLANCE_LABEL
  ];

  const ALLOWED_VERDICTS = new Set([
    LEGITIMATE_LABEL,
    LOWER_RESEMBLANCE_LABEL,
    HIGHER_RESEMBLANCE_LABEL,
    UNCERTAIN_OUTCOME
  ]);

  const ALLOWED_ENDPOINTS = new Set([
    "/api/v1/health",
    "/api/v1/classify",
    "/api/v1/commentary"
  ]);

  const ALLOWED_WEBMAIL_ORIGINS = new Set([
    "https://mail.google.com",
    "https://outlook.live.com",
    "https://outlook.office.com",
    "https://outlook.office365.com",
    "https://outlook.cloud.microsoft"
  ]);

  const UNPAIRED_ERROR =
    "Signet is not paired yet. Copy the SIGNET1: pairing code from Signet Desktop \u2192 Extension and paste it in extension Settings.";

  function parsePort(rawValue) {
    const text = String(rawValue === undefined || rawValue === null ? "" : rawValue).trim();
    if (!/^\d+$/.test(text)) {
      return null;
    }
    const parsed = Number.parseInt(text, 10);
    if (!Number.isInteger(parsed) || parsed < MIN_PORT || parsed > MAX_PORT) {
      return null;
    }
    return parsed;
  }

  function buildLoopbackUrl(port, endpointPath) {
    const validPort = parsePort(port);
    if (validPort === null) {
      throw new Error(`Loopback port must be an integer between ${MIN_PORT} and ${MAX_PORT}.`);
    }
    if (!ALLOWED_ENDPOINTS.has(endpointPath)) {
      throw new Error("Unsupported local bridge endpoint.");
    }
    return `http://127.0.0.1:${validPort}${endpointPath}`;
  }

  function isAuthorisedSender(sender) {
    if (!sender || typeof sender !== "object") {
      return false;
    }
    if (!chrome.runtime || typeof chrome.runtime.id !== "string" || !chrome.runtime.id) {
      return false;
    }
    if (sender.id !== chrome.runtime.id) {
      return false;
    }
    if (sender.frameId !== undefined && sender.frameId !== 0) {
      return false;
    }
    if (typeof sender.url !== "string" || !sender.url) {
      return false;
    }
    let parsed;
    try {
      parsed = new URL(sender.url);
    } catch (_err) {
      return false;
    }
    if (typeof sender.origin === "string" && sender.origin !== parsed.origin) {
      return false;
    }
    const extensionOrigin = `chrome-extension://${chrome.runtime.id}`;
    if (parsed.origin === extensionOrigin) {
      return true;
    }
    return parsed.protocol === "https:" && ALLOWED_WEBMAIL_ORIGINS.has(parsed.origin);
  }

  function loadStoredConfig() {
    return new Promise((resolve) => {
      chrome.storage.local.get(
        ["bridgePort", "bridgeToken", "autoAnalyseWebmail", "autoIncludeCommentary"],
        (items) => {
          const safeItems = items && typeof items === "object" ? items : {};
          const storedPort = parsePort(safeItems.bridgePort);
          const storedToken =
            typeof safeItems.bridgeToken === "string" ? safeItems.bridgeToken.trim() : "";
          const autoAnalyse = safeItems.autoAnalyseWebmail === true;
          const autoCommentary = autoAnalyse && safeItems.autoIncludeCommentary === true;
          resolve({
            bridgePort: storedPort !== null ? storedPort : DEFAULT_PORT,
            bridgeToken: storedToken,
            autoAnalyseWebmail: autoAnalyse,
            autoIncludeCommentary: autoCommentary
          });
        }
      );
    });
  }

  async function postBridgeJson(endpointPath, port, token, bodyObj) {
    const url = buildLoopbackUrl(port, endpointPath);
    const timeoutMs = TIMEOUTS_MS[endpointPath] || 30000;
    const controller = typeof AbortController === "function" ? new AbortController() : null;
    let keepAliveId = null;
    let timeoutId = null;
    let response;
    try {
      if (
        typeof setInterval === "function" &&
        chrome.runtime &&
        typeof chrome.runtime.getPlatformInfo === "function"
      ) {
        keepAliveId = setInterval(() => {
          try {
            chrome.runtime.getPlatformInfo(() => {
              void chrome.runtime.lastError;
            });
          } catch (_ignored) {
            // Ignore keep-alive probe errors during worker teardown.
          }
        }, SW_KEEPALIVE_INTERVAL_MS);
      }
      if (controller && typeof setTimeout === "function") {
        timeoutId = setTimeout(() => {
          controller.abort();
        }, timeoutMs);
      }
      const fetchOptions = {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-FYP-Token": token
        },
        body: JSON.stringify(bodyObj),
        mode: "cors",
        credentials: "omit",
        cache: "no-store"
      };
      if (controller) {
        fetchOptions.signal = controller.signal;
      }
      response = await fetch(url, fetchOptions);
    } catch (networkErr) {
      if (networkErr && networkErr.name === "AbortError") {
        return {
          ok: false,
          timedOut: true,
          error: "Local request timed out."
        };
      }
      return {
        ok: false,
        offline: true,
        error: `Cannot reach Signet at http://127.0.0.1:${port}. Start Signet Desktop and check the SIGNET1: pairing code in extension Settings.`
      };
    } finally {
      if (timeoutId !== null && typeof clearTimeout === "function") {
        clearTimeout(timeoutId);
      }
      if (keepAliveId !== null && typeof clearInterval === "function") {
        clearInterval(keepAliveId);
      }
    }

    let data = null;
    try {
      data = await response.json();
    } catch (_parseErr) {
      data = null;
    }

    if (!response.ok) {
      const serverErr = data && typeof data.error === "string" ? data.error : `HTTP ${response.status}`;
      if (response.status === 401) {
        return {
          ok: false,
          status: 401,
          error: "Authentication rejected (401). Copy a fresh SIGNET1: pairing code from Signet Desktop \u2192 Extension and paste it in Settings."
        };
      }
      if (response.status === 403) {
        return {
          ok: false,
          status: 403,
          error: "Origin or Host rejected (403). Verify the pinned Extension ID in Signet Desktop \u2192 Extension matches this extension."
        };
      }
      return {
        ok: false,
        status: response.status,
        error: `${serverErr} (HTTP ${response.status})`
      };
    }

    if (!data || typeof data !== "object") {
      return {
        ok: false,
        error: "Local bridge returned an unexpected response."
      };
    }
    return { ok: true, data };
  }

  function validateClassificationPayload(data) {
    if (!data || typeof data !== "object") {
      return "Local bridge returned an invalid classification envelope.";
    }
    if (typeof data.analysis_id !== "string" || !data.analysis_id.trim()) {
      return "Local bridge omitted analysis_id.";
    }
    if (typeof data.classification_sha256 !== "string" || !SHA256_HEX_RE.test(data.classification_sha256)) {
      return "Local bridge returned an invalid classification_sha256 digest.";
    }
    const clf = data.classification;
    if (!clf || typeof clf !== "object") {
      return "Local bridge omitted classification object.";
    }
    if (!ALLOWED_VERDICTS.has(clf.verdict)) {
      return "Local bridge returned an unrecognised verdict label.";
    }
    const probs = clf.probabilities;
    if (!probs || typeof probs !== "object") {
      return "Local bridge omitted class probabilities.";
    }
    for (const label of LABELS) {
      if (typeof probs[label] !== "number" || !Number.isFinite(probs[label])) {
        return `Local bridge omitted required probability for '${label}'.`;
      }
    }
    return null;
  }

  async function handleMessage(message) {
    if (!message || typeof message !== "object" || typeof message.type !== "string") {
      return { ok: false, error: "Malformed extension message." };
    }

    const cfg = await loadStoredConfig();

    if (message.type === "FYP_GET_INMAIL_PREFS") {
      return {
        ok: true,
        prefs: {
          configured: Boolean(cfg.bridgeToken),
          autoAnalyseWebmail: Boolean(cfg.autoAnalyseWebmail === true),
          autoIncludeCommentary: Boolean(cfg.autoIncludeCommentary === true)
        }
      };
    }

    if (message.type === "FYP_HEALTH") {
      if (!cfg.bridgeToken) {
        return {
          ok: false,
          unconfigured: true,
          error: UNPAIRED_ERROR
        };
      }
      return postBridgeJson("/api/v1/health", cfg.bridgePort, cfg.bridgeToken, {});
    }

    if (message.type === "FYP_CLASSIFY") {
      if (!cfg.bridgeToken) {
        return {
          ok: false,
          unconfigured: true,
          error: UNPAIRED_ERROR
        };
      }
      const subject = typeof message.subject === "string" ? message.subject : null;
      const bodyText = typeof message.body_text === "string" ? message.body_text : null;
      if (subject === null || bodyText === null) {
        return { ok: false, error: "Classification request requires string subject and body_text fields." };
      }
      if (!subject.trim() && !bodyText.trim()) {
        return { ok: false, error: "Open message contains no visible subject or body text to analyse." };
      }
      const classifyBody = {
        subject,
        body_text: bodyText
      };
      if (typeof message.sender_display === "string" && message.sender_display.trim()) {
        classifyBody.sender_display = message.sender_display.trim().slice(0, 256);
      }
      if (typeof message.sender_email === "string" && message.sender_email.trim()) {
        classifyBody.sender_email = message.sender_email.trim().slice(0, 254);
      }
      if (
        typeof message.source_client === "string" &&
        ["gmail", "outlook_web", "selection", "generic"].includes(message.source_client.trim())
      ) {
        classifyBody.source_client = message.source_client.trim();
      }
      const result = await postBridgeJson("/api/v1/classify", cfg.bridgePort, cfg.bridgeToken, classifyBody);
      if (!result.ok) {
        return result;
      }
      const validationError = validateClassificationPayload(result.data);
      if (validationError) {
        return { ok: false, error: validationError };
      }
      return { ok: true, data: result.data };
    }

    if (message.type === "FYP_COMMENTARY") {
      if (!cfg.bridgeToken) {
        return {
          ok: false,
          unconfigured: true,
          error: UNPAIRED_ERROR
        };
      }
      const analysisId = typeof message.analysis_id === "string" ? message.analysis_id.trim() : "";
      const expectedSha =
        typeof message.expected_classification_sha256 === "string"
          ? message.expected_classification_sha256
          : "";
      if (!analysisId) {
        return { ok: false, error: "Commentary request requires a non-empty analysis_id." };
      }
      if (!SHA256_HEX_RE.test(expectedSha)) {
        return { ok: false, error: "Commentary request requires a valid 64-char expected_classification_sha256." };
      }
      const result = await postBridgeJson("/api/v1/commentary", cfg.bridgePort, cfg.bridgeToken, {
        analysis_id: analysisId
      });
      if (!result.ok) {
        return result;
      }
      const payload = result.data;
      if (
        payload.verdict_invariant !== true ||
        typeof payload.classification_sha256 !== "string" ||
        payload.classification_sha256 !== expectedSha
      ) {
        return {
          ok: false,
          error: "Commentary verification failed cryptographic verdict invariance check."
        };
      }
      return { ok: true, data: payload };
    }

    return { ok: false, error: "Unsupported message type." };
  }

  chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
    if (!isAuthorisedSender(sender)) {
      sendResponse({ ok: false, error: "Unauthorised message sender." });
      return false;
    }
    handleMessage(message)
      .then((response) => sendResponse(response))
      .catch(() => sendResponse({ ok: false, error: "Local bridge worker encountered an unexpected error." }));
    return true;
  });
})();
