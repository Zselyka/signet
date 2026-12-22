/* Popup controller for Signet local phishing email analysis (Manifest V3).
 *
 * Security invariants:
 * - Strictly targets http://127.0.0.1:<port> and loopback Streamlit health
 *   only (never external origins).
 * - Uses DOM textContent and createElement exclusively (zero HTML injection).
 * - Two-stage workflow: validates and renders the frozen DistilBERT verdict
 *   and all three probabilities before calling local Llama commentary.
 * - Enforces AbortController timeouts on every fetch call.
 * - Stores only local bridge port, session token, and two non-secret opt-in
 *   webmail booleans in chrome.storage.local (never email content or verdicts).
 */
(() => {
  "use strict";

  const DEFAULT_PORT = 8511;
  const DEFAULT_DASHBOARD_URL = "http://127.0.0.1:8501";
  const STREAMLIT_HEALTH_URL = `${DEFAULT_DASHBOARD_URL}/_stcore/health`;
  const STREAMLIT_PROBE_TIMEOUT_MS = 500;
  const MIN_PORT = 1024;
  const MAX_PORT = 65535;
  const MIN_TOKEN_LENGTH = 32;
  const SHA256_HEX_RE = /^[0-9a-f]{64}$/;
  const SVG_NS = "http://www.w3.org/2000/svg";
  const URL_EXTRACT_RE = /\b(?:https?:\/\/|www\.)[^\s<>"'`)\]]+/gi;
  const IPV4_HOST_RE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;
  const MAX_DEFANGED_LINKS = 25;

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

  const els = {
    prototypeTag: document.getElementById("prototype-tag"),
    healthDot: document.getElementById("popup-health-dot"),
    openDashboardBtn: document.getElementById("open-dashboard-btn"),
    settingsToggle: document.getElementById("settings-toggle"),
    noticeCallout: document.getElementById("notice-callout"),
    settingsPanel: document.getElementById("settings-panel"),
    mainPanel: document.getElementById("main-panel"),
    unpairedHint: document.getElementById("unpaired-hint"),
    openSettingsHintBtn: document.getElementById("open-settings-hint-btn"),
    pairingCodeInput: document.getElementById("pairing-code-input"),
    applyPairingBtn: document.getElementById("apply-pairing-btn"),
    portInput: document.getElementById("port-input"),
    tokenInput: document.getElementById("token-input"),
    extensionIdValue: document.getElementById("extension-id-value"),
    copyIdBtn: document.getElementById("copy-id-btn"),
    autoAnalyseCheckbox: document.getElementById("auto-analyse-checkbox"),
    autoCommentaryLabel: document.getElementById("auto-commentary-label"),
    autoCommentaryCheckbox: document.getElementById("auto-commentary-checkbox"),
    testConnBtn: document.getElementById("test-conn-btn"),
    saveSettingsBtn: document.getElementById("save-settings-btn"),
    settingsStatus: document.getElementById("settings-status"),
    extractAnalyseBtn: document.getElementById("extract-analyse-btn"),
    extractOnlyBtn: document.getElementById("extract-only-btn"),
    extractMeta: document.getElementById("extract-meta"),
    extractNote: document.getElementById("extract-note"),
    subjectInput: document.getElementById("subject-input"),
    bodyInput: document.getElementById("body-input"),
    commentaryCheckbox: document.getElementById("commentary-checkbox"),
    clearInputBtn: document.getElementById("clear-input-btn"),
    analyseInputBtn: document.getElementById("analyse-input-btn"),
    errorCallout: document.getElementById("error-callout"),
    resultSection: document.getElementById("result-section"),
    prototypeWarning: document.getElementById("prototype-warning"),
    copySummaryBtn: document.getElementById("copy-summary-btn"),
    verdictCallout: document.getElementById("verdict-callout"),
    telemetryStrip: document.getElementById("telemetry-strip"),
    probabilityTable: document.getElementById("probability-table"),
    linksSlot: document.getElementById("links-slot"),
    commentaryCard: document.getElementById("commentary-card"),
    commentaryHeading: document.getElementById("commentary-heading"),
    commentaryBox: document.getElementById("commentary-box")
  };

  let memoryConfig = {
    bridgePort: DEFAULT_PORT,
    bridgeToken: "",
    autoAnalyseWebmail: false,
    autoIncludeCommentary: false
  };
  let activeRequestSeq = 0;
  let currentSummaryState = null;
  let lastExtractedMeta = null;
  let copyResetTimer = null;

  function hasChromeStorage() {
    return typeof chrome !== "undefined" && chrome.storage && chrome.storage.local;
  }

  function hasChromeRuntimeId() {
    return typeof chrome !== "undefined" && chrome.runtime && typeof chrome.runtime.id === "string" && chrome.runtime.id.length > 0;
  }

  function hasChromeScripting() {
    return (
      typeof chrome !== "undefined" &&
      chrome.tabs &&
      typeof chrome.tabs.query === "function" &&
      chrome.scripting &&
      typeof chrome.scripting.executeScript === "function"
    );
  }

  function ensureSentenceEnd(text) {
    const clean = String(text || "").trim().replace(/\.+$/, "");
    return clean ? `${clean}.` : "";
  }

  function formatFixed(value, digits = 2) {
    const num = Number(value);
    return Number.isFinite(num) ? num.toFixed(digits) : "0.00";
  }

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

  function parsePairingCode(raw) {
    const text = String(raw === undefined || raw === null ? "" : raw).trim();
    if (!text) {
      return {
        ok: false,
        error: "Paste a SIGNET1: pairing code from Signet Desktop \u2192 Extension before clicking Pair bridge."
      };
    }
    const firstColon = text.indexOf(":");
    const secondColon = firstColon === -1 ? -1 : text.indexOf(":", firstColon + 1);
    if (firstColon === -1 || secondColon === -1) {
      return {
        ok: false,
        error: "Invalid pairing code format. Expected SIGNET1:<port>:<token>."
      };
    }
    const prefix = text.slice(0, firstColon);
    const rawPort = text.slice(firstColon + 1, secondColon);
    const token = text.slice(secondColon + 1);
    if (prefix !== "SIGNET1" && prefix !== "FYP1") {
      return {
        ok: false,
        error: "Unrecognised pairing code prefix. Expected SIGNET1 or FYP1."
      };
    }
    const port = parsePort(rawPort);
    if (port === null) {
      return {
        ok: false,
        error: `Pairing code port must be an integer between ${MIN_PORT} and ${MAX_PORT}.`
      };
    }
    if (token.length < MIN_TOKEN_LENGTH) {
      return {
        ok: false,
        error: `Pairing code token must be at least ${MIN_TOKEN_LENGTH} characters.`
      };
    }
    for (let i = 0; i < token.length; i += 1) {
      const code = token.charCodeAt(i);
      if (code < 33 || code > 126) {
        return {
          ok: false,
          error: "Pairing code token must contain printable ASCII characters without spaces."
        };
      }
    }
    return { ok: true, port, token };
  }

  function buildLoopbackUrl(port, endpointPath) {
    const validPort = parsePort(port);
    if (validPort === null) {
      throw new Error(`Port must be an integer between ${MIN_PORT} and ${MAX_PORT}.`);
    }
    if (!endpointPath.startsWith("/api/v1/")) {
      throw new Error("Unsupported bridge endpoint.");
    }
    return `http://127.0.0.1:${validPort}${endpointPath}`;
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

  function loadConfig() {
    return new Promise((resolve) => {
      if (!hasChromeStorage()) {
        resolve({ ...memoryConfig });
        return;
      }
      chrome.storage.local.get(
        ["bridgePort", "bridgeToken", "autoAnalyseWebmail", "autoIncludeCommentary"],
        (items) => {
          const safeItems = items && typeof items === "object" ? items : {};
          const storedPort = parsePort(safeItems.bridgePort);
          const storedToken =
            typeof safeItems.bridgeToken === "string" ? safeItems.bridgeToken.trim() : "";
          const autoAnalyse = safeItems.autoAnalyseWebmail === true;
          const autoCommentary = autoAnalyse && safeItems.autoIncludeCommentary === true;
          memoryConfig = {
            bridgePort: storedPort !== null ? storedPort : DEFAULT_PORT,
            bridgeToken: storedToken,
            autoAnalyseWebmail: autoAnalyse,
            autoIncludeCommentary: autoCommentary
          };
          resolve({ ...memoryConfig });
        }
      );
    });
  }

  function saveConfig(port, token, autoAnalyseWebmail, autoIncludeCommentary) {
    const safeAutoAnalyse = autoAnalyseWebmail === true;
    const safeAutoCommentary = safeAutoAnalyse && autoIncludeCommentary === true;
    memoryConfig = {
      bridgePort: port,
      bridgeToken: token,
      autoAnalyseWebmail: safeAutoAnalyse,
      autoIncludeCommentary: safeAutoCommentary
    };
    return new Promise((resolve) => {
      if (!hasChromeStorage()) {
        resolve();
        return;
      }
      chrome.storage.local.set(
        {
          bridgePort: port,
          bridgeToken: token,
          autoAnalyseWebmail: safeAutoAnalyse,
          autoIncludeCommentary: safeAutoCommentary
        },
        () => {
          resolve();
        }
      );
    });
  }

  function setHealthDot(status, titleText) {
    if (!els.healthDot) {
      return;
    }
    els.healthDot.classList.remove("is-connected", "is-offline", "is-checking");
    if (status === "connected") {
      els.healthDot.classList.add("is-connected");
    } else if (status === "offline") {
      els.healthDot.classList.add("is-offline");
    } else {
      els.healthDot.classList.add("is-checking");
    }
    els.healthDot.title = titleText;
  }

  function syncUnpairedHint() {
    if (!els.unpairedHint) {
      return;
    }
    els.unpairedHint.hidden = Boolean(memoryConfig.bridgeToken);
  }

  function syncAutoCommentaryState() {
    const enabled = els.autoAnalyseCheckbox.checked === true;
    if (!enabled) {
      els.autoCommentaryCheckbox.checked = false;
    }
    els.autoCommentaryCheckbox.disabled = !enabled;
    els.autoCommentaryLabel.classList.toggle("is-disabled", !enabled);
  }

  function setSettingsOpen(isOpen) {
    els.settingsPanel.hidden = !isOpen;
    if (els.mainPanel) {
      els.mainPanel.hidden = isOpen;
    }
    els.settingsToggle.setAttribute("aria-expanded", isOpen ? "true" : "false");
    els.settingsToggle.textContent = isOpen ? "Back" : "Settings";
    if (!isOpen) {
      els.portInput.value = String(memoryConfig.bridgePort);
      els.tokenInput.value = memoryConfig.bridgeToken;
      els.autoAnalyseCheckbox.checked = memoryConfig.autoAnalyseWebmail === true;
      els.autoCommentaryCheckbox.checked =
        memoryConfig.autoAnalyseWebmail === true && memoryConfig.autoIncludeCommentary === true;
      syncAutoCommentaryState();
      syncUnpairedHint();
    }
  }

  function clearNotice() {
    if (!els.noticeCallout) {
      return;
    }
    els.noticeCallout.textContent = "";
    els.noticeCallout.hidden = true;
  }

  function showNotice(message) {
    if (!els.noticeCallout) {
      return;
    }
    els.noticeCallout.textContent = message;
    els.noticeCallout.hidden = false;
  }

  function showSettingsStatus(message, isOk) {
    els.settingsStatus.textContent = message;
    els.settingsStatus.classList.remove("pa-status-ok", "pa-status-err");
    els.settingsStatus.classList.add(isOk ? "pa-status-ok" : "pa-status-err");
    els.settingsStatus.hidden = false;
  }

  function clearError() {
    els.errorCallout.textContent = "";
    els.errorCallout.hidden = true;
  }

  function showError(message) {
    els.errorCallout.textContent = message;
    els.errorCallout.hidden = false;
  }

  function setBusy(busy, activeBtn = null) {
    els.extractAnalyseBtn.disabled = busy;
    els.extractOnlyBtn.disabled = busy;
    els.analyseInputBtn.disabled = busy;
    if (els.clearInputBtn) {
      els.clearInputBtn.disabled = busy;
    }
    els.extractAnalyseBtn.textContent =
      busy && activeBtn === els.extractAnalyseBtn ? "Analysing\u2026" : "Extract & analyse";
    els.analyseInputBtn.textContent =
      busy && activeBtn === els.analyseInputBtn ? "Analysing\u2026" : "Analyse text";
  }

  function getValidatedFormConfig() {
    const port = parsePort(els.portInput.value);
    if (port === null) {
      throw new Error(`Loopback port must be an integer between ${MIN_PORT} and ${MAX_PORT}.`);
    }
    const token = els.tokenInput.value.trim();
    if (!token) {
      throw new Error("Paste your SIGNET1: pairing code from Signet Desktop \u2192 Extension in Settings.");
    }
    return { port, token };
  }

  async function callBridge(endpointPath, method, port, token, bodyObj) {
    const url = buildLoopbackUrl(port, endpointPath);
    const timeoutMs = TIMEOUTS_MS[endpointPath] || 30000;
    const controller = typeof AbortController === "function" ? new AbortController() : null;
    const headers = {
      "X-FYP-Token": token
    };
    const fetchOptions = {
      method,
      headers,
      mode: "cors",
      credentials: "omit",
      cache: "no-store"
    };
    if (controller) {
      fetchOptions.signal = controller.signal;
    }
    if (bodyObj !== undefined) {
      headers["Content-Type"] = "application/json";
      fetchOptions.body = JSON.stringify(bodyObj);
    }

    let timeoutId = null;
    let response;
    try {
      if (controller && typeof setTimeout === "function") {
        timeoutId = setTimeout(() => {
          controller.abort();
        }, timeoutMs);
      }
      response = await fetch(url, fetchOptions);
    } catch (networkErr) {
      if (networkErr && networkErr.name === "AbortError") {
        throw new Error("Local request timed out.");
      }
      throw new Error(
        `Cannot reach Signet at http://127.0.0.1:${port}. Start Signet Desktop and verify the SIGNET1: pairing code in Settings.`
      );
    } finally {
      if (timeoutId !== null && typeof clearTimeout === "function") {
        clearTimeout(timeoutId);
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
        throw new Error(
          "Authentication rejected (401). Copy a fresh SIGNET1: pairing code from Signet Desktop \u2192 Extension and paste it in Settings."
        );
      }
      if (response.status === 403) {
        throw new Error(
          "Origin or Host rejected (403). Verify the pinned Extension ID in Signet Desktop \u2192 Extension matches this extension."
        );
      }
      throw new Error(`${serverErr} (HTTP ${response.status})`);
    }

    if (!data || typeof data !== "object") {
      throw new Error("Local bridge returned an unexpected response.");
    }
    return data;
  }

  async function probeHealthSilently(port, token) {
    if (!token) {
      setHealthDot("offline", "Not paired \u00b7 Open Settings to paste SIGNET1: pairing code");
      return;
    }
    setHealthDot("checking", `Checking Signet on 127.0.0.1:${port}\u2026`);
    try {
      const health = await callBridge("/api/v1/health", "POST", port, token, {});
      els.prototypeTag.hidden = Boolean(health.trained);
      setHealthDot("connected", `Connected \u00b7 127.0.0.1:${port}`);
    } catch (_err) {
      setHealthDot("offline", `Offline \u00b7 127.0.0.1:${port}`);
    }
  }

  async function extractActiveTabEmail() {
    if (!hasChromeScripting()) {
      throw new Error("Active-tab extraction requires running inside Chrome as an unpacked extension.");
    }
    const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
    const activeTab = tabs && tabs.length > 0 ? tabs[0] : null;
    if (!activeTab || typeof activeTab.id !== "number") {
      throw new Error("No active browser tab found.");
    }
    const tabUrl = typeof activeTab.url === "string" ? activeTab.url : "";
    if (
      tabUrl.startsWith("chrome://") ||
      tabUrl.startsWith("chrome-extension://") ||
      tabUrl.startsWith("edge://") ||
      tabUrl.startsWith("about:")
    ) {
      throw new Error("Cannot extract from browser system pages. Open a webmail message or paste text directly.");
    }

    const injected = await chrome.scripting.executeScript({
      target: { tabId: activeTab.id },
      files: ["extractors.js"]
    });
    const extracted = injected && injected.length > 0 ? injected[0].result : null;
    if (!extracted || typeof extracted !== "object") {
      throw new Error("Could not extract visible text from the active tab.");
    }

    const subject = typeof extracted.subject === "string" ? extracted.subject : "";
    const bodyText = typeof extracted.body_text === "string" ? extracted.body_text : "";
    const source =
      typeof extracted.source === "string"
        ? extracted.source
        : typeof extracted.source_client === "string"
          ? extracted.source_client
          : "generic";
    const truncated = Boolean(extracted.truncated);

    els.subjectInput.value = subject;
    els.bodyInput.value = bodyText;

    const SOURCE_LABELS = {
      outlook_web: "Outlook Web",
      gmail: "Gmail",
      selection: "Selected text",
      generic: "Page text"
    };
    const sourceLabel = SOURCE_LABELS[source] || source;
    const totalChars = subject.length + bodyText.length;
    const metaParts = [`Extracted from ${sourceLabel}`, `${totalChars.toLocaleString()} chars`];
    if (truncated) {
      metaParts.push("truncated to safe limit");
    }
    els.extractMeta.textContent = metaParts.join(" \u00b7 ");
    els.extractMeta.hidden = false;

    if (source === "generic") {
      els.extractNote.textContent = "No open webmail message detected. Extracted visible page text.";
      els.extractNote.hidden = false;
    } else {
      els.extractNote.textContent = "";
      els.extractNote.hidden = true;
    }

    const senderDisplay =
      typeof extracted.sender_display === "string" ? extracted.sender_display.trim().slice(0, 256) : "";
    const senderEmail =
      typeof extracted.sender_email === "string" ? extracted.sender_email.trim().slice(0, 254) : "";

    lastExtractedMeta = {
      subject,
      bodyText,
      sender_display: senderDisplay,
      sender_email: senderEmail,
      source_client: source
    };

    return { subject, bodyText, source, senderDisplay, senderEmail };
  }

  function createStatusSvg(kind) {
    const svg = document.createElementNS(SVG_NS, "svg");
    svg.setAttribute("viewBox", "0 0 16 16");
    svg.setAttribute("width", "16");
    svg.setAttribute("height", "16");
    svg.setAttribute("fill", "none");
    svg.setAttribute("stroke", "currentColor");
    svg.setAttribute("stroke-width", "1.4");
    svg.setAttribute("stroke-linecap", "round");
    svg.setAttribute("stroke-linejoin", "round");
    svg.setAttribute("aria-hidden", "true");
    svg.setAttribute("class", `pa-status-icon is-${kind}`);

    const addPath = (d) => {
      const p = document.createElementNS(SVG_NS, "path");
      p.setAttribute("d", d);
      svg.appendChild(p);
    };

    if (kind === "legitimate") {
      addPath("M8 1.75L13 3.75V7.75C13 10.9 10.9 13.4 8 14.25C5.1 13.4 3 10.9 3 7.75V3.75L8 1.75Z");
      addPath("M5.75 8.15L7.3 9.7L10.4 6.5");
    } else if (kind === "phishing") {
      addPath("M8 1.75L13 3.75V7.75C13 10.9 10.9 13.4 8 14.25C5.1 13.4 3 10.9 3 7.75V3.75L8 1.75Z");
      addPath("M8 5.25V8.5");
      const dot = document.createElementNS(SVG_NS, "circle");
      dot.setAttribute("cx", "8");
      dot.setAttribute("cy", "10.85");
      dot.setAttribute("r", "0.65");
      dot.setAttribute("fill", "currentColor");
      dot.setAttribute("stroke", "none");
      svg.appendChild(dot);
    } else {
      addPath("M7.15 2.75L1.95 12.1C1.6 12.75 2.06 13.5 2.8 13.5H13.2C13.94 13.5 14.4 12.75 14.05 12.1L8.85 2.75C8.48 2.08 7.52 2.08 7.15 2.75Z");
      addPath("M8 6.25V9.25");
      const dot = document.createElementNS(SVG_NS, "circle");
      dot.setAttribute("cx", "8");
      dot.setAttribute("cy", "11.35");
      dot.setAttribute("r", "0.65");
      dot.setAttribute("fill", "currentColor");
      dot.setAttribute("stroke", "none");
      svg.appendChild(dot);
    }
    return svg;
  }

  function isRawIpv4Host(host) {
    const match = String(host || "").match(IPV4_HOST_RE);
    if (!match) {
      return false;
    }
    for (let i = 1; i <= 4; i += 1) {
      const octet = Number(match[i]);
      if (!Number.isInteger(octet) || octet < 0 || octet > 255) {
        return false;
      }
    }
    return true;
  }

  function parseAndDefangUrl(rawUrl) {
    const trimmed = String(rawUrl || "").replace(/[.,;:!?)\]}>'"]+$/g, "");
    if (!trimmed) {
      return null;
    }
    const schemeMatch = trimmed.match(/^(https?):\/\/(.*)$/i);
    let defangedScheme = "";
    let rest = trimmed;
    if (schemeMatch) {
      defangedScheme = schemeMatch[1].toLowerCase() === "https" ? "hxxps://" : "hxxp://";
      rest = schemeMatch[2];
    }
    const splitIdx = rest.search(/[/?#]/);
    const authority = splitIdx === -1 ? rest : rest.slice(0, splitIdx);
    const suffix = splitIdx === -1 ? "" : rest.slice(splitIdx);
    if (!authority) {
      return null;
    }
    const atIdx = authority.lastIndexOf("@");
    const userInfo = atIdx >= 0 ? authority.slice(0, atIdx + 1) : "";
    const hostPort = atIdx >= 0 ? authority.slice(atIdx + 1) : authority;
    const portMatch = hostPort.match(/^([^:]+)(:\d+)?$/);
    const host = (portMatch ? portMatch[1] : hostPort).toLowerCase();
    const portPart = portMatch && portMatch[2] ? portMatch[2] : "";
    if (!host || !host.includes(".")) {
      return null;
    }
    const defangedHost = host.replace(/\./g, "[.]");
    const defanged = `${defangedScheme}${userInfo}${defangedHost}${portPart}${suffix}`;
    const flags = [];
    if (/(?:^|\.)xn--/i.test(host)) {
      flags.push("Punycode host");
    }
    if (isRawIpv4Host(host)) {
      flags.push("Raw IPv4 host");
    }
    return {
      key: `${schemeMatch ? schemeMatch[1].toLowerCase() : "www"}:${host}${portPart}${suffix}`,
      defanged,
      flags
    };
  }

  function extractStaticLinks(rawText) {
    const text = String(rawText || "");
    if (!text) {
      return [];
    }
    const seen = new Set();
    const results = [];
    URL_EXTRACT_RE.lastIndex = 0;
    let match;
    while ((match = URL_EXTRACT_RE.exec(text)) !== null) {
      const parsed = parseAndDefangUrl(match[0]);
      if (!parsed || seen.has(parsed.key)) {
        continue;
      }
      seen.add(parsed.key);
      results.push(parsed);
    }
    return results;
  }

  function buildDefangedLinksDisclosure(rawText) {
    const links = extractStaticLinks(rawText);
    if (links.length === 0) {
      return null;
    }
    const visibleLinks = links.slice(0, MAX_DEFANGED_LINKS);
    const details = document.createElement("details");
    details.className = "pa-links-disclosure";

    const summary = document.createElement("summary");
    summary.className = "pa-links-summary";
    summary.textContent = `Extracted links (${links.length})`;
    details.appendChild(summary);

    const list = document.createElement("ul");
    list.className = "pa-links-list";
    for (const item of visibleLinks) {
      const li = document.createElement("li");
      li.className = "pa-links-item";

      const code = document.createElement("code");
      code.className = "pa-links-url";
      code.textContent = item.defanged;
      li.appendChild(code);

      if (item.flags.length > 0) {
        const flagsWrap = document.createElement("div");
        flagsWrap.className = "pa-links-flags";
        for (const flag of item.flags) {
          const badge = document.createElement("span");
          badge.className = "pa-links-badge";
          badge.textContent = flag;
          flagsWrap.appendChild(badge);
        }
        li.appendChild(flagsWrap);
      }
      list.appendChild(li);
    }
    details.appendChild(list);

    if (links.length > MAX_DEFANGED_LINKS) {
      const omitted = document.createElement("p");
      omitted.className = "pa-links-caption";
      omitted.textContent = `+${links.length - MAX_DEFANGED_LINKS} additional unique links omitted.`;
      details.appendChild(omitted);
    }

    const caption = document.createElement("p");
    caption.className = "pa-links-caption";
    caption.textContent = "Extracted statically from supplied text. Links are never fetched or resolved.";
    details.appendChild(caption);

    return details;
  }

  function renderDefangedLinks(rawText) {
    if (!els.linksSlot) {
      return;
    }
    const disclosure = buildDefangedLinksDisclosure(rawText);
    if (!disclosure) {
      els.linksSlot.replaceChildren();
      els.linksSlot.hidden = true;
      return;
    }
    els.linksSlot.replaceChildren(disclosure);
    els.linksSlot.hidden = false;
  }

  function renderVerdictCallout(c) {
    els.verdictCallout.replaceChildren();
    els.verdictCallout.className = "pa-verdict-card";

    const statusKind =
      c.verdict === UNCERTAIN_OUTCOME
        ? "uncertain"
        : c.verdict === LEGITIMATE_LABEL
          ? "legitimate"
          : "phishing";

    const headerRow = document.createElement("div");
    headerRow.className = "pa-verdict-header-row";

    const titleGroup = document.createElement("div");
    titleGroup.className = "pa-verdict-title-group";

    const headlineRow = document.createElement("div");
    headlineRow.className = "pa-verdict-headline-row";

    const headlineEl = document.createElement("div");
    headlineEl.className = "pa-verdict-headline";
    headlineEl.textContent = c.verdict === UNCERTAIN_OUTCOME ? UNCERTAIN_OUTCOME : (c.display_verdict || c.verdict);
    headlineRow.appendChild(createStatusSvg(statusKind));
    headlineRow.appendChild(headlineEl);
    titleGroup.appendChild(headlineRow);

    if (c.verdict === UNCERTAIN_OUTCOME) {
      els.verdictCallout.classList.add("is-uncertain");
      const subcopyEl = document.createElement("div");
      subcopyEl.className = "pa-verdict-subcopy";
      if (c.decision_reason === "unsupported_non_english_script") {
        subcopyEl.textContent =
          "Predominantly non-Latin script was detected. " +
          "The classifier is trained on English emails only, so this message " +
          "was routed to manual review without forcing a label.";
      } else if (c.decision_reason === "phishing_subclass_margin_not_met") {
        subcopyEl.textContent =
          `Overall phishing probability ${formatFixed(c.overall_phishing_probability)} ` +
          "met its operating threshold, but the conditional subclass margin " +
          `${formatFixed(c.phishing_subclass_margin)} was below ` +
          `${formatFixed(c.subclass_margin_threshold)}.`;
      } else {
        subcopyEl.textContent =
          `Neither the legitimate threshold ${formatFixed(c.legitimate_threshold)} ` +
          `nor the overall phishing threshold ${formatFixed(c.phishing_threshold)} was met.`;
      }
      titleGroup.appendChild(subcopyEl);
      headerRow.appendChild(titleGroup);
    } else {
      if (c.verdict === LEGITIMATE_LABEL) {
        els.verdictCallout.classList.add("is-legitimate");
      } else {
        els.verdictCallout.classList.add("is-phishing");
      }
      headerRow.appendChild(titleGroup);

      const confWrap = document.createElement("div");
      confWrap.className = "pa-verdict-confidence";
      const confLabel = document.createElement("span");
      confLabel.className = "pa-verdict-confidence-label";
      confLabel.textContent = "Confidence";
      const confVal = document.createElement("span");
      confVal.className = "pa-verdict-confidence-val";
      confVal.textContent = formatFixed(c.confidence);
      confWrap.appendChild(confLabel);
      confWrap.appendChild(confVal);
      headerRow.appendChild(confWrap);
    }

    els.verdictCallout.appendChild(headerRow);
  }

  function appendTelemetryItem(container, label, valueText, isFirst) {
    if (!isFirst) {
      const sep = document.createElement("span");
      sep.className = "pa-sep";
      sep.textContent = "\u00b7";
      container.appendChild(sep);
    }
    const item = document.createElement("span");
    item.className = "pa-telemetry-item";
    if (label) {
      item.appendChild(document.createTextNode(`${label} `));
    }
    const val = document.createElement("span");
    val.className = "pa-telemetry-val";
    val.textContent = valueText;
    item.appendChild(val);
    container.appendChild(item);
  }

  function renderTelemetry(c) {
    els.telemetryStrip.replaceChildren();
    appendTelemetryItem(els.telemetryStrip, "Overall phishing", formatFixed(c.overall_phishing_probability), true);
    appendTelemetryItem(els.telemetryStrip, "Subclass margin", formatFixed(c.phishing_subclass_margin), false);
    appendTelemetryItem(els.telemetryStrip, "", `${Math.round(Number(c.latency_ms) || 0)} ms`, false);
  }

  function renderProbabilities(c) {
    els.probabilityTable.replaceChildren();
    const probs = c.probabilities || {};

    for (const label of LABELS) {
      const prob = Math.max(0, Math.min(1, Number(probs[label]) || 0));
      const isZero = prob < 0.005;

      const row = document.createElement("div");
      row.className = "pa-prob-row";
      if (c.verdict === label) {
        row.classList.add("is-active");
      }

      const head = document.createElement("div");
      head.className = "pa-prob-head";

      const labelEl = document.createElement("span");
      labelEl.className = "pa-prob-label";
      labelEl.textContent = label;

      const valEl = document.createElement("span");
      valEl.className = isZero ? "pa-prob-val is-zero" : "pa-prob-val";
      valEl.textContent = formatFixed(prob);

      head.appendChild(labelEl);
      head.appendChild(valEl);

      const track = document.createElement("div");
      track.className = "pa-bar-track";

      if (!isZero) {
        const fill = document.createElement("div");
        fill.className = "pa-bar-fill";
        if (label === LEGITIMATE_LABEL) {
          fill.classList.add("is-legitimate");
        } else if (label === HIGHER_RESEMBLANCE_LABEL) {
          fill.classList.add("is-higher");
        } else {
          fill.classList.add("is-lower");
        }
        fill.style.width = `${(prob * 100).toFixed(1)}%`;
        track.appendChild(fill);
      }

      row.appendChild(head);
      row.appendChild(track);
      els.probabilityTable.appendChild(row);
    }
  }

  function setCommentarySkippedMode(isSkipped) {
    if (els.commentaryCard) {
      els.commentaryCard.classList.toggle("is-skipped", isSkipped);
    }
    if (els.commentaryHeading) {
      els.commentaryHeading.hidden = isSkipped;
    }
  }

  function renderCommentaryProse(container, rawText) {
    const prose = document.createElement("div");
    prose.className = "pa-commentary-prose";
    const lines = String(rawText || "").replace(/\r\n/g, "\n").split("\n");
    let currentList = null;
    let paragraphLines = [];

    const flushParagraph = () => {
      if (paragraphLines.length === 0) {
        return;
      }
      const p = document.createElement("p");
      p.textContent = paragraphLines.join(" ");
      prose.appendChild(p);
      paragraphLines = [];
    };

    for (const rawLine of lines) {
      const trimmed = rawLine.trim();
      if (!trimmed) {
        flushParagraph();
        currentList = null;
        continue;
      }
      const bulletMatch = trimmed.match(/^[-*\u2022]\s+(.*)$/);
      if (bulletMatch) {
        flushParagraph();
        if (!currentList) {
          currentList = document.createElement("ul");
          prose.appendChild(currentList);
        }
        const li = document.createElement("li");
        li.textContent = bulletMatch[1];
        currentList.appendChild(li);
      } else {
        currentList = null;
        paragraphLines.push(trimmed);
      }
    }
    flushParagraph();
    container.appendChild(prose);
  }

  function renderCommentaryPending() {
    setCommentarySkippedMode(false);
    els.commentaryBox.replaceChildren();
    const pending = document.createElement("div");
    pending.className = "pa-commentary-pending";
    const dot = document.createElement("span");
    dot.className = "pa-pulse-dot";
    const text = document.createElement("span");
    text.textContent = "Generating local Llama commentary\u2026";
    pending.appendChild(dot);
    pending.appendChild(text);
    els.commentaryBox.appendChild(pending);
  }

  function renderCommentarySkipped(onRun) {
    setCommentarySkippedMode(true);
    els.commentaryBox.replaceChildren();
    const row = document.createElement("div");
    row.className = "pa-commentary-skipped-row";
    const text = document.createElement("span");
    text.className = "pa-commentary-skipped-text";
    text.textContent = "Commentary disabled.";
    const runBtn = document.createElement("button");
    runBtn.className = "pa-ghost-link";
    runBtn.type = "button";
    runBtn.textContent = "Run commentary";
    runBtn.addEventListener("click", onRun);
    row.appendChild(text);
    row.appendChild(runBtn);
    els.commentaryBox.appendChild(row);
  }

  function renderCommentaryWarning(messageText, onRetry) {
    setCommentarySkippedMode(false);
    els.commentaryBox.replaceChildren();
    const box = document.createElement("div");
    box.className = "pa-commentary-warning";
    const msg = document.createElement("span");
    msg.textContent = messageText;
    box.appendChild(msg);
    if (typeof onRetry === "function") {
      const retryBtn = document.createElement("button");
      retryBtn.className = "pa-btn pa-btn-secondary pa-btn-compact";
      retryBtn.type = "button";
      retryBtn.textContent = "Retry commentary";
      retryBtn.addEventListener("click", onRetry);
      box.appendChild(retryBtn);
    }
    els.commentaryBox.appendChild(box);
  }

  function renderCommentaryOk(rawText, metaParts) {
    setCommentarySkippedMode(false);
    els.commentaryBox.replaceChildren();
    renderCommentaryProse(els.commentaryBox, rawText);

    if (Array.isArray(metaParts) && metaParts.length > 0) {
      const meta = document.createElement("div");
      meta.className = "pa-commentary-meta";
      meta.textContent = metaParts.join(" \u00b7 ");
      els.commentaryBox.appendChild(meta);
    }
  }

  function renderClassificationResult(c, sourceText) {
    els.prototypeTag.hidden = Boolean(c.trained);
    if (!c.trained) {
      els.prototypeWarning.textContent =
        "Prototype build: classifier head is not fine-tuned. " +
        "Verdicts are placeholders only. Do not act on them.";
      els.prototypeWarning.hidden = false;
    } else {
      els.prototypeWarning.hidden = true;
    }

    renderVerdictCallout(c);
    renderTelemetry(c);
    renderProbabilities(c);
    renderDefangedLinks(sourceText);
    els.resultSection.hidden = false;
  }

  function clearResultState() {
    activeRequestSeq += 1;
    currentSummaryState = null;
    if (copyResetTimer !== null) {
      window.clearTimeout(copyResetTimer);
      copyResetTimer = null;
    }
    if (els.copySummaryBtn) {
      els.copySummaryBtn.disabled = true;
      els.copySummaryBtn.textContent = "Copy summary";
    }
    if (els.prototypeWarning) {
      els.prototypeWarning.textContent = "";
      els.prototypeWarning.hidden = true;
    }
    if (els.verdictCallout) {
      els.verdictCallout.replaceChildren();
      els.verdictCallout.className = "pa-verdict-card";
    }
    if (els.telemetryStrip) {
      els.telemetryStrip.replaceChildren();
    }
    if (els.probabilityTable) {
      els.probabilityTable.replaceChildren();
    }
    if (els.linksSlot) {
      els.linksSlot.replaceChildren();
      els.linksSlot.hidden = true;
    }
    setCommentarySkippedMode(false);
    if (els.commentaryBox) {
      els.commentaryBox.replaceChildren();
    }
    if (els.resultSection) {
      els.resultSection.hidden = true;
    }
  }

  function buildForensicSummaryText(summaryState) {
    const c = summaryState.classification;
    const probs = c.probabilities || {};
    const lines = [
      "Signet Local Phishing Analysis Summary",
      `Verdict: ${c.verdict === UNCERTAIN_OUTCOME ? UNCERTAIN_OUTCOME : (c.display_verdict || c.verdict)}`
    ];
    if (c.verdict !== UNCERTAIN_OUTCOME) {
      lines.push(`Confidence: ${formatFixed(c.confidence)}`);
    } else if (c.decision_reason === "unsupported_non_english_script") {
      lines.push("Abstention reason: predominantly non-Latin script detected (English-only classifier)");
    }
    lines.push(
      `Overall phishing: ${formatFixed(c.overall_phishing_probability)} | ` +
      `Subclass margin: ${formatFixed(c.phishing_subclass_margin)} | ` +
      `Latency: ${Math.round(Number(c.latency_ms) || 0)} ms`
    );
    lines.push("Probabilities:");
    for (const label of LABELS) {
      lines.push(`- ${label}: ${formatFixed(probs[label])}`);
    }
    if (summaryState.commentaryText) {
      lines.push(`Commentary (advisory only): ${summaryState.commentaryText}`);
    }
    lines.push(
      "Note: AI-text resemblance reflects training-group similarity, never proof of authorship. " +
      "Webmail DOM extraction excludes raw SMTP and Authentication-Results headers."
    );
    return lines.join("\n");
  }

  async function handleCopySummary() {
    if (!currentSummaryState || !els.copySummaryBtn) {
      return;
    }
    const text = buildForensicSummaryText(currentSummaryState);
    try {
      if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
        await navigator.clipboard.writeText(text);
        els.copySummaryBtn.textContent = "Copied";
        if (copyResetTimer !== null) {
          window.clearTimeout(copyResetTimer);
        }
        copyResetTimer = window.setTimeout(() => {
          els.copySummaryBtn.textContent = "Copy summary";
          copyResetTimer = null;
        }, 1800);
      }
    } catch (_err) {
      showNotice("Unable to copy summary to clipboard.");
    }
  }

  async function runStage2Commentary(analysisId, expectedSha, port, token, requestSeq) {
    renderCommentaryPending();

    const triggerRetry = () => {
      const retrySeq = ++activeRequestSeq;
      void runStage2Commentary(analysisId, expectedSha, port, token, retrySeq);
    };

    let commentaryResp;
    try {
      commentaryResp = await callBridge(
        "/api/v1/commentary",
        "POST",
        port,
        token,
        { analysis_id: analysisId }
      );
    } catch (cmErr) {
      if (requestSeq !== activeRequestSeq) {
        return;
      }
      const errMsg = cmErr instanceof Error ? cmErr.message : String(cmErr);
      renderCommentaryWarning(
        `${ensureSentenceEnd(errMsg)} Classification unchanged.`,
        triggerRetry
      );
      return;
    }

    if (requestSeq !== activeRequestSeq) {
      return;
    }

    if (
      commentaryResp.verdict_invariant !== true ||
      typeof commentaryResp.classification_sha256 !== "string" ||
      commentaryResp.classification_sha256 !== expectedSha
    ) {
      renderCommentaryWarning(
        "Commentary verification failed invariance check. Classification unchanged.",
        triggerRetry
      );
      return;
    }

    const cm = commentaryResp.commentary || {};
    if (cm.ok && cm.text) {
      const metaParts = [];
      if (cm.model) {
        metaParts.push(String(cm.model));
      }
      if (typeof cm.latency_s === "number" && Number.isFinite(cm.latency_s)) {
        metaParts.push(`${cm.latency_s.toFixed(1)} s`);
      }
      if (typeof cm.tokens_per_s === "number" && Number.isFinite(cm.tokens_per_s)) {
        metaParts.push(`${cm.tokens_per_s.toFixed(1)} tok/s`);
      }
      metaParts.push("advisory only");
      const commentaryText = String(cm.text);
      if (currentSummaryState && currentSummaryState.analysisId === analysisId) {
        currentSummaryState.commentaryText = commentaryText;
      }
      renderCommentaryOk(commentaryText, metaParts);
    } else if (cm.error) {
      renderCommentaryWarning(
        `${ensureSentenceEnd(cm.error)} Classification unchanged.`,
        triggerRetry
      );
    } else {
      renderCommentaryWarning(
        "Commentary declined. Classification unchanged.",
        triggerRetry
      );
    }
  }

  async function runTwoStageAnalysis(subject, bodyText, activeBtn = null) {
    clearError();
    clearNotice();
    const trimmedSubject = subject.trim();
    const trimmedBody = bodyText.trim();
    if (!trimmedSubject && !trimmedBody) {
      clearResultState();
      showError("Provide a subject or message body before running analysis.");
      return;
    }

    let config;
    try {
      config = getValidatedFormConfig();
    } catch (cfgErr) {
      clearResultState();
      setSettingsOpen(true);
      showSettingsStatus(cfgErr.message, false);
      return;
    }

    clearResultState();
    const requestSeq = activeRequestSeq;
    setBusy(true, activeBtn);

    try {
      // Stage 1: Frozen DistilBERT classification
      const classifyPayload = { subject, body_text: bodyText };
      if (
        lastExtractedMeta &&
        lastExtractedMeta.subject === subject &&
        lastExtractedMeta.bodyText === bodyText
      ) {
        if (lastExtractedMeta.sender_display) {
          classifyPayload.sender_display = lastExtractedMeta.sender_display;
        }
        if (lastExtractedMeta.sender_email) {
          classifyPayload.sender_email = lastExtractedMeta.sender_email;
        }
        if (
          ["gmail", "outlook_web", "selection", "generic"].includes(lastExtractedMeta.source_client)
        ) {
          classifyPayload.source_client = lastExtractedMeta.source_client;
        }
      }
      const classifyResp = await callBridge(
        "/api/v1/classify",
        "POST",
        config.port,
        config.token,
        classifyPayload
      );

      if (requestSeq !== activeRequestSeq) {
        return;
      }

      const validationError = validateClassificationPayload(classifyResp);
      if (validationError) {
        throw new Error(validationError);
      }

      setHealthDot("connected", `Connected \u00b7 127.0.0.1:${config.port}`);

      currentSummaryState = {
        analysisId: classifyResp.analysis_id,
        classification: classifyResp.classification,
        commentaryText: ""
      };
      if (els.copySummaryBtn) {
        els.copySummaryBtn.disabled = false;
        els.copySummaryBtn.textContent = "Copy summary";
      }

      renderClassificationResult(classifyResp.classification, `${subject}\n${bodyText}`);
      setBusy(false);

      const analysisId = classifyResp.analysis_id;
      const expectedSha = classifyResp.classification_sha256;

      // Stage 2: Optional local Llama commentary after frozen verdict is rendered
      if (!els.commentaryCheckbox.checked) {
        renderCommentarySkipped(() => {
          const cmSeq = ++activeRequestSeq;
          void runStage2Commentary(analysisId, expectedSha, config.port, config.token, cmSeq);
        });
        return;
      }

      await runStage2Commentary(analysisId, expectedSha, config.port, config.token, requestSeq);
    } catch (err) {
      if (requestSeq === activeRequestSeq) {
        showError(err instanceof Error ? err.message : String(err));
      }
    } finally {
      if (requestSeq === activeRequestSeq) {
        setBusy(false);
      }
    }
  }

  async function handleExtractOnly() {
    clearError();
    clearNotice();
    clearResultState();
    try {
      await extractActiveTabEmail();
      clearResultState();
    } catch (err) {
      clearResultState();
      showError(err instanceof Error ? err.message : String(err));
    }
  }

  async function handleExtractAndAnalyse() {
    clearError();
    clearNotice();
    clearResultState();
    let extracted;
    try {
      extracted = await extractActiveTabEmail();
    } catch (err) {
      clearResultState();
      showError(err instanceof Error ? err.message : String(err));
      return;
    }
    await runTwoStageAnalysis(extracted.subject, extracted.bodyText, els.extractAnalyseBtn);
  }

  async function handleAnalyseInput() {
    await runTwoStageAnalysis(els.subjectInput.value, els.bodyInput.value, els.analyseInputBtn);
  }

  function handleClearInput() {
    els.subjectInput.value = "";
    els.bodyInput.value = "";
    els.extractMeta.textContent = "";
    els.extractMeta.hidden = true;
    els.extractNote.textContent = "";
    els.extractNote.hidden = true;
    clearError();
    clearNotice();
    lastExtractedMeta = null;
    clearResultState();
  }

  async function handleSaveSettings() {
    let config;
    try {
      config = getValidatedFormConfig();
    } catch (err) {
      showSettingsStatus(err.message, false);
      return;
    }
    const autoAnalyse = els.autoAnalyseCheckbox.checked === true;
    const autoCommentary = autoAnalyse && els.autoCommentaryCheckbox.checked === true;
    await saveConfig(config.port, config.token, autoAnalyse, autoCommentary);
    syncUnpairedHint();
    showSettingsStatus(
      `Saved loopback port ${config.port}, session token, and webmail preferences.`,
      true
    );
    void probeHealthSilently(config.port, config.token);
  }

  async function runHealthCheck(port, token, successPrefix) {
    const health = await callBridge("/api/v1/health", "POST", port, token, {});
    els.prototypeTag.hidden = Boolean(health.trained);
    setHealthDot("connected", `Connected \u00b7 127.0.0.1:${port}`);
    const mode = health.trained ? "frozen model" : "prototype (untrained)";
    const pin = health.pinned_extension_id ? "pinned ID" : "unpinned ID";
    const thresholds =
      `${formatFixed(health.legitimate_threshold)}/` +
      `${formatFixed(health.phishing_threshold)}/` +
      `${formatFixed(health.subclass_margin_threshold)}`;
    showSettingsStatus(
      `${successPrefix} \u00b7 ${mode} \u00b7 T=${formatFixed(health.temperature)} \u00b7 Thresholds ${thresholds} \u00b7 ${pin}`,
      true
    );
  }

  async function handleApplyPairing() {
    const parsed = parsePairingCode(els.pairingCodeInput.value);
    if (!parsed.ok) {
      showSettingsStatus(parsed.error, false);
      return;
    }

    const autoAnalyse = els.autoAnalyseCheckbox.checked === true;
    const autoCommentary = autoAnalyse && els.autoCommentaryCheckbox.checked === true;
    await saveConfig(parsed.port, parsed.token, autoAnalyse, autoCommentary);

    els.portInput.value = String(parsed.port);
    els.tokenInput.value = parsed.token;
    els.pairingCodeInput.value = "";
    syncUnpairedHint();

    showSettingsStatus(`Checking Signet on 127.0.0.1:${parsed.port}\u2026`, true);
    try {
      await runHealthCheck(
        parsed.port,
        parsed.token,
        `Paired with Signet on 127.0.0.1:${parsed.port}`
      );
    } catch (err) {
      setHealthDot("offline", `Offline \u00b7 127.0.0.1:${parsed.port}`);
      const detail = err instanceof Error ? err.message : String(err);
      showSettingsStatus(
        `Saved pairing code for 127.0.0.1:${parsed.port}, but health check failed: ${detail}`,
        false
      );
    }
  }

  async function handleTestConnection() {
    let config;
    try {
      config = getValidatedFormConfig();
    } catch (err) {
      showSettingsStatus(err.message, false);
      return;
    }
    showSettingsStatus("Checking 127.0.0.1 bridge\u2026", true);
    try {
      await runHealthCheck(config.port, config.token, "Connected");
    } catch (err) {
      setHealthDot("offline", `Offline \u00b7 127.0.0.1:${config.port}`);
      showSettingsStatus(err instanceof Error ? err.message : String(err), false);
    }
  }

  async function probeStreamlitHealth() {
    const controller = typeof AbortController === "function" ? new AbortController() : null;
    let timeoutId = null;
    try {
      if (controller && typeof setTimeout === "function") {
        timeoutId = setTimeout(() => {
          controller.abort();
        }, STREAMLIT_PROBE_TIMEOUT_MS);
      }
      const fetchOptions = {
        method: "GET",
        credentials: "omit",
        cache: "no-store"
      };
      if (controller) {
        fetchOptions.signal = controller.signal;
      }
      const res = await fetch(STREAMLIT_HEALTH_URL, fetchOptions);
      return Boolean(res && res.ok);
    } catch (_err) {
      return false;
    } finally {
      if (timeoutId !== null && typeof clearTimeout === "function") {
        clearTimeout(timeoutId);
      }
    }
  }

  async function handleOpenDashboard() {
    clearNotice();
    els.openDashboardBtn.disabled = true;
    try {
      const reachable = await probeStreamlitHealth();
      if (!reachable) {
        showNotice(
          "Streamlit (:8501) is not running. Use Signet Desktop or start Streamlit in Signet Desktop \u2192 Environment."
        );
        return;
      }
      if (typeof chrome !== "undefined" && chrome.tabs && typeof chrome.tabs.create === "function") {
        chrome.tabs.create({ url: DEFAULT_DASHBOARD_URL });
        return;
      }
      showNotice(`Open ${DEFAULT_DASHBOARD_URL} in your browser to view the Streamlit workbench.`);
    } finally {
      els.openDashboardBtn.disabled = false;
    }
  }

  async function handleCopyExtensionId() {
    if (!hasChromeRuntimeId()) {
      showSettingsStatus("Extension ID is available after loading unpacked in chrome://extensions.", false);
      return;
    }
    const extId = chrome.runtime.id;
    try {
      if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
        await navigator.clipboard.writeText(extId);
        showSettingsStatus(`Copied extension ID (${extId}).`, true);
      } else {
        showSettingsStatus(`Extension ID: ${extId}`, true);
      }
    } catch (_err) {
      showSettingsStatus(`Extension ID: ${extId}`, true);
    }
  }

  async function init() {
    if (hasChromeRuntimeId()) {
      els.extensionIdValue.textContent = chrome.runtime.id;
    } else {
      els.extensionIdValue.textContent = "Load unpacked in chrome://extensions to view ID";
    }

    const config = await loadConfig();
    els.portInput.value = String(config.bridgePort);
    els.tokenInput.value = config.bridgeToken;
    els.autoAnalyseCheckbox.checked = config.autoAnalyseWebmail === true;
    els.autoCommentaryCheckbox.checked =
      config.autoAnalyseWebmail === true && config.autoIncludeCommentary === true;
    syncAutoCommentaryState();
    syncUnpairedHint();

    void probeHealthSilently(config.bridgePort, config.bridgeToken);

    els.openDashboardBtn.addEventListener("click", handleOpenDashboard);
    els.settingsToggle.addEventListener("click", () => {
      setSettingsOpen(els.settingsPanel.hidden);
    });
    if (els.openSettingsHintBtn) {
      els.openSettingsHintBtn.addEventListener("click", () => {
        setSettingsOpen(true);
        els.pairingCodeInput.focus();
      });
    }
    if (els.copySummaryBtn) {
      els.copySummaryBtn.disabled = true;
      els.copySummaryBtn.addEventListener("click", handleCopySummary);
    }
    const handleManualInputEdit = () => {
      clearError();
      clearResultState();
      setBusy(false);
    };
    if (els.subjectInput) {
      els.subjectInput.addEventListener("input", handleManualInputEdit);
    }
    if (els.bodyInput) {
      els.bodyInput.addEventListener("input", handleManualInputEdit);
    }
    els.applyPairingBtn.addEventListener("click", handleApplyPairing);
    els.pairingCodeInput.addEventListener("keydown", (event) => {
      if (event.key === "Enter") {
        event.preventDefault();
        handleApplyPairing();
      }
    });
    els.autoAnalyseCheckbox.addEventListener("change", syncAutoCommentaryState);
    els.saveSettingsBtn.addEventListener("click", handleSaveSettings);
    els.testConnBtn.addEventListener("click", handleTestConnection);
    els.copyIdBtn.addEventListener("click", handleCopyExtensionId);
    els.extractOnlyBtn.addEventListener("click", handleExtractOnly);
    els.extractAnalyseBtn.addEventListener("click", handleExtractAndAnalyse);
    if (els.clearInputBtn) {
      els.clearInputBtn.addEventListener("click", handleClearInput);
    }
    els.analyseInputBtn.addEventListener("click", handleAnalyseInput);
  }

  document.addEventListener("DOMContentLoaded", init);
})();
