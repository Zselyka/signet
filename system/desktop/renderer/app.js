"use strict";

(() => {
  const LEGITIMATE_LABEL = "legitimate email";
  const LOWER_RESEMBLANCE_LABEL = "phishing with lower AI-text resemblance";
  const HIGHER_RESEMBLANCE_LABEL = "phishing with higher AI-text resemblance";
  const UNCERTAIN_OUTCOME = "uncertain/manual review";
  const LABELS = [
    LEGITIMATE_LABEL,
    LOWER_RESEMBLANCE_LABEL,
    HIGHER_RESEMBLANCE_LABEL,
  ];

  const MAX_EML_BYTES = 5_242_880;
  const MAX_LOG_ENTRIES = 400;
  const LIVE_SYNC_INTERVAL_MS = 2500;
  const ROTATE_CONFIRM_TIMEOUT_MS = 4000;
  const EXTENSION_ID_RE = /^[a-p]{32}$/;

  const SIDEBAR_STORAGE_KEY = "signet.sidebarCollapsed";
  const THEME_STORAGE_KEY = "signet.themeMode";
  const VALID_THEME_MODES = new Set(["system", "light", "dark"]);
  const VALID_LOG_SOURCES = new Set(["all", "bridge", "ollama", "pairing", "security", "system"]);
  const VALID_HISTORY_FILTERS = new Set(["all", "flagged", "review", "legitimate"]);

  const VIEW_ORDER = [
    "triage",
    "history",
    "extension",
    "environment",
    "logs",
    "settings",
  ];
  const VIEW_LABELS = Object.freeze({
    triage: "Triage",
    history: "History",
    extension: "Extension",
    environment: "Environment",
    logs: "Logs",
    settings: "Settings",
  });

  const SAMPLE_EML_FILENAME = "sample-invoice-2291.eml";
  const SAMPLE_EML_RAW = [
    "From: Managing Director <director@supplier-billing-notice.example>",
    "Reply-To: remittance@quick-clear-pay.example",
    "To: accounts@organisation.example",
    "Date: Thu, 26 Nov 2026 09:14:22 +0000",
    "Message-ID: <20261126091422.2291@supplier-billing-notice.example>",
    "Authentication-Results: mx.organisation.example; spf=fail; dkim=none; dmarc=fail",
    "Received: from relay-edge.quick-clear-pay.example by mx.organisation.example; Thu, 26 Nov 2026 09:14:22 +0000",
    "Received: from mail-out2.quick-clear-pay.example by relay-edge.quick-clear-pay.example; Thu, 26 Nov 2026 09:14:18 +0000",
    "Received: from client-88.internal.example by mail-out2.quick-clear-pay.example; Thu, 26 Nov 2026 09:14:15 +0000",
    "Subject: Urgent invoice INV-2291 remittance update",
    "MIME-Version: 1.0",
    'Content-Type: multipart/mixed; boundary="SIGNET-SAMPLE-2291"',
    "",
    "--SIGNET-SAMPLE-2291",
    'Content-Type: text/plain; charset="utf-8"',
    "",
    "Dear Accounts Team,",
    "",
    "Please settle outstanding invoice INV-2291 today using the updated beneficiary account shown on the attached remittance note. Confirm payment via reply or at https://billing-confirm.quick-clear-pay.example/inv-2291 before 16:00.",
    "",
    "Managing Director",
    "--SIGNET-SAMPLE-2291",
    'Content-Type: text/plain; name="remittance-note.txt"',
    'Content-Disposition: attachment; filename="remittance-note.txt"',
    "",
    "Synthetic demonstration attachment stub (not analysed by Signet).",
    "--SIGNET-SAMPLE-2291--",
    "",
  ].join("\r\n");

  const EXAMPLE_FIXTURES = Object.freeze([
    Object.freeze({
      id: "legitimate",
      label: "Legitimate business email",
      meta: "Routine team schedule update",
      mode: "paste",
      subject: "Quarterly project review schedule for Thursday",
      body:
        "Hello team,\n\n" +
        "Just a quick reminder that our quarterly project review is scheduled for Thursday at 14:00 in Room 4B. " +
        "Please add any slide updates to the shared folder before Wednesday afternoon so everyone has time to read them ahead of the meeting.\n\n" +
        "Let me know if you need to dial in remotely and I will include a meeting link in the calendar invite.\n\n" +
        "Best regards,\nHannah",
    }),
    Object.freeze({
      id: "bec-lower-ai",
      label: "Invoice BEC phishing (lower AI)",
      meta: "Urgent supplier IBAN change",
      mode: "paste",
      subject: "Urgent invoice payment - supplier account details changed",
      body:
        "Dear team,\n\n" +
        "Our supplier has updated the banking details for outstanding invoice INV-2291. " +
        "Please process the transfer to the new IBAN account today and keep this confidential " +
        "until the audit closes. Reply once the remittance slip is ready.\n\n" +
        "Managing Director",
    }),
    Object.freeze({
      id: "account-higher-ai",
      label: "Account alert phishing (higher AI)",
      meta: "Polished payroll and SSO credential lure",
      mode: "paste",
      subject: "Action required: university payroll and SSO security verification",
      body:
        "Dear Colleague,\n\n" +
        "As part of our scheduled security upgrade to the University Payroll and Single Sign-On portal, " +
        "all staff accounts must complete a mandatory credential verification before 17:00 today to prevent " +
        "temporary disruption to salary disbursement and email access.\n\n" +
        "Please review your account status and confirm your institutional sign-in details using the verification portal below:\n" +
        "https://sso-payroll-verify.university-portal.example/confirm?session=8492\n\n" +
        "Thank you for your prompt cooperation in maintaining the integrity of our campus systems.\n\n" +
        "Kind regards,\nIT Account Services",
    }),
    Object.freeze({
      id: "borderline-review",
      label: "Borderline message (manual review)",
      meta: "Short ambiguous billing note",
      mode: "paste",
      subject: "Schedule and billing note",
      body: "Hello,\n\nPlease confirm the change to your account before Thursday.",
    }),
    Object.freeze({
      id: "sample-eml",
      label: "Test .eml fixture (header mismatch)",
      meta: "Loads sample-invoice-2291.eml in memory",
      mode: "eml",
    }),
  ]);

  const RECOGNIZED_TLDS = new Set([
    "com", "org", "net", "edu", "gov", "ac", "co", "uk", "my", "sg", "au", "ca",
    "de", "fr", "jp", "io", "app", "dev", "info", "biz", "bank", "pay", "xyz",
    "top", "site", "online", "example", "local", "test", "invalid", "me", "us",
    "eu", "in", "cn", "hk", "nz", "ie", "nl", "ch", "se", "no", "fi", "es",
    "it", "br", "mx", "kr", "tw", "cloud", "microsoft", "google",
  ]);
  const URL_EXTRACT_RE = /\b(?:https?:\/\/|www\.)[^\s<>"'`)\]]+/gi;
  const IPV4_HOST_RE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;

  const SCOPE_ITEMS = [
    "Local model files only, with optional commentary on the Ollama loopback interface.",
    "Usage telemetry is disabled. Live URLs, attachments and malware are not inspected.",
    "AI-text resemblance reflects training-group similarity, never proof of authorship.",
    "Paraphrased text can evade detection, and results may be less reliable for second-language English writers.",
  ];

  const MANIFEST_STATE_LABELS = Object.freeze({
    model_policy_frozen: "frozen",
    policy_frozen: "frozen",
    model_frozen: "frozen",
    frozen: "frozen",
    candidate: "candidate",
    unfrozen: "unfrozen",
    draft: "draft",
  });

  const api = window.signet || null;

  const state = {
    activeView: "triage",
    platform: "linux",
    sidebarCollapsed: false,
    themeMode: "system",
    resolvedTheme: "dark",
    inputMode: "paste",
    evidenceTab: "message",
    historyEvidenceTab: "message",
    demoTarget: "outlook",
    bridgeStatus: "starting",
    bridgeError: null,
    hasReceivedState: false,
    hadBridgeReadyOnce: false,
    globalNoticeKind: null,
    health: null,
    streamlitStatus: "stopped",
    port: 8511,
    extensionPath: "system/extension/chrome-mv3",
    loadedEml: null,
    analysing: false,
    triageRunId: 0,
    currentAnalysis: null,
    currentAnalysisCommentary: null,
    currentAnalysisVerdictInvariant: false,
    commentaryRunId: 0,
    userToggledCommentary: false,
    exampleMenuOpen: false,
    historyEntries: [],
    historyMaxEntries: 16,
    historyFilter: "all",
    lastCacheRevision: -1,
    selectedHistoryId: null,
    renderedHistoryDetailKey: null,
    renderedHistoryAnalysisId: null,
    historyCommentaryRunId: 0,
    historyCommentaryPendingId: null,
    liveSyncTimer: null,
    liveSyncInFlight: false,
    pairingInfo: null,
    pairingRevealed: false,
    revealedPairingCode: null,
    rotateConfirmArmed: false,
    rotateConfirmTimer: null,
    preflightReport: null,
    runningPreflight: false,
    runningPreflightSha: false,
    activeTasks: new Set(),
    logEntries: [],
    logSourceFilter: "all",
    logSearchQuery: "",
    logsPendingCount: 0,
    hasStructuredLogStream: false,
    syntheticLogSeq: 0,
    settings: null,
    settingsStatusTimer: null,
    savingSettings: false,
    savingPort: false,
    copySummaryTimers: new WeakMap(),
  };

  const SVG_NS = "http://www.w3.org/2000/svg";
  const CHECK_STATUS_LABELS = Object.freeze({
    pass: "Pass",
    warn: "Warning",
    fail: "Failed",
    unknown: "Checking",
  });

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) {
      node.className = className;
    }
    if (text !== undefined && text !== null) {
      node.textContent = String(text);
    }
    return node;
  }

  function createSvgElement(tag, attrs = {}) {
    const node = document.createElementNS(SVG_NS, tag);
    for (const [key, value] of Object.entries(attrs)) {
      node.setAttribute(key, String(value));
    }
    return node;
  }

  function createVerdictStatusIcon(kind) {
    const svg = createSvgElement("svg", {
      class: `verdict-status-icon is-${kind}`,
      width: "16",
      height: "16",
      viewBox: "0 0 16 16",
      fill: "none",
      stroke: "currentColor",
      "stroke-width": "1.4",
      "stroke-linecap": "round",
      "stroke-linejoin": "round",
      "aria-hidden": "true",
    });
    if (kind === "legitimate") {
      svg.appendChild(
        createSvgElement("path", {
          d: "M8 1.75L13 3.75V7.75C13 10.9 10.9 13.4 8 14.25C5.1 13.4 3 10.9 3 7.75V3.75L8 1.75Z",
        })
      );
      svg.appendChild(createSvgElement("path", { d: "M5.75 8.15L7.3 9.7L10.4 6.5" }));
    } else if (kind === "phishing") {
      svg.appendChild(
        createSvgElement("path", {
          d: "M8 1.75L13 3.75V7.75C13 10.9 10.9 13.4 8 14.25C5.1 13.4 3 10.9 3 7.75V3.75L8 1.75Z",
        })
      );
      svg.appendChild(createSvgElement("path", { d: "M8 5.25V8.5" }));
      svg.appendChild(
        createSvgElement("circle", {
          cx: "8",
          cy: "10.85",
          r: "0.65",
          fill: "currentColor",
          stroke: "none",
        })
      );
    } else {
      svg.appendChild(
        createSvgElement("path", {
          d: "M7.15 2.75L1.95 12.1C1.6 12.75 2.06 13.5 2.8 13.5H13.2C13.94 13.5 14.4 12.75 14.05 12.1L8.85 2.75C8.48 2.08 7.52 2.08 7.15 2.75Z",
        })
      );
      svg.appendChild(createSvgElement("path", { d: "M8 6.25V9.25" }));
      svg.appendChild(
        createSvgElement("circle", {
          cx: "8",
          cy: "11.35",
          r: "0.65",
          fill: "currentColor",
          stroke: "none",
        })
      );
    }
    return svg;
  }

  function createCheckStatusIcon(status) {
    const cleanStatus = Object.prototype.hasOwnProperty.call(CHECK_STATUS_LABELS, status)
      ? status
      : "unknown";
    const svg = createSvgElement("svg", {
      class: `check-status-icon is-${cleanStatus}`,
      width: "16",
      height: "16",
      viewBox: "0 0 16 16",
      fill: "none",
      stroke: "currentColor",
      "stroke-width": "1.4",
      "stroke-linecap": "round",
      "stroke-linejoin": "round",
      role: "img",
      "aria-label": CHECK_STATUS_LABELS[cleanStatus],
    });
    if (cleanStatus === "pass") {
      svg.appendChild(createSvgElement("circle", { cx: "8", cy: "8", r: "6" }));
      svg.appendChild(createSvgElement("path", { d: "M5.5 8.15L7.2 9.85L10.6 6.35" }));
    } else if (cleanStatus === "warn") {
      svg.appendChild(
        createSvgElement("path", {
          d: "M7.15 2.75L1.95 12.1C1.6 12.75 2.06 13.5 2.8 13.5H13.2C13.94 13.5 14.4 12.75 14.05 12.1L8.85 2.75C8.48 2.08 7.52 2.08 7.15 2.75Z",
        })
      );
      svg.appendChild(createSvgElement("path", { d: "M8 6.25V9.25" }));
      svg.appendChild(
        createSvgElement("circle", {
          cx: "8",
          cy: "11.35",
          r: "0.65",
          fill: "currentColor",
          stroke: "none",
        })
      );
    } else if (cleanStatus === "fail") {
      svg.appendChild(createSvgElement("circle", { cx: "8", cy: "8", r: "6" }));
      svg.appendChild(
        createSvgElement("path", { d: "M5.75 5.75L10.25 10.25M10.25 5.75L5.75 10.25" })
      );
    } else {
      svg.appendChild(createSvgElement("circle", { cx: "8", cy: "8", r: "6" }));
      svg.appendChild(createSvgElement("path", { d: "M5.5 8H10.5" }));
    }
    return svg;
  }

  function clearNode(node) {
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function byId(id) {
    return document.getElementById(id);
  }

  function readStorage(key) {
    try {
      return window.localStorage.getItem(key);
    } catch (_err) {
      return null;
    }
  }

  function writeStorage(key, value) {
    try {
      window.localStorage.setItem(key, value);
    } catch (_err) {
      // Ignore storage failures in restricted contexts.
    }
  }

  function resolveSystemTheme() {
    if (typeof window.matchMedia === "function") {
      return window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
    }
    return "dark";
  }

  function applyTheme(mode, resolved, options = {}) {
    const persist = options.persist !== false;
    const cleanMode = VALID_THEME_MODES.has(mode) ? mode : "system";
    const effectiveResolved =
      resolved === "light" || resolved === "dark"
        ? resolved
        : cleanMode === "light" || cleanMode === "dark"
          ? cleanMode
          : resolveSystemTheme();

    state.themeMode = cleanMode;
    state.resolvedTheme = effectiveResolved;
    document.documentElement.dataset.theme = effectiveResolved;
    document.documentElement.dataset.themeMode = cleanMode;

    for (const btn of document.querySelectorAll("[data-theme-mode]")) {
      const isActive = btn.dataset.themeMode === cleanMode;
      btn.classList.toggle("is-active", isActive);
      btn.setAttribute("aria-pressed", String(isActive));
    }

    if (persist) {
      writeStorage(THEME_STORAGE_KEY, cleanMode);
    }
  }

  async function handleSelectTheme(mode, options = {}) {
    const cleanMode = VALID_THEME_MODES.has(mode) ? mode : "system";
    const optimisticResolved =
      cleanMode === "system" ? resolveSystemTheme() : cleanMode;
    applyTheme(cleanMode, optimisticResolved, { persist: true });

    if (api && typeof api.setTheme === "function") {
      try {
        const res = await api.setTheme(cleanMode);
        if (res && typeof res === "object") {
          applyTheme(res.mode || cleanMode, res.resolved || optimisticResolved, { persist: true });
        }
        if (options.showSettingsSaved) {
          showSettingsInlineStatus("Saved", "ok");
        }
      } catch (_err) {
        // Keep optimistic local theme if IPC theme update fails.
      }
    } else if (options.showSettingsSaved) {
      showSettingsInlineStatus("Saved", "ok");
    }
  }

  function setSidebarCollapsed(collapsed, options = {}) {
    const persist = options.persist !== false;
    const manageFocus = Boolean(options.manageFocus);
    const isCollapsed = Boolean(collapsed);

    state.sidebarCollapsed = isCollapsed;

    const shell = byId("appShell");
    const sidebar = byId("appSidebar");
    const collapseBtn = byId("btnSidebarCollapse");
    const expandBtn = byId("btnSidebarExpand");

    if (shell) {
      shell.classList.toggle("is-sidebar-collapsed", isCollapsed);
    }
    if (sidebar) {
      sidebar.setAttribute("aria-hidden", String(isCollapsed));
      if ("inert" in sidebar) {
        sidebar.inert = isCollapsed;
      }
    }
    if (collapseBtn) {
      collapseBtn.setAttribute("aria-expanded", String(!isCollapsed));
    }
    if (expandBtn) {
      expandBtn.setAttribute("aria-expanded", String(!isCollapsed));
    }

    if (persist) {
      writeStorage(SIDEBAR_STORAGE_KEY, isCollapsed ? "1" : "0");
    }

    if (manageFocus) {
      const active = document.activeElement;
      if (isCollapsed && sidebar && active && sidebar.contains(active) && expandBtn) {
        expandBtn.focus();
      } else if (!isCollapsed && active === expandBtn && collapseBtn) {
        collapseBtn.focus();
      }
    }
  }

  function isEditableElement(node) {
    if (!node || !(node instanceof HTMLElement)) {
      return false;
    }
    const tag = node.tagName;
    return tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || node.isContentEditable;
  }

  function formatFixed(value, digits = 2) {
    const num = Number(value);
    return Number.isFinite(num) ? num.toFixed(digits) : "0.00";
  }

  function formatBytes(bytes) {
    if (!Number.isFinite(bytes) || bytes < 0) {
      return "0 B";
    }
    if (bytes < 1024) {
      return `${bytes} B`;
    }
    if (bytes < 1024 * 1024) {
      return `${(bytes / 1024).toFixed(1)} KB`;
    }
    return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  }

  function updateShortcutLabelsForPlatform() {
    const isMac = state.platform === "darwin";
    for (const kbd of document.querySelectorAll("[data-shortcut-kbd]")) {
      const base = kbd.dataset.shortcutKbd || "";
      kbd.textContent = isMac ? base.replace(/^Ctrl\+/, "Cmd+") : base;
    }
    const collapseBtn = byId("btnSidebarCollapse");
    if (collapseBtn) {
      collapseBtn.title = isMac ? "Collapse sidebar (Cmd+B)" : "Collapse sidebar (Ctrl+B)";
    }
    const expandBtn = byId("btnSidebarExpand");
    if (expandBtn) {
      expandBtn.title = isMac ? "Expand sidebar (Cmd+B)" : "Expand sidebar (Ctrl+B)";
    }
    const mod = isMac ? "Cmd" : "Ctrl";
    for (const btn of document.querySelectorAll(".nav-btn")) {
      const view = btn.dataset.view;
      const idx = VIEW_ORDER.indexOf(view);
      if (idx >= 0) {
        const label = VIEW_LABELS[view] || view;
        btn.title = `${label} (${mod}+${idx + 1})`;
      }
    }
  }

  function formatUtcTimestamp(iso) {
    if (!iso || typeof iso !== "string") {
      return "";
    }
    const trimmed = iso.trim();
    const direct = trimmed.match(
      /^(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2})(?::\d{2}(?:\.\d+)?)?(?:Z|\+00:00)?$/i
    );
    if (direct) {
      return `${direct[1]} ${direct[2]} UTC`;
    }
    const parsed = new Date(trimmed);
    if (Number.isNaN(parsed.getTime())) {
      return trimmed;
    }
    const yyyy = parsed.getUTCFullYear();
    const mm = String(parsed.getUTCMonth() + 1).padStart(2, "0");
    const dd = String(parsed.getUTCDate()).padStart(2, "0");
    const hh = String(parsed.getUTCHours()).padStart(2, "0");
    const min = String(parsed.getUTCMinutes()).padStart(2, "0");
    return `${yyyy}-${mm}-${dd} ${hh}:${min} UTC`;
  }

  function formatShortTimeUtc(iso) {
    if (!iso || typeof iso !== "string") {
      return "";
    }
    const trimmed = iso.trim();
    const direct = trimmed.match(/^\d{4}-\d{2}-\d{2}[T ](\d{2}:\d{2})/);
    if (direct) {
      return direct[1];
    }
    const parsed = new Date(trimmed);
    if (Number.isNaN(parsed.getTime())) {
      return trimmed.slice(0, 5);
    }
    const hh = String(parsed.getUTCHours()).padStart(2, "0");
    const min = String(parsed.getUTCMinutes()).padStart(2, "0");
    return `${hh}:${min}`;
  }

  function formatLogTimeShort(rawTs) {
    if (!rawTs || typeof rawTs !== "string") {
      return "--:--:--";
    }
    const trimmed = rawTs.trim();
    const direct = trimmed.match(/(?:^|[T ])(\d{2}:\d{2}:\d{2})/);
    if (direct) {
      return direct[1];
    }
    const parsed = new Date(trimmed);
    if (Number.isNaN(parsed.getTime())) {
      return trimmed.slice(0, 8) || "--:--:--";
    }
    const hh = String(parsed.getUTCHours()).padStart(2, "0");
    const min = String(parsed.getUTCMinutes()).padStart(2, "0");
    const sec = String(parsed.getUTCSeconds()).padStart(2, "0");
    return `${hh}:${min}:${sec}`;
  }

  function humaniseManifestState(rawState) {
    const text = String(rawState || "").trim();
    if (!text) {
      return "";
    }
    const lower = text.toLowerCase();
    if (Object.prototype.hasOwnProperty.call(MANIFEST_STATE_LABELS, lower)) {
      return MANIFEST_STATE_LABELS[lower];
    }
    return lower.replace(/_+/g, " ");
  }

  function humaniseDiagError(rawText) {
    return String(rawText || "")
      .replace(/\bmodel_policy_frozen\b/g, "frozen")
      .replace(/\bartifact_links\b/g, "artefact links")
      .replace(/\blabel_map\b/g, "label map");
  }

  function ensureSentenceEnd(text) {
    const clean = String(text || "").trim().replace(/\.+$/, "");
    return clean ? `${clean}.` : "";
  }

  function truncateExtensionId(extId) {
    const value = String(extId || "").trim();
    if (value.length >= 12) {
      return `${value.slice(0, 8)}\u2026${value.slice(-4)}`;
    }
    return value;
  }

  function arrayBufferToBase64(buffer) {
    const bytes = new Uint8Array(buffer);
    const chunkSize = 0x8000;
    const chunks = [];
    for (let i = 0; i < bytes.length; i += chunkSize) {
      const slice = bytes.subarray(i, i + chunkSize);
      chunks.push(String.fromCharCode.apply(null, slice));
    }
    return btoa(chunks.join(""));
  }

  function showInlineFeedback(elementId, message, variant = "ok", action = null) {
    const node = byId(elementId);
    if (!node) {
      return;
    }
    node.className = "inline-feedback";
    if (variant === "error") {
      node.classList.add("is-error");
    } else if (variant === "warn") {
      node.classList.add("is-warn");
    }
    clearNode(node);
    if (action && action.label && typeof action.onClick === "function") {
      node.appendChild(document.createTextNode(`${message} `));
      const linkBtn = el("button", "ghost-link-btn inline-action-link", action.label);
      linkBtn.type = "button";
      linkBtn.addEventListener("click", action.onClick);
      node.appendChild(linkBtn);
    } else {
      node.textContent = message;
    }
    node.hidden = false;
  }

  function hideInlineFeedback(elementId) {
    const node = byId(elementId);
    if (node) {
      node.hidden = true;
      node.textContent = "";
    }
  }

  function showSettingsInlineStatus(message, variant = "ok", autoClearMs = 2800) {
    const node = byId("settingsFeedback");
    if (!node) {
      return;
    }
    if (state.settingsStatusTimer) {
      window.clearTimeout(state.settingsStatusTimer);
      state.settingsStatusTimer = null;
    }
    if (!message) {
      node.hidden = true;
      node.textContent = "";
      return;
    }
    node.className = "settings-inline-status";
    if (variant === "warn") {
      node.classList.add("is-warn");
    } else if (variant === "error") {
      node.classList.add("is-error");
    }
    node.textContent = message;
    node.hidden = false;
    if (autoClearMs > 0) {
      state.settingsStatusTimer = window.setTimeout(() => {
        node.hidden = true;
        node.textContent = "";
        state.settingsStatusTimer = null;
      }, autoClearMs);
    }
  }

  function showGlobalNotice(message, options = {}) {
    const banner = byId("globalNotice");
    if (!banner) {
      return;
    }
    clearNode(banner);
    if (!message) {
      state.globalNoticeKind = null;
      banner.hidden = true;
      return;
    }
    state.globalNoticeKind = options.kind || "general";
    banner.className =
      options.variant === "error"
        ? "banner banner-error stage-notice"
        : "banner banner-warn stage-notice";

    if (options.bridgeErrorRecovery) {
      const row = el("div", "stage-notice-row");
      row.appendChild(el("span", "stage-notice-text", message));
      const actions = el("div", "button-group");

      const restartBtn = el("button", "btn btn-secondary btn-sm", "Restart engine");
      restartBtn.type = "button";
      restartBtn.disabled = !api;
      restartBtn.addEventListener("click", async () => {
        if (!api || typeof api.restartBridge !== "function") {
          return;
        }
        restartBtn.disabled = true;
        restartBtn.textContent = "Restarting\u2026";
        try {
          const res = await api.restartBridge();
          if (!res || !res.ok) {
            restartBtn.disabled = false;
            restartBtn.textContent = "Restart engine";
          }
        } catch (_err) {
          restartBtn.disabled = false;
          restartBtn.textContent = "Restart engine";
        }
      });

      const envBtn = el("button", "btn btn-secondary btn-sm", "Open environment");
      envBtn.type = "button";
      envBtn.addEventListener("click", () => {
        setActiveView("environment");
      });

      actions.appendChild(restartBtn);
      actions.appendChild(envBtn);
      row.appendChild(actions);
      banner.appendChild(row);
    } else {
      banner.textContent = message;
    }
    banner.hidden = false;
  }

  function syncBridgeErrorNotice() {
    if (!api) {
      return;
    }
    if (state.bridgeStatus === "error") {
      const errText = state.bridgeError
        ? ensureSentenceEnd(state.bridgeError)
        : "The local Signet engine went offline unexpectedly.";
      showGlobalNotice(errText, {
        variant: "error",
        kind: "bridge-error",
        bridgeErrorRecovery: true,
      });
    } else if (state.bridgeStatus === "ready" && state.globalNoticeKind === "bridge-error") {
      showGlobalNotice("");
    }
  }

  function renderScopeList(targetNode) {
    clearNode(targetNode);
    for (const item of SCOPE_ITEMS) {
      targetNode.appendChild(el("li", "", item));
    }
  }

  function renderStandbyRules(legitThreshold, phishingThreshold) {
    const rulesNode = byId("standbyRules");
    if (!rulesNode) {
      return;
    }
    clearNode(rulesNode);
    const parts = [
      `Legitimate \u2265 ${formatFixed(legitThreshold)}`,
      `Phishing \u2265 ${formatFixed(phishingThreshold)}`,
      `Otherwise ${UNCERTAIN_OUTCOME}`,
    ];
    parts.forEach((part, idx) => {
      if (idx > 0) {
        rulesNode.appendChild(el("span", "telemetry-sep", "\u00b7"));
      }
      rulesNode.appendChild(el("span", "", part));
    });
  }

  function syncPrototypeTags(isTrained) {
    const hideTag = Boolean(isTrained);
    const sidebarTag = byId("prototypeTag");
    const collapsedTag = byId("prototypeTagCollapsed");
    if (sidebarTag) {
      sidebarTag.hidden = hideTag;
    }
    if (collapsedTag) {
      collapsedTag.hidden = hideTag;
    }
  }

  function updateSidebarEngineUi() {
    const dot = byId("engineStatusDot");
    const label = byId("engineStatusLabel");
    const specModel = byId("engineSpecModel");
    const specThresholds = byId("engineSpecThresholds");
    const protoBanner = byId("prototypeBanner");

    dot.className = "status-dot";
    if (state.bridgeStatus === "ready") {
      dot.classList.add("is-ready");
      label.textContent = "Engine ready";
    } else if (state.bridgeStatus === "starting") {
      dot.classList.add("is-starting");
      label.textContent = "Starting engine";
    } else if (state.bridgeStatus === "error") {
      dot.classList.add("is-error");
      label.textContent = "Engine offline";
    } else {
      dot.classList.add("is-stopped");
      label.textContent = "Engine offline";
    }

    const h = state.health;
    if (h && typeof h === "object") {
      const trained = Boolean(h.trained);
      syncPrototypeTags(trained);
      protoBanner.hidden = trained;
      const modelShort = trained ? "TC-1" : "Prototype";
      const temp = formatFixed(h.temperature ?? 1.2, 2);
      const tLegit = formatFixed(h.legitimate_threshold ?? 0.8, 2);
      const tPhish = formatFixed(h.phishing_threshold ?? 0.5, 2);
      const tMargin = formatFixed(h.subclass_margin_threshold ?? 0.0, 2);
      specModel.textContent = `${modelShort} \u00b7 T ${temp}`;
      specThresholds.textContent = `${tLegit} / ${tPhish} / ${tMargin}`;
      renderStandbyRules(h.legitimate_threshold ?? 0.8, h.phishing_threshold ?? 0.5);
    } else {
      syncPrototypeTags(true);
      protoBanner.hidden = true;
      specModel.textContent = state.hasReceivedState ? `127.0.0.1:${state.port}` : "\u2013";
      specThresholds.textContent = "\u2013 / \u2013 / \u2013";
      const rulesNode = byId("standbyRules");
      if (rulesNode) {
        rulesNode.textContent =
          state.bridgeStatus === "starting"
            ? "Loading operating thresholds\u2026"
            : "Engine offline \u00b7 thresholds unavailable";
      }
    }

    const endpointEl = byId("extBridgeEndpoint");
    const extStateEl = byId("extBridgeState");
    const recoveryEl = byId("extBridgeRecovery");
    const extRestartBtn = byId("btnExtRestartBridge");
    if (endpointEl) {
      endpointEl.textContent = state.hasReceivedState ? `127.0.0.1:${state.port}` : "\u2013";
    }
    if (extStateEl) {
      if (state.bridgeStatus === "ready") {
        extStateEl.textContent = "Listening";
        extStateEl.removeAttribute("title");
      } else if (state.bridgeStatus === "starting") {
        extStateEl.textContent = "Starting";
        extStateEl.removeAttribute("title");
      } else {
        extStateEl.textContent = "Offline";
        if (state.bridgeError) {
          extStateEl.title = state.bridgeError;
        } else {
          extStateEl.removeAttribute("title");
        }
      }
    }
    if (recoveryEl) {
      const isOffline = state.bridgeStatus === "error" || state.bridgeStatus === "stopped";
      recoveryEl.hidden = !isOffline;
    }
    if (extRestartBtn && state.bridgeStatus !== "starting") {
      extRestartBtn.disabled = !api;
      extRestartBtn.textContent = "Restart engine";
    }

    renderPolicyCard();
    updateAnalyseButtonState();
  }

  function updateAnalyseButtonState() {
    const btn = byId("btnAnalyse");
    if (!btn) {
      return;
    }
    const hasInput =
      state.inputMode === "paste"
        ? byId("bodyInput").value.trim().length > 0
        : state.loadedEml !== null;

    if (state.analysing) {
      btn.disabled = true;
      btn.textContent = "Analysing\u2026";
      return;
    }
    btn.textContent = "Analyse";
    btn.disabled = !api || state.bridgeStatus !== "ready" || !hasInput;
  }

  function applyStateSnapshot(snapshot) {
    if (!snapshot || typeof snapshot !== "object") {
      return;
    }
    state.hasReceivedState = true;
    const prevBridgeStatus = state.bridgeStatus;
    if (typeof snapshot.platform === "string" && snapshot.platform) {
      state.platform = snapshot.platform;
      document.documentElement.dataset.platform = snapshot.platform;
      updateShortcutLabelsForPlatform();
    }
    if (snapshot.theme && typeof snapshot.theme === "object") {
      applyTheme(snapshot.theme.mode, snapshot.theme.resolved, { persist: true });
    }
    if (snapshot.bridgeStatus) {
      state.bridgeStatus = snapshot.bridgeStatus;
    }
    state.bridgeError = snapshot.bridgeError || null;
    if (snapshot.health !== undefined) {
      state.health = snapshot.health;
    }
    if (snapshot.streamlitStatus) {
      state.streamlitStatus = snapshot.streamlitStatus;
    }
    if (typeof snapshot.port === "number") {
      state.port = snapshot.port;
    }
    if (typeof snapshot.extensionPath === "string" && snapshot.extensionPath) {
      state.extensionPath = snapshot.extensionPath;
      const pathNode = byId("extFolderPath");
      if (pathNode) {
        pathNode.textContent = snapshot.extensionPath;
      }
    }
    if (snapshot.settings && typeof snapshot.settings === "object") {
      state.settings = { ...(state.settings || {}), ...snapshot.settings };
      if (!state.userToggledCommentary && typeof snapshot.settings.defaultCommentary === "boolean") {
        const chk = byId("chkCommentary");
        if (chk) {
          chk.checked = snapshot.settings.defaultCommentary;
        }
      }
      if (state.activeView === "settings") {
        renderSettingsView();
      }
    }
    updateSidebarEngineUi();
    syncBridgeErrorNotice();
    if (state.activeView === "environment") {
      renderEnvironmentChecks();
    }
    if (prevBridgeStatus !== "ready" && state.bridgeStatus === "ready") {
      if (state.hadBridgeReadyOnce && state.currentAnalysis) {
        state.currentAnalysis = Object.freeze({
          ...state.currentAnalysis,
          staleAfterRestart: true,
        });
      }
      state.hadBridgeReadyOnce = true;
      void refreshHistory({ silent: true, preserveUi: true });
    } else if (state.bridgeStatus === "ready") {
      state.hadBridgeReadyOnce = true;
    }
  }

  /* Navigation */
  function setActiveView(viewName) {
    if (!Object.prototype.hasOwnProperty.call(VIEW_LABELS, viewName)) {
      return;
    }
    const prevView = state.activeView;
    closeExampleMenu();
    if (prevView === "extension" && viewName !== "extension") {
      clearRevealedPairingSecret();
      disarmRotateConfirm();
    }
    state.activeView = viewName;
    for (const btn of document.querySelectorAll(".nav-btn")) {
      const isMatch = btn.dataset.view === viewName;
      btn.classList.toggle("is-active", isMatch);
      if (isMatch) {
        btn.setAttribute("aria-current", "page");
      } else {
        btn.removeAttribute("aria-current");
      }
    }
    for (const section of document.querySelectorAll(".view")) {
      const isMatch = section.id === `view-${viewName}`;
      section.hidden = !isMatch;
      section.classList.toggle("is-active", isMatch);
    }

    const viewLabel = byId("workspaceViewLabel");
    if (viewLabel) {
      viewLabel.textContent = VIEW_LABELS[viewName] || "Triage";
    }

    if (viewName === "history") {
      void refreshHistory();
    } else if (viewName === "extension") {
      void refreshPairingView();
    } else if (viewName === "environment") {
      void runPreflightChecks(false);
    } else if (viewName === "logs") {
      void refreshLogs();
    } else if (viewName === "settings") {
      void refreshSettings();
    }
  }

  /* Triage: Input Modes */
  function setInputMode(mode) {
    const modeChanged = state.inputMode !== mode;
    closeExampleMenu();
    state.inputMode = mode;
    const isPaste = mode === "paste";
    byId("modePasteBtn").classList.toggle("is-active", isPaste);
    byId("modePasteBtn").setAttribute("aria-selected", String(isPaste));
    byId("modeEmlBtn").classList.toggle("is-active", !isPaste);
    byId("modeEmlBtn").setAttribute("aria-selected", String(!isPaste));
    byId("pasteInputPanel").hidden = !isPaste;
    byId("emlInputPanel").hidden = isPaste;
    if (modeChanged) {
      setTriageError("");
      resetTriageResultToStandby();
    }
    updateAnalyseButtonState();
  }

  function setLoadedEml(fileObj) {
    state.loadedEml = fileObj;
    const chip = byId("emlFileInfo");
    if (!fileObj) {
      chip.hidden = true;
      byId("emlFileName").textContent = "";
      byId("emlFileSize").textContent = "";
    } else {
      byId("emlFileName").textContent = fileObj.filename;
      byId("emlFileSize").textContent = formatBytes(fileObj.size);
      chip.hidden = false;
    }
    resetTriageResultToStandby();
    updateAnalyseButtonState();
  }

  function setTriageError(message) {
    const banner = byId("triageError");
    if (!message) {
      banner.hidden = true;
      banner.textContent = "";
      return;
    }
    banner.textContent = message;
    banner.hidden = false;
  }

  /* Curated 5-Fixture Example Menu */
  function buildSampleEmlFixture() {
    const bytes = new TextEncoder().encode(SAMPLE_EML_RAW);
    return {
      filename: SAMPLE_EML_FILENAME,
      size: bytes.length,
      eml_base64: arrayBufferToBase64(bytes.buffer),
    };
  }

  function closeExampleMenu(options = {}) {
    const menu = byId("exampleMenu");
    const trigger = byId("btnLoadExample");
    state.exampleMenuOpen = false;
    if (menu) {
      menu.hidden = true;
    }
    if (trigger) {
      trigger.setAttribute("aria-expanded", "false");
      if (options.returnFocus) {
        trigger.focus();
      }
    }
  }

  function openExampleMenu() {
    const menu = byId("exampleMenu");
    const trigger = byId("btnLoadExample");
    if (!menu || !trigger) {
      return;
    }
    state.exampleMenuOpen = true;
    menu.hidden = false;
    trigger.setAttribute("aria-expanded", "true");
    const firstItem = menu.querySelector(".example-menu-item");
    if (firstItem) {
      firstItem.focus();
    }
  }

  function toggleExampleMenu() {
    if (state.exampleMenuOpen) {
      closeExampleMenu();
    } else {
      openExampleMenu();
    }
  }

  function applyExampleFixture(fixture) {
    if (!fixture) {
      return;
    }
    closeExampleMenu();
    setTriageError("");
    resetTriageResultToStandby();
    if (fixture.mode === "eml") {
      setInputMode("eml");
      setLoadedEml(buildSampleEmlFixture());
      return;
    }
    setInputMode("paste");
    byId("subjectInput").value = fixture.subject || "";
    byId("bodyInput").value = fixture.body || "";
    updateAnalyseButtonState();
    byId("bodyInput").focus();
  }

  function renderExampleMenu() {
    const menu = byId("exampleMenu");
    if (!menu) {
      return;
    }
    clearNode(menu);
    for (const fixture of EXAMPLE_FIXTURES) {
      const itemBtn = el("button", "example-menu-item");
      itemBtn.type = "button";
      itemBtn.setAttribute("role", "menuitem");
      itemBtn.dataset.fixtureId = fixture.id;
      itemBtn.appendChild(el("span", "example-menu-title", fixture.label));
      if (fixture.meta) {
        itemBtn.appendChild(el("span", "example-menu-meta", fixture.meta));
      }
      itemBtn.addEventListener("click", () => {
        applyExampleFixture(fixture);
      });
      menu.appendChild(itemBtn);
    }
  }

  /* Static Offline Link and Sender-Domain Inspector */
  function extractEmailDomain(addr) {
    const clean = String(addr || "").trim().toLowerCase();
    const atIdx = clean.lastIndexOf("@");
    if (atIdx <= 0 || atIdx >= clean.length - 1) {
      return "";
    }
    return clean.slice(atIdx + 1).replace(/[>\s]+$/g, "");
  }

  function domainsRelated(domainA, domainB) {
    if (!domainA || !domainB) {
      return true;
    }
    if (domainA === domainB) {
      return true;
    }
    return domainA.endsWith(`.${domainB}`) || domainB.endsWith(`.${domainA}`);
  }

  function detectDisplayNameDomainMismatch(fromDisplay, fromAddr) {
    const display = String(fromDisplay || "").trim();
    const senderDomain = extractEmailDomain(fromAddr);
    if (!display || !senderDomain) {
      return false;
    }
    const candidates = new Set();
    const emailRe =
      /[a-z0-9._%+-]+@([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)/gi;
    let match;
    while ((match = emailRe.exec(display)) !== null) {
      candidates.add(match[1].toLowerCase());
    }
    const domainRe =
      /\b([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+\.[a-z]{2,24})\b|\b([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.[a-z]{2,24})\b/gi;
    while ((match = domainRe.exec(display)) !== null) {
      const found = (match[1] || match[2] || "").toLowerCase();
      if (!found || /^\d+\.\d+$/.test(found)) {
        continue;
      }
      const parts = found.split(".");
      const tld = parts[parts.length - 1];
      if (found.startsWith("www.") || parts.length >= 3 || RECOGNIZED_TLDS.has(tld)) {
        candidates.add(found.replace(/^www\./, ""));
      }
    }
    for (const candidate of candidates) {
      if (!domainsRelated(candidate, senderDomain)) {
        return true;
      }
    }
    return false;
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
      flags,
    };
  }

  function extractStaticLinks(bodyText) {
    const text = String(bodyText || "");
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

  function buildStaticLinkCheckBlock(bodyText) {
    const links = extractStaticLinks(bodyText);
    if (links.length === 0) {
      return null;
    }
    const maxDisplay = 25;
    const visibleLinks = links.slice(0, maxDisplay);

    const block = el("div", "link-check-block");
    const header = el("div", "link-check-header");
    header.appendChild(el("div", "link-check-title", "Extracted links (defanged)"));
    const countLabel = links.length === 1 ? "1 link" : `${links.length} links`;
    header.appendChild(el("span", "link-check-count mono", countLabel));
    block.appendChild(header);

    const list = el("ul", "link-check-list");
    for (const item of visibleLinks) {
      const li = el("li", "link-check-item");
      li.appendChild(el("code", "link-check-url mono", item.defanged));
      if (item.flags.length > 0) {
        const flagsWrap = el("div", "link-check-flags");
        for (const flag of item.flags) {
          flagsWrap.appendChild(el("span", "link-check-badge", flag));
        }
        li.appendChild(flagsWrap);
      }
      list.appendChild(li);
    }
    block.appendChild(list);

    if (links.length > maxDisplay) {
      block.appendChild(
        el("p", "link-check-caption mono", `+${links.length - maxDisplay} additional unique links omitted.`)
      );
    }
    block.appendChild(
      el(
        "p",
        "link-check-caption",
        "Extracted statically from supplied text. Links are never fetched or resolved."
      )
    );
    return block;
  }

  /* Redaction-Safe Forensic Brief Clipboard Export */
  async function copyPlainTextToClipboard(text) {
    if (api && typeof api.copyText === "function") {
      const res = await api.copyText(text);
      return Boolean(res && res.ok);
    }
    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      await navigator.clipboard.writeText(text);
      return true;
    }
    return false;
  }

  function buildForensicSummaryText(record) {
    const cls = (record && record.classification) || {};
    const probs = cls.probabilities || {};
    const ev = (record && record.evidence) || {};
    const commentary = record && record.commentary ? record.commentary : null;
    const sha256 = String((record && record.classification_sha256) || "").trim();
    const verified = Boolean(record && record.verdict_invariant === true);

    const verdict = String(cls.verdict || "");
    const displayVerdict = String(cls.display_verdict || verdict || "Unknown");
    const confidenceLine =
      verdict === UNCERTAIN_OUTCOME
        ? "Abstained (manual review)"
        : formatFixed(cls.confidence);

    const modelTag = cls.trained ? "TC-1" : "Prototype";
    const temp = formatFixed(cls.temperature ?? 1.2, 2);
    const tLegit = formatFixed(cls.legitimate_threshold ?? 0.8, 2);
    const tPhish = formatFixed(cls.phishing_threshold ?? 0.5, 2);
    const tMargin = formatFixed(cls.subclass_margin_threshold ?? 0.0, 2);

    const lines = [
      "Signet local phishing analysis summary (email body omitted)",
      `Verdict: ${displayVerdict}`,
      `Confidence: ${confidenceLine}`,
    ];
    if (
      verdict === UNCERTAIN_OUTCOME &&
      cls.decision_reason === "unsupported_non_english_script"
    ) {
      lines.push("Abstention reason: predominantly non-Latin script detected (English-only classifier)");
    }
    lines.push(
      "Class probabilities:",
      `  - ${LEGITIMATE_LABEL}: ${formatFixed(probs[LEGITIMATE_LABEL] ?? 0)}`,
      `  - ${LOWER_RESEMBLANCE_LABEL}: ${formatFixed(probs[LOWER_RESEMBLANCE_LABEL] ?? 0)}`,
      `  - ${HIGHER_RESEMBLANCE_LABEL}: ${formatFixed(probs[HIGHER_RESEMBLANCE_LABEL] ?? 0)}`,
      `Overall phishing: ${formatFixed(cls.overall_phishing_probability)}`,
      `Subclass margin: ${formatFixed(cls.phishing_subclass_margin)}`,
      `Policy: ${modelTag} \u00b7 T ${temp} \u00b7 ${tLegit}/${tPhish}/${tMargin}`,
      `Stage 1 invariance: ${verified ? "SHA-256 verified" : "Stage 1 frozen"}${sha256 ? ` (${sha256})` : ""}`,
    );

    if (ev && ev.source === "eml") {
      const headerFlags = [];
      if (ev.reply_to_differs) {
        headerFlags.push("Reply-To differs from sender address");
      }
      if (detectDisplayNameDomainMismatch(ev.from_display, ev.from_addr)) {
        headerFlags.push("Display name references a different domain");
      }
      lines.push(
        `Header checks (.eml): ${headerFlags.length > 0 ? headerFlags.join(", ") : "No sender or reply mismatch flagged"}`
      );
    } else if (
      record &&
      record.webmail_sender &&
      (record.webmail_sender.from_display || record.webmail_sender.from_addr)
    ) {
      const ws = record.webmail_sender;
      const senderStr =
        ws.from_display && ws.from_addr
          ? `${ws.from_display} <${ws.from_addr}>`
          : ws.from_addr || ws.from_display;
      lines.push(`Visible webmail sender (unverified DOM): ${senderStr}`);
    }

    if (commentary && commentary.ok && commentary.text) {
      lines.push("Advisory commentary:");
      lines.push(String(commentary.text).trim());
    }

    lines.push(
      "Caveat: AI-text resemblance reflects training-group similarity, never proof of authorship."
    );
    return lines.join("\n");
  }

  async function handleCopySummary(buttonEl, record) {
    if (!buttonEl || !record || !record.classification) {
      return;
    }
    const text = buildForensicSummaryText(record);
    try {
      const copied = await copyPlainTextToClipboard(text);
      if (!copied) {
        return;
      }
      const existingTimer = state.copySummaryTimers.get(buttonEl);
      if (existingTimer) {
        window.clearTimeout(existingTimer);
      }
      buttonEl.textContent = "Copied";
      buttonEl.classList.add("is-copied");
      const timer = window.setTimeout(() => {
        buttonEl.textContent = "Copy summary";
        buttonEl.classList.remove("is-copied");
        state.copySummaryTimers.delete(buttonEl);
      }, 1800);
      state.copySummaryTimers.set(buttonEl, timer);
    } catch (_err) {
      // Ignore transient clipboard write failures.
    }
  }

  /* Shared Forensic Inspection Renderers (Triage and History) */
  function populateInvarianceProofNode(proofNode, { sha256, verified, decisionReason }) {
    if (!proofNode) {
      return;
    }
    clearNode(proofNode);
    const rows = [
      {
        key: "classification_sha256",
        val: sha256 || "(unavailable)",
        valClass: "invariance-proof-val is-sha",
      },
      {
        key: "verdict_invariant",
        val: verified ? "true (verified after Stage 2)" : "frozen (Stage 1 only)",
        valClass: verified ? "invariance-proof-val is-verified" : "invariance-proof-val",
      },
      {
        key: "decision_reason",
        val: decisionReason || "threshold_met",
        valClass: "invariance-proof-val",
      },
    ];
    for (const item of rows) {
      const row = el("div", "invariance-proof-row");
      row.appendChild(el("span", "invariance-proof-key", item.key));
      row.appendChild(el("span", item.valClass, item.val));
      proofNode.appendChild(row);
    }
  }

  function setVerdictHeadline(headlineNode, kind, text) {
    if (!headlineNode) {
      return;
    }
    clearNode(headlineNode);
    const row = el("span", "verdict-headline-row");
    row.appendChild(createVerdictStatusIcon(kind));
    row.appendChild(el("span", "verdict-headline-text", text));
    headlineNode.appendChild(row);
  }

  function renderVerdictAndTelemetryInto(els, classification, invarianceInfo = {}) {
    const cls = classification || {};
    els.card.className = "verdict-card";

    const verdict = String(cls.verdict || "");
    const displayVerdict = String(cls.display_verdict || verdict);

    if (verdict === UNCERTAIN_OUTCOME) {
      els.card.classList.add("is-uncertain");
      setVerdictHeadline(els.headline, "uncertain", UNCERTAIN_OUTCOME);
      if (cls.decision_reason === "unsupported_non_english_script") {
        els.subcopy.textContent =
          "Predominantly non-Latin script was detected. " +
          "The classifier is trained on English emails only, so this message " +
          "was routed to manual review without forcing a label.";
      } else if (cls.decision_reason === "phishing_subclass_margin_not_met") {
        els.subcopy.textContent =
          `Overall phishing probability ${formatFixed(cls.overall_phishing_probability)} ` +
          "met its operating threshold, but the conditional subclass margin " +
          `${formatFixed(cls.phishing_subclass_margin)} was below ` +
          `${formatFixed(cls.subclass_margin_threshold)}.`;
      } else {
        els.subcopy.textContent =
          `Neither the legitimate threshold ${formatFixed(cls.legitimate_threshold)} ` +
          `nor the overall phishing threshold ${formatFixed(cls.phishing_threshold)} ` +
          "was met.";
      }
      els.subcopy.hidden = false;
      if (els.confidenceWrap) {
        els.confidenceWrap.hidden = true;
      }
      if (els.confidenceVal) {
        els.confidenceVal.textContent = "";
      }
    } else {
      const verdictKind = verdict === LEGITIMATE_LABEL ? "legitimate" : "phishing";
      els.card.classList.add(verdictKind === "legitimate" ? "is-legitimate" : "is-phishing");
      setVerdictHeadline(els.headline, verdictKind, displayVerdict);
      els.subcopy.textContent = "";
      els.subcopy.hidden = true;
      if (els.confidenceVal) {
        els.confidenceVal.textContent = formatFixed(cls.confidence);
      }
      if (els.confidenceWrap) {
        els.confidenceWrap.hidden = false;
      }
    }

    clearNode(els.telemetry);
    const items = [
      { key: "Overall phishing", val: formatFixed(cls.overall_phishing_probability) },
      { key: "Subclass margin", val: formatFixed(cls.phishing_subclass_margin) },
      { key: null, val: `${Math.round(Number(cls.latency_ms) || 0)} ms` },
    ];

    items.forEach((item, index) => {
      if (index > 0) {
        els.telemetry.appendChild(el("span", "telemetry-sep", "\u00b7"));
      }
      const span = el("span", "telemetry-item");
      if (item.key) {
        span.appendChild(document.createTextNode(`${item.key} `));
      }
      span.appendChild(el("span", "telemetry-val", item.val));
      els.telemetry.appendChild(span);
    });

    if (els.invarianceProof) {
      const sha256 = String(invarianceInfo.sha256 || "").trim();
      const verified = Boolean(invarianceInfo.verified);
      const keepOpen = Boolean(invarianceInfo.preserveProofOpen && !els.invarianceProof.hidden);

      populateInvarianceProofNode(els.invarianceProof, {
        sha256,
        verified,
        decisionReason: cls.decision_reason,
      });
      els.invarianceProof.hidden = !keepOpen;

      const chip = el("button", verified ? "invariance-chip is-verified mono" : "invariance-chip mono");
      chip.type = "button";
      chip.setAttribute("aria-expanded", String(keepOpen));
      chip.setAttribute("aria-controls", els.invarianceProof.id);
      chip.title = "Inspect Stage 1 SHA-256 invariance proof";
      chip.appendChild(el("span", "invariance-chip-dot"));
      chip.appendChild(el("span", "", verified ? "SHA-256 verified" : "Stage 1 frozen"));
      chip.addEventListener("click", () => {
        const willOpen = els.invarianceProof.hidden;
        els.invarianceProof.hidden = !willOpen;
        chip.setAttribute("aria-expanded", String(willOpen));
      });
      els.telemetry.appendChild(chip);
    }
  }

  function renderProbabilitiesInto(tableNode, footnoteNode, classification) {
    clearNode(tableNode);
    const cls = classification || {};
    const probs = cls.probabilities || {};

    for (const label of LABELS) {
      const prob = Math.max(0, Math.min(1, Number(probs[label]) || 0));
      const isZero = prob < 0.005;
      const row = el("div", "prob-row");
      if (cls.verdict === label) {
        row.classList.add("is-active");
      }

      row.appendChild(el("div", "prob-label", label));

      const track = el("div", "prob-track");
      if (!isZero) {
        const fill = el("div", "prob-fill");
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
      row.appendChild(track);

      const valCls = isZero ? "prob-val is-zero mono" : "prob-val mono";
      row.appendChild(el("div", valCls, formatFixed(prob)));
      tableNode.appendChild(row);
    }

    if (footnoteNode) {
      footnoteNode.textContent =
        "AI-text resemblance reflects training-group similarity, never proof of authorship.";
    }
  }

  function renderCommentaryProse(container, rawText) {
    const prose = el("div", "commentary-prose");
    const lines = String(rawText || "").replace(/\r\n/g, "\n").split("\n");
    let currentList = null;
    let paragraphLines = [];

    const flushParagraph = () => {
      if (paragraphLines.length === 0) {
        return;
      }
      prose.appendChild(el("p", "", paragraphLines.join(" ")));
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
          currentList = el("ul");
          prose.appendChild(currentList);
        }
        currentList.appendChild(el("li", "", bulletMatch[1]));
      } else {
        currentList = null;
        paragraphLines.push(trimmed);
      }
    }
    flushParagraph();
    container.appendChild(prose);
  }

  function setCommentaryCardSkippedMode(cardNode, headingNode, isSkipped) {
    if (cardNode) {
      cardNode.classList.toggle("is-skipped", isSkipped);
    }
    if (headingNode) {
      headingNode.hidden = isSkipped;
    }
  }

  function renderCommentaryPendingInto(cardNode, headingNode, containerNode) {
    setCommentaryCardSkippedMode(cardNode, headingNode, false);
    clearNode(containerNode);
    const pending = el("div", "commentary-pending");
    pending.appendChild(el("span", "pulse-dot"));
    pending.appendChild(el("span", "", "Generating local Llama commentary\u2026"));
    containerNode.appendChild(pending);
  }

  function renderCommentarySkippedInto(cardNode, headingNode, containerNode, message, onRun) {
    setCommentaryCardSkippedMode(cardNode, headingNode, true);
    clearNode(containerNode);
    const row = el("div", "commentary-skipped-row");
    row.appendChild(el("span", "commentary-skipped-text", message));
    const runBtn = el("button", "ghost-link-btn", "Run commentary");
    runBtn.type = "button";
    runBtn.addEventListener("click", onRun);
    row.appendChild(runBtn);
    containerNode.appendChild(row);
  }

  function renderCommentaryWarningInto(cardNode, headingNode, containerNode, message, onRetry) {
    setCommentaryCardSkippedMode(cardNode, headingNode, false);
    clearNode(containerNode);
    const notice = el("div", "commentary-warning");
    notice.appendChild(el("span", "", message));
    if (typeof onRetry === "function") {
      const retryBtn = el("button", "btn btn-secondary btn-sm", "Retry commentary");
      retryBtn.type = "button";
      retryBtn.addEventListener("click", onRetry);
      notice.appendChild(retryBtn);
    }
    containerNode.appendChild(notice);
  }

  function renderCommentaryResultInto(cardNode, headingNode, containerNode, commentary, onRetry) {
    setCommentaryCardSkippedMode(cardNode, headingNode, false);
    clearNode(containerNode);

    if (commentary && commentary.ok && commentary.text) {
      renderCommentaryProse(containerNode, commentary.text);
      const meta = el("div", "commentary-meta mono");
      const parts = [
        commentary.model || "llama3.1",
        `${formatFixed(commentary.latency_s ?? 0, 1)} s`,
      ];
      if (typeof commentary.tokens_per_s === "number" && Number.isFinite(commentary.tokens_per_s)) {
        parts.push(`${formatFixed(commentary.tokens_per_s, 1)} tok/s`);
      }
      parts.push("advisory only");
      parts.forEach((part, idx) => {
        if (idx > 0) {
          meta.appendChild(el("span", "telemetry-sep", "\u00b7"));
        }
        meta.appendChild(el("span", "", part));
      });
      containerNode.appendChild(meta);
      return;
    }

    const message = commentary && commentary.error
      ? `${ensureSentenceEnd(commentary.error)} Classification unchanged.`
      : "Commentary declined. Classification unchanged.";
    renderCommentaryWarningInto(cardNode, headingNode, containerNode, message, onRetry);
  }

  function renderEvidencePanelsInto(els, evidence, sourceOrigin, setTabFn, options = {}) {
    const ev = evidence || {};

    if (!options.preserveEvidenceTab) {
      setTabFn(ev.source === "eml" ? "headers" : "message");
    }

    // Headers tab
    clearNode(els.panelHeaders);
    const webmailSender = options.webmailSender || null;

    const rows = [];
    if (ev.from_display || ev.from_addr) {
      const fromText =
        ev.from_display && ev.from_addr
          ? `${ev.from_display} <${ev.from_addr}>`
          : ev.from_addr || ev.from_display;
      const displayMismatch = detectDisplayNameDomainMismatch(ev.from_display, ev.from_addr);
      rows.push({
        key: "From",
        val: fromText,
        warn: displayMismatch ? "Display name references a different domain." : null,
      });
    } else if (webmailSender && (webmailSender.from_display || webmailSender.from_addr)) {
      const fromText =
        webmailSender.from_display && webmailSender.from_addr
          ? `${webmailSender.from_display} <${webmailSender.from_addr}>`
          : webmailSender.from_addr || webmailSender.from_display;
      const displayMismatch = detectDisplayNameDomainMismatch(
        webmailSender.from_display,
        webmailSender.from_addr
      );
      rows.push({
        key: "Visible sender",
        val: fromText,
        warn: displayMismatch ? "Display name references a different domain." : null,
        note: "Read from webmail page DOM. Not verified by SPF, DKIM, or DMARC.",
      });
      const clientLabels = {
        gmail: "Gmail (webmail DOM)",
        outlook_web: "Outlook Web (webmail DOM)",
        selection: "Browser selection",
        generic: "Web page text",
      };
      if (webmailSender.source_client && clientLabels[webmailSender.source_client]) {
        rows.push({
          key: "Captured from",
          val: clientLabels[webmailSender.source_client],
        });
      }
    }
    if (ev.reply_to) {
      rows.push({
        key: "Reply-To",
        val: ev.reply_to,
        warn: ev.reply_to_differs ? "Reply address differs from sender address." : null,
      });
    }
    if (ev.authentication_results) {
      rows.push({
        key: "Authentication-Results",
        val: ev.authentication_results,
        note: "Supplied by the message. Verification was not performed.",
      });
    }
    if (typeof ev.received_count === "number" && ev.received_count > 0) {
      const unit = ev.received_count === 1 ? "hop" : "hops";
      rows.push({ key: "Received", val: `${ev.received_count} ${unit}` });
    }

    const hasStandardHeaders = rows.length > 0;
    if (Array.isArray(ev.notes) && ev.notes.length > 0) {
      rows.push({
        key: "Input notes",
        notes: ev.notes.map((n) => String(n)),
      });
    }

    if (!hasStandardHeaders && ev.source === "eml") {
      els.panelHeaders.appendChild(
        el("p", "muted-note", "No sender or authentication headers found in this .eml file.")
      );
    } else if (!hasStandardHeaders && sourceOrigin !== "extension") {
      els.panelHeaders.appendChild(el("p", "muted-note", "No SMTP headers in pasted text."));
    }

    if (rows.length > 0) {
      const table = el("div", "kv-table");
      for (const item of rows) {
        const row = el("div", "kv-row");
        row.appendChild(el("div", "kv-key", item.key));
        const valCell = el("div", "kv-val");
        if (item.notes) {
          item.notes.forEach((noteText) => {
            valCell.appendChild(el("span", "kv-note-item", noteText));
          });
        } else {
          valCell.appendChild(el("span", "mono", item.val));
          if (item.warn) {
            const pillRow = el("div", "kv-pill-row");
            pillRow.appendChild(el("span", "kv-pill-warn", item.warn));
            valCell.appendChild(pillRow);
          }
          if (item.note) {
            valCell.appendChild(el("span", "kv-note", item.note));
          }
        }
        row.appendChild(valCell);
        table.appendChild(row);
      }
      els.panelHeaders.appendChild(table);
    }

    if (sourceOrigin === "extension" && ev.source !== "eml") {
      const guideBox = el("div", "header-guidance-box");
      guideBox.appendChild(
        el(
          "div",
          "header-guidance-title",
          "Webmail DOM does not expose SMTP headers (SPF, DKIM, DMARC, Reply-To, Received)."
        )
      );
      guideBox.appendChild(
        el(
          "div",
          "header-guidance-hint",
          "To inspect full headers, download the .eml file (Gmail: More \u22ee \u2192 Download message \u00b7 Outlook: More \u22ef \u2192 Download) and drop it onto Triage."
        )
      );
      els.panelHeaders.appendChild(guideBox);
    }

    // Message tab
    clearNode(els.panelMessage);
    const subjRow = el("div", "msg-subject-row");
    subjRow.appendChild(el("div", "kv-key", "Subject"));
    if (ev.subject) {
      subjRow.appendChild(el("div", "kv-val", ev.subject));
    } else {
      subjRow.appendChild(el("div", "kv-val muted-inline", "(No subject)"));
    }
    els.panelMessage.appendChild(subjRow);

    if (ev.body_text) {
      els.panelMessage.appendChild(el("pre", "msg-body-pre", ev.body_text));
    } else {
      els.panelMessage.appendChild(el("div", "msg-body-pre muted-inline", "(Empty message body)"));
    }

    const msgLinkBlock = buildStaticLinkCheckBlock(ev.body_text);
    if (msgLinkBlock) {
      els.panelMessage.appendChild(msgLinkBlock);
    }

    // Scope tab
    clearNode(els.panelScope);
    const list = el("ul", "scope-list");
    renderScopeList(list);
    els.panelScope.appendChild(list);
  }

  /* Triage: Evidence Tabs and Render Wrappers */
  function setEvidenceTab(tabName) {
    state.evidenceTab = tabName;
    for (const btn of document.querySelectorAll("[data-evidence-tab]")) {
      const isMatch = btn.dataset.evidenceTab === tabName;
      btn.classList.toggle("is-active", isMatch);
      btn.setAttribute("aria-selected", String(isMatch));
    }
    byId("panelHeaders").hidden = tabName !== "headers";
    byId("panelMessage").hidden = tabName !== "message";
    byId("panelScope").hidden = tabName !== "scope";
  }

  function renderVerdictAndTelemetry(classification, invarianceInfo = {}) {
    renderVerdictAndTelemetryInto(
      {
        card: byId("verdictCard"),
        headline: byId("verdictHeadline"),
        subcopy: byId("verdictSubcopy"),
        confidenceWrap: byId("verdictConfidenceWrap"),
        confidenceVal: byId("verdictConfidenceVal"),
        telemetry: byId("telemetryStrip"),
        invarianceProof: byId("triageInvarianceProof"),
      },
      classification,
      invarianceInfo
    );
  }

  function renderProbabilities(classification) {
    renderProbabilitiesInto(byId("probTable"), byId("probFootnote"), classification);
  }

  function renderEvidencePanels(evidence) {
    renderEvidencePanelsInto(
      {
        tabList: byId("evidenceTabList"),
        tabHeaders: byId("tabBtnHeaders"),
        tabMessage: byId("tabBtnMessage"),
        tabScope: byId("tabBtnScope"),
        panelHeaders: byId("panelHeaders"),
        panelMessage: byId("panelMessage"),
        panelScope: byId("panelScope"),
      },
      evidence,
      "desktop",
      setEvidenceTab
    );
  }

  function renderCommentaryPending() {
    renderCommentaryPendingInto(
      byId("commentaryCard"),
      byId("commentaryHeading"),
      byId("commentaryContainer")
    );
  }

  function renderCommentarySkipped() {
    renderCommentarySkippedInto(
      byId("commentaryCard"),
      byId("commentaryHeading"),
      byId("commentaryContainer"),
      "Commentary disabled.",
      () => {
        if (state.currentAnalysis) {
          void fetchCommentaryForCurrentAnalysis();
        }
      }
    );
  }

  function renderCommentaryResult(commentary) {
    renderCommentaryResultInto(
      byId("commentaryCard"),
      byId("commentaryHeading"),
      byId("commentaryContainer"),
      commentary,
      () => {
        if (state.currentAnalysis) {
          void fetchCommentaryForCurrentAnalysis();
        }
      }
    );
  }

  function renderCommentaryWarning(message, allowRetry = true) {
    renderCommentaryWarningInto(
      byId("commentaryCard"),
      byId("commentaryHeading"),
      byId("commentaryContainer"),
      message,
      allowRetry
        ? () => {
            if (state.currentAnalysis) {
              void fetchCommentaryForCurrentAnalysis();
            }
          }
        : null
    );
  }

  async function fetchCommentaryForCurrentAnalysis() {
    if (!api || !state.currentAnalysis) {
      return;
    }
    const targetAnalysis = state.currentAnalysis;
    if (targetAnalysis.staleAfterRestart) {
      renderCommentaryWarning("Engine restarted. Re-run Analyse to request commentary.", false);
      return;
    }
    const runId = ++state.commentaryRunId;
    renderCommentaryPending();

    try {
      const res = await api.commentary({
        analysis_id: targetAnalysis.analysis_id,
        expected_classification_sha256: targetAnalysis.classification_sha256,
      });
      if (runId !== state.commentaryRunId) {
        return;
      }
      state.currentAnalysisCommentary = res && res.commentary ? res.commentary : null;
      state.currentAnalysisVerdictInvariant = Boolean(res && res.verdict_invariant === true);
      if (state.currentAnalysisVerdictInvariant && state.currentAnalysis) {
        renderVerdictAndTelemetry(state.currentAnalysis.classification, {
          sha256: state.currentAnalysis.classification_sha256,
          verified: true,
          preserveProofOpen: true,
        });
      }
      renderCommentaryResult(res.commentary);
      void refreshHistory({ silent: true, preserveUi: true });
    } catch (err) {
      if (runId !== state.commentaryRunId) {
        return;
      }
      const errMsg = err && err.message ? err.message : "Commentary request failed";
      renderCommentaryWarning(`${ensureSentenceEnd(errMsg)} Classification unchanged.`);
    }
  }

  function resetTriageResultToStandby() {
    state.triageRunId += 1;
    state.commentaryRunId += 1;
    state.currentAnalysis = null;
    state.currentAnalysisCommentary = null;
    state.currentAnalysisVerdictInvariant = false;

    const copyBtn = byId("btnCopyTriageSummary");
    if (copyBtn) {
      const existingTimer = state.copySummaryTimers.get(copyBtn);
      if (existingTimer) {
        window.clearTimeout(existingTimer);
        state.copySummaryTimers.delete(copyBtn);
      }
      copyBtn.disabled = true;
      copyBtn.textContent = "Copy summary";
      copyBtn.classList.remove("is-copied");
    }

    const verdictCard = byId("verdictCard");
    if (verdictCard) {
      verdictCard.className = "verdict-card";
    }
    const verdictHeadline = byId("verdictHeadline");
    if (verdictHeadline) {
      clearNode(verdictHeadline);
    }
    const verdictSubcopy = byId("verdictSubcopy");
    if (verdictSubcopy) {
      verdictSubcopy.textContent = "";
      verdictSubcopy.hidden = true;
    }
    const verdictConfidenceWrap = byId("verdictConfidenceWrap");
    if (verdictConfidenceWrap) {
      verdictConfidenceWrap.hidden = true;
    }
    const verdictConfidenceVal = byId("verdictConfidenceVal");
    if (verdictConfidenceVal) {
      verdictConfidenceVal.textContent = "";
    }
    clearNode(byId("telemetryStrip"));
    const invarianceProof = byId("triageInvarianceProof");
    if (invarianceProof) {
      clearNode(invarianceProof);
      invarianceProof.hidden = true;
    }
    clearNode(byId("probTable"));
    setCommentaryCardSkippedMode(byId("commentaryCard"), byId("commentaryHeading"), false);
    clearNode(byId("commentaryContainer"));
    clearNode(byId("panelMessage"));
    clearNode(byId("panelHeaders"));
    clearNode(byId("panelScope"));
    setEvidenceTab("message");

    const triageResult = byId("triageResult");
    if (triageResult) {
      triageResult.hidden = true;
    }
    const triageEmpty = byId("triageEmpty");
    if (triageEmpty) {
      triageEmpty.hidden = false;
    }
  }

  async function runAnalysis() {
    if (!api || state.analysing) {
      return;
    }
    closeExampleMenu();
    setTriageError("");
    resetTriageResultToStandby();
    const runId = state.triageRunId;
    state.analysing = true;
    updateAnalyseButtonState();

    try {
      let response;
      if (state.inputMode === "paste") {
        const subject = byId("subjectInput").value;
        const bodyText = byId("bodyInput").value;
        if (!bodyText.trim()) {
          throw new Error("Paste an email message before running analysis.");
        }
        response = await api.classifyText({ subject, body_text: bodyText });
      } else {
        if (!state.loadedEml) {
          throw new Error("Load an .eml file before running analysis.");
        }
        response = await api.classifyEml({
          eml_base64: state.loadedEml.eml_base64,
          filename: state.loadedEml.filename,
        });
      }

      if (runId !== state.triageRunId) {
        return;
      }

      // Freeze Stage 1 classification payload immediately before Stage 2 commentary.
      const frozenProbs = Object.freeze({ ...(response.classification.probabilities || {}) });
      const frozenClassification = Object.freeze({
        ...response.classification,
        probabilities: frozenProbs,
      });
      state.currentAnalysis = Object.freeze({
        analysis_id: response.analysis_id,
        classification_sha256: response.classification_sha256,
        classification: frozenClassification,
        evidence: response.evidence || null,
        caveats: Array.isArray(response.caveats) ? Object.freeze([...response.caveats]) : Object.freeze([]),
        staleAfterRestart: false,
      });
      state.currentAnalysisCommentary = null;
      state.currentAnalysisVerdictInvariant = false;

      const copyBtn = byId("btnCopyTriageSummary");
      if (copyBtn) {
        copyBtn.disabled = false;
      }
      syncPrototypeTags(Boolean(frozenClassification.trained));
      byId("prototypeBanner").hidden = Boolean(frozenClassification.trained);
      byId("triageEmpty").hidden = true;
      byId("triageResult").hidden = false;

      renderVerdictAndTelemetry(state.currentAnalysis.classification, {
        sha256: state.currentAnalysis.classification_sha256,
        verified: false,
        preserveProofOpen: false,
      });
      renderProbabilities(state.currentAnalysis.classification);
      renderEvidencePanels(state.currentAnalysis.evidence);

      void refreshHistory({ silent: true, preserveUi: true });

      if (byId("chkCommentary").checked) {
        void fetchCommentaryForCurrentAnalysis();
      } else {
        state.commentaryRunId += 1;
        renderCommentarySkipped();
      }
    } catch (err) {
      if (runId === state.triageRunId) {
        setTriageError(err && err.message ? err.message : "Local analysis failed.");
      }
    } finally {
      state.analysing = false;
      updateAnalyseButtonState();
    }
  }

  /* View 2: Session History (RAM-Only Unified Feed) */
  function setHistoryEvidenceTab(tabName) {
    state.historyEvidenceTab = tabName;
    for (const btn of document.querySelectorAll("[data-history-evidence-tab]")) {
      const isMatch = btn.dataset.historyEvidenceTab === tabName;
      btn.classList.toggle("is-active", isMatch);
      btn.setAttribute("aria-selected", String(isMatch));
    }
    byId("historyPanelHeaders").hidden = tabName !== "headers";
    byId("historyPanelMessage").hidden = tabName !== "message";
    byId("historyPanelScope").hidden = tabName !== "scope";
  }

  function setHistoryError(message) {
    const banner = byId("historyError");
    if (!banner) {
      return;
    }
    if (!message) {
      banner.hidden = true;
      banner.textContent = "";
      return;
    }
    banner.textContent = message;
    banner.hidden = false;
  }

  function shortVerdictLabel(verdict) {
    if (verdict === LEGITIMATE_LABEL) {
      return "Legitimate";
    }
    if (verdict === LOWER_RESEMBLANCE_LABEL) {
      return "Phishing \u00b7 lower AI";
    }
    if (verdict === HIGHER_RESEMBLANCE_LABEL) {
      return "Phishing \u00b7 higher AI";
    }
    if (verdict === UNCERTAIN_OUTCOME) {
      return "Manual review";
    }
    return String(verdict || "Unknown");
  }

  function verdictDotClass(verdict) {
    if (verdict === LEGITIMATE_LABEL) {
      return "is-legitimate";
    }
    if (verdict === UNCERTAIN_OUTCOME) {
      return "is-uncertain";
    }
    return "is-phishing";
  }

  function resolveEntryOrigin(entry) {
    if (entry && entry.source_origin === "extension") {
      return "extension";
    }
    if (entry && entry.evidence && entry.evidence.source === "extension") {
      return "extension";
    }
    return "desktop";
  }

  function resolveEntryInputMode(entry) {
    if (entry && entry.input_mode === "eml") {
      return "eml";
    }
    if (entry && entry.evidence && entry.evidence.source === "eml") {
      return "eml";
    }
    return "text";
  }

  function formatEntryTitle(entry) {
    const subject = entry && entry.evidence && typeof entry.evidence.subject === "string"
      ? entry.evidence.subject.trim()
      : "";
    if (subject) {
      return subject;
    }
    if (entry && typeof entry.filename === "string" && entry.filename.trim()) {
      return entry.filename.trim();
    }
    return "No subject";
  }

  function formatEntrySourceTag(entry) {
    if (resolveEntryOrigin(entry) === "extension") {
      return "Extension";
    }
    if (resolveEntryInputMode(entry) === "eml") {
      return "Desktop \u00b7 .eml";
    }
    return "Desktop";
  }

  function formatEntrySourceMeta(entry) {
    const parts = [];
    if (resolveEntryOrigin(entry) === "extension") {
      parts.push("Chrome extension");
    } else {
      parts.push("Desktop");
      if (entry && typeof entry.filename === "string" && entry.filename.trim()) {
        parts.push(entry.filename.trim());
      }
    }
    const utcText = formatUtcTimestamp(entry && entry.created_at_utc);
    if (utcText) {
      parts.push(utcText);
    }
    return parts.join(" \u00b7 ");
  }

  function updateHistoryNavBadge() {
    const badge = byId("historyNavCount");
    if (!badge) {
      return;
    }
    const count = state.historyEntries.length;
    if (count > 0) {
      badge.textContent = String(count);
      badge.hidden = false;
    } else {
      badge.textContent = "";
      badge.hidden = true;
    }
  }

  function getHistoryDetailSignature(entry) {
    if (!entry) {
      return null;
    }
    return `${entry.analysis_id}:${Boolean(entry.commentary)}`;
  }

  function entryMatchesHistoryFilter(entry, filter) {
    if (filter === "all") {
      return true;
    }
    const verdict = String((entry && entry.classification && entry.classification.verdict) || "");
    if (filter === "flagged") {
      return verdict === LOWER_RESEMBLANCE_LABEL || verdict === HIGHER_RESEMBLANCE_LABEL;
    }
    if (filter === "review") {
      return verdict === UNCERTAIN_OUTCOME;
    }
    if (filter === "legitimate") {
      return verdict === LEGITIMATE_LABEL;
    }
    return true;
  }

  function getFilteredHistoryEntries() {
    return state.historyEntries.filter((entry) =>
      entryMatchesHistoryFilter(entry, state.historyFilter)
    );
  }

  function setHistoryFilter(filter) {
    const clean = VALID_HISTORY_FILTERS.has(filter) ? filter : "all";
    state.historyFilter = clean;
    for (const btn of document.querySelectorAll("[data-history-filter]")) {
      const isMatch = btn.dataset.historyFilter === clean;
      btn.classList.toggle("is-active", isMatch);
      btn.setAttribute("aria-selected", String(isMatch));
    }
    renderHistoryView({ preserveUi: false });
  }

  function getSelectedHistoryEntry() {
    if (!state.selectedHistoryId) {
      return null;
    }
    return state.historyEntries.find((item) => item.analysis_id === state.selectedHistoryId) || null;
  }

  function selectHistoryEntry(analysisId, options = {}) {
    if (!analysisId) {
      return;
    }
    const feedList = byId("historyFeedList");
    const changed = state.selectedHistoryId !== analysisId;
    state.selectedHistoryId = analysisId;

    if (feedList) {
      for (const rowNode of feedList.querySelectorAll(".history-item")) {
        const active = rowNode.dataset.analysisId === analysisId;
        rowNode.classList.toggle("is-active", active);
        rowNode.setAttribute("aria-selected", String(active));
        rowNode.tabIndex = active ? 0 : -1;
        if (active && options.focusItem) {
          rowNode.scrollIntoView({ block: "nearest" });
          rowNode.focus();
        }
      }
    }

    if (changed || options.forceRender) {
      renderHistoryDetail();
    }
  }

  function handleOpenHistoryInTriage() {
    const entry = getSelectedHistoryEntry();
    if (!entry) {
      return;
    }
    const ev = entry.evidence || {};
    setInputMode("paste");
    byId("subjectInput").value = typeof ev.subject === "string" ? ev.subject : "";
    byId("bodyInput").value = typeof ev.body_text === "string" ? ev.body_text : "";
    setTriageError("");
    resetTriageResultToStandby();
    updateAnalyseButtonState();
    setActiveView("triage");
    const bodyInput = byId("bodyInput");
    if (bodyInput) {
      bodyInput.focus();
    }
  }

  async function fetchCommentaryForHistoryEntry(entry) {
    if (!api || !entry || !entry.analysis_id) {
      return;
    }
    const targetId = entry.analysis_id;
    const runId = ++state.historyCommentaryRunId;
    state.historyCommentaryPendingId = targetId;

    if (state.selectedHistoryId === targetId) {
      renderCommentaryPendingInto(
        byId("historyCommentaryCard"),
        byId("historyCommentaryHeading"),
        byId("historyCommentaryContainer")
      );
    }

    try {
      const res = await api.commentary({
        analysis_id: targetId,
        expected_classification_sha256: entry.classification_sha256 || "",
      });
      const stored = state.historyEntries.find((item) => item.analysis_id === targetId);
      if (stored && res && res.commentary) {
        stored.commentary = res.commentary;
      }
      if (state.historyCommentaryPendingId === targetId) {
        state.historyCommentaryPendingId = null;
      }
      if (runId === state.historyCommentaryRunId && state.selectedHistoryId === targetId) {
        renderHistoryDetail({ preserveEvidenceTab: true, preserveProofOpen: true });
      }
    } catch (err) {
      if (state.historyCommentaryPendingId === targetId) {
        state.historyCommentaryPendingId = null;
      }
      if (runId === state.historyCommentaryRunId && state.selectedHistoryId === targetId) {
        const errMsg = err && err.message ? err.message : "Commentary request failed";
        renderCommentaryWarningInto(
          byId("historyCommentaryCard"),
          byId("historyCommentaryHeading"),
          byId("historyCommentaryContainer"),
          `${ensureSentenceEnd(errMsg)} Classification unchanged.`,
          () => void fetchCommentaryForHistoryEntry(entry)
        );
      }
    }
  }

  function renderHistoryDetail(options = {}) {
    const emptyBox = byId("historyDetailEmpty");
    const contentBox = byId("historyDetailContent");
    const entry = getSelectedHistoryEntry();

    if (!entry) {
      emptyBox.textContent =
        state.historyEntries.length === 0
          ? "Run an analysis in Triage or the Chrome extension to inspect results here."
          : "Select an entry to inspect its verdict, probabilities, and evidence.";
      emptyBox.hidden = false;
      contentBox.hidden = true;
      state.renderedHistoryDetailKey = null;
      state.renderedHistoryAnalysisId = null;
      return;
    }

    const sameEntry = state.renderedHistoryAnalysisId === entry.analysis_id;
    const preserveEvidenceTab = Boolean(options.preserveEvidenceTab && sameEntry);
    const preserveProofOpen = Boolean(options.preserveProofOpen && sameEntry);

    emptyBox.hidden = true;
    contentBox.hidden = false;
    state.renderedHistoryDetailKey = getHistoryDetailSignature(entry);
    state.renderedHistoryAnalysisId = entry.analysis_id;

    const sourceMeta = byId("historySourceMeta");
    if (sourceMeta) {
      const metaText = formatEntrySourceMeta(entry);
      sourceMeta.textContent = metaText;
      sourceMeta.title = metaText;
    }

    const hasVerifiedStage2 = entry.commentary !== null && entry.commentary !== undefined;
    renderVerdictAndTelemetryInto(
      {
        card: byId("historyVerdictCard"),
        headline: byId("historyVerdictHeadline"),
        subcopy: byId("historyVerdictSubcopy"),
        confidenceWrap: byId("historyVerdictConfidenceWrap"),
        confidenceVal: byId("historyVerdictConfidenceVal"),
        telemetry: byId("historyTelemetryStrip"),
        invarianceProof: byId("historyInvarianceProof"),
      },
      entry.classification,
      {
        sha256: entry.classification_sha256 || "",
        verified: hasVerifiedStage2,
        preserveProofOpen,
      }
    );

    renderProbabilitiesInto(
      byId("historyProbTable"),
      byId("historyProbFootnote"),
      entry.classification
    );

    const commCard = byId("historyCommentaryCard");
    const commHeading = byId("historyCommentaryHeading");
    const commContainer = byId("historyCommentaryContainer");

    if (state.historyCommentaryPendingId === entry.analysis_id) {
      renderCommentaryPendingInto(commCard, commHeading, commContainer);
    } else if (entry.commentary === null || entry.commentary === undefined) {
      renderCommentarySkippedInto(
        commCard,
        commHeading,
        commContainer,
        "Commentary disabled.",
        () => void fetchCommentaryForHistoryEntry(entry)
      );
    } else {
      renderCommentaryResultInto(
        commCard,
        commHeading,
        commContainer,
        entry.commentary,
        () => void fetchCommentaryForHistoryEntry(entry)
      );
    }

    renderEvidencePanelsInto(
      {
        tabList: byId("historyEvidenceTabList"),
        tabHeaders: byId("historyTabBtnHeaders"),
        tabMessage: byId("historyTabBtnMessage"),
        tabScope: byId("historyTabBtnScope"),
        panelHeaders: byId("historyPanelHeaders"),
        panelMessage: byId("historyPanelMessage"),
        panelScope: byId("historyPanelScope"),
      },
      entry.evidence,
      resolveEntryOrigin(entry),
      setHistoryEvidenceTab,
      { preserveEvidenceTab, webmailSender: entry.webmail_sender || null }
    );
  }

  function renderHistoryView(options = {}) {
    const preserveUi = Boolean(options.preserveUi);
    const prevDetailKey =
      options.prevDetailKey !== undefined
        ? options.prevDetailKey
        : state.renderedHistoryDetailKey;

    const summaryEl = byId("historySummary");
    const clearBtn = byId("btnClearHistory");
    const filterBar = byId("historyFilterBar");
    const emptyList = byId("historyEmptyList");
    const feedList = byId("historyFeedList");

    const entries = state.historyEntries;
    updateHistoryNavBadge();

    if (entries.length === 0) {
      summaryEl.textContent = "RAM-only \u00b7 cleared on exit";
      clearBtn.disabled = true;
      if (filterBar) {
        filterBar.hidden = true;
      }
      emptyList.textContent = "No messages analysed in this session.";
      emptyList.hidden = false;
      feedList.hidden = true;
      clearNode(feedList);
      state.selectedHistoryId = null;
      renderHistoryDetail();
      return;
    }

    let extCount = 0;
    let deskCount = 0;
    for (const item of entries) {
      if (resolveEntryOrigin(item) === "extension") {
        extCount += 1;
      } else {
        deskCount += 1;
      }
    }
    const unit = entries.length === 1 ? "message" : "messages";
    summaryEl.textContent =
      `${entries.length} ${unit} in RAM \u00b7 ${extCount} extension \u00b7 ${deskCount} desktop \u00b7 cleared on exit`;
    clearBtn.disabled = !api;

    if (filterBar) {
      filterBar.hidden = false;
    }

    const filteredEntries = getFilteredHistoryEntries();
    if (filteredEntries.length === 0) {
      emptyList.textContent = "No messages match the current verdict filter.";
      emptyList.hidden = false;
      feedList.hidden = true;
      clearNode(feedList);
      state.selectedHistoryId = null;
      renderHistoryDetail();
      return;
    }

    const selectedStillVisible = filteredEntries.some(
      (item) => item.analysis_id === state.selectedHistoryId
    );
    if (!selectedStillVisible) {
      state.selectedHistoryId = filteredEntries[0].analysis_id;
    }

    const prevScrollTop = feedList.scrollTop;
    emptyList.hidden = true;
    feedList.hidden = false;
    clearNode(feedList);

    for (const entry of filteredEntries) {
      const cls = entry.classification || {};
      const verdict = String(cls.verdict || "");
      const isSelected = entry.analysis_id === state.selectedHistoryId;

      const btn = el("button", isSelected ? "history-item is-active" : "history-item");
      btn.type = "button";
      btn.setAttribute("role", "option");
      btn.setAttribute("aria-selected", String(isSelected));
      btn.tabIndex = isSelected ? 0 : -1;
      btn.dataset.analysisId = entry.analysis_id;

      const topRow = el("div", "history-item-top");
      topRow.appendChild(el("span", `history-dot ${verdictDotClass(verdict)}`));
      topRow.appendChild(el("span", "history-item-title", formatEntryTitle(entry)));
      const timeSpan = el("span", "history-item-time mono", formatShortTimeUtc(entry.created_at_utc));
      const fullUtc = formatUtcTimestamp(entry.created_at_utc);
      if (fullUtc) {
        timeSpan.title = fullUtc;
      }
      topRow.appendChild(timeSpan);
      btn.appendChild(topRow);

      const bottomRow = el("div", "history-item-bottom");
      const fullVerdictLabel = verdict || "Unknown";
      const verdictSpan = el("span", "history-item-verdict", shortVerdictLabel(verdict));
      verdictSpan.title = fullVerdictLabel;
      verdictSpan.setAttribute("aria-label", fullVerdictLabel);
      bottomRow.appendChild(verdictSpan);
      bottomRow.appendChild(el("span", "history-source-tag", formatEntrySourceTag(entry)));
      const confText = verdict === UNCERTAIN_OUTCOME ? "\u2013" : formatFixed(cls.confidence);
      const confSpan = el("span", "history-item-conf mono", confText);
      if (verdict === UNCERTAIN_OUTCOME) {
        confSpan.title = "Manual review abstention";
      }
      bottomRow.appendChild(confSpan);
      btn.appendChild(bottomRow);

      btn.addEventListener("click", () => {
        selectHistoryEntry(entry.analysis_id);
      });

      feedList.appendChild(btn);
    }

    if (preserveUi) {
      feedList.scrollTop = prevScrollTop;
    }

    const nextEntry = getSelectedHistoryEntry();
    const nextDetailKey = getHistoryDetailSignature(nextEntry);
    const sameSelectionAndCommentary =
      preserveUi &&
      prevDetailKey !== null &&
      nextDetailKey === prevDetailKey &&
      state.renderedHistoryDetailKey === nextDetailKey;

    if (!sameSelectionAndCommentary) {
      const sameEntry = Boolean(
        nextEntry && state.renderedHistoryAnalysisId === nextEntry.analysis_id
      );
      renderHistoryDetail({
        preserveEvidenceTab: preserveUi && sameEntry,
        preserveProofOpen: preserveUi && sameEntry,
      });
    }
  }

  async function refreshHistory(options = {}) {
    const preserveUi = Boolean(options.preserveUi);
    if (!api || typeof api.getHistory !== "function") {
      renderHistoryView({ preserveUi });
      return;
    }
    if (!options.silent) {
      setHistoryError("");
    }
    const prevDetailKey = getHistoryDetailSignature(getSelectedHistoryEntry());
    try {
      const res = await api.getHistory();
      if (res && res.ok && Array.isArray(res.entries)) {
        state.historyEntries = res.entries;
        if (typeof res.max_entries === "number") {
          state.historyMaxEntries = res.max_entries;
        }
        if (typeof res.cache_revision === "number") {
          state.lastCacheRevision = res.cache_revision;
        }
        setHistoryError("");
        renderHistoryView({ preserveUi, prevDetailKey });
      } else if (!options.silent) {
        setHistoryError((res && res.error) || "Unable to read session history.");
        renderHistoryView({ preserveUi: false });
      }
    } catch (err) {
      if (!options.silent) {
        setHistoryError(err && err.message ? err.message : "Unable to read session history.");
      }
    }
  }

  async function handleClearHistory() {
    if (!api || typeof api.clearHistory !== "function") {
      return;
    }
    setHistoryError("");
    try {
      const res = await api.clearHistory();
      if (res && res.ok) {
        state.historyEntries = [];
        state.selectedHistoryId = null;
        state.renderedHistoryDetailKey = null;
        state.renderedHistoryAnalysisId = null;
        state.historyCommentaryPendingId = null;
        if (typeof res.cache_revision === "number") {
          state.lastCacheRevision = res.cache_revision;
        }
        renderHistoryView();
      } else {
        setHistoryError((res && res.error) || "Unable to clear session history.");
      }
    } catch (err) {
      setHistoryError(err && err.message ? err.message : "Unable to clear session history.");
    }
  }

  /* Visibility-Aware Live Cross-Surface Poller */
  async function pollLiveSync() {
    if (
      !api ||
      typeof api.health !== "function" ||
      document.visibilityState !== "visible" ||
      state.bridgeStatus !== "ready" ||
      state.liveSyncInFlight
    ) {
      return;
    }
    state.liveSyncInFlight = true;
    try {
      const res = await api.health();
      if (!res || !res.ok || !res.health || typeof res.health !== "object") {
        return;
      }
      const health = res.health;
      state.health = health;

      const rev = typeof health.cache_revision === "number" ? health.cache_revision : null;
      if (rev !== null && rev !== state.lastCacheRevision) {
        state.lastCacheRevision = rev;
        await refreshHistory({ silent: true, preserveUi: true });
      }

      if (state.activeView === "extension" && state.pairingInfo) {
        const seenExtId =
          typeof health.last_seen_extension_id === "string" && health.last_seen_extension_id
            ? health.last_seen_extension_id
            : null;
        if (state.pairingInfo.lastSeenExtensionId !== seenExtId) {
          state.pairingInfo = {
            ...state.pairingInfo,
            lastSeenExtensionId: seenExtId,
          };
          renderPairingUi();
        }
      }
    } catch (_err) {
      // Transient health poll failures are non-fatal.
    } finally {
      state.liveSyncInFlight = false;
    }
  }

  function startLiveSyncPoller() {
    if (state.liveSyncTimer) {
      window.clearInterval(state.liveSyncTimer);
    }
    state.liveSyncTimer = window.setInterval(() => {
      void pollLiveSync();
    }, LIVE_SYNC_INTERVAL_MS);
  }

  /* Extension View */
  function clearRevealedPairingSecret() {
    const hadRevealed = state.pairingRevealed || Boolean(state.revealedPairingCode);
    state.pairingRevealed = false;
    state.revealedPairingCode = null;
    if (hadRevealed && state.pairingInfo) {
      renderPairingUi();
    }
  }

  function disarmRotateConfirm() {
    if (state.rotateConfirmTimer) {
      window.clearTimeout(state.rotateConfirmTimer);
      state.rotateConfirmTimer = null;
    }
    state.rotateConfirmArmed = false;
    const btn = byId("btnRotateToken");
    if (btn) {
      btn.textContent = "Rotate secret";
      btn.classList.remove("btn-secondary-accent");
      btn.classList.add("btn-secondary");
    }
  }

  function armRotateConfirm() {
    disarmRotateConfirm();
    state.rotateConfirmArmed = true;
    const btn = byId("btnRotateToken");
    if (btn) {
      btn.textContent = "Confirm rotation";
      btn.classList.remove("btn-secondary");
      btn.classList.add("btn-secondary-accent");
    }
    state.rotateConfirmTimer = window.setTimeout(() => {
      disarmRotateConfirm();
    }, ROTATE_CONFIRM_TIMEOUT_MS);
  }

  function renderPairingUi() {
    const info = state.pairingInfo;
    const clearExtBtn = byId("btnClearExtId");
    if (!info) {
      if (clearExtBtn) {
        clearExtBtn.disabled = true;
      }
      return;
    }
    const revealedText =
      state.pairingRevealed && state.revealedPairingCode
        ? state.revealedPairingCode
        : info.maskedPairingCode;
    byId("pairingCodeDisplay").textContent = revealedText;
    byId("btnTogglePairing").textContent = state.pairingRevealed ? "Hide" : "Show";
    const rotatedFormatted = formatUtcTimestamp(info.rotatedAtUtc);
    byId("pairingRotatedAt").textContent = rotatedFormatted ? `Rotated ${rotatedFormatted}` : "";
    if (info.extensionPath) {
      byId("extFolderPath").textContent = info.extensionPath;
    }

    const pinStatus = byId("extPinStatus");
    const pinMeta = byId("extPinMeta");
    const extInput = byId("extIdInput");
    if (info.allowedExtensionId) {
      pinStatus.textContent = truncateExtensionId(info.allowedExtensionId);
      pinStatus.title = info.allowedExtensionId;
      pinMeta.textContent = "Pinned to one ID";
      if (!extInput.value) {
        extInput.value = info.allowedExtensionId;
      }
    } else {
      pinStatus.textContent = "Unpinned";
      pinStatus.removeAttribute("title");
      pinMeta.textContent = "Any Chrome extension";
    }
    if (clearExtBtn) {
      clearExtBtn.disabled = !api || !info.allowedExtensionId;
    }

    const detectedBanner = byId("detectedExtBanner");
    const detectedId = info.lastSeenExtensionId;
    if (detectedId && detectedId !== info.allowedExtensionId) {
      byId("detectedExtId").textContent = detectedId;
      detectedBanner.hidden = false;
    } else {
      detectedBanner.hidden = true;
    }
  }

  async function refreshPairingView() {
    if (!api) {
      return;
    }
    try {
      state.pairingInfo = await api.getPairingInfo();
      renderPairingUi();
    } catch (err) {
      showInlineFeedback(
        "pairingFeedback",
        err && err.message ? err.message : "Unable to load pairing configuration.",
        "error"
      );
    }
  }

  /* Environment Diagnostics View */
  function formatPreflightDetail(kind, rawCheck, fallbackDetail) {
    if (!rawCheck || typeof rawCheck !== "object") {
      return fallbackDetail || "Not reported yet.";
    }
    if (rawCheck.detail || rawCheck.message || rawCheck.summary) {
      return humaniseDiagError(rawCheck.detail || rawCheck.message || rawCheck.summary);
    }

    if (kind === "python") {
      if (rawCheck.error) {
        return humaniseDiagError(rawCheck.error);
      }
      const ver = rawCheck.version ? `Python ${rawCheck.version}` : "Python";
      const envTag = rawCheck.in_venv ? ".venv active" : "system interpreter";
      return `${ver} \u00b7 ${envTag}`;
    }

    if (kind === "dependencies") {
      if (rawCheck.error) {
        return humaniseDiagError(rawCheck.error);
      }
      const missing = Array.isArray(rawCheck.missing) ? rawCheck.missing : [];
      if (missing.length > 0) {
        return `Missing packages: ${missing.join(", ")}`;
      }
      const pkgs = rawCheck.packages && typeof rawCheck.packages === "object"
        ? Object.keys(rawCheck.packages)
        : [];
      return pkgs.length > 0
        ? `Ready (${pkgs.join(", ")})`
        : "Required packages available.";
    }

    if (kind === "manifest") {
      const cfg = rawCheck.configuration ? String(rawCheck.configuration) : "Manifest";
      const humanState = humaniseManifestState(rawCheck.state);
      const st = humanState ? ` \u00b7 ${humanState}` : "";
      if (rawCheck.sha_verified === true) {
        const fileCount = rawCheck.sha_checked_count || 0;
        const unit = fileCount === 1 ? "file" : "files";
        return `${cfg}${st} \u00b7 SHA-256 verified (${fileCount} ${unit})`;
      }
      if (rawCheck.sha_verified === false) {
        const count = Array.isArray(rawCheck.sha_mismatches) ? rawCheck.sha_mismatches.length : 1;
        const unit = count === 1 ? "mismatch" : "mismatches";
        return `${cfg} \u00b7 SHA-256 verification failed (${count} ${unit})`;
      }
      if (Array.isArray(rawCheck.missing_files) && rawCheck.missing_files.length > 0) {
        return `Missing model files: ${rawCheck.missing_files.join(", ")}`;
      }
      if (rawCheck.exists === false) {
        return "Freeze manifest file not found.";
      }
      if (rawCheck.error) {
        return humaniseDiagError(rawCheck.error);
      }
      return `${cfg}${st} \u00b7 manifest loaded`;
    }

    if (kind === "ollama") {
      if (rawCheck.service_reachable) {
        const count = Array.isArray(rawCheck.models) ? rawCheck.models.length : 0;
        const unit = count === 1 ? "local model" : "local models";
        return `Reachable on 127.0.0.1:11434 \u00b7 ${count} ${unit}`;
      }
      if (rawCheck.binary_found === false) {
        return "Ollama not found on PATH (optional for commentary).";
      }
      return "Offline on 127.0.0.1:11434.";
    }

    if (rawCheck.error) {
      return humaniseDiagError(rawCheck.error);
    }

    return fallbackDetail || "";
  }

  function normaliseCheckEntry(kind, rawCheck, fallbackDetail) {
    if (!rawCheck || typeof rawCheck !== "object") {
      return { status: "unknown", detail: fallbackDetail || "Not reported yet." };
    }
    const rawStatus = String(rawCheck.status || "").toLowerCase();
    let status = "unknown";
    if (["ok", "pass", "passed", "ready", "running", "available", "present"].includes(rawStatus)) {
      status = "pass";
    } else if (["warn", "warning", "degraded", "partial", "optional"].includes(rawStatus)) {
      status = "warn";
    } else if (["fail", "failed", "error", "missing", "offline", "stopped"].includes(rawStatus)) {
      status = "fail";
    } else if (kind === "ollama") {
      status = rawCheck.service_reachable ? "pass" : "warn";
    } else if (typeof rawCheck.ok === "boolean") {
      status = rawCheck.ok ? "pass" : "fail";
    }

    const detail = formatPreflightDetail(kind, rawCheck, fallbackDetail);
    return { status, detail, raw: rawCheck };
  }

  function extractLlamaModelStatus(checks) {
    const ollama = checks && checks.ollama ? checks.ollama : null;
    if (!ollama || typeof ollama !== "object") {
      return { status: "unknown", detail: "Run checks to inspect local Ollama models." };
    }
    const matched = Array.isArray(ollama.matched_llama_models)
      ? ollama.matched_llama_models.map((m) => String(m))
      : [];
    const models = Array.isArray(ollama.models)
      ? ollama.models.map((m) => String(m))
      : Array.isArray(ollama.installed_models)
        ? ollama.installed_models.map((m) => String(m))
        : [];
    const matching = matched.length > 0
      ? matched
      : models.filter((name) => name.toLowerCase().includes("llama3.1"));
    if (matching.length > 0) {
      return { status: "pass", detail: `Installed: ${matching.join(", ")}` };
    }
    if (ollama.has_llama_model === true || ollama.commentary_model_ready === true) {
      return { status: "pass", detail: ollama.model_detail || "Local Llama commentary model present." };
    }
    if (ollama.service_reachable === false) {
      return { status: "warn", detail: "Start Ollama to inspect or pull Llama 3.1 models." };
    }
    return {
      status: "warn",
      detail: "No local Llama 3.1 model found. Pull Q2_K or 8B for local commentary.",
    };
  }

  function appendCheckRow(container, { title, status, detail, actions = [] }) {
    const row = el("div", "check-row");
    row.appendChild(createCheckStatusIcon(status));
    row.appendChild(el("div", "check-title", title));
    row.appendChild(el("div", "check-detail mono", detail));

    const actionsWrap = el("div", "check-actions");
    for (const action of actions) {
      const variantClass = action.accent ? "btn-secondary-accent" : "btn-secondary";
      const btn = el("button", `btn ${variantClass} btn-sm`, action.label);
      btn.type = "button";
      btn.disabled = Boolean(action.disabled);
      if (action.title) {
        btn.title = action.title;
      }
      btn.addEventListener("click", action.onClick);
      actionsWrap.appendChild(btn);
    }
    row.appendChild(actionsWrap);
    container.appendChild(row);
  }

  function updatePreflightActionButtons() {
    const rerunBtn = byId("btnRerunPreflight");
    const verifyBtn = byId("btnVerifySha");
    const busy = state.runningPreflight;
    if (rerunBtn) {
      rerunBtn.disabled = !api || busy;
      rerunBtn.textContent = busy && !state.runningPreflightSha ? "Checking\u2026" : "Re-run checks";
    }
    if (verifyBtn) {
      verifyBtn.disabled = !api || busy;
      verifyBtn.textContent = busy && state.runningPreflightSha ? "Verifying\u2026" : "Verify SHA-256";
    }
  }

  function renderEnvironmentChecks() {
    const list = byId("envChecksList");
    clearNode(list);
    updatePreflightActionButtons();

    const report = state.preflightReport;
    const checks = report && report.checks ? report.checks : {};
    const installingDeps = state.activeTasks.has("installPythonDeps");
    const pullingLlama = state.activeTasks.has("pullLlamaModel");

    const checkedFormatted = report && report.checked_at_utc
      ? formatUtcTimestamp(report.checked_at_utc)
      : "";
    byId("envCheckedAt").textContent = checkedFormatted
      ? `Checked ${checkedFormatted}`
      : "Not checked yet";

    // 1. Python
    const pyCheck = normaliseCheckEntry("python", checks.python, "Run checks to inspect Python.");
    appendCheckRow(list, {
      title: "Python",
      status: pyCheck.status,
      detail: pyCheck.detail,
    });

    // 2. Dependencies
    const depsCheck = normaliseCheckEntry("dependencies", checks.dependencies, "Run checks to inspect packages.");
    const depsActions = [];
    if (depsCheck.status === "warn" || depsCheck.status === "fail") {
      depsActions.push({
        label: installingDeps ? "Installing\u2026" : "Install dependencies",
        accent: false,
        disabled: !api || installingDeps,
        onClick: () => void handleInstallPythonDeps(),
      });
    }
    appendCheckRow(list, {
      title: "Dependencies",
      status: depsCheck.status,
      detail: depsCheck.detail,
      actions: depsActions,
    });

    // 3. Classifier manifest
    const manifestCheck = normaliseCheckEntry(
      "manifest",
      checks.manifest,
      "Run checks to inspect classifier manifest."
    );
    appendCheckRow(list, {
      title: "Classifier manifest",
      status: manifestCheck.status,
      detail: manifestCheck.detail,
    });

    // 4. Ollama service
    const ollamaCheck = normaliseCheckEntry("ollama", checks.ollama, "Run checks to probe 127.0.0.1:11434.");
    const ollamaActions = [];
    if (ollamaCheck.status !== "pass") {
      ollamaActions.push({
        label: "Start Ollama",
        disabled: !api,
        onClick: () => void handleStartOllama(),
      });
    }
    appendCheckRow(list, {
      title: "Ollama service",
      status: ollamaCheck.status,
      detail: ollamaCheck.detail,
      actions: ollamaActions,
    });

    // 5. Llama model
    const llamaCheck = extractLlamaModelStatus(checks);
    const ollamaOffline = ollamaCheck.status !== "pass";
    const llamaActions = [];
    if (llamaCheck.status !== "pass") {
      llamaActions.push({
        label: pullingLlama ? "Pulling\u2026" : "Pull Q2_K",
        disabled: !api || ollamaOffline || pullingLlama,
        title: ollamaOffline ? "Start Ollama first" : "",
        onClick: () => void handlePullModel("llama3.1:8b-instruct-q2_K"),
      });
      llamaActions.push({
        label: pullingLlama ? "Pulling\u2026" : "Pull 8B",
        disabled: !api || ollamaOffline || pullingLlama,
        title: ollamaOffline ? "Start Ollama first" : "",
        onClick: () => void handlePullModel("llama3.1:8b"),
      });
    }
    appendCheckRow(list, {
      title: "Llama model",
      status: llamaCheck.status,
      detail: llamaCheck.detail,
      actions: llamaActions,
    });

    // 6. Loopback bridge
    const bridgeDotStatus =
      state.bridgeStatus === "ready"
        ? "pass"
        : state.bridgeStatus === "starting"
          ? "warn"
          : "fail";
    const bridgeDetail =
      state.bridgeStatus === "ready"
        ? `Ready on 127.0.0.1:${state.port}`
        : state.bridgeStatus === "starting"
          ? `Starting on 127.0.0.1:${state.port}`
          : state.bridgeError || "Offline";
    appendCheckRow(list, {
      title: "Loopback bridge",
      status: bridgeDotStatus,
      detail: bridgeDetail,
      actions: [
        {
          label: "Restart engine",
          disabled: !api,
          onClick: () => void handleRestartBridge(),
        },
      ],
    });

    // 7. Streamlit web interface
    const externalStreamlitRunning = Boolean(
      checks.streamlit_port &&
      (checks.streamlit_port.status === "running" || checks.streamlit_port.listening === true)
    );
    const managedStreamlitRunning = state.streamlitStatus === "running";
    const stRunning = managedStreamlitRunning || externalStreamlitRunning;
    const stActions = managedStreamlitRunning
      ? [
          {
            label: "Open Streamlit",
            disabled: !api,
            onClick: () => void handleStreamlitAction("open"),
          },
          {
            label: "Stop Streamlit",
            disabled: !api,
            onClick: () => void handleStreamlitAction("stop"),
          },
        ]
      : [
          {
            label: "Open Streamlit",
            disabled: !api,
            onClick: () => void handleStreamlitAction("open"),
          },
        ];
    const stDetail = managedStreamlitRunning
      ? "Running on 127.0.0.1:8501"
      : externalStreamlitRunning
        ? "Running externally on 127.0.0.1:8501"
        : "Stopped";
    appendCheckRow(list, {
      title: "Streamlit web interface",
      status: stRunning ? "pass" : "unknown",
      detail: stDetail,
      actions: stActions,
    });
  }

  async function runPreflightChecks(verifySha) {
    if (!api) {
      renderEnvironmentChecks();
      return;
    }
    if (state.runningPreflight) {
      return;
    }
    state.runningPreflight = true;
    state.runningPreflightSha = Boolean(verifySha);
    updatePreflightActionButtons();
    hideInlineFeedback("envFeedback");
    try {
      const res = await api.preflight({ verifySha: Boolean(verifySha) });
      if (res && res.ok && res.report) {
        state.preflightReport = res.report;
        if (verifySha) {
          const manifest = res.report.checks && res.report.checks.manifest;
          if (manifest && manifest.sha_verified === true) {
            const count = manifest.sha_checked_count || 0;
            const unit = count === 1 ? "file" : "files";
            showInlineFeedback(
              "envFeedback",
              `Manifest SHA-256 verification passed (${count} ${unit} verified).`
            );
          } else {
            showInlineFeedback(
              "envFeedback",
              humaniseDiagError(
                (manifest && manifest.error) ||
                  "Manifest SHA-256 verification failed. Review the classifier manifest row below."
              ),
              "error"
            );
          }
        }
      } else {
        showInlineFeedback(
          "envFeedback",
          (res && res.error) || "Preflight checks could not complete.",
          "error"
        );
      }
    } catch (err) {
      showInlineFeedback(
        "envFeedback",
        err && err.message ? err.message : "Preflight checks failed.",
        "error"
      );
    } finally {
      state.runningPreflight = false;
      state.runningPreflightSha = false;
      renderEnvironmentChecks();
    }
  }

  async function handleStartOllama() {
    if (!api) {
      return;
    }
    showInlineFeedback("envFeedback", "Starting local Ollama service\u2026", "warn");
    try {
      const res = await api.startOllama();
      if (res && res.ok) {
        showInlineFeedback(
          "envFeedback",
          res.alreadyRunning
            ? "Ollama is already running locally."
            : "Local Ollama service started."
        );
        await runPreflightChecks(false);
      } else {
        showInlineFeedback("envFeedback", (res && res.error) || "Could not start Ollama.", "error");
      }
    } catch (err) {
      showInlineFeedback("envFeedback", err && err.message ? err.message : "Could not start Ollama.", "error");
    }
  }

  async function handlePullModel(model) {
    if (!api) {
      return;
    }
    showInlineFeedback("envFeedback", `Pulling ${model} via local Ollama. Follow live progress in Logs.`, "warn");
    try {
      const res = await api.pullLlamaModel(model);
      if (res && res.ok) {
        showInlineFeedback("envFeedback", `Model ${model} is ready locally.`);
        await runPreflightChecks(false);
      } else {
        showInlineFeedback("envFeedback", `Pulling ${model} exited with code ${res ? res.code : "unknown"}.`, "error");
      }
    } catch (err) {
      showInlineFeedback("envFeedback", err && err.message ? err.message : "Model pull failed.", "error");
    }
  }

  async function handleInstallPythonDeps() {
    if (!api) {
      return;
    }
    showInlineFeedback("envFeedback", "Installing Python requirements. Follow live progress in Logs.", "warn");
    try {
      const res = await api.installPythonDeps();
      if (res && res.ok) {
        showInlineFeedback("envFeedback", "Python dependencies installed. Re-running checks.");
        await runPreflightChecks(false);
      } else {
        showInlineFeedback("envFeedback", `pip exited with code ${res ? res.code : "unknown"}.`, "error");
      }
    } catch (err) {
      showInlineFeedback("envFeedback", err && err.message ? err.message : "Dependency install failed.", "error");
    }
  }

  async function handleRestartBridge() {
    if (!api) {
      return;
    }
    showInlineFeedback("envFeedback", "Restarting local Signet engine\u2026", "warn");
    try {
      const res = await api.restartBridge();
      if (res && res.ok) {
        showInlineFeedback("envFeedback", "Local Signet engine restarted and ready.");
      } else {
        showInlineFeedback("envFeedback", (res && res.error) || "Engine restart failed.", "error");
      }
      renderEnvironmentChecks();
    } catch (err) {
      showInlineFeedback("envFeedback", err && err.message ? err.message : "Engine restart failed.", "error");
    }
  }

  async function handleStreamlitAction(action) {
    if (!api) {
      return;
    }
    showInlineFeedback(
      "envFeedback",
      action === "stop" ? "Stopping Streamlit\u2026" : "Launching Streamlit\u2026",
      "warn"
    );
    try {
      const res = await api.toggleStreamlit(action);
      if (res && res.ok) {
        state.streamlitStatus = res.streamlitStatus;
        showInlineFeedback(
          "envFeedback",
          action === "stop"
            ? "Streamlit web interface stopped."
            : "Streamlit web interface opened on 127.0.0.1:8501."
        );
        renderEnvironmentChecks();
      }
    } catch (err) {
      showInlineFeedback("envFeedback", err && err.message ? err.message : "Streamlit action failed.", "error");
    }
  }

  /* View 5: Live Redacted Diagnostic Logs */
  function normaliseLogSource(raw) {
    const val = String(raw || "").trim().toLowerCase();
    if (val === "bridge" || val === "ollama" || val === "pairing" || val === "security" || val === "system") {
      return val;
    }
    if (val.includes("ollama") || val.includes("llama") || val.includes("pull")) {
      return "ollama";
    }
    if (val.includes("pair") || val.includes("token") || val.includes("ext")) {
      return "pairing";
    }
    if (val.includes("sec") || val.includes("auth") || val.includes("cors") || val.includes("origin")) {
      return "security";
    }
    if (val.includes("bridge") || val.includes("uvicorn") || val.includes("engine")) {
      return "bridge";
    }
    return "system";
  }

  function normaliseLogEntry(raw) {
    if (raw && typeof raw === "object") {
      const id = raw.id !== undefined && raw.id !== null ? String(raw.id) : `syn-${++state.syntheticLogSeq}`;
      return {
        id,
        timestamp: typeof raw.timestamp === "string" ? raw.timestamp : new Date().toISOString(),
        source: normaliseLogSource(raw.source || raw.rawSource),
        message: String(raw.message || ""),
      };
    }
    const line = String(raw || "");
    const match = line.match(/^\[([^\]]+)\]\s+\[([^\]]+)\]\s*(.*)$/);
    if (match) {
      return {
        id: `syn-${++state.syntheticLogSeq}`,
        timestamp: match[1],
        source: normaliseLogSource(match[2]),
        message: match[3],
      };
    }
    return {
      id: `syn-${++state.syntheticLogSeq}`,
      timestamp: new Date().toISOString(),
      source: "system",
      message: line,
    };
  }

  function entryMatchesLogFilter(entry) {
    const sourceFilter = state.logSourceFilter;
    if (sourceFilter !== "all" && entry.source !== sourceFilter) {
      return false;
    }
    const query = state.logSearchQuery.trim().toLowerCase();
    if (!query) {
      return true;
    }
    return (
      entry.message.toLowerCase().includes(query) ||
      entry.source.toLowerCase().includes(query) ||
      entry.timestamp.toLowerCase().includes(query)
    );
  }

  function getFilteredLogEntries() {
    return state.logEntries.filter(entryMatchesLogFilter);
  }

  function updateLogsCountMeta(filteredCount) {
    const countNode = byId("logsCountMeta");
    if (!countNode) {
      return;
    }
    const total = state.logEntries.length;
    const isFiltered =
      state.logSourceFilter !== "all" || state.logSearchQuery.trim().length > 0;
    if (isFiltered) {
      countNode.textContent = `${filteredCount} of ${total}`;
      return;
    }
    countNode.textContent = `${total} ${total === 1 ? "entry" : "entries"}`;
  }

  function createLogRowElement(entry) {
    const row = el("div", "log-row");
    const timeEl = el("span", "log-row-time mono", formatLogTimeShort(entry.timestamp));
    timeEl.title = entry.timestamp;
    row.appendChild(timeEl);
    row.appendChild(el("span", `log-src-tag is-${entry.source} mono`, entry.source));
    row.appendChild(el("span", "log-row-msg", entry.message));
    return row;
  }

  function updateLogsPausedBadge() {
    const badge = byId("logsPausedBadge");
    if (!badge) {
      return;
    }
    const autoScroll = byId("chkLogAutoScroll");
    const isPaused = Boolean(autoScroll && !autoScroll.checked);
    if (isPaused && state.logsPendingCount > 0) {
      badge.textContent = `+${state.logsPendingCount} new`;
      badge.hidden = false;
    } else {
      badge.textContent = "";
      badge.hidden = true;
    }
  }

  function resetLogsPendingCount() {
    state.logsPendingCount = 0;
    updateLogsPausedBadge();
  }

  function scrollLogsIfEnabled() {
    const autoScroll = byId("chkLogAutoScroll");
    const viewport = byId("logEntriesViewport");
    if (autoScroll && autoScroll.checked && viewport) {
      viewport.scrollTop = viewport.scrollHeight;
    }
  }

  function renderLogsView() {
    const viewport = byId("logEntriesViewport");
    if (!viewport) {
      return;
    }
    clearNode(viewport);
    resetLogsPendingCount();
    const filtered = getFilteredLogEntries();
    updateLogsCountMeta(filtered.length);

    if (filtered.length === 0) {
      const emptyMsg =
        state.logEntries.length === 0
          ? "No activity recorded yet."
          : "No log entries match the current filter.";
      viewport.appendChild(el("div", "logs-empty", emptyMsg));
      return;
    }

    const fragment = document.createDocumentFragment();
    for (const entry of filtered) {
      fragment.appendChild(createLogRowElement(entry));
    }
    viewport.appendChild(fragment);
    scrollLogsIfEnabled();
  }

  function appendLogEntry(rawEntry) {
    const entry = normaliseLogEntry(rawEntry);
    if (entry.id && state.logEntries.some((existing) => existing.id === entry.id)) {
      return;
    }
    const trimmedOldest = state.logEntries.length >= MAX_LOG_ENTRIES;
    state.logEntries.push(entry);
    if (state.logEntries.length > MAX_LOG_ENTRIES) {
      state.logEntries.splice(0, state.logEntries.length - MAX_LOG_ENTRIES);
    }
    if (state.activeView !== "logs") {
      return;
    }
    const viewport = byId("logEntriesViewport");
    if (!viewport) {
      return;
    }
    if (entryMatchesLogFilter(entry)) {
      const emptyNode = viewport.querySelector(".logs-empty");
      if (emptyNode) {
        emptyNode.remove();
      }
      viewport.appendChild(createLogRowElement(entry));
      while (viewport.children.length > MAX_LOG_ENTRIES) {
        viewport.removeChild(viewport.firstChild);
      }
      const autoScroll = byId("chkLogAutoScroll");
      if (autoScroll && !autoScroll.checked) {
        state.logsPendingCount += 1;
        updateLogsPausedBadge();
      } else {
        scrollLogsIfEnabled();
      }
    } else if (trimmedOldest) {
      const filteredCount = getFilteredLogEntries().length;
      if (viewport.querySelectorAll(".log-row").length > filteredCount) {
        renderLogsView();
        return;
      }
    }
    const visibleCount = viewport.querySelectorAll(".log-row").length;
    updateLogsCountMeta(visibleCount);
  }

  function setLogSourceFilter(source) {
    const clean = VALID_LOG_SOURCES.has(source) ? source : "all";
    state.logSourceFilter = clean;
    for (const btn of document.querySelectorAll("[data-log-source]")) {
      const isMatch = btn.dataset.logSource === clean;
      btn.classList.toggle("is-active", isMatch);
      btn.setAttribute("aria-selected", String(isMatch));
    }
    renderLogsView();
  }

  function formatFilteredLogsText() {
    const filtered = getFilteredLogEntries();
    return filtered
      .map((entry) => `[${entry.timestamp}] [${entry.source}] ${entry.message}`)
      .join("\n");
  }

  async function refreshLogs() {
    if (!api || typeof api.getLogs !== "function") {
      renderLogsView();
      return;
    }
    try {
      const res = await api.getLogs();
      if (res && Array.isArray(res.entries)) {
        state.logEntries = res.entries.map((item) => normaliseLogEntry(item)).slice(-MAX_LOG_ENTRIES);
      } else if (res && Array.isArray(res.lines)) {
        state.logEntries = res.lines.map((line) => normaliseLogEntry(line)).slice(-MAX_LOG_ENTRIES);
      }
      renderLogsView();
    } catch (_err) {
      // Non-fatal log refresh failure.
    }
  }

  async function handleCopyLogs() {
    const text = formatFilteredLogsText();
    if (!text) {
      showInlineFeedback("logsFeedback", "No log entries available to copy.", "warn");
      return;
    }
    try {
      if (api && typeof api.copyLogs === "function") {
        const res = await api.copyLogs(text);
        if (res && res.ok) {
          const count = getFilteredLogEntries().length;
          const unit = count === 1 ? "line" : "lines";
          showInlineFeedback("logsFeedback", `Copied ${count} redacted log ${unit} to clipboard.`);
          return;
        }
      }
      if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
        await navigator.clipboard.writeText(text);
        showInlineFeedback("logsFeedback", "Copied redacted logs to clipboard.");
        return;
      }
      showInlineFeedback("logsFeedback", "Clipboard copy is unavailable.", "error");
    } catch (err) {
      showInlineFeedback("logsFeedback", err && err.message ? err.message : "Copy failed.", "error");
    }
  }

  async function handleClearLogs() {
    hideInlineFeedback("logsFeedback");
    try {
      if (api && typeof api.clearLogs === "function") {
        await api.clearLogs();
      }
      state.logEntries = [];
      renderLogsView();
      showInlineFeedback("logsFeedback", "Activity log cleared.");
    } catch (err) {
      showInlineFeedback("logsFeedback", err && err.message ? err.message : "Unable to clear logs.", "error");
    }
  }

  async function handleExportLogs() {
    const text = formatFilteredLogsText();
    if (!text) {
      showInlineFeedback("logsFeedback", "No log entries available to export.", "warn");
      return;
    }
    if (!api || typeof api.exportLogs !== "function") {
      showInlineFeedback("logsFeedback", "Log export is unavailable.", "error");
      return;
    }
    try {
      const res = await api.exportLogs(text);
      if (!res || res.cancelled) {
        return;
      }
      if (res.ok) {
        showInlineFeedback(
          "logsFeedback",
          res.path ? `Exported redacted log to ${res.path}.` : "Exported redacted log."
        );
      } else {
        showInlineFeedback("logsFeedback", res.error || "Log export failed.", "error");
      }
    } catch (err) {
      showInlineFeedback("logsFeedback", err && err.message ? err.message : "Log export failed.", "error");
    }
  }

  /* View 6: Settings and Locked Policy */
  function renderPolicyCard() {
    const policy = state.settings && state.settings.policy ? state.settings.policy : null;
    const h = state.health;

    const classifierEl = byId("policyClassifier");
    const tempEl = byId("policyTemperature");
    const thresholdsEl = byId("policyThresholds");
    const scopeEl = byId("policyNetworkScope");

    if (classifierEl) {
      if (state.bridgeStatus === "ready" && h && typeof h === "object") {
        classifierEl.textContent = h.trained ? "TC-1 frozen" : "Prototype";
      } else if (!state.hasReceivedState) {
        classifierEl.textContent = "\u2013";
      } else if (policy && typeof policy.model === "string" && policy.model.trim()) {
        classifierEl.textContent = humaniseDiagError(policy.model.trim());
      } else if (state.bridgeStatus === "starting") {
        classifierEl.textContent = "Starting";
      } else {
        classifierEl.textContent = "Offline";
      }
    }

    const tempVal =
      h && typeof h.temperature === "number"
        ? h.temperature
        : policy && typeof policy.temperature === "number"
          ? policy.temperature
          : null;
    if (tempEl) {
      tempEl.textContent = tempVal !== null ? `T ${formatFixed(tempVal, 2)}` : "\u2013";
    }

    const tLegit =
      h && typeof h.legitimate_threshold === "number"
        ? h.legitimate_threshold
        : policy && typeof policy.legitimateThreshold === "number"
          ? policy.legitimateThreshold
          : null;
    const tPhish =
      h && typeof h.phishing_threshold === "number"
        ? h.phishing_threshold
        : policy && typeof policy.phishingThreshold === "number"
          ? policy.phishingThreshold
          : null;
    const tMargin =
      h && typeof h.subclass_margin_threshold === "number"
        ? h.subclass_margin_threshold
        : policy && typeof policy.subclassMarginThreshold === "number"
          ? policy.subclassMarginThreshold
          : null;

    if (thresholdsEl) {
      if (tLegit !== null && tPhish !== null && tMargin !== null) {
        thresholdsEl.textContent =
          `Legitimate \u2265 ${formatFixed(tLegit)} \u00b7 ` +
          `Phishing \u2265 ${formatFixed(tPhish)} \u00b7 ` +
          `Margin \u2265 ${formatFixed(tMargin)}`;
      } else {
        thresholdsEl.textContent = "\u2013";
      }
    }

    if (scopeEl) {
      scopeEl.textContent =
        "127.0.0.1 loopback only \u00b7 zero telemetry \u00b7 RAM-only session cache";
    }
  }

  function renderSettingsView() {
    const s = state.settings || {};

    const closeChk = byId("chkCloseToTray");
    if (closeChk) {
      closeChk.checked = Boolean(s.closeToTray);
      closeChk.disabled = !api || state.savingSettings;
    }

    const defaultCommChk = byId("chkDefaultCommentary");
    if (defaultCommChk) {
      defaultCommChk.checked =
        typeof s.defaultCommentary === "boolean" ? s.defaultCommentary : true;
      defaultCommChk.disabled = !api || state.savingSettings;
    }

    const modelSelect = byId("settingsModelSelect");
    const activeModelEl = byId("settingsActiveModel");
    if (modelSelect) {
      const selectedModel =
        typeof s.commentaryModel === "string" && s.commentaryModel.trim()
          ? s.commentaryModel.trim()
          : "auto";
      const installed = Array.isArray(s.installedLlamaModels)
        ? s.installedLlamaModels.map((m) => String(m)).filter(Boolean)
        : [];
      const seen = new Set();

      clearNode(modelSelect);
      const autoOpt = el("option", "", "Auto");
      autoOpt.value = "auto";
      modelSelect.appendChild(autoOpt);

      for (const modelName of installed) {
        if (seen.has(modelName)) {
          continue;
        }
        seen.add(modelName);
        const opt = el("option", "", modelName);
        opt.value = modelName;
        modelSelect.appendChild(opt);
      }

      if (selectedModel && selectedModel !== "auto" && !seen.has(selectedModel)) {
        const missingOpt = el("option", "", `${selectedModel} (not installed)`);
        missingOpt.value = selectedModel;
        modelSelect.appendChild(missingOpt);
      }

      modelSelect.value = selectedModel;
      modelSelect.disabled = !api || state.savingSettings;
    }

    if (activeModelEl) {
      clearNode(activeModelEl);
      if (s.effectiveCommentaryModel) {
        activeModelEl.textContent = `Active: ${s.effectiveCommentaryModel}`;
      } else if (s.ollamaReachable === false) {
        activeModelEl.appendChild(document.createTextNode("Ollama offline on 127.0.0.1:11434 "));
        const envLink = el("button", "ghost-link-btn inline-action-link", "Open Environment");
        envLink.type = "button";
        envLink.addEventListener("click", () => setActiveView("environment"));
        activeModelEl.appendChild(envLink);
      } else if (Array.isArray(s.installedLlamaModels) && s.installedLlamaModels.length === 0) {
        activeModelEl.appendChild(document.createTextNode("No local Llama 3.1 model installed "));
        const envLink = el("button", "ghost-link-btn inline-action-link", "Open Environment");
        envLink.type = "button";
        envLink.addEventListener("click", () => setActiveView("environment"));
        activeModelEl.appendChild(envLink);
      } else {
        activeModelEl.textContent = "Active: auto";
      }
    }

    const portInput = byId("settingsPortInput");
    if (portInput && document.activeElement !== portInput) {
      const currentPort = typeof s.port === "number" ? s.port : state.port;
      portInput.value = String(currentPort);
    }

    const savePortBtn = byId("btnSavePort");
    if (savePortBtn) {
      savePortBtn.disabled = !api || state.savingPort;
      savePortBtn.textContent = state.savingPort ? "Updating\u2026" : "Update port";
    }

    renderPolicyCard();
  }

  async function refreshSettings() {
    if (!api || typeof api.getSettings !== "function") {
      renderSettingsView();
      return;
    }
    hideInlineFeedback("settingsBanner");
    try {
      const res = await api.getSettings();
      if (res && typeof res === "object") {
        state.settings = res;
        if (res.theme && typeof res.theme === "object") {
          applyTheme(res.theme.mode, res.theme.resolved, { persist: true });
        }
        if (typeof res.port === "number") {
          state.port = res.port;
        }
        if (!state.userToggledCommentary && typeof res.defaultCommentary === "boolean") {
          const chk = byId("chkCommentary");
          if (chk) {
            chk.checked = res.defaultCommentary;
          }
        }
      }
    } catch (err) {
      showInlineFeedback(
        "settingsBanner",
        err && err.message ? err.message : "Unable to load settings.",
        "error"
      );
    }
    renderSettingsView();
  }

  async function handleUpdateSettings(patch, options = {}) {
    if (!api || typeof api.updateSettings !== "function") {
      return;
    }
    hideInlineFeedback("settingsBanner");
    state.savingSettings = true;
    renderSettingsView();

    if (options.pendingText) {
      showSettingsInlineStatus(options.pendingText, "warn", 0);
    }

    try {
      const res = await api.updateSettings(patch);
      if (res && res.ok) {
        if (res.settings && typeof res.settings === "object") {
          state.settings = { ...(state.settings || {}), ...res.settings };
        } else {
          state.settings = { ...(state.settings || {}), ...patch };
        }
        if (res.theme && typeof res.theme === "object") {
          applyTheme(res.theme.mode, res.theme.resolved, { persist: true });
        }
        if (typeof patch.defaultCommentary === "boolean") {
          const triageChk = byId("chkCommentary");
          if (triageChk) {
            triageChk.checked = patch.defaultCommentary;
          }
        }
        const effectiveModel =
          (state.settings && state.settings.effectiveCommentaryModel) ||
          (state.settings && state.settings.commentaryModel) ||
          "auto";
        if (res.restartedBridge) {
          showSettingsInlineStatus(`Engine restarted with ${effectiveModel}`, "ok", 4200);
        } else {
          showSettingsInlineStatus("Saved", "ok");
        }
      } else {
        showSettingsInlineStatus("Save failed", "error", 3600);
        showInlineFeedback(
          "settingsBanner",
          (res && res.error) || "Unable to save preference.",
          "error"
        );
      }
    } catch (err) {
      showSettingsInlineStatus("Save failed", "error", 3600);
      showInlineFeedback(
        "settingsBanner",
        err && err.message ? err.message : "Unable to save preference.",
        "error"
      );
    } finally {
      state.savingSettings = false;
      renderSettingsView();
    }
  }

  async function handleSavePort() {
    if (!api || typeof api.setPort !== "function" || state.savingPort) {
      return;
    }
    hideInlineFeedback("settingsBanner");
    const portInput = byId("settingsPortInput");
    const rawValue = String(portInput.value || "").trim();
    const parsed = Number(rawValue);

    if (!Number.isInteger(parsed) || parsed < 1024 || parsed > 65535) {
      showInlineFeedback(
        "settingsBanner",
        "Bridge port must be a whole number between 1024 and 65535.",
        "error"
      );
      return;
    }

    if (parsed === state.port) {
      showSettingsInlineStatus(`Already listening on ${parsed}`, "ok");
      return;
    }

    state.savingPort = true;
    renderSettingsView();
    showInlineFeedback(
      "settingsBanner",
      `Restarting local bridge on 127.0.0.1:${parsed}\u2026`,
      "warn"
    );

    try {
      const res = await api.setPort(parsed);
      if (res && res.ok) {
        const appliedPort = typeof res.port === "number" ? res.port : parsed;
        state.port = appliedPort;
        state.settings = { ...(state.settings || {}), port: appliedPort };
        updateSidebarEngineUi();
        if (state.pairingInfo) {
          void refreshPairingView();
        }
        showSettingsInlineStatus(`Port ${appliedPort}`, "ok");
        showInlineFeedback(
          "settingsBanner",
          `Bridge moved to 127.0.0.1:${appliedPort}. Paste the updated pairing code into Chrome extension Settings.`,
          "ok",
          {
            label: "Open Extension",
            onClick: () => setActiveView("extension"),
          }
        );
      } else {
        showInlineFeedback(
          "settingsBanner",
          (res && res.error) || "Unable to update bridge port.",
          "error"
        );
      }
    } catch (err) {
      showInlineFeedback(
        "settingsBanner",
        err && err.message ? err.message : "Unable to update bridge port.",
        "error"
      );
    } finally {
      state.savingPort = false;
      renderSettingsView();
    }
  }

  /* EML Drop and File Picker */
  async function handleBrowseEml() {
    if (!api) {
      return;
    }
    setTriageError("");
    try {
      const res = await api.pickEmlFile();
      if (!res || res.cancelled) {
        return;
      }
      if (res.error) {
        setLoadedEml(null);
        resetTriageResultToStandby();
        setTriageError(res.error);
        return;
      }
      setLoadedEml({
        filename: res.filename,
        size: res.size,
        eml_base64: res.eml_base64,
      });
    } catch (err) {
      setLoadedEml(null);
      resetTriageResultToStandby();
      setTriageError(err && err.message ? err.message : "Unable to read the selected .eml file.");
    }
  }

  async function handleDroppedFile(file) {
    setTriageError("");
    if (!file) {
      return;
    }
    if (!String(file.name || "").toLowerCase().endsWith(".eml")) {
      setLoadedEml(null);
      resetTriageResultToStandby();
      setTriageError("Only .eml email message files are supported.");
      return;
    }
    if (file.size <= 0) {
      setLoadedEml(null);
      resetTriageResultToStandby();
      setTriageError("Dropped .eml file is empty.");
      return;
    }
    if (file.size > MAX_EML_BYTES) {
      setLoadedEml(null);
      resetTriageResultToStandby();
      setTriageError(`Dropped .eml file exceeds the 5 MB (${MAX_EML_BYTES} bytes) limit.`);
      return;
    }
    try {
      const buffer = await file.arrayBuffer();
      setLoadedEml({
        filename: file.name,
        size: file.size,
        eml_base64: arrayBufferToBase64(buffer),
      });
    } catch (err) {
      setLoadedEml(null);
      resetTriageResultToStandby();
      setTriageError(err && err.message ? err.message : "Unable to read the dropped .eml file.");
    }
  }

  function hasDraggedFiles(event) {
    const dt = event && event.dataTransfer;
    if (!dt || !dt.types) {
      return false;
    }
    return Array.from(dt.types).includes("Files");
  }

  function bindEvents() {
    // Document-level drag-and-drop guards so dropping a file never triggers Electron navigation
    document.addEventListener("dragover", (event) => {
      if (hasDraggedFiles(event) || !isEditableElement(event.target)) {
        event.preventDefault();
      }
    });
    document.addEventListener("drop", (event) => {
      if (hasDraggedFiles(event) || !isEditableElement(event.target)) {
        event.preventDefault();
      }
    });

    // Global Triage file drop (auto-switches from Paste email to Upload .eml)
    const triageView = byId("view-triage");
    const inputCard = triageView ? triageView.querySelector(".input-card") : null;
    if (triageView) {
      triageView.addEventListener("dragover", (event) => {
        if (!hasDraggedFiles(event)) {
          return;
        }
        event.preventDefault();
        if (event.dataTransfer) {
          event.dataTransfer.dropEffect = "copy";
        }
        if (inputCard) {
          inputCard.classList.add("is-file-dragover");
        }
      });
      triageView.addEventListener("dragleave", (event) => {
        if (triageView.contains(event.relatedTarget)) {
          return;
        }
        if (inputCard) {
          inputCard.classList.remove("is-file-dragover");
        }
      });
      triageView.addEventListener("drop", (event) => {
        if (inputCard) {
          inputCard.classList.remove("is-file-dragover");
        }
        if (!hasDraggedFiles(event)) {
          return;
        }
        event.preventDefault();
        event.stopPropagation();
        const file = event.dataTransfer && event.dataTransfer.files && event.dataTransfer.files[0];
        if (file) {
          setInputMode("eml");
          void handleDroppedFile(file);
        }
      });
    }

    // Sidebar navigation and clickable engine box
    for (const btn of document.querySelectorAll(".nav-btn")) {
      btn.addEventListener("click", () => {
        if (btn.dataset.view) {
          setActiveView(btn.dataset.view);
        }
      });
    }

    const sidebarEngineBox = byId("sidebarEngineBox");
    if (sidebarEngineBox) {
      sidebarEngineBox.addEventListener("click", () => {
        setActiveView("environment");
      });
    }

    // Collapsible sidebar controls
    byId("btnSidebarCollapse").addEventListener("click", () => {
      setSidebarCollapsed(true, { persist: true, manageFocus: true });
    });
    byId("btnSidebarExpand").addEventListener("click", () => {
      setSidebarCollapsed(false, { persist: true, manageFocus: true });
    });

    // Outside click dismiss for curated example menu
    document.addEventListener("click", (event) => {
      if (!state.exampleMenuOpen) {
        return;
      }
      const wrap = byId("exampleMenuWrap");
      if (wrap && !wrap.contains(event.target)) {
        closeExampleMenu();
      }
    });

    // Global keyboard shortcuts (Ctrl/Cmd+Enter, Ctrl/Cmd+1..6, Ctrl/Cmd+L, Ctrl/Cmd+B, Escape)
    document.addEventListener("keydown", (event) => {
      if (event.key === "Escape" && state.exampleMenuOpen) {
        event.preventDefault();
        closeExampleMenu({ returnFocus: true });
        return;
      }

      if (!(event.ctrlKey || event.metaKey) || event.altKey || event.shiftKey) {
        return;
      }
      const key = String(event.key || "");
      const lowerKey = key.toLowerCase();

      if (key === "Enter" && state.activeView === "triage") {
        const analyseBtn = byId("btnAnalyse");
        if (analyseBtn && !analyseBtn.disabled) {
          event.preventDefault();
          void runAnalysis();
        }
        return;
      }

      if (/^[1-6]$/.test(key)) {
        const targetView = VIEW_ORDER[Number(key) - 1];
        if (targetView) {
          event.preventDefault();
          setActiveView(targetView);
        }
        return;
      }

      if (lowerKey === "l") {
        if (state.activeView === "triage") {
          event.preventDefault();
          closeExampleMenu();
          setTriageError("");
          resetTriageResultToStandby();
          if (state.inputMode === "paste") {
            byId("subjectInput").value = "";
            byId("bodyInput").value = "";
            updateAnalyseButtonState();
            byId("bodyInput").focus();
          } else {
            setLoadedEml(null);
          }
          return;
        }
        if (state.activeView === "logs") {
          event.preventDefault();
          const searchInput = byId("logSearchInput");
          if (searchInput) {
            if (searchInput.value) {
              searchInput.value = "";
              state.logSearchQuery = "";
              renderLogsView();
            }
            searchInput.focus();
          }
          return;
        }
      }

      if (key === "\\") {
        event.preventDefault();
        setSidebarCollapsed(!state.sidebarCollapsed, { persist: true, manageFocus: true });
        return;
      }
      if (isEditableElement(document.activeElement)) {
        return;
      }
      if (lowerKey === "b") {
        event.preventDefault();
        setSidebarCollapsed(!state.sidebarCollapsed, { persist: true, manageFocus: true });
      }
    });

    // Canonical 3-way Theme Switcher (Settings)
    for (const themeBtn of document.querySelectorAll("[data-theme-mode]")) {
      themeBtn.addEventListener("click", () => {
        const mode = themeBtn.dataset.themeMode || "system";
        void handleSelectTheme(mode, { showSettingsSaved: true });
      });
    }

    // Track OS/browser prefers-color-scheme changes when in System mode
    if (typeof window.matchMedia === "function") {
      const mediaQuery = window.matchMedia("(prefers-color-scheme: dark)");
      const handleMediaChange = (event) => {
        if (state.themeMode === "system") {
          applyTheme("system", event.matches ? "dark" : "light", { persist: false });
        }
      };
      if (typeof mediaQuery.addEventListener === "function") {
        mediaQuery.addEventListener("change", handleMediaChange);
      } else if (typeof mediaQuery.addListener === "function") {
        mediaQuery.addListener(handleMediaChange);
      }
    }

    // Refresh session history count when window regains focus or becomes visible
    window.addEventListener("focus", () => {
      if (state.bridgeStatus === "ready") {
        void refreshHistory({ silent: true, preserveUi: true });
      }
    });
    document.addEventListener("visibilitychange", () => {
      if (document.visibilityState === "visible" && state.bridgeStatus === "ready") {
        void pollLiveSync();
      }
    });

    // Triage input mode toggle
    byId("modePasteBtn").addEventListener("click", () => setInputMode("paste"));
    byId("modeEmlBtn").addEventListener("click", () => setInputMode("eml"));

    const handlePasteFieldInput = () => {
      setTriageError("");
      resetTriageResultToStandby();
      updateAnalyseButtonState();
    };
    byId("subjectInput").addEventListener("input", handlePasteFieldInput);
    byId("bodyInput").addEventListener("input", handlePasteFieldInput);

    byId("chkCommentary").addEventListener("change", () => {
      state.userToggledCommentary = true;
    });

    // Curated 5-fixture example menu
    byId("btnLoadExample").addEventListener("click", (event) => {
      event.stopPropagation();
      toggleExampleMenu();
    });
    const exampleMenu = byId("exampleMenu");
    if (exampleMenu) {
      exampleMenu.addEventListener("keydown", (event) => {
        const items = Array.from(exampleMenu.querySelectorAll(".example-menu-item"));
        if (items.length === 0) {
          return;
        }
        const currentIdx = items.indexOf(document.activeElement);
        if (event.key === "ArrowDown") {
          event.preventDefault();
          items[(currentIdx + 1) % items.length].focus();
        } else if (event.key === "ArrowUp") {
          event.preventDefault();
          items[(currentIdx - 1 + items.length) % items.length].focus();
        } else if (event.key === "Home") {
          event.preventDefault();
          items[0].focus();
        } else if (event.key === "End") {
          event.preventDefault();
          items[items.length - 1].focus();
        }
      });
    }

    byId("btnClearInput").addEventListener("click", () => {
      closeExampleMenu();
      byId("subjectInput").value = "";
      byId("bodyInput").value = "";
      setTriageError("");
      resetTriageResultToStandby();
      updateAnalyseButtonState();
    });

    // EML dropzone
    const dropzone = byId("emlDropzone");
    dropzone.addEventListener("click", () => void handleBrowseEml());
    dropzone.addEventListener("keydown", (event) => {
      if (event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        void handleBrowseEml();
      }
    });
    dropzone.addEventListener("dragover", (event) => {
      if (!hasDraggedFiles(event)) {
        return;
      }
      event.preventDefault();
      dropzone.classList.add("is-dragover");
    });
    dropzone.addEventListener("dragleave", (event) => {
      if (dropzone.contains(event.relatedTarget)) {
        return;
      }
      dropzone.classList.remove("is-dragover");
    });
    dropzone.addEventListener("drop", (event) => {
      event.preventDefault();
      event.stopPropagation();
      dropzone.classList.remove("is-dragover");
      if (inputCard) {
        inputCard.classList.remove("is-file-dragover");
      }
      const file = event.dataTransfer && event.dataTransfer.files && event.dataTransfer.files[0];
      if (file) {
        void handleDroppedFile(file);
      }
    });

    byId("btnClearEml").addEventListener("click", () => {
      setLoadedEml(null);
      setTriageError("");
      resetTriageResultToStandby();
    });
    byId("btnAnalyse").addEventListener("click", () => void runAnalysis());

    // Triage summary copy and evidence tabs
    const copyTriageBtn = byId("btnCopyTriageSummary");
    if (copyTriageBtn) {
      copyTriageBtn.addEventListener("click", () => {
        if (!state.currentAnalysis) {
          return;
        }
        void handleCopySummary(copyTriageBtn, {
          classification: state.currentAnalysis.classification,
          classification_sha256: state.currentAnalysis.classification_sha256,
          verdict_invariant: state.currentAnalysisVerdictInvariant,
          evidence: state.currentAnalysis.evidence,
          commentary: state.currentAnalysisCommentary,
        });
      });
    }

    for (const tabBtn of document.querySelectorAll("[data-evidence-tab]")) {
      tabBtn.addEventListener("click", () => {
        if (tabBtn.dataset.evidenceTab) {
          setEvidenceTab(tabBtn.dataset.evidenceTab);
        }
      });
    }

    // History view actions, verdict filter bar, listbox keyboard nav, and evidence tabs
    byId("btnRefreshHistory").addEventListener("click", () => void refreshHistory());
    byId("btnClearHistory").addEventListener("click", () => void handleClearHistory());

    for (const filterBtn of document.querySelectorAll("[data-history-filter]")) {
      filterBtn.addEventListener("click", () => {
        setHistoryFilter(filterBtn.dataset.historyFilter || "all");
      });
    }

    const historyFeedList = byId("historyFeedList");
    if (historyFeedList) {
      historyFeedList.addEventListener("keydown", (event) => {
        if (!["ArrowDown", "ArrowUp", "Home", "End"].includes(event.key)) {
          return;
        }
        const items = Array.from(historyFeedList.querySelectorAll(".history-item"));
        if (items.length === 0) {
          return;
        }
        event.preventDefault();
        let currentIdx = items.findIndex((item) => item === document.activeElement);
        if (currentIdx === -1) {
          currentIdx = items.findIndex((item) => item.dataset.analysisId === state.selectedHistoryId);
        }
        if (currentIdx === -1) {
          currentIdx = 0;
        }
        let nextIdx = currentIdx;
        if (event.key === "ArrowDown") {
          nextIdx = Math.min(items.length - 1, currentIdx + 1);
        } else if (event.key === "ArrowUp") {
          nextIdx = Math.max(0, currentIdx - 1);
        } else if (event.key === "Home") {
          nextIdx = 0;
        } else if (event.key === "End") {
          nextIdx = items.length - 1;
        }
        const targetId = items[nextIdx] && items[nextIdx].dataset.analysisId;
        if (targetId) {
          selectHistoryEntry(targetId, { focusItem: true });
        }
      });
    }

    const copyHistoryBtn = byId("btnCopyHistorySummary");
    if (copyHistoryBtn) {
      copyHistoryBtn.addEventListener("click", () => {
        const entry = getSelectedHistoryEntry();
        if (!entry) {
          return;
        }
        void handleCopySummary(copyHistoryBtn, {
          classification: entry.classification,
          classification_sha256: entry.classification_sha256,
          verdict_invariant: entry.commentary !== null && entry.commentary !== undefined,
          evidence: entry.evidence,
          commentary: entry.commentary,
        });
      });
    }

    const openHistoryInTriageBtn = byId("btnOpenHistoryInTriage");
    if (openHistoryInTriageBtn) {
      openHistoryInTriageBtn.addEventListener("click", () => {
        handleOpenHistoryInTriage();
      });
    }

    for (const tabBtn of document.querySelectorAll("[data-history-evidence-tab]")) {
      tabBtn.addEventListener("click", () => {
        if (tabBtn.dataset.historyEvidenceTab) {
          setHistoryEvidenceTab(tabBtn.dataset.historyEvidenceTab);
        }
      });
    }

    // Extension view actions
    const extRestartBtn = byId("btnExtRestartBridge");
    if (extRestartBtn) {
      extRestartBtn.addEventListener("click", async () => {
        if (!api || typeof api.restartBridge !== "function") {
          return;
        }
        extRestartBtn.disabled = true;
        extRestartBtn.textContent = "Restarting\u2026";
        try {
          const res = await api.restartBridge();
          if (!res || !res.ok) {
            extRestartBtn.disabled = false;
            extRestartBtn.textContent = "Restart engine";
          }
        } catch (_err) {
          extRestartBtn.disabled = false;
          extRestartBtn.textContent = "Restart engine";
        }
      });
    }
    const extOpenEnvBtn = byId("btnExtOpenEnv");
    if (extOpenEnvBtn) {
      extOpenEnvBtn.addEventListener("click", () => {
        setActiveView("environment");
      });
    }

    byId("btnCopyPairing").addEventListener("click", async () => {
      if (!api) {
        return;
      }
      try {
        await api.copyPairingCode();
        showInlineFeedback("pairingFeedback", "Pairing code copied to clipboard.");
      } catch (err) {
        showInlineFeedback("pairingFeedback", err && err.message ? err.message : "Copy failed.", "error");
      }
    });

    byId("btnTogglePairing").addEventListener("click", async () => {
      if (state.pairingRevealed) {
        clearRevealedPairingSecret();
        return;
      }
      if (!api) {
        return;
      }
      try {
        if (typeof api.revealPairingCode === "function") {
          const res = await api.revealPairingCode();
          if (res && res.ok && typeof res.pairingCode === "string" && res.pairingCode) {
            state.revealedPairingCode = res.pairingCode;
            state.pairingRevealed = true;
            renderPairingUi();
            return;
          }
          showInlineFeedback(
            "pairingFeedback",
            (res && res.error) || "Unable to reveal pairing code.",
            "error"
          );
          return;
        }
        if (state.pairingInfo && state.pairingInfo.pairingCode) {
          state.revealedPairingCode = state.pairingInfo.pairingCode;
          state.pairingRevealed = true;
          renderPairingUi();
        }
      } catch (err) {
        showInlineFeedback(
          "pairingFeedback",
          err && err.message ? err.message : "Unable to reveal pairing code.",
          "error"
        );
      }
    });

    byId("btnRotateToken").addEventListener("click", async () => {
      if (!api) {
        return;
      }
      if (!state.rotateConfirmArmed) {
        armRotateConfirm();
        return;
      }
      disarmRotateConfirm();
      const rotateBtn = byId("btnRotateToken");
      if (rotateBtn) {
        rotateBtn.disabled = true;
        rotateBtn.textContent = "Rotating\u2026";
      }
      showInlineFeedback("pairingFeedback", "Rotating secret and restarting local bridge\u2026", "warn");
      try {
        const res = await api.rotateToken();
        state.pairingRevealed = false;
        state.revealedPairingCode = null;
        if (res && res.pairingInfo) {
          state.pairingInfo = res.pairingInfo;
          renderPairingUi();
        }
        if (res && res.ok) {
          showInlineFeedback(
            "pairingFeedback",
            "Bridge secret rotated. Paste the new pairing code into Chrome extension Settings."
          );
        } else {
          showInlineFeedback("pairingFeedback", (res && res.error) || "Rotation finished with warnings.", "warn");
        }
      } catch (err) {
        showInlineFeedback("pairingFeedback", err && err.message ? err.message : "Rotation failed.", "error");
      } finally {
        if (rotateBtn) {
          rotateBtn.disabled = false;
          rotateBtn.textContent = "Rotate secret";
        }
      }
    });

    const handlePinId = async (rawId) => {
      if (!api) {
        return;
      }
      const cleanId = String(rawId || "").trim().toLowerCase();
      if (!EXTENSION_ID_RE.test(cleanId)) {
        showInlineFeedback(
          "pinFeedback",
          "Extension ID must be exactly 32 lowercase characters from a to p.",
          "error"
        );
        return;
      }
      showInlineFeedback("pinFeedback", "Pinning extension ID and restarting bridge\u2026", "warn");
      try {
        const res = await api.pinExtensionId(cleanId);
        await refreshPairingView();
        if (res && res.ok) {
          showInlineFeedback("pinFeedback", `Pinned extension ID ${cleanId}.`);
        } else {
          showInlineFeedback("pinFeedback", (res && res.error) || "Pinning failed.", "error");
        }
      } catch (err) {
        showInlineFeedback("pinFeedback", err && err.message ? err.message : "Pinning failed.", "error");
      }
    };

    byId("btnPinDetectedExt").addEventListener("click", () => {
      const detected = state.pairingInfo && state.pairingInfo.lastSeenExtensionId;
      if (detected) {
        byId("extIdInput").value = detected;
        void handlePinId(detected);
      }
    });

    byId("btnPinExtId").addEventListener("click", () => {
      void handlePinId(byId("extIdInput").value);
    });

    byId("btnClearExtId").addEventListener("click", async () => {
      if (!api || !(state.pairingInfo && state.pairingInfo.allowedExtensionId)) {
        return;
      }
      showInlineFeedback("pinFeedback", "Clearing pinned extension ID\u2026", "warn");
      try {
        const res = await api.clearExtensionId();
        byId("extIdInput").value = "";
        await refreshPairingView();
        if (res && res.ok) {
          showInlineFeedback("pinFeedback", "Extension ID pin cleared.");
        } else {
          showInlineFeedback("pinFeedback", (res && res.error) || "Clear failed.", "error");
        }
      } catch (err) {
        showInlineFeedback("pinFeedback", err && err.message ? err.message : "Clear failed.", "error");
      }
    });

    for (const targetBtn of document.querySelectorAll("[data-demo-target]")) {
      targetBtn.addEventListener("click", () => {
        state.demoTarget = targetBtn.dataset.demoTarget || "outlook";
        for (const other of document.querySelectorAll("[data-demo-target]")) {
          const active = other === targetBtn;
          other.classList.toggle("is-active", active);
          other.setAttribute("aria-checked", String(active));
        }
      });
    }

    byId("btnLaunchDemo").addEventListener("click", async () => {
      if (!api) {
        return;
      }
      showInlineFeedback("demoBrowserFeedback", "Launching demo browser\u2026", "warn");
      try {
        const res = await api.launchDemoBrowser(state.demoTarget);
        if (res && res.ok) {
          showInlineFeedback(
            "demoBrowserFeedback",
            `Launched ${res.browserName}. ${res.note || ""}`.trim()
          );
        } else {
          showInlineFeedback(
            "demoBrowserFeedback",
            (res && res.error) || "Demo browser launch failed.",
            "error"
          );
        }
      } catch (err) {
        showInlineFeedback(
          "demoBrowserFeedback",
          err && err.message ? err.message : "Demo browser launch failed.",
          "error"
        );
      }
    });

    byId("btnOpenExtFolder").addEventListener("click", async () => {
      if (!api) {
        return;
      }
      try {
        const res = await api.openExtensionFolder();
        if (res && res.ok) {
          showInlineFeedback("chromeSetupFeedback", `Opened ${res.path}.`);
        } else {
          showInlineFeedback(
            "chromeSetupFeedback",
            (res && res.error) || "Could not open extension folder.",
            "error"
          );
        }
      } catch (err) {
        showInlineFeedback(
          "chromeSetupFeedback",
          err && err.message ? err.message : "Could not open extension folder.",
          "error"
        );
      }
    });

    // Environment view actions
    byId("btnRerunPreflight").addEventListener("click", () => void runPreflightChecks(false));
    byId("btnVerifySha").addEventListener("click", () => void runPreflightChecks(true));
    byId("btnOpenLogsFromEnv").addEventListener("click", () => setActiveView("logs"));

    // Logs view actions, smart auto-scroll pause, and filters
    for (const pill of document.querySelectorAll("[data-log-source]")) {
      pill.addEventListener("click", () => {
        setLogSourceFilter(pill.dataset.logSource || "all");
      });
    }
    byId("logSearchInput").addEventListener("input", (event) => {
      state.logSearchQuery = String(event.target.value || "");
      renderLogsView();
    });
    const logsPausedBadge = byId("logsPausedBadge");
    if (logsPausedBadge) {
      logsPausedBadge.addEventListener("click", () => {
        const autoScroll = byId("chkLogAutoScroll");
        if (autoScroll) {
          autoScroll.checked = true;
        }
        resetLogsPendingCount();
        scrollLogsIfEnabled();
      });
    }
    byId("chkLogAutoScroll").addEventListener("change", (event) => {
      if (event.target.checked) {
        resetLogsPendingCount();
        scrollLogsIfEnabled();
      } else {
        updateLogsPausedBadge();
      }
    });
    const logViewport = byId("logEntriesViewport");
    if (logViewport) {
      logViewport.addEventListener("scroll", () => {
        const autoScroll = byId("chkLogAutoScroll");
        if (!autoScroll) {
          return;
        }
        const distanceFromBottom =
          logViewport.scrollHeight - logViewport.scrollTop - logViewport.clientHeight;
        if (autoScroll.checked && distanceFromBottom > 24) {
          autoScroll.checked = false;
          updateLogsPausedBadge();
        } else if (!autoScroll.checked && distanceFromBottom <= 8 && state.logsPendingCount > 0) {
          resetLogsPendingCount();
        }
      });
    }
    byId("btnCopyLogs").addEventListener("click", () => void handleCopyLogs());
    byId("btnClearLogs").addEventListener("click", () => void handleClearLogs());
    byId("btnExportLogs").addEventListener("click", () => void handleExportLogs());

    // Settings view actions
    byId("chkCloseToTray").addEventListener("change", (event) => {
      void handleUpdateSettings({ closeToTray: Boolean(event.target.checked) });
    });
    byId("chkDefaultCommentary").addEventListener("change", (event) => {
      void handleUpdateSettings({ defaultCommentary: Boolean(event.target.checked) });
    });
    byId("settingsModelSelect").addEventListener("change", (event) => {
      void handleUpdateSettings(
        { commentaryModel: String(event.target.value || "auto") },
        { pendingText: "Applying model\u2026" }
      );
    });
    byId("btnSavePort").addEventListener("click", () => void handleSavePort());
    byId("settingsPortInput").addEventListener("keydown", (event) => {
      if (event.key === "Enter") {
        event.preventDefault();
        void handleSavePort();
      }
    });
  }

  async function init() {
    // Restore collapsible sidebar state and initial theme synchronously before IPC settles.
    const storedCollapsed = readStorage(SIDEBAR_STORAGE_KEY) === "1";
    setSidebarCollapsed(storedCollapsed, { persist: false });

    const storedTheme = readStorage(THEME_STORAGE_KEY);
    const initialMode = VALID_THEME_MODES.has(storedTheme) ? storedTheme : "system";
    applyTheme(initialMode, null, { persist: false });

    renderExampleMenu();
    renderScopeList(byId("emptyScopeList"));
    updateShortcutLabelsForPlatform();
    bindEvents();
    renderEnvironmentChecks();
    renderHistoryView();
    renderLogsView();
    renderSettingsView();

    if (!api) {
      state.bridgeStatus = "stopped";
      updateSidebarEngineUi();
      showGlobalNotice("Signet desktop IPC bridge is unavailable outside the Electron shell.");
      return;
    }

    if (typeof api.onThemeChanged === "function") {
      api.onThemeChanged((payload) => {
        if (payload && typeof payload === "object") {
          applyTheme(payload.mode, payload.resolved, { persist: true });
        }
      });
    }

    if (typeof api.onLogEntry === "function") {
      state.hasStructuredLogStream = true;
      api.onLogEntry((entry) => {
        appendLogEntry(entry);
      });
    }

    api.onBridgeState((snapshot) => {
      applyStateSnapshot(snapshot);
    });

    api.onTaskOutput((event) => {
      if (!event || typeof event !== "object") {
        return;
      }
      const badge = byId("logsActiveTaskBadge");
      const taskKey = String(event.task || "task");
      if (event.done) {
        state.activeTasks.delete(taskKey);
      } else {
        state.activeTasks.add(taskKey);
      }
      if (badge) {
        badge.hidden = state.activeTasks.size === 0;
      }
      if (state.activeView === "environment") {
        renderEnvironmentChecks();
      }
      if (event.line && !state.hasStructuredLogStream) {
        appendLogEntry({
          timestamp: new Date().toISOString(),
          source: normaliseLogSource(taskKey),
          message: `[${taskKey}] ${event.line}`,
        });
      }
    });

    startLiveSyncPoller();

    try {
      const snapshot = await api.getState();
      applyStateSnapshot(snapshot);
      if (!(snapshot && snapshot.theme) && typeof api.getTheme === "function") {
        const themeInfo = await api.getTheme();
        if (themeInfo && typeof themeInfo === "object") {
          applyTheme(themeInfo.mode, themeInfo.resolved, { persist: true });
        }
      }
      if (state.bridgeStatus === "ready" && !state.health && typeof api.health === "function") {
        const healthRes = await api.health();
        if (healthRes && healthRes.ok && healthRes.health) {
          state.health = healthRes.health;
          updateSidebarEngineUi();
        }
      }
      if (state.bridgeStatus === "ready") {
        void refreshHistory({ silent: true, preserveUi: true });
      }
      void refreshLogs();
    } catch (err) {
      showGlobalNotice(err && err.message ? err.message : "Unable to read workbench state.");
    }
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", () => void init());
  } else {
    void init();
  }
})();
