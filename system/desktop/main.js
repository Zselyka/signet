"use strict";

const {
  app,
  BrowserWindow,
  Menu,
  Tray,
  clipboard,
  dialog,
  ipcMain,
  nativeImage,
  nativeTheme,
  session,
  shell,
} = require("electron");
const { execFile, execFileSync, spawn } = require("node:child_process");
const crypto = require("node:crypto");
const fs = require("node:fs");
const http = require("node:http");
const path = require("node:path");
const { fileURLToPath, pathToFileURL } = require("node:url");

const DESKTOP_DIR = __dirname;
const SYSTEM_DIR = path.resolve(DESKTOP_DIR, "..");
const REPO_ROOT = path.resolve(SYSTEM_DIR, "..");
const ASSETS_DIR = path.join(DESKTOP_DIR, "assets");
const RENDERER_INDEX = path.join(DESKTOP_DIR, "renderer", "index.html");
const CANONICAL_RENDERER_INDEX = fs.existsSync(RENDERER_INDEX)
  ? fs.realpathSync.native(RENDERER_INDEX)
  : path.resolve(RENDERER_INDEX);
const RENDERER_INDEX_URL = pathToFileURL(CANONICAL_RENDERER_INDEX).href;
const EXTENSION_DIR = path.join(SYSTEM_DIR, "extension", "chrome-mv3");
const BRIDGE_PY = path.join(SYSTEM_DIR, "extension", "bridge.py");
const WORKBENCH_CONFIG_PY = path.join(SYSTEM_DIR, "extension", "workbench_config.py");
const PREFLIGHT_PY = path.join(DESKTOP_DIR, "preflight.py");
const STREAMLIT_APP_PY = path.join(SYSTEM_DIR, "src", "app.py");
const REQUIREMENTS_TXT = path.join(SYSTEM_DIR, "requirements.txt");
const FREEZE_MANIFEST_PATH = path.join(
  SYSTEM_DIR,
  "data",
  "training",
  "t7-pooled-2026-11-23",
  "freeze_manifest.json"
);
const DEPLOYMENT_FREEZE_MANIFEST_PATH = path.join(
  SYSTEM_DIR,
  "data",
  "deployment",
  "classifier",
  "freeze_manifest.json"
);

function resolveDefaultFreezeManifestPath() {
  if (fs.existsSync(FREEZE_MANIFEST_PATH)) {
    return FREEZE_MANIFEST_PATH;
  }
  if (fs.existsSync(DEPLOYMENT_FREEZE_MANIFEST_PATH)) {
    return DEPLOYMENT_FREEZE_MANIFEST_PATH;
  }
  return null;
}

const DESKTOP_ORIGIN = "signet-desktop://app";
const LOOPBACK_HOST = "127.0.0.1";
const OLLAMA_PORT = 11434;
const STREAMLIT_PORT = 8501;
const STREAMLIT_URL = `http://${LOOPBACK_HOST}:${STREAMLIT_PORT}`;

const HEALTH_TIMEOUT_MS = 15_000;
const CLASSIFY_TIMEOUT_MS = 30_000;
const COMMENTARY_TIMEOUT_MS = 180_000;
const BRIDGE_STARTUP_TIMEOUT_MS = 90_000;
const OLLAMA_STARTUP_TIMEOUT_MS = 20_000;
const SECRET_CLIPBOARD_TTL_MS = 90_000;
const MAX_RESPONSE_BYTES = 12 * 1024 * 1024;
const MAX_EML_RAW_BYTES = 5 * 1024 * 1024;
const MAX_EML_BASE64_CHARS = 7_000_000;
const MAX_SUBJECT_CHARS = 2_000;
const MAX_BODY_CHARS = 200_000;
const MAX_COPY_TEXT_CHARS = 65_536;
const MAX_LOG_LINES = 400;
const MAX_EXPORT_LOG_CHARS = 2_000_000;

const EXTENSION_ID_RE = /^[a-p]{32}$/;
const SHA256_HEX_RE = /^[0-9a-f]{64}$/i;
const COMMENTARY_MODEL_RE = /^llama3\.1:8b[A-Za-z0-9._-]{0,40}$/;
const ANSI_ESCAPE_RE = /\x1B\[[0-?]*[ -/]*[@-~]/g;

const DEMO_TARGETS = Object.freeze({
  outlook: "https://outlook.cloud.microsoft/mail/",
  gmail: "https://mail.google.com/",
  blank: "chrome://extensions",
});

const ALLOWED_LLAMA_MODELS = new Set([
  "llama3.1:8b-instruct-q2_K",
  "llama3.1:8b",
]);

const ALLOWED_STREAMLIT_ACTIONS = new Set(["start", "stop", "open"]);
const ALLOWED_THEME_MODES = new Set(["system", "light", "dark"]);
const ALLOWED_SETTINGS_KEYS = new Set([
  "themeMode",
  "closeToTray",
  "commentaryModel",
  "defaultCommentary",
]);

const DEFAULT_UI_PREFS = Object.freeze({
  themeMode: "system",
  closeToTray: false,
  commentaryModel: "auto",
  defaultCommentary: true,
});

const THEME_PALETTES = Object.freeze({
  dark: Object.freeze({
    bg: "#171615",
    overlayColor: "#171615",
    symbolColor: "#A8A29B",
    height: 38,
  }),
  light: Object.freeze({
    bg: "#FAF8F5",
    overlayColor: "#FAF8F5",
    symbolColor: "#5C564E",
    height: 38,
  }),
});

let mainWindow = null;
let tray = null;
let isQuitting = false;
let isRestartingBridge = false;
let uiPrefs = { ...DEFAULT_UI_PREFS };
let activeBridgeOllamaModel = null;

let bridgeChild = null;
let bridgeStatus = "stopped";
let bridgeError = null;
let lastHealth = null;
let currentConfig = null;
let bridgeStartPromise = null;
let bridgeRestartPromise = null;
let bridgeRestartPending = false;
let activeBridgeInstanceId = null;

let streamlitChild = null;
let streamlitStatus = "stopped";
let streamlitStartPromise = null;
let ollamaChild = null;

let secretClipboardTimer = null;
let lastCopiedSecret = null;

const activeTasks = new Set();
const knownSecrets = new Set();
const logBuffer = [];
let logSeq = 0;

function registerSecret(value) {
  if (typeof value === "string" && value.length >= 8) {
    knownSecrets.add(value);
  }
}

function clearSecretClipboardIfUnchanged() {
  if (secretClipboardTimer !== null) {
    clearTimeout(secretClipboardTimer);
    secretClipboardTimer = null;
  }
  const secretToClear = lastCopiedSecret;
  lastCopiedSecret = null;
  if (!secretToClear) {
    return false;
  }
  try {
    if (clipboard.readText() === secretToClear) {
      clipboard.clear();
      return true;
    }
  } catch (_err) {
    // Ignore clipboard read or clear errors in restricted environments.
  }
  return false;
}

function copySecretToClipboard(secret, ttlMs = SECRET_CLIPBOARD_TTL_MS) {
  if (typeof secret !== "string" || !secret) {
    return;
  }
  registerSecret(secret);
  if (secretClipboardTimer !== null) {
    clearTimeout(secretClipboardTimer);
    secretClipboardTimer = null;
  }
  clipboard.writeText(secret);
  lastCopiedSecret = secret;
  secretClipboardTimer = setTimeout(() => {
    secretClipboardTimer = null;
    const expectedSecret = lastCopiedSecret;
    if (expectedSecret !== secret) {
      return;
    }
    lastCopiedSecret = null;
    try {
      if (clipboard.readText() === expectedSecret) {
        clipboard.clear();
      }
    } catch (_err) {
      // Ignore clipboard clear errors.
    }
  }, ttlMs);
  if (typeof secretClipboardTimer.unref === "function") {
    secretClipboardTimer.unref();
  }
}

function ensurePrivateDirectorySync(dirPath) {
  fs.mkdirSync(dirPath, { recursive: true, mode: 0o700 });
  if (process.platform !== "win32") {
    try {
      fs.chmodSync(dirPath, 0o700);
    } catch (_chmodErr) {
      // Ignore chmod limitations on filesystems without POSIX permissions.
    }
  }
}

function redactText(input) {
  let text = String(input ?? "").replace(ANSI_ESCAPE_RE, "");
  text = text.replace(/(?:SIGNET1|FYP1):\d+:\S+/g, "SIGNET1:[REDACTED]");
  text = text.replace(/(X-FYP-Token\s*[:=]\s*)\S+/gi, "$1[REDACTED]");
  text = text.replace(/(\bBearer\s+)\S+/gi, "$1[REDACTED]");
  text = text.replace(/("(?:token|pairing_code)"\s*:\s*")[^"]*(")/gi, "$1[REDACTED]$2");
  for (const secret of knownSecrets) {
    if (secret && text.includes(secret)) {
      text = text.split(secret).join("[REDACTED]");
    }
  }
  return text;
}

function normaliseLogSource(src) {
  const lower = String(src || "").trim().toLowerCase();
  if (lower === "bridge") {
    return "bridge";
  }
  if (lower === "ollama" || lower === "pullllamamodel") {
    return "ollama";
  }
  if (lower === "pairing" || lower === "config") {
    return "pairing";
  }
  if (lower === "security") {
    return "security";
  }
  return "system";
}

function formatLogEntryLine(entry) {
  return `[${entry.timestamp}] [${entry.source}] ${entry.message}`;
}

function appendLog(source, message) {
  const clean = redactText(message).trim();
  if (!clean) {
    return;
  }
  const rawSource = String(source || "system");
  const normalisedSource = normaliseLogSource(rawSource);
  for (const rawLine of clean.split(/\r?\n/)) {
    const cleanLine = redactText(rawLine).trim();
    if (!cleanLine) {
      continue;
    }
    const entry = {
      id: ++logSeq,
      timestamp: new Date().toISOString(),
      source: normalisedSource,
      rawSource,
      message: cleanLine,
    };
    logBuffer.push(entry);
    while (logBuffer.length > MAX_LOG_LINES) {
      logBuffer.shift();
    }
    sendToRenderer("signet:logEntry", entry);
  }
}

function resolveRedactedLogText(payload) {
  let raw = "";
  if (typeof payload === "string" && payload.trim()) {
    raw = payload;
  } else if (isPlainObject(payload) && typeof payload.text === "string" && payload.text.trim()) {
    raw = payload.text;
  } else {
    raw = logBuffer.map(formatLogEntryLine).join("\n");
  }
  const redacted = redactText(raw);
  if (redacted.length > MAX_EXPORT_LOG_CHARS) {
    return redacted.slice(0, MAX_EXPORT_LOG_CHARS);
  }
  return redacted;
}

function isPlainObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function normaliseFsPath(filePath) {
  const resolved = path.resolve(filePath);
  return process.platform === "win32" ? resolved.toLowerCase() : resolved;
}

const NORMALISED_RENDERER_INDEX = normaliseFsPath(CANONICAL_RENDERER_INDEX);

function isAllowedRendererUrl(rawUrl) {
  if (typeof rawUrl !== "string" || !rawUrl) {
    return false;
  }
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== "file:") {
      return false;
    }
    const candidatePath = fileURLToPath(parsed);
    const resolvedCandidate = fs.existsSync(candidatePath)
      ? fs.realpathSync.native(candidatePath)
      : path.resolve(candidatePath);
    return normaliseFsPath(resolvedCandidate) === NORMALISED_RENDERER_INDEX;
  } catch (_err) {
    return false;
  }
}

function isTrustedSender(event) {
  if (!event || !event.senderFrame) {
    return false;
  }
  if (mainWindow && !mainWindow.isDestroyed() && event.sender !== mainWindow.webContents) {
    return false;
  }
  return isAllowedRendererUrl(String(event.senderFrame.url || ""));
}

function registerSafeIpc(channel, handler) {
  ipcMain.handle(channel, async (event, ...args) => {
    if (!isTrustedSender(event)) {
      throw new Error("Untrusted renderer frame rejected.");
    }
    return handler(event, ...args);
  });
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function isWindowsStoreAlias(filePath, platform = process.platform) {
  if (platform !== "win32" || typeof filePath !== "string" || !filePath) {
    return false;
  }
  return /\\microsoft\\windowsapps\\/i.test(filePath.replace(/\//g, "\\"));
}

function findExecutableOnPath(names) {
  const pathEnv = process.env.PATH || "";
  const dirs = pathEnv.split(path.delimiter).filter(Boolean);
  for (const name of names) {
    if (path.isAbsolute(name)) {
      if (!isWindowsStoreAlias(name) && fs.existsSync(name)) {
        return name;
      }
      continue;
    }
    for (const dir of dirs) {
      const candidate = path.join(dir, name);
      if (isWindowsStoreAlias(candidate)) {
        continue;
      }
      try {
        if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) {
          return candidate;
        }
      } catch (_err) {
        // Ignore inaccessible PATH entries.
      }
    }
  }
  return null;
}

function preferWindowlessPython(exePath) {
  if (process.platform !== "win32" || typeof exePath !== "string" || !exePath) {
    return exePath;
  }
  if (path.basename(exePath).toLowerCase() !== "python.exe") {
    return exePath;
  }
  const siblingPythonw = path.join(path.dirname(exePath), "pythonw.exe");
  if (!isWindowsStoreAlias(siblingPythonw) && fs.existsSync(siblingPythonw)) {
    return siblingPythonw;
  }
  return exePath;
}

function probeWindowsPyLauncher() {
  for (const launcher of ["pyw.exe", "py.exe"]) {
    try {
      const stdout = execFileSync(
        launcher,
        ["-3", "-c", "import sys; print(sys.executable)"],
        {
          encoding: "utf8",
          windowsHide: true,
          timeout: 4_000,
          stdio: ["ignore", "pipe", "ignore"],
        }
      );
      const candidate = String(stdout || "")
        .split(/\r?\n/)
        .map((line) => line.trim())
        .find(Boolean);
      if (candidate && !isWindowsStoreAlias(candidate) && fs.existsSync(candidate)) {
        return preferWindowlessPython(candidate);
      }
    } catch (_err) {
      // Launcher is absent or no Python 3 installation is registered.
    }
  }
  return null;
}

function findWindowsStandardPython() {
  const localAppData = process.env.LOCALAPPDATA || "";
  if (!localAppData) {
    return null;
  }
  const pythonRoot = path.join(localAppData, "Programs", "Python");
  try {
    if (!fs.existsSync(pythonRoot)) {
      return null;
    }
    const dirs = fs
      .readdirSync(pythonRoot, { withFileTypes: true })
      .filter((entry) => entry.isDirectory() && /^Python3/i.test(entry.name))
      .sort((a, b) => {
        const parseRank = (name) => {
          const match = /^Python3(\d+)(.*)?$/i.exec(name);
          const minor = match ? Number.parseInt(match[1], 10) : 0;
          const suffix = match && match[2] ? match[2].toLowerCase() : "";
          const suffixBonus = suffix === "" ? 2 : suffix === "-32" ? 0 : 1;
          return minor * 10 + suffixBonus;
        };
        return parseRank(b.name) - parseRank(a.name);
      });
    for (const entry of dirs) {
      const candidateW = path.join(pythonRoot, entry.name, "pythonw.exe");
      if (!isWindowsStoreAlias(candidateW) && fs.existsSync(candidateW)) {
        return candidateW;
      }
      const candidate = path.join(pythonRoot, entry.name, "python.exe");
      if (!isWindowsStoreAlias(candidate) && fs.existsSync(candidate)) {
        return candidate;
      }
    }
  } catch (_err) {
    // Ignore unreadable LocalAppData Python directories.
  }
  return null;
}

function resolvePythonExecutable() {
  if (process.platform === "win32") {
    // Prefer pythonw.exe (Windows GUI subsystem) over python.exe so CPython's
    // .venv launcher shim never allocates/flashes a transient black CMD window
    // when Electron spawns bridge.py, preflight.py, or workbench_config.py.
    const venvPythonw = path.join(SYSTEM_DIR, ".venv", "Scripts", "pythonw.exe");
    if (!isWindowsStoreAlias(venvPythonw) && fs.existsSync(venvPythonw)) {
      return venvPythonw;
    }
    const venvPython = path.join(SYSTEM_DIR, ".venv", "Scripts", "python.exe");
    if (!isWindowsStoreAlias(venvPython) && fs.existsSync(venvPython)) {
      return venvPython;
    }
    const pyLauncherPython = probeWindowsPyLauncher();
    if (pyLauncherPython) {
      return pyLauncherPython;
    }
    const standardPython = findWindowsStandardPython();
    if (standardPython) {
      return standardPython;
    }
    const pathPython = findExecutableOnPath(["pythonw.exe", "python.exe", "python"]);
    return pathPython ? preferWindowlessPython(pathPython) : "python";
  }
  const venvCandidates = [
    path.join(SYSTEM_DIR, ".venv", "bin", "python"),
    path.join(SYSTEM_DIR, ".venv", "bin", "python3"),
  ];
  for (const candidate of venvCandidates) {
    if (fs.existsSync(candidate)) {
      return candidate;
    }
  }
  return findExecutableOnPath(["python3", "python"]) || "python3";
}

function buildChildEnv({ forBridge = false, ollamaModel = null } = {}) {
  const env = { ...process.env };
  env.PYTHONUNBUFFERED = "1";
  env.PYTHONIOENCODING = "utf-8";
  if (forBridge) {
    delete env.FYP_BRIDGE_TOKEN;
    delete env.FYP_EXTENSION_ID;
  }
  const defaultFreezeManifest = resolveDefaultFreezeManifestPath();
  if (!env.PHISHING_FREEZE_MANIFEST && !env.PHISHING_MODEL_DIR && defaultFreezeManifest) {
    env.PHISHING_FREEZE_MANIFEST = defaultFreezeManifest;
  }
  if (!env.PHISHING_OLLAMA_MODEL && typeof ollamaModel === "string" && ollamaModel.trim()) {
    env.PHISHING_OLLAMA_MODEL = ollamaModel.trim();
  }
  return env;
}

async function resolveEffectiveOllamaModel() {
  const configured = (process.env.PHISHING_OLLAMA_MODEL || "").trim();
  if (configured) {
    return configured;
  }
  if (
    typeof uiPrefs.commentaryModel === "string" &&
    uiPrefs.commentaryModel !== "auto" &&
    COMMENTARY_MODEL_RE.test(uiPrefs.commentaryModel)
  ) {
    return uiPrefs.commentaryModel;
  }
  try {
    const models = await checkOllamaTags(2_000);
    if (models.length === 0) {
      return null;
    }
    const lowerMap = new Map(models.map((m) => [m.toLowerCase(), m]));
    if (lowerMap.has("llama3.1:8b")) {
      return lowerMap.get("llama3.1:8b");
    }
    if (lowerMap.has("llama3.1:8b-instruct-q2_k")) {
      return lowerMap.get("llama3.1:8b-instruct-q2_k");
    }
    const fallbackLlama = models.find((m) => m.toLowerCase().startsWith("llama3.1:8b"));
    return fallbackLlama || null;
  } catch (_err) {
    return null;
  }
}

function execFileAsync(executable, args, options = {}) {
  return new Promise((resolve, reject) => {
    execFile(
      executable,
      args,
      {
        cwd: options.cwd || REPO_ROOT,
        env: options.env || buildChildEnv(),
        timeout: options.timeout || 20_000,
        maxBuffer: options.maxBuffer || 2 * 1024 * 1024,
        windowsHide: true,
        shell: false,
      },
      (error, stdout, stderr) => {
        if (error) {
          const detail = redactText(stderr || stdout || error.message);
          const wrapped = new Error(detail || `Command failed: ${path.basename(executable)}`);
          wrapped.code = error.code;
          wrapped.stdout = stdout;
          wrapped.stderr = stderr;
          reject(wrapped);
          return;
        }
        resolve({ stdout: String(stdout || ""), stderr: String(stderr || "") });
      }
    );
  });
}

function maskPairingCode(port) {
  return `SIGNET1:${port}:${"•".repeat(12)}`;
}

async function runWorkbenchConfigCli(args) {
  if (!fs.existsSync(WORKBENCH_CONFIG_PY)) {
    throw new Error("Persistent configuration module system/extension/workbench_config.py was not found.");
  }
  const pythonExe = resolvePythonExecutable();
  const { stdout } = await execFileAsync(pythonExe, [WORKBENCH_CONFIG_PY, ...args], {
    timeout: 15_000,
  });
  let parsed;
  try {
    parsed = JSON.parse(stdout.trim());
  } catch (_err) {
    throw new Error("Persistent configuration CLI returned invalid JSON.");
  }
  if (!isPlainObject(parsed) || typeof parsed.port !== "number" || typeof parsed.token !== "string") {
    throw new Error("Persistent configuration CLI returned an incomplete payload.");
  }
  registerSecret(parsed.token);
  if (typeof parsed.pairing_code === "string") {
    registerSecret(parsed.pairing_code);
  }
  currentConfig = {
    version: parsed.version || 1,
    port: parsed.port,
    token: parsed.token,
    pairing_code: parsed.pairing_code || `SIGNET1:${parsed.port}:${parsed.token}`,
    allowed_extension_id: parsed.allowed_extension_id || null,
    created_at_utc: parsed.created_at_utc || null,
    rotated_at_utc: parsed.rotated_at_utc || null,
  };
  registerSecret(currentConfig.pairing_code);
  return currentConfig;
}

async function ensureConfigLoaded() {
  if (currentConfig) {
    return currentConfig;
  }
  return runWorkbenchConfigCli(["--ensure", "--include-secret"]);
}

function sendToRenderer(channel, payload) {
  if (mainWindow && !mainWindow.isDestroyed() && mainWindow.webContents) {
    mainWindow.webContents.send(channel, payload);
  }
}

function getUiPrefsPath() {
  return path.join(app.getPath("userData"), "ui-prefs.json");
}

function isValidCommentaryModelSetting(value) {
  if (typeof value !== "string") {
    return false;
  }
  const trimmed = value.trim();
  return trimmed === "auto" || COMMENTARY_MODEL_RE.test(trimmed);
}

function normaliseUiPrefs(raw) {
  const safe = { ...DEFAULT_UI_PREFS };
  if (!isPlainObject(raw)) {
    return safe;
  }
  if (typeof raw.themeMode === "string") {
    const mode = raw.themeMode.trim().toLowerCase();
    if (ALLOWED_THEME_MODES.has(mode)) {
      safe.themeMode = mode;
    }
  }
  if (typeof raw.closeToTray === "boolean") {
    safe.closeToTray = raw.closeToTray;
  }
  if (typeof raw.commentaryModel === "string") {
    const model = raw.commentaryModel.trim();
    if (isValidCommentaryModelSetting(model)) {
      safe.commentaryModel = model;
    }
  }
  if (typeof raw.defaultCommentary === "boolean") {
    safe.defaultCommentary = raw.defaultCommentary;
  }
  return safe;
}

function loadUiPrefsSync() {
  try {
    const prefsPath = getUiPrefsPath();
    if (!fs.existsSync(prefsPath)) {
      return { ...DEFAULT_UI_PREFS };
    }
    const raw = fs.readFileSync(prefsPath, "utf8");
    const parsed = JSON.parse(raw);
    return normaliseUiPrefs(parsed);
  } catch (_err) {
    // Default safely when ui-prefs.json is absent or malformed.
  }
  return { ...DEFAULT_UI_PREFS };
}

function saveUiPrefsSync(prefs = uiPrefs) {
  const safePrefs = normaliseUiPrefs(prefs);
  const prefsPath = getUiPrefsPath();
  const tmpPath = `${prefsPath}.${process.pid}.${crypto.randomBytes(4).toString("hex")}.tmp`;
  try {
    ensurePrivateDirectorySync(path.dirname(prefsPath));
    // Store strictly non-secret UI preferences only (zero secrets or email content).
    const payload = `${JSON.stringify(safePrefs, null, 2)}\n`;
    fs.writeFileSync(tmpPath, payload, { encoding: "utf8", mode: 0o600, flag: "wx" });
    if (process.platform !== "win32") {
      try {
        fs.chmodSync(tmpPath, 0o600);
      } catch (_chmodErr) {
        // Ignore chmod limitations on filesystems without POSIX permissions.
      }
    }
    fs.renameSync(tmpPath, prefsPath);
  } catch (err) {
    try {
      if (fs.existsSync(tmpPath)) {
        fs.unlinkSync(tmpPath);
      }
    } catch (_cleanupErr) {
      // Ignore temporary file cleanup errors.
    }
    appendLog("system", `Could not persist UI preferences: ${redactText(err.message)}`);
  }
}

function getThemeSnapshot() {
  return {
    mode: uiPrefs.themeMode,
    resolved: nativeTheme.shouldUseDarkColors ? "dark" : "light",
  };
}

function getThemePalette(resolved = nativeTheme.shouldUseDarkColors ? "dark" : "light") {
  return resolved === "light" ? THEME_PALETTES.light : THEME_PALETTES.dark;
}

function applyNativeWindowTheme() {
  const resolved = nativeTheme.shouldUseDarkColors ? "dark" : "light";
  const palette = getThemePalette(resolved);
  if (mainWindow && !mainWindow.isDestroyed()) {
    try {
      mainWindow.setBackgroundColor(palette.bg);
    } catch (_err) {
      // Ignore platform limitations on dynamic background updates.
    }
    if (process.platform !== "darwin" && typeof mainWindow.setTitleBarOverlay === "function") {
      try {
        mainWindow.setTitleBarOverlay({
          color: palette.overlayColor,
          symbolColor: palette.symbolColor,
          height: palette.height,
        });
      } catch (_err) {
        // Older Linux window managers may not support live titleBarOverlay updates.
      }
    }
  }
  sendToRenderer("signet:themeChanged", getThemeSnapshot());
}

function buildStateSnapshot() {
  return {
    bridgeStatus,
    bridgeError,
    health: lastHealth,
    streamlitStatus,
    streamlitUrl: STREAMLIT_URL,
    platform: process.platform,
    repoRoot: REPO_ROOT,
    extensionPath: EXTENSION_DIR,
    manifestExists: Boolean(
      (process.env.PHISHING_FREEZE_MANIFEST &&
        fs.existsSync(process.env.PHISHING_FREEZE_MANIFEST)) ||
        resolveDefaultFreezeManifestPath()
    ),
    port: currentConfig ? currentConfig.port : 8511,
    theme: getThemeSnapshot(),
    settings: {
      closeToTray: uiPrefs.closeToTray,
      commentaryModel: uiPrefs.commentaryModel,
      defaultCommentary: uiPrefs.defaultCommentary,
    },
  };
}

function getTrayTooltip(snapshot = buildStateSnapshot()) {
  const port = snapshot.port || 8511;
  if (snapshot.bridgeStatus === "ready") {
    return `Signet - Ready on ${LOOPBACK_HOST}:${port}`;
  }
  if (snapshot.bridgeStatus === "starting") {
    return "Signet - Starting";
  }
  if (snapshot.bridgeStatus === "error") {
    return "Signet - Engine error";
  }
  return "Signet - Local Phishing Workbench";
}

function broadcastState() {
  const snapshot = buildStateSnapshot();
  if (tray && !tray.isDestroyed()) {
    try {
      tray.setToolTip(getTrayTooltip(snapshot));
    } catch (_err) {
      // Ignore platform tooltip update errors.
    }
  }
  sendToRenderer("signet:bridgeState", snapshot);
}

function loopbackHttpRequest({
  port,
  method = "POST",
  pathname,
  headers = {},
  body = null,
  timeoutMs = HEALTH_TIMEOUT_MS,
}) {
  return new Promise((resolve, reject) => {
    const bodyBuffer = body === null ? null : Buffer.from(body, "utf8");
    const finalHeaders = {
      Host: `${LOOPBACK_HOST}:${port}`,
      ...headers,
    };
    if (bodyBuffer !== null) {
      finalHeaders["Content-Length"] = String(bodyBuffer.length);
    }

    const req = http.request(
      {
        hostname: LOOPBACK_HOST,
        port,
        method,
        path: pathname,
        headers: finalHeaders,
        timeout: timeoutMs,
      },
      (res) => {
        const chunks = [];
        let receivedBytes = 0;
        let overflowed = false;

        res.on("data", (chunk) => {
          receivedBytes += chunk.length;
          if (receivedBytes > MAX_RESPONSE_BYTES) {
            overflowed = true;
            req.destroy(new Error("Loopback response exceeded the maximum allowed size."));
            return;
          }
          chunks.push(chunk);
        });

        res.on("end", () => {
          if (overflowed) {
            return;
          }
          const rawText = Buffer.concat(chunks).toString("utf8");
          resolve({
            statusCode: res.statusCode || 0,
            headers: res.headers,
            text: rawText,
          });
        });
      }
    );

    req.on("timeout", () => {
      req.destroy(new Error(`Local service request timed out after ${Math.round(timeoutMs / 1000)} s.`));
    });

    req.on("error", (err) => {
      reject(new Error(redactText(err.message || "Local loopback request failed.")));
    });

    if (bodyBuffer !== null) {
      req.write(bodyBuffer);
    }
    req.end();
  });
}

async function bridgeJsonRequest(pathname, payload, timeoutMs) {
  const cfg = await ensureConfigLoaded();
  const bodyString = JSON.stringify(payload ?? {});
  const res = await loopbackHttpRequest({
    port: cfg.port,
    method: "POST",
    pathname,
    headers: {
      Origin: DESKTOP_ORIGIN,
      "X-FYP-Token": cfg.token,
      "Content-Type": "application/json",
    },
    body: bodyString,
    timeoutMs,
  });

  let parsed = null;
  if (res.text.trim()) {
    try {
      parsed = JSON.parse(res.text);
    } catch (_err) {
      throw new Error(`Bridge returned invalid JSON (HTTP ${res.statusCode}).`);
    }
  }

  if (res.statusCode < 200 || res.statusCode >= 300) {
    const serverMsg =
      (parsed && (parsed.error || parsed.message || parsed.detail)) ||
      `Bridge returned HTTP ${res.statusCode}.`;
    throw new Error(redactText(serverMsg));
  }
  return parsed;
}

async function stopChildProcess(child, label) {
  if (!child || child.exitCode !== null || child.signalCode !== null) {
    return;
  }
  const pid = child.pid;
  appendLog(label, `Stopping managed process (PID ${pid}).`);

  if (child.stdin && !child.stdin.destroyed) {
    try {
      child.stdin.end();
    } catch (_err) {
      // Ignore closed stdin pipe errors during teardown.
    }
  }

  await new Promise((resolve) => {
    let settled = false;
    let timeoutId = null;

    let onChildStopped = null;
    const finish = () => {
      if (settled) {
        return;
      }
      settled = true;
      if (timeoutId !== null) {
        clearTimeout(timeoutId);
        timeoutId = null;
      }
      if (onChildStopped) {
        child.removeListener("exit", onChildStopped);
        child.removeListener("close", onChildStopped);
      }
      resolve();
    };

    if (process.platform === "win32") {
      let taskkillDone = !pid;
      let childExited = child.exitCode !== null || child.signalCode !== null;

      const maybeFinishWin32 = () => {
        if (taskkillDone && childExited) {
          finish();
        }
      };

      onChildStopped = () => {
        childExited = true;
        maybeFinishWin32();
      };

      child.once("exit", onChildStopped);
      child.once("close", onChildStopped);

      timeoutId = setTimeout(() => {
        finish();
      }, 3_500);

      if (pid) {
        // Terminate the full Windows process tree immediately so .venv python.exe
        // shim children do not survive as orphans holding RAM and the bridge port.
        execFile(
          "taskkill",
          ["/PID", String(pid), "/T", "/F"],
          { windowsHide: true, shell: false },
          (err) => {
            taskkillDone = true;
            if (child.exitCode !== null || child.signalCode !== null) {
              childExited = true;
            } else if (err) {
              try {
                child.kill();
              } catch (_killErr) {
                // Process may have exited already.
              }
            }
            maybeFinishWin32();
          }
        );
      } else {
        try {
          child.kill();
        } catch (_killErr) {
          // Process may not have started.
        }
        finish();
      }
      return;
    }

    onChildStopped = () => {
      finish();
    };

    child.once("exit", onChildStopped);
    child.once("close", onChildStopped);

    timeoutId = setTimeout(() => {
      if (settled) {
        return;
      }
      try {
        child.kill("SIGKILL");
      } catch (_err) {
        // Process may have exited already.
      }
      timeoutId = setTimeout(finish, 500);
    }, 2_500);

    try {
      child.kill("SIGTERM");
    } catch (_err) {
      finish();
    }
  });
}

async function stopBridge() {
  const proc = bridgeChild;
  bridgeChild = null;
  lastHealth = null;
  activeBridgeOllamaModel = null;
  activeBridgeInstanceId = null;
  if (proc) {
    proc._signetStopping = true;
  }
  await stopChildProcess(proc, "bridge");
  if (!isRestartingBridge) {
    bridgeStatus = "stopped";
    broadcastState();
  }
}

async function startBridge() {
  if (bridgeStartPromise) {
    return bridgeStartPromise;
  }

  bridgeStartPromise = (async () => {
    bridgeError = null;
    lastHealth = null;
    activeBridgeInstanceId = null;
    bridgeStatus = "starting";
    broadcastState();

    if (!fs.existsSync(BRIDGE_PY)) {
      bridgeStatus = "error";
      bridgeError = "Local bridge script system/extension/bridge.py was not found.";
      appendLog("bridge", bridgeError);
      broadcastState();
      return { ok: false, error: bridgeError };
    }

    try {
      await runWorkbenchConfigCli(["--ensure", "--include-secret"]);
    } catch (err) {
      bridgeStatus = "error";
      bridgeError = redactText(err.message);
      appendLog("config", bridgeError);
      broadcastState();
      return { ok: false, error: bridgeError };
    }

    const effectiveOllamaModel = await resolveEffectiveOllamaModel();
    activeBridgeOllamaModel = effectiveOllamaModel || null;
    if (isQuitting) {
      return { ok: false, error: "Application is shutting down." };
    }

    const launchInstanceId = crypto.randomBytes(16).toString("hex");
    activeBridgeInstanceId = launchInstanceId;

    const pythonExe = resolvePythonExecutable();
    const args = [
      BRIDGE_PY,
      "--use-persistent-config",
      "--allow-desktop-origin",
      "--no-print-token",
      "--watch-stdin",
      "--instance-id",
      launchInstanceId,
    ];
    if (effectiveOllamaModel) {
      args.push("--commentary-model", effectiveOllamaModel);
    }
    appendLog(
      "bridge",
      `Launching local engine on 127.0.0.1:${currentConfig.port}${
        effectiveOllamaModel ? ` (commentary model: ${effectiveOllamaModel})` : ""
      }.`
    );

    const child = spawn(pythonExe, args, {
      cwd: REPO_ROOT,
      env: buildChildEnv({ forBridge: true, ollamaModel: effectiveOllamaModel }),
      stdio: ["pipe", "pipe", "pipe"],
      windowsHide: true,
      shell: false,
    });
    bridgeChild = child;
    if (child.stdin) {
      child.stdin.on("error", () => {});
    }

    let spawnError = null;
    let startupFinished = false;

    child.stdout.on("data", (chunk) => {
      appendLog("bridge", chunk.toString("utf8"));
    });
    child.stderr.on("data", (chunk) => {
      appendLog("bridge", chunk.toString("utf8"));
    });
    child.on("error", (err) => {
      spawnError = redactText(err.message);
      appendLog("bridge", `Process launch error: ${spawnError}`);
    });
    child.on("exit", (code, signal) => {
      const wasActiveChild = bridgeChild === child;
      if (wasActiveChild) {
        bridgeChild = null;
        lastHealth = null;
        activeBridgeOllamaModel = null;
        activeBridgeInstanceId = null;
      }
      if (startupFinished && !child._signetStopping && !isQuitting && !isRestartingBridge) {
        const reason =
          spawnError ||
          `Local engine exited unexpectedly (code ${code ?? "null"}, signal ${signal ?? "none"}).`;
        bridgeStatus = "error";
        bridgeError = reason;
        lastHealth = null;
        activeBridgeOllamaModel = null;
        activeBridgeInstanceId = null;
        appendLog("bridge", reason);
        broadcastState();
      }
    });

    const deadline = Date.now() + BRIDGE_STARTUP_TIMEOUT_MS;
    while (Date.now() < deadline) {
      if (isQuitting) {
        return { ok: false, error: "Application is shutting down." };
      }
      if (
        child._signetStopping ||
        child.exitCode !== null ||
        child.signalCode !== null ||
        spawnError
      ) {
        break;
      }
      try {
        const health = await bridgeJsonRequest("/api/v1/health", {}, 2_500);
        if (isPlainObject(health) && health.instance_id === launchInstanceId) {
          if (child._signetStopping || isQuitting) {
            return { ok: false, error: "Bridge startup was superseded." };
          }
          startupFinished = true;
          lastHealth = health;
          bridgeStatus = "ready";
          bridgeError = null;
          appendLog(
            "bridge",
            `Engine ready on 127.0.0.1:${currentConfig.port} (trained=${Boolean(health.trained)}).`
          );
          broadcastState();
          return { ok: true, health };
        }
      } catch (_err) {
        // Bridge is still initialising or a prior instance has not exited yet.
      }
      await sleep(400);
    }

    if (isQuitting) {
      return { ok: false, error: "Application is shutting down." };
    }
    if (child._signetStopping) {
      return { ok: false, error: "Bridge startup was superseded by a restart." };
    }

    if (bridgeChild === child) {
      bridgeChild = null;
    }
    lastHealth = null;
    activeBridgeOllamaModel = null;
    activeBridgeInstanceId = null;
    bridgeStatus = "error";
    if (spawnError) {
      bridgeError = spawnError;
    } else if (child.exitCode !== null || child.signalCode !== null) {
      bridgeError = `Local engine exited during startup (code ${child.exitCode ?? "null"}, signal ${child.signalCode ?? "none"}). Check Diagnostics logs.`;
    } else {
      bridgeError =
        "Timed out waiting for the local analysis engine to answer health checks. Check Environment diagnostics.";
      child._signetStopping = true;
      void stopChildProcess(child, "bridge");
    }
    appendLog("bridge", bridgeError);
    broadcastState();
    return { ok: false, error: bridgeError };
  })();

  try {
    return await bridgeStartPromise;
  } finally {
    bridgeStartPromise = null;
  }
}

async function restartBridge() {
  if (bridgeRestartPromise) {
    bridgeRestartPending = true;
    return bridgeRestartPromise;
  }

  bridgeRestartPromise = (async () => {
    let lastResult = {
      ok: false,
      bridgeStatus,
      health: lastHealth,
      error: null,
    };
    isRestartingBridge = true;
    try {
      do {
        bridgeRestartPending = false;
        if (isQuitting) {
          return {
            ok: false,
            bridgeStatus: "stopped",
            health: null,
            error: "Application is shutting down.",
          };
        }

        bridgeStatus = "starting";
        bridgeError = null;
        lastHealth = null;
        activeBridgeOllamaModel = null;
        activeBridgeInstanceId = null;
        broadcastState();

        if (bridgeStartPromise) {
          await stopBridge();
          try {
            await bridgeStartPromise;
          } catch (_ignored) {
            // Ignore settled prior startup failure before clean restart.
          }
        }
        await stopBridge();
        if (isQuitting) {
          return {
            ok: false,
            bridgeStatus: "stopped",
            health: null,
            error: "Application is shutting down.",
          };
        }
        const result = await startBridge();
        lastResult = {
          ok: result.ok,
          bridgeStatus,
          health: lastHealth,
          error: result.error || null,
        };
      } while (bridgeRestartPending && !isQuitting);
      return lastResult;
    } finally {
      isRestartingBridge = false;
      bridgeRestartPromise = null;
      bridgeRestartPending = false;
    }
  })();

  return bridgeRestartPromise;
}

async function checkOllamaTags(timeoutMs = 3_000) {
  const res = await loopbackHttpRequest({
    port: OLLAMA_PORT,
    method: "GET",
    pathname: "/api/tags",
    timeoutMs,
  });
  if (res.statusCode !== 200) {
    throw new Error(`Ollama returned HTTP ${res.statusCode}.`);
  }
  const parsed = JSON.parse(res.text || "{}");
  const models = Array.isArray(parsed.models)
    ? parsed.models.map((item) => String(item.name || "")).filter(Boolean)
    : [];
  return models;
}

function resolveOllamaExecutable() {
  if (process.platform === "win32") {
    const localAppData = process.env.LOCALAPPDATA || "";
    const candidates = [
      localAppData ? path.join(localAppData, "Programs", "Ollama", "ollama.exe") : "",
      "ollama.exe",
      "ollama",
    ].filter(Boolean);
    return findExecutableOnPath(candidates);
  }
  return findExecutableOnPath([
    "/usr/local/bin/ollama",
    "/opt/homebrew/bin/ollama",
    "/usr/bin/ollama",
    "ollama",
  ]);
}

function resolveOllamaGuiAppExecutable(ollamaExe) {
  if (process.platform !== "win32") {
    return null;
  }
  const localAppData = process.env.LOCALAPPDATA || "";
  const candidates = [
    ollamaExe ? path.join(path.dirname(ollamaExe), "ollama app.exe") : "",
    localAppData ? path.join(localAppData, "Programs", "Ollama", "ollama app.exe") : "",
  ].filter(Boolean);
  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) {
      return candidate;
    }
  }
  return null;
}

function detectBrowserCandidatesFromFilesystem() {
  const candidates = [];
  if (process.platform === "win32") {
    const programFiles = process.env.PROGRAMFILES || "C:\\Program Files";
    const programFilesX86 = process.env["PROGRAMFILES(X86)"] || "C:\\Program Files (x86)";
    const localAppData = process.env.LOCALAPPDATA || "";
    candidates.push(
      { name: "Microsoft Edge", path: path.join(programFilesX86, "Microsoft", "Edge", "Application", "msedge.exe") },
      { name: "Microsoft Edge", path: path.join(programFiles, "Microsoft", "Edge", "Application", "msedge.exe") },
      { name: "Google Chrome", path: path.join(programFiles, "Google", "Chrome", "Application", "chrome.exe") },
      { name: "Google Chrome", path: path.join(programFilesX86, "Google", "Chrome", "Application", "chrome.exe") },
      { name: "Google Chrome", path: path.join(localAppData, "Google", "Chrome", "Application", "chrome.exe") },
      { name: "Brave", path: path.join(programFiles, "BraveSoftware", "Brave-Browser", "Application", "brave.exe") },
      { name: "Brave", path: path.join(localAppData, "BraveSoftware", "Brave-Browser", "Application", "brave.exe") }
    );
  } else if (process.platform === "darwin") {
    candidates.push(
      { name: "Google Chrome", path: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" },
      { name: "Microsoft Edge", path: "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge" },
      { name: "Chromium", path: "/Applications/Chromium.app/Contents/MacOS/Chromium" },
      { name: "Brave", path: "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser" }
    );
  } else {
    const linuxBins = [
      { name: "Chromium", bin: "chromium" },
      { name: "Chromium", bin: "chromium-browser" },
      { name: "Google Chrome", bin: "google-chrome" },
      { name: "Google Chrome", bin: "google-chrome-stable" },
      { name: "Microsoft Edge", bin: "microsoft-edge" },
      { name: "Brave", bin: "brave-browser" },
    ];
    for (const entry of linuxBins) {
      const found = findExecutableOnPath([entry.bin]);
      if (found) {
        candidates.push({ name: entry.name, path: found });
      }
    }
  }
  return candidates.filter((entry) => entry.path && fs.existsSync(entry.path));
}

async function runPreflightCli(verifySha = false) {
  if (!fs.existsSync(PREFLIGHT_PY)) {
    return {
      ok: false,
      error: "Preflight script system/desktop/preflight.py was not found.",
    };
  }
  const pythonExe = resolvePythonExecutable();
  const args = [PREFLIGHT_PY, "--json"];
  if (verifySha) {
    args.push("--verify-manifest-sha");
  }
  try {
    const { stdout } = await execFileAsync(pythonExe, args, { timeout: 30_000 });
    const report = JSON.parse(stdout.trim());
    return { ok: true, report };
  } catch (err) {
    return { ok: false, error: redactText(err.message) };
  }
}

function extractBrowsersFromPreflight(report) {
  const results = [];
  const check = report && report.checks && report.checks.browsers;
  if (!check) {
    return results;
  }
  const lists = [check.found, check.browsers, check.detected, check.available, check.items];
  for (const list of lists) {
    if (!Array.isArray(list)) {
      continue;
    }
    for (const item of list) {
      if (typeof item === "string" && fs.existsSync(item)) {
        results.push({ name: path.basename(item), path: item });
      } else if (isPlainObject(item)) {
        const exePath = item.path || item.executable || item.binary;
        if (typeof exePath === "string" && fs.existsSync(exePath)) {
          results.push({ name: String(item.name || path.basename(exePath)), path: exePath });
        }
      }
    }
  }
  return results;
}

async function launchDemoBrowser(target = "outlook") {
  if (typeof target !== "string" || !Object.prototype.hasOwnProperty.call(DEMO_TARGETS, target)) {
    throw new Error("Invalid Demo Browser target. Expected 'outlook', 'gmail', or 'blank'.");
  }
  if (!fs.existsSync(EXTENSION_DIR)) {
    throw new Error("Extension folder system/extension/chrome-mv3 was not found.");
  }

  let browserCandidates = [];
  const preflightRes = await runPreflightCli(false);
  if (preflightRes.ok) {
    browserCandidates = extractBrowsersFromPreflight(preflightRes.report);
  }
  if (browserCandidates.length === 0) {
    browserCandidates = detectBrowserCandidatesFromFilesystem();
  }
  if (browserCandidates.length === 0) {
    throw new Error(
      "No Chromium-based browser (Edge, Chrome, Chromium, or Brave) was detected on this machine."
    );
  }

  function browserPreferenceRank(entry) {
    const name = String(entry && entry.name ? entry.name : "").toLowerCase();
    if (name.includes("edge")) {
      return 0;
    }
    if (name.includes("chromium")) {
      return 1;
    }
    if (name.includes("brave")) {
      return 2;
    }
    return 3;
  }

  browserCandidates.sort((a, b) => browserPreferenceRank(a) - browserPreferenceRank(b));
  const chosen = browserCandidates[0];
  const startUrl = DEMO_TARGETS[target];
  const userDataDir = app.getPath("userData");
  try {
    ensurePrivateDirectorySync(userDataDir);
  } catch (_err) {
    // Best-effort userData directory hardening.
  }
  const profileDir = path.join(userDataDir, "demo-browser-profile");
  ensurePrivateDirectorySync(profileDir);

  const cfg = await ensureConfigLoaded();
  copySecretToClipboard(cfg.pairing_code);

  const browserArgs = [
    `--user-data-dir=${profileDir}`,
    `--load-extension=${EXTENSION_DIR}`,
    "--no-first-run",
    "--no-default-browser-check",
    startUrl,
  ];
  await new Promise((resolve, reject) => {
    const browserProc = spawn(chosen.path, browserArgs, {
      detached: true,
      stdio: "ignore",
      shell: false,
    });
    let settled = false;
    browserProc.once("error", (err) => {
      const msg = redactText(err.message);
      appendLog("browser", `Demo Browser launch error: ${msg}`);
      if (!settled) {
        settled = true;
        reject(new Error(`Could not start ${chosen.name}: ${msg}`));
      }
    });
    browserProc.once("spawn", () => {
      browserProc.unref();
      if (!settled) {
        settled = true;
        resolve();
      }
    });
  });
  appendLog("browser", `Launched Demo Browser (${chosen.name}) pointing to ${startUrl}.`);

  return {
    ok: true,
    browserName: chosen.name,
    startUrl,
    pairingCopied: true,
    note:
      "The 1-Click Pairing Code has been copied to your clipboard. " +
      "If branded Chrome restricts --load-extension on your build, open chrome://extensions, " +
      "enable Developer mode, and click Load unpacked using the chrome-mv3 folder.",
  };
}

async function isStreamlitReachable() {
  try {
    const res = await loopbackHttpRequest({
      port: STREAMLIT_PORT,
      method: "GET",
      pathname: "/_stcore/health",
      timeoutMs: 2_000,
    });
    return res.statusCode >= 200 && res.statusCode < 400;
  } catch (_err) {
    return false;
  }
}

async function ensureStreamlitRunning() {
  if (streamlitStartPromise) {
    return streamlitStartPromise;
  }

  streamlitStartPromise = (async () => {
    const alreadyUp = await isStreamlitReachable();
    if (alreadyUp) {
      streamlitStatus = "running";
      broadcastState();
      return { ok: true };
    }
    if (streamlitChild && streamlitChild.exitCode === null) {
      const waitDeadline = Date.now() + 12_000;
      while (Date.now() < waitDeadline) {
        if (isQuitting) {
          return { ok: false, error: "Application is shutting down." };
        }
        if (!streamlitChild || streamlitChild.exitCode !== null) {
          break;
        }
        if (await isStreamlitReachable()) {
          streamlitStatus = "running";
          broadcastState();
          return { ok: true };
        }
        await sleep(400);
      }
    }
    if (!fs.existsSync(STREAMLIT_APP_PY)) {
      throw new Error("Part 2 Streamlit script system/src/app.py was not found.");
    }
    const effectiveOllamaModel = await resolveEffectiveOllamaModel();
    if (isQuitting) {
      return {
        ok: false,
        error: "Application is shutting down.",
      };
    }
    const pythonExe = resolvePythonExecutable();
    const args = [
      "-m",
      "streamlit",
      "run",
      STREAMLIT_APP_PY,
      "--server.address",
      LOOPBACK_HOST,
      "--server.port",
      String(STREAMLIT_PORT),
      "--server.headless",
      "true",
      "--browser.gatherUsageStats",
      "false",
    ];
    appendLog("streamlit", `Starting Part 2 Streamlit reference app on ${STREAMLIT_URL}.`);
    let spawnError = null;
    const child = spawn(pythonExe, args, {
      cwd: REPO_ROOT,
      env: buildChildEnv({ ollamaModel: effectiveOllamaModel }),
      stdio: ["ignore", "pipe", "pipe"],
      windowsHide: true,
      shell: false,
    });
    streamlitChild = child;

    child.stdout.on("data", (chunk) => appendLog("streamlit", chunk.toString("utf8")));
    child.stderr.on("data", (chunk) => appendLog("streamlit", chunk.toString("utf8")));
    child.on("error", (err) => {
      spawnError = redactText(err.message);
      appendLog("streamlit", `Process launch error: ${spawnError}`);
      if (streamlitChild === child) {
        streamlitChild = null;
      }
      streamlitStatus = "stopped";
      broadcastState();
    });
    child.on("exit", (code) => {
      if (streamlitChild === child) {
        streamlitChild = null;
      }
      streamlitStatus = "stopped";
      appendLog("streamlit", `Streamlit exited (code ${code ?? "null"}).`);
      broadcastState();
    });

    const deadline = Date.now() + 12_000;
    let reachable = false;
    while (Date.now() < deadline) {
      if (isQuitting) {
        return { ok: false, error: "Application is shutting down." };
      }
      if (spawnError || child.exitCode !== null || streamlitChild !== child) {
        break;
      }
      if (await isStreamlitReachable()) {
        reachable = true;
        break;
      }
      await sleep(400);
    }
    if (spawnError) {
      throw new Error(`Could not launch Streamlit: ${spawnError}`);
    }
    if (!reachable) {
      if (streamlitChild === child) {
        streamlitChild = null;
        void stopChildProcess(child, "streamlit");
      }
      throw new Error("Streamlit did not respond on 127.0.0.1:8501 within 12 seconds.");
    }

    streamlitStatus = "running";
    broadcastState();
    return { ok: true };
  })();

  try {
    return await streamlitStartPromise;
  } finally {
    streamlitStartPromise = null;
  }
}

async function toggleStreamlit(action) {
  if (!ALLOWED_STREAMLIT_ACTIONS.has(action)) {
    throw new Error("Invalid Streamlit action. Expected 'start', 'stop', or 'open'.");
  }

  if (action === "stop") {
    const proc = streamlitChild;
    streamlitChild = null;
    await stopChildProcess(proc, "streamlit");
    if (streamlitStartPromise) {
      try {
        await streamlitStartPromise;
      } catch (_ignored) {
        // Ignore aborted start promise when stopping Streamlit.
      }
      if (streamlitChild) {
        const extraProc = streamlitChild;
        streamlitChild = null;
        await stopChildProcess(extraProc, "streamlit");
      }
    }
    streamlitStatus = "stopped";
    broadcastState();
    return { ok: true, streamlitStatus, url: STREAMLIT_URL };
  }

  const startRes = await ensureStreamlitRunning();
  if (!startRes || !startRes.ok) {
    return {
      ok: false,
      streamlitStatus,
      url: STREAMLIT_URL,
      error: (startRes && startRes.error) || "Could not launch Streamlit.",
    };
  }
  if (action === "open") {
    await shell.openExternal(STREAMLIT_URL);
  }
  return { ok: true, streamlitStatus, url: STREAMLIT_URL };
}

function runStreamingTask(taskName, executable, args, meta = {}) {
  if (activeTasks.has(taskName)) {
    return Promise.reject(new Error(`Task '${taskName}' is already running.`));
  }
  activeTasks.add(taskName);

  return new Promise((resolve, reject) => {
    const child = spawn(executable, args, {
      cwd: REPO_ROOT,
      env: buildChildEnv(),
      stdio: ["ignore", "pipe", "pipe"],
      windowsHide: true,
      shell: false,
    });

    const emitChunk = (streamName, chunk) => {
      const cleaned = redactText(chunk.toString("utf8"));
      for (const rawLine of cleaned.split(/\r?\n/)) {
        const line = rawLine.trim();
        if (!line) {
          continue;
        }
        appendLog(taskName, line);
        sendToRenderer("signet:taskOutput", {
          task: taskName,
          stream: streamName,
          line,
          done: false,
          ...meta,
        });
      }
    };

    child.stdout.on("data", (chunk) => emitChunk("stdout", chunk));
    child.stderr.on("data", (chunk) => emitChunk("stderr", chunk));

    child.on("error", (err) => {
      activeTasks.delete(taskName);
      const errMsg = redactText(err.message);
      sendToRenderer("signet:taskOutput", {
        task: taskName,
        stream: "stderr",
        line: errMsg,
        done: true,
        ok: false,
        code: -1,
        ...meta,
      });
      reject(new Error(errMsg));
    });

    child.on("close", (code) => {
      activeTasks.delete(taskName);
      const ok = code === 0;
      sendToRenderer("signet:taskOutput", {
        task: taskName,
        stream: ok ? "stdout" : "stderr",
        line: ok ? "Task completed successfully." : `Task exited with code ${code}.`,
        done: true,
        ok,
        code,
        ...meta,
      });
      resolve({ ok, code, ...meta });
    });
  });
}

function resolveWindowIconPath() {
  const candidates =
    process.platform === "win32"
      ? [path.join(ASSETS_DIR, "signet.ico"), path.join(ASSETS_DIR, "signet-256.png")]
      : [path.join(ASSETS_DIR, "signet-256.png"), path.join(ASSETS_DIR, "tray-icon.png")];
  for (const filePath of candidates) {
    if (fs.existsSync(filePath)) {
      return filePath;
    }
  }
  return undefined;
}

function resolveTrayImage() {
  const candidates =
    process.platform === "win32"
      ? [
          path.join(ASSETS_DIR, "signet.ico"),
          path.join(ASSETS_DIR, "tray-icon.png"),
          path.join(ASSETS_DIR, "signet-256.png"),
        ]
      : [
          path.join(ASSETS_DIR, "tray-icon.png"),
          path.join(ASSETS_DIR, "signet-256.png"),
        ];
  for (const filePath of candidates) {
    if (fs.existsSync(filePath)) {
      const img = nativeImage.createFromPath(filePath);
      if (!img.isEmpty()) {
        return img;
      }
    }
  }
  return nativeImage.createEmpty();
}

function showMainWindow() {
  if (!mainWindow || mainWindow.isDestroyed()) {
    createMainWindow();
    return;
  }
  if (mainWindow.isMinimized()) {
    mainWindow.restore();
  }
  mainWindow.show();
  mainWindow.focus();
}

async function quitApplication() {
  if (isQuitting) {
    return;
  }
  isQuitting = true;
  clearSecretClipboardIfUnchanged();
  appendLog("app", "Shutting down Signet and managed local services.");
  const activeBridge = bridgeChild;
  const activeStreamlit = streamlitChild;
  const activeOllama = ollamaChild;
  if (activeBridge) {
    activeBridge._signetStopping = true;
  }
  activeBridgeInstanceId = null;
  try {
    await Promise.all([
      stopChildProcess(activeBridge, "bridge"),
      stopChildProcess(activeStreamlit, "streamlit"),
      stopChildProcess(activeOllama, "ollama"),
    ]);
  } finally {
    bridgeChild = null;
    streamlitChild = null;
    ollamaChild = null;
    lastHealth = null;
    activeBridgeOllamaModel = null;
    if (tray && !tray.isDestroyed()) {
      tray.destroy();
      tray = null;
    }
    app.quit();
  }
}

function createTray() {
  if (tray && !tray.isDestroyed()) {
    return;
  }
  const image = resolveTrayImage();
  tray = new Tray(image);
  tray.setToolTip(getTrayTooltip());

  const contextMenu = Menu.buildFromTemplate([
    {
      label: "Open Signet",
      click: () => showMainWindow(),
    },
    {
      label: "Copy Extension Pairing Code",
      click: async () => {
        try {
          const cfg = await ensureConfigLoaded();
          copySecretToClipboard(cfg.pairing_code);
          appendLog("pairing", "Copied extension pairing code to clipboard from system tray.");
        } catch (err) {
          appendLog("pairing", `Failed to copy pairing code: ${redactText(err.message)}`);
        }
      },
    },
    {
      label: "Launch Demo Browser (Pre-loaded Extension)",
      click: async () => {
        try {
          await launchDemoBrowser("outlook");
        } catch (err) {
          appendLog("browser", `Demo Browser launch failed: ${redactText(err.message)}`);
        }
      },
    },
    {
      label: "Open Streamlit Workbench (:8501)",
      click: async () => {
        try {
          await toggleStreamlit("open");
        } catch (err) {
          appendLog("streamlit", `Failed to open Streamlit: ${redactText(err.message)}`);
        }
      },
    },
    { type: "separator" },
    {
      label: "Restart Local Engine",
      click: async () => {
        await restartBridge();
      },
    },
    {
      label: "Quit Signet (Stop Local Services)",
      click: () => {
        void quitApplication();
      },
    },
  ]);

  tray.setContextMenu(contextMenu);
  tray.on("click", () => showMainWindow());
  tray.on("double-click", () => showMainWindow());
}

function createMainWindow() {
  const iconPath = resolveWindowIconPath();
  const palette = getThemePalette();
  const options = {
    width: 1240,
    height: 820,
    minWidth: 1020,
    minHeight: 680,
    backgroundColor: palette.bg,
    title: "Signet",
    autoHideMenuBar: true,
    titleBarStyle: "hidden",
    ...(process.platform === "darwin"
      ? { trafficLightPosition: { x: 14, y: 12 } }
      : {
          titleBarOverlay: {
            color: palette.overlayColor,
            symbolColor: palette.symbolColor,
            height: palette.height,
          },
        }),
    show: false,
    webPreferences: {
      preload: path.join(DESKTOP_DIR, "preload.js"),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
      webSecurity: true,
      allowRunningInsecureContent: false,
    },
  };
  if (iconPath) {
    options.icon = iconPath;
  }

  mainWindow = new BrowserWindow(options);
  mainWindow.setMenuBarVisibility(false);

  mainWindow.webContents.setWindowOpenHandler(() => ({ action: "deny" }));
  mainWindow.webContents.on("will-navigate", (event, targetUrl) => {
    if (!isAllowedRendererUrl(targetUrl)) {
      event.preventDefault();
      appendLog("security", `Blocked renderer navigation attempt to ${redactText(targetUrl)}`);
    }
  });
  mainWindow.webContents.on("will-redirect", (event, targetUrl) => {
    if (!isAllowedRendererUrl(targetUrl)) {
      event.preventDefault();
      appendLog("security", `Blocked renderer redirect attempt to ${redactText(targetUrl)}`);
    }
  });

  mainWindow.once("ready-to-show", () => {
    if (mainWindow && !mainWindow.isDestroyed()) {
      mainWindow.show();
    }
  });

  mainWindow.on("close", (event) => {
    if (isQuitting) {
      return;
    }
    if (uiPrefs.closeToTray === true) {
      event.preventDefault();
      mainWindow.hide();
      appendLog("system", "Minimised to system tray. Local bridge remains active.");
      return;
    }
    event.preventDefault();
    void quitApplication();
  });

  mainWindow.on("closed", () => {
    mainWindow = null;
  });

  void mainWindow.loadFile(RENDERER_INDEX);
}

function registerIpcHandlers() {
  registerSafeIpc("signet:getState", async () => {
    if (streamlitStatus === "stopped" && (await isStreamlitReachable())) {
      streamlitStatus = "running";
    }
    return buildStateSnapshot();
  });

  registerSafeIpc("signet:getTheme", async () => {
    return getThemeSnapshot();
  });

  registerSafeIpc("signet:setTheme", async (_event, payload) => {
    const mode =
      isPlainObject(payload) && typeof payload.mode === "string"
        ? payload.mode.trim().toLowerCase()
        : "";
    if (!ALLOWED_THEME_MODES.has(mode)) {
      throw new Error("Invalid theme mode. Expected 'system', 'light', or 'dark'.");
    }
    uiPrefs = { ...uiPrefs, themeMode: mode };
    nativeTheme.themeSource = mode;
    saveUiPrefsSync(uiPrefs);
    applyNativeWindowTheme();
    broadcastState();
    return {
      ok: true,
      ...getThemeSnapshot(),
    };
  });

  registerSafeIpc("signet:health", async () => {
    if (isRestartingBridge) {
      return {
        ok: false,
        error: "Local engine is restarting.",
        bridgeStatus,
      };
    }
    try {
      const health = await bridgeJsonRequest("/api/v1/health", {}, HEALTH_TIMEOUT_MS);
      if (
        activeBridgeInstanceId &&
        isPlainObject(health) &&
        typeof health.instance_id === "string" &&
        health.instance_id !== activeBridgeInstanceId
      ) {
        return {
          ok: false,
          error: "Received health response from a mismatched local engine instance.",
          bridgeStatus,
        };
      }
      lastHealth = health;
      bridgeStatus = "ready";
      bridgeError = null;
      broadcastState();
      return { ok: true, health };
    } catch (err) {
      return {
        ok: false,
        error: redactText(err.message),
        bridgeStatus,
      };
    }
  });

  registerSafeIpc("signet:classifyText", async (_event, payload) => {
    if (!isPlainObject(payload)) {
      throw new Error("Classification request payload must be an object.");
    }
    const subject = typeof payload.subject === "string" ? payload.subject : "";
    const bodyText = typeof payload.body_text === "string" ? payload.body_text : "";
    if (subject.length > MAX_SUBJECT_CHARS) {
      throw new Error(`Subject exceeds the ${MAX_SUBJECT_CHARS}-character limit.`);
    }
    if (!bodyText.trim()) {
      throw new Error("Message body must not be empty.");
    }
    if (bodyText.length > MAX_BODY_CHARS) {
      throw new Error(`Message body exceeds the ${MAX_BODY_CHARS}-character limit.`);
    }

    const result = await bridgeJsonRequest(
      "/api/v1/classify",
      { subject, body_text: bodyText },
      CLASSIFY_TIMEOUT_MS
    );
    if (
      !isPlainObject(result) ||
      typeof result.analysis_id !== "string" ||
      !isPlainObject(result.classification) ||
      typeof result.classification_sha256 !== "string" ||
      !SHA256_HEX_RE.test(result.classification_sha256)
    ) {
      throw new Error("Bridge returned an incomplete classification payload.");
    }
    return result;
  });

  registerSafeIpc("signet:classifyEml", async (_event, payload) => {
    if (!isPlainObject(payload)) {
      throw new Error("EML classification payload must be an object.");
    }
    const emlBase64 = typeof payload.eml_base64 === "string" ? payload.eml_base64.trim() : "";
    if (!emlBase64) {
      throw new Error("EML file content is required.");
    }
    if (emlBase64.length > MAX_EML_BASE64_CHARS) {
      throw new Error("Encoded .eml payload exceeds the 7,000,000-character limit (5 MB decoded maximum).");
    }
    const decoded = Buffer.from(emlBase64, "base64");
    if (decoded.length === 0) {
      throw new Error("Selected .eml file is empty.");
    }
    if (decoded.length > MAX_EML_RAW_BYTES) {
      throw new Error("Selected .eml file exceeds the 5 MB (5,242,880 bytes) limit.");
    }
    const rawName = typeof payload.filename === "string" ? payload.filename : "message.eml";
    const safeFilename = path.basename(rawName).slice(0, 255) || "message.eml";

    const result = await bridgeJsonRequest(
      "/api/v1/classify-eml",
      { eml_base64: emlBase64, filename: safeFilename },
      CLASSIFY_TIMEOUT_MS
    );
    if (
      !isPlainObject(result) ||
      typeof result.analysis_id !== "string" ||
      !isPlainObject(result.classification) ||
      typeof result.classification_sha256 !== "string" ||
      !SHA256_HEX_RE.test(result.classification_sha256)
    ) {
      throw new Error("Bridge returned an incomplete EML classification payload.");
    }
    return result;
  });

  registerSafeIpc("signet:pickEmlFile", async () => {
    const picker = await dialog.showOpenDialog(mainWindow || undefined, {
      title: "Select .eml email message",
      properties: ["openFile"],
      filters: [{ name: "Email messages", extensions: ["eml"] }],
    });
    if (picker.canceled || !Array.isArray(picker.filePaths) || picker.filePaths.length === 0) {
      return { cancelled: true };
    }
    const filePath = picker.filePaths[0];
    const stats = fs.statSync(filePath);
    if (!stats.isFile()) {
      return { cancelled: false, error: "Selected path is not a regular file." };
    }
    if (stats.size <= 0) {
      return { cancelled: false, error: "Selected .eml file is empty." };
    }
    if (stats.size > MAX_EML_RAW_BYTES) {
      return {
        cancelled: false,
        error: `Selected .eml file is ${stats.size} bytes, exceeding the 5 MB (5,242,880 bytes) limit.`,
      };
    }
    const buffer = fs.readFileSync(filePath);
    return {
      cancelled: false,
      filename: path.basename(filePath),
      size: buffer.length,
      eml_base64: buffer.toString("base64"),
    };
  });

  registerSafeIpc("signet:commentary", async (_event, payload) => {
    if (!isPlainObject(payload)) {
      throw new Error("Commentary request payload must be an object.");
    }
    const analysisId = typeof payload.analysis_id === "string" ? payload.analysis_id.trim() : "";
    const expectedSha =
      typeof payload.expected_classification_sha256 === "string"
        ? payload.expected_classification_sha256.trim().toLowerCase()
        : "";
    if (!analysisId || analysisId.length > 128) {
      throw new Error("A valid analysis_id is required for commentary.");
    }
    if (!SHA256_HEX_RE.test(expectedSha)) {
      throw new Error("A valid 64-character SHA-256 digest is required for invariance verification.");
    }

    const result = await bridgeJsonRequest(
      "/api/v1/commentary",
      { analysis_id: analysisId },
      COMMENTARY_TIMEOUT_MS
    );

    const returnedSha =
      isPlainObject(result) && typeof result.classification_sha256 === "string"
        ? result.classification_sha256.trim().toLowerCase()
        : "";
    const shaMatches =
      SHA256_HEX_RE.test(returnedSha) &&
      crypto.timingSafeEqual(Buffer.from(returnedSha, "ascii"), Buffer.from(expectedSha, "ascii"));

    if (!isPlainObject(result) || result.verdict_invariant !== true || !shaMatches) {
      appendLog("security", "Rejected commentary response due to SHA-256 verdict invariance mismatch.");
      throw new Error(
        "Verdict invariance check failed. Commentary was rejected so the frozen classifier verdict remains unchanged."
      );
    }

    return result;
  });

  registerSafeIpc("signet:preflight", async (_event, options) => {
    const verifySha = Boolean(isPlainObject(options) && options.verifySha === true);
    return runPreflightCli(verifySha);
  });

  registerSafeIpc("signet:getPairingInfo", async () => {
    const cfg = await ensureConfigLoaded();
    if (bridgeStatus === "ready" && !isRestartingBridge) {
      try {
        const refreshed = await bridgeJsonRequest("/api/v1/health", {}, 4_000);
        if (
          isPlainObject(refreshed) &&
          (!activeBridgeInstanceId ||
            !refreshed.instance_id ||
            refreshed.instance_id === activeBridgeInstanceId)
        ) {
          lastHealth = refreshed;
        }
      } catch (_err) {
        // Keep last known health snapshot if transient refresh fails.
      }
    }
    return {
      port: cfg.port,
      maskedPairingCode: maskPairingCode(cfg.port),
      allowedExtensionId: cfg.allowed_extension_id || null,
      rotatedAtUtc: cfg.rotated_at_utc || cfg.created_at_utc || null,
      extensionPath: EXTENSION_DIR,
      lastSeenExtensionId:
        lastHealth && typeof lastHealth.last_seen_extension_id === "string"
          ? lastHealth.last_seen_extension_id
          : null,
    };
  });

  registerSafeIpc("signet:revealPairingCode", async () => {
    const cfg = await ensureConfigLoaded();
    appendLog("pairing", "Revealed extension pairing code on explicit request.");
    return {
      ok: true,
      pairingCode: cfg.pairing_code,
      port: cfg.port,
    };
  });

  registerSafeIpc("signet:copyPairingCode", async () => {
    const cfg = await ensureConfigLoaded();
    copySecretToClipboard(cfg.pairing_code);
    appendLog("pairing", "Copied extension pairing code to clipboard.");
    return { ok: true, port: cfg.port };
  });

  registerSafeIpc("signet:rotateToken", async () => {
    appendLog("pairing", "Rotating bridge authentication token and restarting local engine.");
    clearSecretClipboardIfUnchanged();
    const cfg = await runWorkbenchConfigCli(["--rotate-token", "--include-secret"]);
    const restartRes = await restartBridge();
    return {
      ok: restartRes.ok,
      error: restartRes.error || null,
      pairingInfo: {
        port: cfg.port,
        maskedPairingCode: maskPairingCode(cfg.port),
        allowedExtensionId: cfg.allowed_extension_id || null,
        rotatedAtUtc: cfg.rotated_at_utc || null,
        extensionPath: EXTENSION_DIR,
        lastSeenExtensionId:
          lastHealth && typeof lastHealth.last_seen_extension_id === "string"
            ? lastHealth.last_seen_extension_id
            : null,
      },
    };
  });

  registerSafeIpc("signet:pinExtensionId", async (_event, payload) => {
    const extensionId =
      isPlainObject(payload) && typeof payload.extensionId === "string"
        ? payload.extensionId.trim().toLowerCase()
        : "";
    if (!EXTENSION_ID_RE.test(extensionId)) {
      throw new Error("Extension ID must be exactly 32 lowercase characters from a to p.");
    }
    appendLog("pairing", `Pinning Chrome extension ID ${extensionId}.`);
    const cfg = await runWorkbenchConfigCli([
      "--pin-extension-id",
      extensionId,
      "--include-secret",
    ]);
    const restartRes = await restartBridge();
    return {
      ok: restartRes.ok,
      error: restartRes.error || null,
      allowedExtensionId: cfg.allowed_extension_id || extensionId,
    };
  });

  registerSafeIpc("signet:clearExtensionId", async () => {
    appendLog("pairing", "Clearing pinned Chrome extension ID.");
    await runWorkbenchConfigCli(["--clear-extension-id", "--include-secret"]);
    const restartRes = await restartBridge();
    return {
      ok: restartRes.ok,
      error: restartRes.error || null,
      allowedExtensionId: null,
    };
  });

  registerSafeIpc("signet:openExtensionFolder", async () => {
    if (!fs.existsSync(EXTENSION_DIR)) {
      return { ok: false, path: EXTENSION_DIR, error: "Extension folder does not exist." };
    }
    const errMsg = await shell.openPath(EXTENSION_DIR);
    return { ok: !errMsg, path: EXTENSION_DIR, error: errMsg || null };
  });

  registerSafeIpc("signet:launchDemoBrowser", async (_event, payload) => {
    const target =
      isPlainObject(payload) && typeof payload.target === "string" ? payload.target : "outlook";
    return launchDemoBrowser(target);
  });

  registerSafeIpc("signet:startOllama", async () => {
    try {
      const models = await checkOllamaTags(2_000);
      if (
        bridgeStatus === "ready" &&
        !activeBridgeOllamaModel &&
        models.some((m) => m.toLowerCase().startsWith("llama3.1:8b"))
      ) {
        appendLog(
          "ollama",
          "Ollama is already running with an approved Llama model. Reloading local engine to activate commentary."
        );
        await restartBridge();
      }
      return { ok: true, alreadyRunning: true, models };
    } catch (_err) {
      // Ollama not reachable yet. Attempt to start it locally.
    }

    const ollamaExe = resolveOllamaExecutable();
    const ollamaGuiApp = resolveOllamaGuiAppExecutable(ollamaExe);
    if (!ollamaExe && !ollamaGuiApp) {
      return {
        ok: false,
        error: "Ollama executable was not found on PATH or standard install locations.",
      };
    }

    appendLog("ollama", "Starting local Ollama service on 127.0.0.1:11434.");
    let spawnError = null;
    let proc;
    if (process.platform === "win32" && ollamaGuiApp) {
      // Launch the native Windows GUI tray app (WINDOWS_GUI subsystem) so Windows
      // never opens or flashes a black CMD window for `ollama.exe serve`.
      proc = spawn(ollamaGuiApp, [], {
        detached: true,
        stdio: "ignore",
        windowsHide: true,
        shell: false,
      });
      proc.once("spawn", () => {
        proc.unref();
      });
    } else if (process.platform === "win32") {
      // On Windows, `detached: true` forces CREATE_NEW_CONSOLE in libuv and opens
      // a visible CMD window even with `windowsHide: true`. Keep `detached: false`
      // so libuv uses CREATE_NO_WINDOW and track the fallback daemon for clean exit.
      proc = spawn(ollamaExe, ["serve"], {
        detached: false,
        stdio: "ignore",
        windowsHide: true,
        shell: false,
      });
      ollamaChild = proc;
      proc.once("exit", () => {
        if (ollamaChild === proc) {
          ollamaChild = null;
        }
      });
    } else {
      proc = spawn(ollamaExe, ["serve"], {
        detached: true,
        stdio: "ignore",
        windowsHide: true,
        shell: false,
      });
      proc.once("spawn", () => {
        proc.unref();
      });
    }
    proc.on("error", (err) => {
      spawnError = redactText(err.message);
      appendLog("ollama", `Ollama launch error: ${spawnError}`);
    });

    const deadline = Date.now() + OLLAMA_STARTUP_TIMEOUT_MS;
    while (Date.now() < deadline) {
      if (spawnError) {
        return { ok: false, error: `Could not start Ollama: ${spawnError}` };
      }
      try {
        const models = await checkOllamaTags(1_500);
        appendLog("ollama", "Local Ollama service is reachable.");
        if (bridgeStatus === "ready" && models.some((m) => m.toLowerCase().startsWith("llama3.1:8b"))) {
          await restartBridge();
        }
        return { ok: true, alreadyRunning: false, models };
      } catch (_err) {
        await sleep(500);
      }
    }
    return {
      ok: false,
      error: spawnError || "Ollama did not become reachable on 127.0.0.1:11434 within 20 seconds.",
    };
  });

  registerSafeIpc("signet:pullLlamaModel", async (_event, payload) => {
    const model =
      isPlainObject(payload) && typeof payload.model === "string" ? payload.model.trim() : "";
    if (!ALLOWED_LLAMA_MODELS.has(model)) {
      throw new Error("Requested model is not in the approved local commentary allowlist.");
    }
    const ollamaExe = resolveOllamaExecutable();
    if (!ollamaExe) {
      throw new Error("Ollama executable was not found on this machine.");
    }
    appendLog("ollama", `Pulling local commentary model ${model}.`);
    const taskRes = await runStreamingTask("pullLlamaModel", ollamaExe, ["pull", model], { model });
    if (taskRes && taskRes.ok) {
      appendLog("ollama", `Model ${model} pulled. Reloading local engine to activate commentary model.`);
      await restartBridge();
    }
    return taskRes;
  });

  registerSafeIpc("signet:installPythonDeps", async () => {
    if (!fs.existsSync(REQUIREMENTS_TXT)) {
      throw new Error("Requirements file system/requirements.txt was not found.");
    }
    const venvDir = path.join(SYSTEM_DIR, ".venv");
    const venvPythonCandidates =
      process.platform === "win32"
        ? [
            path.join(venvDir, "Scripts", "pythonw.exe"),
            path.join(venvDir, "Scripts", "python.exe"),
          ]
        : [path.join(venvDir, "bin", "python"), path.join(venvDir, "bin", "python3")];
    const findVenvPython = () => venvPythonCandidates.find((candidate) => fs.existsSync(candidate)) || null;

    if (!fs.existsSync(venvDir) || !findVenvPython()) {
      const basePython = resolvePythonExecutable();
      appendLog("python", `Creating local Python virtual environment in system/.venv using ${basePython}.`);
      const venvRes = await runStreamingTask("installPythonDeps", basePython, ["-m", "venv", venvDir]);
      if (!venvRes || !venvRes.ok) {
        return venvRes;
      }
      appendLog("python", "Created local Python virtual environment in system/.venv.");
    }

    const pythonExe = findVenvPython() || resolvePythonExecutable();
    appendLog("python", "Installing Python dependencies from system/requirements.txt (prebuilt CPU binary wheels).");
    const res = await runStreamingTask("installPythonDeps", pythonExe, [
      "-m",
      "pip",
      "install",
      "--only-binary=:all:",
      "--upgrade",
      "--extra-index-url",
      "https://download.pytorch.org/whl/cpu",
      "-r",
      REQUIREMENTS_TXT,
    ]);
    if (res && res.ok && bridgeStatus !== "ready") {
      appendLog("python", "Python dependencies installed. Restarting local engine.");
      await restartBridge();
    }
    return res;
  });

  registerSafeIpc("signet:toggleStreamlit", async (_event, payload) => {
    const action =
      isPlainObject(payload) && typeof payload.action === "string" ? payload.action : "open";
    return toggleStreamlit(action);
  });

  registerSafeIpc("signet:restartBridge", async () => {
    return restartBridge();
  });

  registerSafeIpc("signet:getLogs", async () => {
    return {
      entries: logBuffer.map((entry) => ({ ...entry })),
      lines: logBuffer.map((entry) => formatLogEntryLine(entry)),
    };
  });

  registerSafeIpc("signet:clearLogs", async () => {
    logBuffer.length = 0;
    return { ok: true };
  });

  registerSafeIpc("signet:copyLogs", async (_event, payload) => {
    const cleanText = resolveRedactedLogText(payload);
    clipboard.writeText(cleanText);
    return { ok: true };
  });

  registerSafeIpc("signet:copyText", async (_event, payload) => {
    let rawText = "";
    if (typeof payload === "string") {
      rawText = payload;
    } else if (isPlainObject(payload) && typeof payload.text === "string") {
      rawText = payload.text;
    } else {
      throw new Error("Copy text payload must be a string or an object containing a text string.");
    }
    if (rawText.length > MAX_COPY_TEXT_CHARS) {
      throw new Error(`Copy text payload exceeds the ${MAX_COPY_TEXT_CHARS}-character limit.`);
    }
    const bounded = redactText(rawText);
    clipboard.writeText(bounded);
    return { ok: true };
  });

  registerSafeIpc("signet:exportLogs", async (_event, payload) => {
    const dateStamp = new Date().toISOString().slice(0, 10);
    const saveRes = await dialog.showSaveDialog(mainWindow || undefined, {
      title: "Export redacted diagnostic log",
      defaultPath: `signet-diagnostics-${dateStamp}.log`,
      filters: [{ name: "Log files", extensions: ["log", "txt"] }],
    });
    if (saveRes.canceled || !saveRes.filePath) {
      return { ok: true, cancelled: true };
    }
    const cleanBody = resolveRedactedLogText(payload);
    const header = [
      "Signet Redacted Diagnostic Log (secrets and email bodies excluded)",
      `Exported UTC: ${new Date().toISOString()}`,
      `Platform: ${process.platform}`,
      "",
    ].join("\n");
    const finalContent = redactText(`${header}${cleanBody ? `${cleanBody}\n` : ""}`);
    try {
      fs.writeFileSync(saveRes.filePath, finalContent, { encoding: "utf8", mode: 0o600 });
      if (process.platform !== "win32") {
        try {
          fs.chmodSync(saveRes.filePath, 0o600);
        } catch (_chmodErr) {
          // Ignore chmod limitations on filesystems without POSIX permissions.
        }
      }
      appendLog("system", "Exported redacted diagnostic log.");
      return { ok: true, cancelled: false, path: saveRes.filePath };
    } catch (err) {
      return {
        ok: false,
        cancelled: false,
        error: redactText(err.message || "Could not write diagnostic log file."),
      };
    }
  });

  registerSafeIpc("signet:getHistory", async () => {
    try {
      const result = await bridgeJsonRequest("/api/v1/history", {}, HEALTH_TIMEOUT_MS);
      const entries = isPlainObject(result) && Array.isArray(result.entries) ? result.entries : [];
      const maxEntries =
        isPlainObject(result) && typeof result.max_entries === "number" ? result.max_entries : 16;
      const cacheRevision =
        isPlainObject(result) && typeof result.cache_revision === "number" ? result.cache_revision : 0;
      return {
        ok: true,
        entries,
        max_entries: maxEntries,
        cache_revision: cacheRevision,
      };
    } catch (err) {
      return {
        ok: false,
        entries: [],
        max_entries: 16,
        cache_revision: 0,
        error: redactText(err.message),
      };
    }
  });

  registerSafeIpc("signet:clearHistory", async () => {
    try {
      const result = await bridgeJsonRequest("/api/v1/history/clear", {}, HEALTH_TIMEOUT_MS);
      return {
        ok: true,
        ...(isPlainObject(result) ? result : { cleared: true, cleared_count: 0, remaining: 0 }),
      };
    } catch (err) {
      return {
        ok: false,
        cleared: false,
        error: redactText(err.message),
      };
    }
  });

  registerSafeIpc("signet:getSettings", async () => {
    try {
      await ensureConfigLoaded();
    } catch (_err) {
      // Fall back to default loopback port if persistent config is not yet readable.
    }

    let ollamaModels = [];
    let installedLlamaModels = [];
    let ollamaReachable = false;
    try {
      ollamaModels = await checkOllamaTags(1_500);
      ollamaReachable = true;
      installedLlamaModels = ollamaModels.filter((model) => COMMENTARY_MODEL_RE.test(model));
    } catch (_err) {
      ollamaReachable = false;
    }

    return {
      theme: getThemeSnapshot(),
      closeToTray: uiPrefs.closeToTray,
      commentaryModel: uiPrefs.commentaryModel,
      effectiveCommentaryModel: activeBridgeOllamaModel,
      defaultCommentary: uiPrefs.defaultCommentary,
      port: currentConfig ? currentConfig.port : 8511,
      installedLlamaModels,
      ollamaModels,
      ollamaReachable,
      policy: {
        model: lastHealth
          ? lastHealth.trained
            ? "TC-1 frozen"
            : "Prototype"
          : bridgeStatus === "starting"
            ? "Starting"
            : "Offline",
        temperature:
          lastHealth && typeof lastHealth.temperature === "number" ? lastHealth.temperature : null,
        legitimateThreshold:
          lastHealth && typeof lastHealth.legitimate_threshold === "number"
            ? lastHealth.legitimate_threshold
            : null,
        phishingThreshold:
          lastHealth && typeof lastHealth.phishing_threshold === "number"
            ? lastHealth.phishing_threshold
            : null,
        subclassMarginThreshold:
          lastHealth && typeof lastHealth.subclass_margin_threshold === "number"
            ? lastHealth.subclass_margin_threshold
            : null,
      },
    };
  });

  registerSafeIpc("signet:updateSettings", async (_event, payload) => {
    if (!isPlainObject(payload)) {
      throw new Error("Settings update payload must be an object.");
    }
    const unknownKeys = Object.keys(payload).filter((key) => !ALLOWED_SETTINGS_KEYS.has(key));
    if (unknownKeys.length > 0) {
      throw new Error(`Unsupported settings field(s): ${unknownKeys.join(", ")}.`);
    }

    const nextPrefs = { ...uiPrefs };
    let themeChanged = false;
    let commentaryModelChanged = false;

    if (
      Object.prototype.hasOwnProperty.call(payload, "themeMode") &&
      payload.themeMode !== undefined
    ) {
      const mode =
        typeof payload.themeMode === "string" ? payload.themeMode.trim().toLowerCase() : "";
      if (!ALLOWED_THEME_MODES.has(mode)) {
        throw new Error("Invalid theme mode. Expected 'system', 'light', or 'dark'.");
      }
      themeChanged = mode !== uiPrefs.themeMode;
      nextPrefs.themeMode = mode;
    }

    if (
      Object.prototype.hasOwnProperty.call(payload, "closeToTray") &&
      payload.closeToTray !== undefined
    ) {
      if (typeof payload.closeToTray !== "boolean") {
        throw new Error("Field 'closeToTray' must be a boolean.");
      }
      nextPrefs.closeToTray = payload.closeToTray;
    }

    if (
      Object.prototype.hasOwnProperty.call(payload, "defaultCommentary") &&
      payload.defaultCommentary !== undefined
    ) {
      if (typeof payload.defaultCommentary !== "boolean") {
        throw new Error("Field 'defaultCommentary' must be a boolean.");
      }
      nextPrefs.defaultCommentary = payload.defaultCommentary;
    }

    if (
      Object.prototype.hasOwnProperty.call(payload, "commentaryModel") &&
      payload.commentaryModel !== undefined
    ) {
      const model = typeof payload.commentaryModel === "string" ? payload.commentaryModel.trim() : "";
      if (!isValidCommentaryModelSetting(model)) {
        throw new Error(
          "Invalid commentary model. Expected 'auto' or an approved llama3.1:8b model tag."
        );
      }
      commentaryModelChanged = model !== uiPrefs.commentaryModel;
      nextPrefs.commentaryModel = model;
    }

    uiPrefs = nextPrefs;
    saveUiPrefsSync(uiPrefs);

    if (themeChanged) {
      nativeTheme.themeSource = uiPrefs.themeMode;
      applyNativeWindowTheme();
    }

    let restartedBridge = false;
    let restartError = null;
    if (commentaryModelChanged) {
      appendLog(
        "system",
        `Commentary model preference updated to '${uiPrefs.commentaryModel}'. Restarting local engine.`
      );
      const restartRes = await restartBridge();
      restartedBridge = Boolean(restartRes && restartRes.ok);
      restartError = restartRes && restartRes.error ? restartRes.error : null;
    }

    broadcastState();
    return {
      ok: !restartError,
      restartedBridge,
      error: restartError,
      settings: {
        closeToTray: uiPrefs.closeToTray,
        commentaryModel: uiPrefs.commentaryModel,
        effectiveCommentaryModel: activeBridgeOllamaModel,
        defaultCommentary: uiPrefs.defaultCommentary,
      },
      theme: getThemeSnapshot(),
    };
  });

  registerSafeIpc("signet:setPort", async (_event, payload) => {
    const rawPort = isPlainObject(payload) ? payload.port : payload;
    let parsedPort = NaN;
    if (typeof rawPort === "number") {
      parsedPort = rawPort;
    } else if (typeof rawPort === "string" && /^\d{4,5}$/.test(rawPort.trim())) {
      parsedPort = Number.parseInt(rawPort.trim(), 10);
    }
    if (!Number.isInteger(parsedPort) || parsedPort < 1024 || parsedPort > 65535) {
      throw new Error("Bridge port must be an integer between 1024 and 65535.");
    }
    const previousCfg = await ensureConfigLoaded();
    const previousPort = previousCfg ? previousCfg.port : 8511;
    appendLog(
      "pairing",
      `Updating local bridge port to 127.0.0.1:${parsedPort} and restarting local engine.`
    );
    const cfg = await runWorkbenchConfigCli([
      "--set-port",
      String(parsedPort),
      "--include-secret",
    ]);
    const restartRes = await restartBridge();
    if (!restartRes || !restartRes.ok) {
      if (previousPort !== parsedPort) {
        appendLog(
          "pairing",
          `Bridge failed to start on 127.0.0.1:${parsedPort}. Restoring previous port ${previousPort}.`
        );
        try {
          await runWorkbenchConfigCli([
            "--set-port",
            String(previousPort),
            "--include-secret",
          ]);
          await restartBridge();
        } catch (rollbackErr) {
          appendLog(
            "pairing",
            `Rollback to port ${previousPort} failed: ${redactText(rollbackErr.message)}`
          );
        }
      }
      const restoredCfg = currentConfig || previousCfg || cfg;
      broadcastState();
      return {
        ok: false,
        port: restoredCfg.port,
        maskedPairingCode: maskPairingCode(restoredCfg.port),
        error:
          (restartRes && restartRes.error) ||
          `Bridge could not start on port ${parsedPort}. Reverted to port ${previousPort}.`,
      };
    }
    const finalCfg = currentConfig || cfg;
    broadcastState();
    return {
      ok: true,
      port: finalCfg.port,
      maskedPairingCode: maskPairingCode(finalCfg.port),
      error: null,
    };
  });
}

const gotSingleInstanceLock = app.requestSingleInstanceLock();
if (!gotSingleInstanceLock) {
  app.quit();
} else {
  app.on("second-instance", () => {
    showMainWindow();
  });

  app.on("before-quit", (event) => {
    if (!isQuitting) {
      event.preventDefault();
      void quitApplication();
    }
  });

  app.on("window-all-closed", () => {
    if (isQuitting) {
      app.quit();
      return;
    }
    if (process.platform !== "darwin") {
      void quitApplication();
    }
  });

  app.on("activate", () => {
    showMainWindow();
  });

  app.whenReady().then(() => {
    try {
      ensurePrivateDirectorySync(app.getPath("userData"));
    } catch (_err) {
      // Best-effort userData directory hardening.
    }
    uiPrefs = loadUiPrefsSync();
    nativeTheme.themeSource = uiPrefs.themeMode;
    nativeTheme.on("updated", () => {
      applyNativeWindowTheme();
    });

    if (session.defaultSession) {
      session.defaultSession.setPermissionRequestHandler((_wc, _permission, callback) => {
        callback(false);
      });
      session.defaultSession.setPermissionCheckHandler(() => false);
    }

    registerIpcHandlers();
    createTray();
    createMainWindow();
    void startBridge();
  });
}
