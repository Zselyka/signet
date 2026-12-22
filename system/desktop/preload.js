"use strict";

const { contextBridge, ipcRenderer } = require("electron");

function subscribeChannel(channel, callback) {
  if (typeof callback !== "function") {
    throw new TypeError("Event listener callback must be a function.");
  }
  const listener = (_event, payload) => {
    callback(payload);
  };
  ipcRenderer.on(channel, listener);
  return () => {
    ipcRenderer.removeListener(channel, listener);
  };
}

const signetApi = Object.freeze({
  getState: () => ipcRenderer.invoke("signet:getState"),
  getTheme: () => ipcRenderer.invoke("signet:getTheme"),
  setTheme: (mode) =>
    ipcRenderer.invoke("signet:setTheme", {
      mode: typeof mode === "string" ? mode : "system",
    }),
  health: () => ipcRenderer.invoke("signet:health"),
  classifyText: (payload) =>
    ipcRenderer.invoke("signet:classifyText", {
      subject: payload && typeof payload.subject === "string" ? payload.subject : "",
      body_text: payload && typeof payload.body_text === "string" ? payload.body_text : "",
    }),
  classifyEml: (payload) =>
    ipcRenderer.invoke("signet:classifyEml", {
      eml_base64: payload && typeof payload.eml_base64 === "string" ? payload.eml_base64 : "",
      filename: payload && typeof payload.filename === "string" ? payload.filename : "message.eml",
    }),
  pickEmlFile: () => ipcRenderer.invoke("signet:pickEmlFile"),
  commentary: (payload) =>
    ipcRenderer.invoke("signet:commentary", {
      analysis_id: payload && typeof payload.analysis_id === "string" ? payload.analysis_id : "",
      expected_classification_sha256:
        payload && typeof payload.expected_classification_sha256 === "string"
          ? payload.expected_classification_sha256
          : "",
    }),
  preflight: (options) =>
    ipcRenderer.invoke("signet:preflight", {
      verifySha: Boolean(options && options.verifySha === true),
    }),
  getPairingInfo: () => ipcRenderer.invoke("signet:getPairingInfo"),
  revealPairingCode: () => ipcRenderer.invoke("signet:revealPairingCode"),
  copyPairingCode: () => ipcRenderer.invoke("signet:copyPairingCode"),
  rotateToken: () => ipcRenderer.invoke("signet:rotateToken"),
  pinExtensionId: (extensionId) =>
    ipcRenderer.invoke("signet:pinExtensionId", {
      extensionId: typeof extensionId === "string" ? extensionId : "",
    }),
  clearExtensionId: () => ipcRenderer.invoke("signet:clearExtensionId"),
  openExtensionFolder: () => ipcRenderer.invoke("signet:openExtensionFolder"),
  launchDemoBrowser: (target) =>
    ipcRenderer.invoke("signet:launchDemoBrowser", {
      target: typeof target === "string" ? target : "outlook",
    }),
  startOllama: () => ipcRenderer.invoke("signet:startOllama"),
  pullLlamaModel: (model) =>
    ipcRenderer.invoke("signet:pullLlamaModel", {
      model: typeof model === "string" ? model : "",
    }),
  installPythonDeps: () => ipcRenderer.invoke("signet:installPythonDeps"),
  toggleStreamlit: (action) =>
    ipcRenderer.invoke("signet:toggleStreamlit", {
      action: typeof action === "string" ? action : "open",
    }),
  restartBridge: () => ipcRenderer.invoke("signet:restartBridge"),
  getLogs: () => ipcRenderer.invoke("signet:getLogs"),
  clearLogs: () => ipcRenderer.invoke("signet:clearLogs"),
  copyLogs: (payload) =>
    ipcRenderer.invoke("signet:copyLogs", {
      text:
        typeof payload === "string"
          ? payload
          : payload && typeof payload.text === "string"
            ? payload.text
            : null,
    }),
  copyText: (payload) =>
    ipcRenderer.invoke("signet:copyText", {
      text:
        typeof payload === "string"
          ? payload
          : payload && typeof payload.text === "string"
            ? payload.text
            : "",
    }),
  exportLogs: (payload) =>
    ipcRenderer.invoke("signet:exportLogs", {
      text:
        typeof payload === "string"
          ? payload
          : payload && typeof payload.text === "string"
            ? payload.text
            : null,
    }),
  getHistory: () => ipcRenderer.invoke("signet:getHistory"),
  clearHistory: () => ipcRenderer.invoke("signet:clearHistory"),
  getSettings: () => ipcRenderer.invoke("signet:getSettings"),
  updateSettings: (payload) => {
    const clean = {};
    if (payload && typeof payload === "object") {
      if (Object.prototype.hasOwnProperty.call(payload, "themeMode") && payload.themeMode !== undefined) {
        clean.themeMode = payload.themeMode;
      }
      if (Object.prototype.hasOwnProperty.call(payload, "closeToTray") && payload.closeToTray !== undefined) {
        clean.closeToTray = payload.closeToTray;
      }
      if (
        Object.prototype.hasOwnProperty.call(payload, "commentaryModel") &&
        payload.commentaryModel !== undefined
      ) {
        clean.commentaryModel = payload.commentaryModel;
      }
      if (
        Object.prototype.hasOwnProperty.call(payload, "defaultCommentary") &&
        payload.defaultCommentary !== undefined
      ) {
        clean.defaultCommentary = payload.defaultCommentary;
      }
    }
    return ipcRenderer.invoke("signet:updateSettings", clean);
  },
  setPort: (portOrPayload) => {
    const rawPort =
      portOrPayload && typeof portOrPayload === "object" ? portOrPayload.port : portOrPayload;
    return ipcRenderer.invoke("signet:setPort", { port: rawPort });
  },
  onTaskOutput: (callback) => subscribeChannel("signet:taskOutput", callback),
  onBridgeState: (callback) => subscribeChannel("signet:bridgeState", callback),
  onThemeChanged: (callback) => subscribeChannel("signet:themeChanged", callback),
  onLogEntry: (callback) => subscribeChannel("signet:logEntry", callback),
});

contextBridge.exposeInMainWorld("signet", signetApi);
