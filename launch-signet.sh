#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SYSTEM_DIR="${REPO_ROOT}/system"
DESKTOP_DIR="${SYSTEM_DIR}/desktop"
VENV_PYTHON="${SYSTEM_DIR}/.venv/bin/python"
ELECTRON_PKG="${DESKTOP_DIR}/node_modules/electron"
ELECTRON_BIN="${DESKTOP_DIR}/node_modules/.bin/electron"

FOREGROUND=0
for arg in "$@"; do
  case "$arg" in
    --foreground)
      FOREGROUND=1
      ;;
    -h|--help)
      echo "Usage: ./launch-signet.sh [--foreground]"
      echo "Starts the Signet local desktop phishing-email triage workbench."
      exit 0
      ;;
  esac
done

if ! command -v node >/dev/null 2>&1 || ! command -v npm >/dev/null 2>&1; then
  echo "[Error] Node.js (LTS) and npm are required to run Signet." >&2
  echo "Install Node.js from https://nodejs.org or via your system package manager, then re-run ./launch-signet.sh." >&2
  exit 1
fi

if [ ! -d "${ELECTRON_PKG}" ]; then
  echo "First launch detected. Installing Signet desktop runtime via npm..."
  (cd "${DESKTOP_DIR}" && npm install)
fi

if [ ! -x "${VENV_PYTHON}" ]; then
  echo "[Note] Local virtual environment not found at system/.venv."
  echo "Signet will use python3 from PATH if available, or you can create it with:"
  echo "  python3 -m venv system/.venv && system/.venv/bin/pip install -r system/requirements.txt"
fi

if [ ! -x "${ELECTRON_BIN}" ]; then
  echo "[Error] Electron launcher not found at ${ELECTRON_BIN}." >&2
  exit 1
fi

if [ "${FOREGROUND}" -eq 1 ]; then
  cd "${DESKTOP_DIR}"
  exec "${ELECTRON_BIN}" "${DESKTOP_DIR}"
fi

LOG_BASE_DIR="${XDG_RUNTIME_DIR:-/tmp}"
if [ ! -d "${LOG_BASE_DIR}" ] || [ ! -w "${LOG_BASE_DIR}" ]; then
  LOG_BASE_DIR="/tmp"
fi
STARTUP_LOG="$(mktemp "${LOG_BASE_DIR%/}/signet-startup.XXXXXX")"
chmod 600 "${STARTUP_LOG}"

cd "${DESKTOP_DIR}"
nohup "${ELECTRON_BIN}" "${DESKTOP_DIR}" >"${STARTUP_LOG}" 2>&1 </dev/null &
ELECTRON_PID=$!
sleep 1.2

if ! kill -0 "${ELECTRON_PID}" 2>/dev/null; then
  echo "[Error] Signet exited unexpectedly during startup." >&2
  if [ -s "${STARTUP_LOG}" ]; then
    echo "Last 25 lines of startup log (${STARTUP_LOG}):" >&2
    tail -n 25 "${STARTUP_LOG}" >&2
  else
    echo "No startup output was captured. Try ./launch-signet.sh --foreground." >&2
    rm -f "${STARTUP_LOG}"
  fi
  exit 1
fi

disown "${ELECTRON_PID}" 2>/dev/null || true
if [ ! -s "${STARTUP_LOG}" ]; then
  rm -f "${STARTUP_LOG}"
fi
echo "Signet launched."
