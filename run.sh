#!/usr/bin/env bash
#
# Bootstrap the virtualenv (first run only) and launch wifi-audit inside it.
# All arguments are forwarded to the CLI, so this script is a drop-in for the
# `wifi-audit` command. Run it WITHOUT sudo; it elevates itself only for the
# commands that capture or inject (pick, tui), so the venv stays owned by you:
#
#   ./run.sh --help
#   ./run.sh wordlist --defaults --ssid HomeWiFi --mangle -o wl.txt
#   ./run.sh wordlist --region IN --start 9876543210 --count 1000 -o wl.txt
#   ./run.sh pick scan-01.csv --iface wlan0mon --wordlist wl.txt   # asks for sudo
#   ./run.sh tui  scan-01.csv --iface wlan0mon --wordlist wl.txt   # asks for sudo
#
set -euo pipefail

# Subcommands that drive airmon-ng/airodump-ng/aireplay-ng and so need root.
readonly ROOT_COMMANDS=" scan auto pick tui "

# Resolve the project directory even when called from elsewhere or via sudo.
readonly PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly VENV_DIR="${PROJECT_DIR}/.venv"
readonly VENV_PY="${VENV_DIR}/bin/python"

log() { printf '[run.sh] %s\n' "$*" >&2; }

# Create the venv and install the package on first use (or after it is deleted).
bootstrap_venv() {
  if [[ ! -x "${VENV_PY}" ]]; then
    log "creating virtualenv in ${VENV_DIR}"
    python3 -m venv "${VENV_DIR}"
  fi
  if [[ ! -x "${VENV_DIR}/bin/wifi-audit" ]]; then
    log "installing wifi-audit-tool and dependencies"
    "${VENV_PY}" -m pip install --quiet --upgrade pip
    "${VENV_PY}" -m pip install --quiet -e "${PROJECT_DIR}"
  fi
}

# True if the first argument is a subcommand that needs root.
needs_root() {
  local cmd="${1:-}"
  [[ "${ROOT_COMMANDS}" == *" ${cmd} "* ]]
}

main() {
  if [[ "${EUID}" -eq 0 && -n "${SUDO_USER:-}" && ! -x "${VENV_DIR}/bin/wifi-audit" ]]; then
    log "run this without sudo the first time so the venv is not root-owned"
    exit 1
  fi
  bootstrap_venv
  local wifi_audit="${VENV_DIR}/bin/wifi-audit"
  if needs_root "${1:-}" && [[ "${EUID}" -ne 0 ]]; then
    log "'${1}' needs root for capture/injection; elevating with sudo"
    exec sudo "${wifi_audit}" "$@"
  fi
  exec "${wifi_audit}" "$@"
}

main "$@"
