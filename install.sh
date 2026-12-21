#!/usr/bin/env bash
#
# One-time system setup for wifi-audit on Debian/Ubuntu:
#   1. installs the aircrack-ng suite and build tools (apt)
#   2. builds and installs the RTL8821AU driver (TP-Link Archer T2U Plus) via
#      DKMS, so the USB adapter gains monitor mode + packet injection
#
# Run it WITHOUT sudo; it calls sudo only for the steps that need root:
#   ./install.sh
#
# After it finishes, replug the USB adapter and run `iw dev` to see its new
# interface name (usually wlan0). Skip the driver step with: ./install.sh --no-driver
#
set -euo pipefail

readonly PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly DRIVER_REPO="https://github.com/morrownr/8821au-20210708.git"
readonly DRIVER_DIR="${PROJECT_DIR}/drivers/8821au"
readonly APT_PACKAGES=(
  aircrack-ng iw
  dkms git build-essential "linux-headers-$(uname -r)"
)

log() { printf '[install.sh] %s\n' "$*" >&2; }
die() { log "ERROR: $*"; exit 1; }

# Resolve a sudo prefix: empty when already root, else the sudo binary.
sudo_prefix() {
  if [[ "${EUID}" -eq 0 ]]; then
    printf ''
  elif command -v sudo >/dev/null; then
    printf 'sudo'
  else
    die "need root or sudo to install packages"
  fi
}

install_packages() {
  local sudo; sudo="$(sudo_prefix)"
  log "installing apt packages: ${APT_PACKAGES[*]}"
  ${sudo} apt-get update
  ${sudo} apt-get install -y "${APT_PACKAGES[@]}"
}

install_driver() {
  local sudo; sudo="$(sudo_prefix)"
  if [[ -d "${DRIVER_DIR}/.git" ]]; then
    log "updating existing driver checkout"
    git -C "${DRIVER_DIR}" pull --ff-only
  else
    log "cloning RTL8821AU driver into ${DRIVER_DIR}"
    mkdir -p "$(dirname "${DRIVER_DIR}")"
    git clone --depth 1 "${DRIVER_REPO}" "${DRIVER_DIR}"
  fi
  log "building and installing the driver (DKMS); this can take a minute"
  # Answer the installer's prompts with "no" (no options edit, no reboot now).
  ( cd "${DRIVER_DIR}" && printf 'n\nn\n' | ${sudo} ./install-driver.sh ) \
    || die "driver install failed; see the output above"
}

main() {
  local build_driver=1
  [[ "${1:-}" == "--no-driver" ]] && build_driver=0

  install_packages
  if [[ "${build_driver}" -eq 1 ]]; then
    install_driver
    log "driver installed. Replug the USB adapter, then run: iw dev"
  else
    log "skipped driver (--no-driver)."
  fi
  log "done. aircrack-ng is installed; airmon-ng/airodump-ng are ready."
}

main "$@"
