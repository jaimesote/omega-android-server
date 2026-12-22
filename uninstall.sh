#!/usr/bin/env bash
# Omega Server — Safe Uninstaller (verifies clean process shutdown before removing hooks or purging data)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PURGE_DATA=0
NON_INTERACTIVE=0

for arg in "$@"; do
  case "$arg" in
    --purge-data) PURGE_DATA=1 ;;
    --non-interactive|--yes) NON_INTERACTIVE=1 ;;
    -h|--help)
      echo "Usage: ./uninstall.sh [--non-interactive] [--purge-data]"
      echo "  Default: stops all instance services (including disabled orphans), verifies zero residual"
      echo "           processes, and removes Termux:Boot/Widget hooks while PRESERVING config & data."
      echo "  --purge-data: additionally removes XDG config, data, and state directories after safe stop."
      exit 0
      ;;
  esac
done

CONFIG_DIR="${OMEGA_CONFIG_DIR:-${XDG_CONFIG_HOME:-$HOME/.config}/omega-server}"
DATA_DIR="${OMEGA_DATA_DIR:-${XDG_DATA_HOME:-$HOME/.local/share}/omega-server}"
STATE_DIR="${OMEGA_STATE_DIR:-${XDG_STATE_HOME:-$HOME/.local/state}/omega-server}"

echo "[omega-uninstall] Stopping all Omega Server processes (including disabled orphans)..."
if [[ -f "${SCRIPT_DIR}/bin/omega-ctl" ]]; then
  if ! command -v python3 >/dev/null 2>&1; then
    echo "[omega-uninstall] ERROR: python3 is required to stop and verify running services safely." >&2
    exit 1
  fi
  if ! PYTHONPATH="${SCRIPT_DIR}${PYTHONPATH:+:$PYTHONPATH}" \
      python3 "${SCRIPT_DIR}/bin/omega-ctl" stop --no-manual-mark --verify-clean; then
    echo "[omega-uninstall] ERROR: Could not guarantee clean shutdown of all Omega Server processes." >&2
    echo "[omega-uninstall] Aborting uninstall (no hooks removed and no user data purged)." >&2
    exit 1
  fi
fi

echo "[omega-uninstall] Removing Termux:Boot and Widget hooks inside \$HOME..."
rm -f "${HOME}/.termux/boot/omega-server-boot.sh" \
      "${HOME}/.shortcuts/omega-server-mode.sh" \
      "${HOME}/.shortcuts/omega-normal-mode.sh"

if [[ "${PURGE_DATA}" -eq 1 ]]; then
  if [[ "${NON_INTERACTIVE}" -eq 0 ]]; then
    read -r -p "Delete ALL Omega Server config/data/state directories (${CONFIG_DIR}, ${DATA_DIR}, ${STATE_DIR})? [y/N]: " ans
    if [[ ! "${ans}" =~ ^[YySs]$ ]]; then
      echo "[omega-uninstall] Purge cancelled. User config and data were preserved."
      exit 0
    fi
  fi
  rm -rf "${CONFIG_DIR}" "${DATA_DIR}" "${STATE_DIR}"
  echo "[omega-uninstall] Services verified stopped, hooks removed, and runtime directories purged."
else
  echo "[omega-uninstall] Services verified stopped and boot hooks removed."
  echo "[omega-uninstall] User config and data PRESERVED at:"
  echo "  Config : ${CONFIG_DIR}"
  echo "  Data   : ${DATA_DIR}"
  echo "  State  : ${STATE_DIR}"
  echo "  (Pass --purge-data to delete them permanently.)"
fi
