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
    *)
      echo "[omega-uninstall] ERROR: Unknown option: $arg" >&2
      echo "Usage: ./uninstall.sh [--non-interactive] [--purge-data]" >&2
      exit 2
      ;;
  esac
done

validate_purge_dir() {
  local label="$1"
  local raw="$2"
  if [[ -z "${raw}" ]]; then
    echo "[omega-uninstall] ERROR: Refusing to purge empty ${label}." >&2
    return 1
  fi
  local norm="${raw%/}"
  [[ -z "${norm}" ]] && norm="/"
  local home_norm="${HOME:-}"
  home_norm="${home_norm%/}"
  local prefix_norm="${PREFIX:-}"
  prefix_norm="${prefix_norm%/}"

  if [[ "${norm}" != /* || "/${norm}/" == *"/../"* || "${norm}" == "/" || "${norm}" == "." || "${norm}" == ".." ]]; then
    echo "[omega-uninstall] ERROR: Refusing to purge unsafe ${label}='${raw}'." >&2
    return 1
  fi
  if [[ ( -n "${home_norm}" && "${norm}" == "${home_norm}" ) || ( -n "${prefix_norm}" && "${norm}" == "${prefix_norm}" ) ]]; then
    echo "[omega-uninstall] ERROR: Refusing to purge ${label}='${raw}' (matches HOME or PREFIX)." >&2
    return 1
  fi
  if [[ "${norm}" == "/tmp" || "${norm}" == "/var" || "${norm}" == "/etc" || "${norm}" == "/usr" || "${norm}" == "/home" || "${norm}" == "/data" ]]; then
    echo "[omega-uninstall] ERROR: Refusing to purge top-level system directory ${label}='${raw}'." >&2
    return 1
  fi
  # Generic files (logs/, .env, config.json) do not establish ownership.
  local expected canonical
  case "$label" in
    CONFIG_DIR) expected="$DEFAULT_CONFIG_DIR" ;;
    DATA_DIR) expected="$DEFAULT_DATA_DIR" ;;
    STATE_DIR) expected="$DEFAULT_STATE_DIR" ;;
    *) return 1 ;;
  esac
  if [[ "$norm" == "$expected" ]] && canonical=$(realpath -m -- "$norm") && [[ "$canonical" == "$norm" && ! -L "$norm" ]]; then
    return 0
  fi
  echo "[omega-uninstall] ERROR: Refusing to purge custom or non-canonical ${label}. Review and remove it manually." >&2
  return 1
}

xdg_omega_dir() {
  local base="$1"
  while [[ "$base" == */ ]]; do base="${base%/}"; done
  printf '%s/omega-server' "$base"
}
DEFAULT_CONFIG_DIR=$(xdg_omega_dir "${XDG_CONFIG_HOME:-${HOME%/}/.config}")
DEFAULT_DATA_DIR=$(xdg_omega_dir "${XDG_DATA_HOME:-${HOME%/}/.local/share}")
DEFAULT_STATE_DIR=$(xdg_omega_dir "${XDG_STATE_HOME:-${HOME%/}/.local/state}")
CONFIG_DIR="${OMEGA_CONFIG_DIR:-$DEFAULT_CONFIG_DIR}"
DATA_DIR="${OMEGA_DATA_DIR:-$DEFAULT_DATA_DIR}"
STATE_DIR="${OMEGA_STATE_DIR:-$DEFAULT_STATE_DIR}"

if [[ "${PURGE_DATA}" -eq 1 ]]; then
  validate_purge_dir "CONFIG_DIR" "${CONFIG_DIR}" || exit 1
  validate_purge_dir "DATA_DIR" "${DATA_DIR}" || exit 1
  validate_purge_dir "STATE_DIR" "${STATE_DIR}" || exit 1
fi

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

SYSTEMD_UNIT="${HOME}/.config/systemd/user/omega-server.service"
if [[ -f "${SYSTEMD_UNIT}" ]]; then
  echo "[omega-uninstall] Disabling and removing user systemd unit (${SYSTEMD_UNIT})..."
  if [[ "${OMEGA_SKIP_SYSTEMD:-0}" != "1" ]] && command -v systemctl >/dev/null 2>&1; then
    systemctl --user disable --now omega-server.service >/dev/null 2>&1 || true
  fi
  rm -f "${SYSTEMD_UNIT}"
  if [[ "${OMEGA_SKIP_SYSTEMD:-0}" != "1" ]] && command -v systemctl >/dev/null 2>&1; then
    systemctl --user daemon-reload >/dev/null 2>&1 || true
  fi
fi

if [[ "${PURGE_DATA}" -eq 1 ]]; then
  if [[ "${NON_INTERACTIVE}" -eq 0 ]]; then
    read -r -p "Delete ALL Omega Server config/data/state directories (${CONFIG_DIR}, ${DATA_DIR}, ${STATE_DIR})? [y/N]: " ans
    if [[ ! "${ans}" =~ ^[YySs]$ ]]; then
      echo "[omega-uninstall] Purge cancelled. User config and data were preserved."
      exit 0
    fi
  fi
  rm -rf -- "${CONFIG_DIR}" "${DATA_DIR}" "${STATE_DIR}"
  echo "[omega-uninstall] Services verified stopped, hooks removed, and runtime directories purged."
else
  # Prevent cron (`omega-ctl supervise`) or boot hooks from relaunching services while config is preserved.
  mkdir -p "${STATE_DIR}"
  ( umask 077 && : > "${STATE_DIR}/uninstalled.flag" )
  if [[ -f "${CONFIG_DIR}/config.json" ]] && command -v python3 >/dev/null 2>&1; then
    PYTHONPATH="${SCRIPT_DIR}${PYTHONPATH:+:$PYTHONPATH}" python3 -B - "${CONFIG_DIR}/config.json" <<'PYEOF'
import json, os, sys, tempfile
from pathlib import Path

cfg_path = Path(sys.argv[1])
try:
    data = json.loads(cfg_path.read_text(encoding="utf-8"))
except (OSError, ValueError):
    sys.exit(0)
if isinstance(data, dict):
    data.setdefault("ops", {})["supervisor_enabled"] = False
    fd, tmp = tempfile.mkstemp(dir=cfg_path.parent, prefix=".config.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, ensure_ascii=False)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, cfg_path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
PYEOF
  fi
  echo "[omega-uninstall] Services verified stopped, hooks removed, and supervision disabled (ops.supervisor_enabled=false + uninstalled.flag)."
  echo "[omega-uninstall] User config and data PRESERVED at:"
  echo "  Config : ${CONFIG_DIR}"
  echo "  Data   : ${DATA_DIR}"
  echo "  State  : ${STATE_DIR}"
  echo "  (Note: also remove any manual 'omega-ctl' entries from 'crontab -e'; pass --purge-data to delete runtime dirs permanently.)"
fi
