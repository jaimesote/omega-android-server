#!/usr/bin/env bash
# Omega Server — Safe Bootstrap Installer (Termux & Linux, non-root safe)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if ! command -v python3 >/dev/null 2>&1; then
  echo "ERROR: python3 (3.11+) is required." >&2
  if command -v pkg >/dev/null 2>&1; then
    echo "In Termux, run: pkg update && pkg install -y python openssl-tool" >&2
  fi
  exit 1
fi

export PYTHONPATH="${SCRIPT_DIR}${PYTHONPATH:+:$PYTHONPATH}"
exec python3 "${SCRIPT_DIR}/installer/wizard.py" "$@"
