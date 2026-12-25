#!/usr/bin/env bash
# Helper template: sweep expired temporary WireGuard guest peers (cron-friendly)
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
REPO_DIR="${OMEGA_REPO_DIR:-${SCRIPT_DIR}}"
export OMEGA_REPO_DIR="${REPO_DIR}"
export PYTHONPATH="${REPO_DIR}${PYTHONPATH:+:$PYTHONPATH}"
exec python3 "${REPO_DIR}/bin/omega-ctl" wg-sweep
