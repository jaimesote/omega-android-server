#!/usr/bin/env bash
# Helper template: sweep expired temporary WireGuard guest peers (cron-friendly)
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
exec python3 "${SCRIPT_DIR}/bin/omega-ctl" wg-sweep
