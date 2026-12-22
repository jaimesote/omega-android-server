#!/usr/bin/env bash
# Helper template: create a temporary WireGuard guest peer via Omega Server Python API
set -euo pipefail
NAME="${1:?Usage: omega-wg-guest.sh <peer_name> [ttl_hours]}"
TTL="${2:-24}"
python3 - "$NAME" "$TTL" <<'PY'
import sys
from omega_server.modules.wireguard import create_peer, load_wg_store, render_client_conf
peer = create_peer(sys.argv[1], is_guest=True, ttl_hours=int(sys.argv[2]))
print(render_client_conf(peer, load_wg_store()))
PY
