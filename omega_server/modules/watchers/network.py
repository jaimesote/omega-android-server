"""LAN Network watcher (M3): alerts once when new untrusted MAC addresses appear on LAN."""

from __future__ import annotations

import time
from typing import Any

from omega_server.core.config import OmegaPaths, atomic_write_json, load_config, load_json_safe, resolve_paths
from omega_server.core.notifier import Notifier
from omega_server.modules.netwatch import scan_lan_devices


def run_once(
    *,
    cfg: dict[str, Any] | None = None,
    paths: OmegaPaths | None = None,
    scan_result: dict[str, Any] | None = None,
) -> dict[str, Any]:
    p = paths or resolve_paths()
    p.ensure_dirs()
    c = cfg if cfg is not None else load_config(p)
    scan = scan_result if scan_result is not None else scan_lan_devices(c, p, active_sweep=False)
    if not scan.get("available"):
        return {"available": False, "new_unknown": [], "alerted": False}

    state_file = p.state_dir / "watcher_network.json"
    state = load_json_safe(state_file, default={"alerted_macs": {}})
    if not isinstance(state, dict):
        state = {"alerted_macs": {}}
    alerted_macs: dict[str, int] = dict(state.get("alerted_macs") or {})

    now = int(time.time())
    new_unknown: list[dict[str, Any]] = []
    for dev in scan.get("devices") or []:
        mac = str(dev.get("mac") or "").upper()
        if not mac or dev.get("trusted"):
            alerted_macs.pop(mac, None)
            continue
        if mac not in alerted_macs:
            alerted_macs[mac] = now
            new_unknown.append(dev)

    if new_unknown:
        summary = ", ".join(f"{d.get('ip')} ({d.get('mac')})" for d in new_unknown[:5])
        Notifier(p).send(f"Omega Netwatch: {len(new_unknown)} new untrusted LAN device(s): {summary}")

    atomic_write_json(state_file, {"alerted_macs": alerted_macs, "last_ts": now}, mode=0o600)
    return {
        "available": True,
        "new_unknown": new_unknown,
        "alerted": bool(new_unknown),
    }


if __name__ == "__main__":
    import json
    print(json.dumps(run_once(), indent=2))
