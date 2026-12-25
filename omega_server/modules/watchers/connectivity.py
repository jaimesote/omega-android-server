"""Connectivity watcher (M3): monitors private gateway reachability with hysteresis."""

from __future__ import annotations

import os
import socket
import time
from typing import Any

from omega_server.core.config import OmegaPaths, atomic_write_json, load_config, load_json_safe, resolve_paths
from omega_server.core.network import detect_default_gateway, is_private_lan_ip
from omega_server.core.notifier import Notifier


def _probe_tcp(host: str, port: int = 80, timeout: float = 1.5) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except ConnectionRefusedError:
        return True
    except OSError:
        return False


def run_once(
    *,
    cfg: dict[str, Any] | None = None,
    paths: OmegaPaths | None = None,
    probe_fn: Any = None,
) -> dict[str, Any]:
    p = paths or resolve_paths()
    p.ensure_dirs()
    c = cfg if cfg is not None else load_config(p)
    wcfg = (c.get("modules") or {}).get("watcher_connectivity") or {}
    fail_threshold = max(1, int(wcfg.get("fail_threshold", 3)))

    net_cfg = c.get("network") or {}
    gw = str(net_cfg.get("gateway") or "").strip()
    lan_ip = str(net_cfg.get("lan_ip") or "").strip()
    if not gw:
        # In isolated loopback sandboxes (lan_ip=127.0.0.1) or when host gateway probing is disabled,
        # never fall back to probing the host machine's real LAN router.
        if is_private_lan_ip(lan_ip) and os.environ.get("OMEGA_DISABLE_HOST_GATEWAY_PROBE", "0") != "1":
            gw, _ = detect_default_gateway()

    if not gw or not is_private_lan_ip(gw):
        return {"available": False, "gateway": None, "status": "unavailable", "alerted": False}

    state_file = p.state_dir / "watcher_connectivity.json"
    state = load_json_safe(state_file, default={"failures": 0, "down": False, "last_ts": 0})
    if not isinstance(state, dict):
        state = {"failures": 0, "down": False, "last_ts": 0}

    ok = bool(probe_fn(gw) if probe_fn is not None else _probe_tcp(gw))
    alerted = False
    event = "ok"

    if ok:
        if state.get("down"):
            Notifier(p).send(f"Omega Connectivity: LAN gateway {gw} recovered.")
            alerted = True
            event = "recovered"
        state["failures"] = 0
        state["down"] = False
    else:
        state["failures"] = int(state.get("failures") or 0) + 1
        event = "degraded"
        if state["failures"] >= fail_threshold and not state.get("down"):
            state["down"] = True
            Notifier(p).send(
                f"Omega Connectivity: LAN gateway {gw} unreachable ({state['failures']} consecutive failures)."
            )
            alerted = True
            event = "down"

    state["last_ts"] = int(time.time())
    state["gateway"] = gw
    atomic_write_json(state_file, state, mode=0o600)
    return {
        "available": True,
        "gateway": gw,
        "online": ok,
        "failures": state["failures"],
        "down": state["down"],
        "event": event,
        "alerted": alerted,
    }


if __name__ == "__main__":
    import json
    print(json.dumps(run_once(), indent=2))
