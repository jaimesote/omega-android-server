"""Energy & Battery watcher (M3): AC power loss and low-battery alerts (honest when unavailable)."""

from __future__ import annotations

import time
from typing import Any

from omega_server.core.config import OmegaPaths, atomic_write_json, load_config, load_json_safe, resolve_paths
from omega_server.core.notifier import Notifier
from omega_server.modules.monitor import get_battery_info


def run_once(
    *,
    cfg: dict[str, Any] | None = None,
    paths: OmegaPaths | None = None,
    battery_sample: dict[str, Any] | None = None,
) -> dict[str, Any]:
    p = paths or resolve_paths()
    p.ensure_dirs()
    c = cfg if cfg is not None else load_config(p)
    wcfg = (c.get("modules") or {}).get("watcher_energy") or {}
    low_pct = int(wcfg.get("low_battery_pct", 20))
    crit_pct = int(wcfg.get("critical_battery_pct", 10))

    bat = battery_sample if battery_sample is not None else get_battery_info()
    if not bat.get("available"):
        return {"available": False, "status": "unavailable", "alerts": []}

    state_file = p.state_dir / "watcher_energy.json"
    state = load_json_safe(state_file, default={"plugged": None, "low_alerted": False, "crit_alerted": False})
    if not isinstance(state, dict):
        state = {"plugged": None, "low_alerted": False, "crit_alerted": False}

    alerts: list[str] = []
    pct = bat.get("percentage")
    plugged = bat.get("plugged")
    prev_plugged = state.get("plugged")

    if prev_plugged is True and plugged is False:
        msg = f"Omega Energy: AC power disconnected (battery at {pct}%)."
        Notifier(p).send(msg)
        alerts.append(msg)
    elif prev_plugged is False and plugged is True:
        msg = f"Omega Energy: AC power restored (battery at {pct}%)."
        Notifier(p).send(msg)
        alerts.append(msg)

    if pct is not None:
        if pct <= crit_pct and not state.get("crit_alerted"):
            msg = f"Omega Energy CRITICAL: battery at {pct}%."
            Notifier(p).send(msg)
            alerts.append(msg)
            state["crit_alerted"] = True
            state["low_alerted"] = True
        elif pct <= low_pct and not state.get("low_alerted"):
            msg = f"Omega Energy WARNING: battery low at {pct}%."
            Notifier(p).send(msg)
            alerts.append(msg)
            state["low_alerted"] = True
        elif pct > low_pct + 5:
            state["low_alerted"] = False
            state["crit_alerted"] = False

    state["plugged"] = plugged
    state["last_pct"] = pct
    state["last_ts"] = int(time.time())
    atomic_write_json(state_file, state, mode=0o600)
    return {
        "available": True,
        "percentage": pct,
        "plugged": plugged,
        "alerts": alerts,
    }


if __name__ == "__main__":
    import json
    print(json.dumps(run_once(), indent=2))
