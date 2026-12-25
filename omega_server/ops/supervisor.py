"""Single-instance supervisor with orphan cleanup, failure recovery, and runaway-CPU guard."""

from __future__ import annotations

import os
import sys
import time
from pathlib import Path
from typing import Any

from omega_server.core.config import OmegaPaths, atomic_write_json, load_config, load_json_safe, resolve_paths
from omega_server.core.network import is_port_in_use
from omega_server.core.notifier import Notifier
from omega_server.core.process import (
    find_binary_pids,
    find_module_pids,
    is_manually_stopped,
    named_lock,
    terminate_pids,
)
from omega_server.core.registry import enabled_modules, module_port
from omega_server.modules.adguard import find_adguard_binary, find_adguard_binary_pids, start_adguard_binary
from omega_server.modules.hub import resolve_hub_engine
from omega_server.modules.services import find_orphan_disabled_processes, start_service, stop_service

try:
    CLK_TCK = int(os.sysconf("SC_CLK_TCK"))
except (AttributeError, ValueError, OSError):
    CLK_TCK = 100


def _proc_ticks(pid: int) -> int | None:
    try:
        raw = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8", errors="replace")
        rparen = raw.rfind(")")
        if rparen < 0:
            return None
        fields = raw[rparen + 2 :].split()
        return int(fields[11]) + int(fields[12])
    except (OSError, ValueError, IndexError):
        return None


def check_panel_cpu_guard(cfg: dict[str, Any], paths: OmegaPaths, *, now: float | None = None) -> list[str]:
    """Terminate any enabled Python panel burning sustained CPU so the supervisor recovers it."""
    ops = cfg.get("ops") or {}
    threshold = float(ops.get("cpu_panel_threshold_pct", 85.0))
    streaks_needed = max(1, int(ops.get("cpu_panel_streaks", 3)))
    max_kills_hour = max(1, int(ops.get("cpu_panel_max_kills_per_hour", 3)))

    state_file = paths.state_dir / "supervisor_cpu.json"
    state = load_json_safe(state_file, default={"samples": {}, "kills": {}})
    if not isinstance(state, dict):
        state = {"samples": {}, "kills": {}}

    ts = time.time() if now is None else float(now)
    prev_samples: dict[str, Any] = state.get("samples") or {}
    kills: dict[str, list[float]] = state.get("kills") or {}
    new_samples: dict[str, Any] = {}
    killed: list[str] = []

    for mod in enabled_modules(cfg, only_implemented=True):
        if not mod.entrypoint:
            continue
        pids = find_module_pids(mod.entrypoint, config_dir=paths.config_dir)
        if not pids:
            continue
        pid = pids[0][0]
        ticks = _proc_ticks(pid)
        prev = prev_samples.get(mod.id) or {}
        pct = None
        if ticks is not None and prev.get("pid") == pid and prev.get("ticks") is not None:
            dt = ts - float(prev.get("ts") or ts)
            if dt > 0:
                pct = max(0.0, (ticks - float(prev["ticks"])) * 100.0 / (CLK_TCK * dt))
        streak = (int(prev.get("streak") or 0) + 1) if (pct is not None and pct >= threshold) else 0
        new_samples[mod.id] = {"pid": pid, "ticks": ticks, "ts": ts, "streak": streak}

        if pct is not None and streak >= streaks_needed:
            recent = [t for t in (kills.get(mod.id) or []) if ts - float(t) < 3600]
            if len(recent) >= max_kills_hour:
                kills[mod.id] = recent
                continue
            if terminate_pids([pid]):
                recent.append(ts)
                kills[mod.id] = recent
                killed.append(mod.id)
                Notifier(paths).send(
                    f"Omega Supervisor restarted '{mod.id}' (PID {pid}) after {streak} samples at {pct:.0f}% CPU."
                )

    atomic_write_json(state_file, {"samples": new_samples, "kills": kills}, mode=0o600)
    return killed


def supervise_once(paths: OmegaPaths | None = None) -> dict[str, Any]:
    """Run one single-instance supervision pass across all enabled implemented modules."""
    p = paths or resolve_paths()
    p.ensure_dirs()
    cfg = load_config(p)
    report: dict[str, Any] = {
        "started": [],
        "recovered_hung": [],
        "deduplicated": [],
        "stopped_disabled_orphans": [],
        "cpu_killed": [],
        "skipped_manual": [],
        "skipped_unconfigured": [],
        "errors": [],
    }
    if (p.state_dir / "uninstalled.flag").exists():
        report["ok"] = True
        report["skipped"] = "uninstalled"
        return report
    if not bool((cfg.get("ops") or {}).get("supervisor_enabled", True)):
        report["ok"] = True
        report["skipped"] = "supervisor_disabled"
        return report

    with named_lock("supervisor", p, blocking=False) as acquired:
        if not acquired:
            report["skipped"] = "already_running"
            return report

        # 1. Stop any processes belonging to modules that have been disabled in config.json
        orphans = find_orphan_disabled_processes(cfg, p)
        for orphan_id in orphans:
            ok_st, msg_st = stop_service(orphan_id, cfg, p, mark_manual=False)
            if ok_st:
                report["stopped_disabled_orphans"].append(orphan_id)
            else:
                report["errors"].append(f"orphan {orphan_id}: {msg_st}")

        report["cpu_killed"] = check_panel_cpu_guard(cfg, p)

        # 2. Ensure backends come up before the Hub proxy
        ordered = sorted(enabled_modules(cfg, only_implemented=True), key=lambda m: 1 if m.id == "hub" else 0)
        for mod in ordered:
            if is_manually_stopped(mod.id, p):
                report["skipped_manual"].append(mod.id)
                continue

            if mod.id == "telegram_bot":
                from omega_server.modules.telegram_bot import telegram_config_status
                if not telegram_config_status(cfg, p)["configured"]:
                    report["skipped_unconfigured"].append("telegram_bot")
                    continue

            if mod.id == "adguard":
                engine = resolve_hub_engine(cfg)
                if engine != "caddy":
                    pids = [pid for pid, _ in find_module_pids("omega_server.modules.adguard", config_dir=p.config_dir)]
                    if len(pids) > 1:
                        terminate_pids(pids[1:])
                        report["deduplicated"].append({"module": "adguard", "killed": pids[1:]})
                        pids = pids[:1]
                    ag_host = (cfg.get("network") or {}).get("lan_ip") or "127.0.0.1"
                    ag_port = module_port(cfg, "adguard")
                    ag_port_up = is_port_in_use(ag_port, ag_host) if ag_port else False
                    if not pids:
                        if ag_port and ag_port_up:
                            report["errors"].append(f"adguard: port {ag_host}:{ag_port} occupied by unknown process")
                            continue
                        ok, msg = start_service("adguard", cfg, p)
                        if ok:
                            report["started"].append("adguard")
                        else:
                            report["errors"].append(f"adguard: {msg}")
                        continue
                    if ag_port and not ag_port_up:
                        terminate_pids(pids)
                        ok, msg = start_service("adguard", cfg, p)
                        if ok:
                            report["recovered_hung"].append("adguard")
                        else:
                            report["errors"].append(f"adguard: {msg}")
                        continue
                if find_adguard_binary(p) is not None and not find_adguard_binary_pids(p):
                    ok_b, msg_b = start_adguard_binary(cfg, p)
                    if ok_b:
                        report["started"].append("adguard_binary")
                    else:
                        report["errors"].append(f"adguard_binary: {msg_b}")
                continue

            if mod.id == "hub":
                pids = [pid for pid, _ in find_binary_pids("caddy", match_arg=str(p.caddyfile))]
                if not pids:
                    pids = [pid for pid, _ in find_module_pids("omega_server.modules.hub.proxy", config_dir=p.config_dir)]
                host = (cfg.get("network") or {}).get("lan_ip") or "127.0.0.1"
            elif mod.entrypoint:
                pids = [pid for pid, _ in find_module_pids(mod.entrypoint, config_dir=p.config_dir)]
                host = "127.0.0.1"
            else:
                continue

            # Clean duplicate instances (preserve oldest)
            if len(pids) > 1:
                extras = pids[1:]
                terminate_pids(extras)
                report["deduplicated"].append({"module": mod.id, "killed": extras})
                pids = pids[:1]

            port = module_port(cfg, mod.id)
            port_up = is_port_in_use(port, host) if port else False

            if not pids:
                if port and port_up:
                    report["errors"].append(f"{mod.id}: port {host}:{port} occupied by unknown process")
                    continue
                ok, msg = start_service(mod.id, cfg, p)
                if ok:
                    report["started"].append(mod.id)
                else:
                    report["errors"].append(f"{mod.id}: {msg}")
            elif port and not port_up:
                terminate_pids(pids)
                ok, msg = start_service(mod.id, cfg, p)
                if ok:
                    report["recovered_hung"].append(mod.id)
                else:
                    report["errors"].append(f"{mod.id}: {msg}")

    return report


def main() -> int:
    res = supervise_once()
    if res.get("errors"):
        for err in res["errors"]:
            print(f"[supervisor] ERROR: {err}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
