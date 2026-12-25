"""CPU & Thermal watcher (M3 + M8 hardening): cross-process persisted /proc/stat delta with cooldown hysteresis."""

from __future__ import annotations

import time
from typing import Any, Callable

from omega_server.core.auth import resolve_session_epoch
from omega_server.core.config import OmegaPaths, atomic_write_json, load_config, load_json_safe, resolve_paths
from omega_server.core.notifier import Notifier
from omega_server.modules.monitor import get_thermal_zones, read_proc_stat_counters


def _compute_persisted_cpu_sample(
    state: dict[str, Any],
    paths: OmegaPaths,
    *,
    ts: float,
    stat_reader: Callable[[], tuple[int | None, int | None, str]],
    epoch_reader: Callable[[], tuple[str, str]],
    cold_delta_wait_s: float = 0.2,
) -> tuple[dict[str, Any], dict[str, Any] | None]:
    """Compute CPU % across independent cron invocations using persisted /proc/stat counters.

    Handles:
      - Separate processes (cron / `omega-ctl watch cpu`): computes exact delta from persisted prev_stat.
      - Reboots / boot_epoch changes or backwards/corrupt counters: invalidates stale baseline cleanly.
      - SELinux blocking `/proc/stat`: returns available=False honestly without fabricating data.
    """
    total, idle, src = stat_reader()
    if total is None or idle is None:
        return {"available": False, "usage_pct": None, "source": src, "sample_mode": "unavailable"}, None

    epoch_val, epoch_src = epoch_reader()
    boot_epoch = f"{epoch_src}:{epoch_val}" if epoch_val else ""

    prev = state.get("prev_stat")
    usage: float | None = None
    sample_mode = "baseline"

    if isinstance(prev, dict):
        try:
            prev_total = int(prev["total"])
            prev_idle = int(prev["idle"])
            prev_epoch = str(prev.get("boot_epoch") or "")
            same_boot = (not boot_epoch) or (prev_epoch == boot_epoch)
            dt = total - prev_total
            di = idle - prev_idle
            if same_boot and dt > 0 and 0 <= di <= dt:
                usage = round(max(0.0, min(100.0, 100.0 * (1.0 - di / dt))), 1)
                sample_mode = "persisted_delta"
            else:
                sample_mode = "reset_after_reboot_or_invalid"
        except (KeyError, TypeError, ValueError):
            sample_mode = "reset_after_invalid_state"

    new_prev = {"total": int(total), "idle": int(idle), "boot_epoch": boot_epoch, "ts": round(ts, 3)}

    # On first-ever run or right after reboot/reset, perform one short real delta read if configured
    if usage is None and cold_delta_wait_s > 0:
        time.sleep(min(1.0, cold_delta_wait_s))
        total2, idle2, src2 = stat_reader()
        if total2 is not None and idle2 is not None:
            dt2 = total2 - total
            di2 = idle2 - idle
            new_prev = {"total": int(total2), "idle": int(idle2), "boot_epoch": boot_epoch, "ts": round(ts + cold_delta_wait_s, 3)}
            if dt2 > 0 and 0 <= di2 <= dt2:
                usage = round(max(0.0, min(100.0, 100.0 * (1.0 - di2 / dt2))), 1)
                sample_mode = "cold_window_delta"
                src = src2

    return {
        "available": usage is not None,
        "usage_pct": usage,
        "source": src if usage is not None else "baseline_only",
        "sample_mode": sample_mode,
    }, new_prev


def run_once(
    *,
    cfg: dict[str, Any] | None = None,
    paths: OmegaPaths | None = None,
    cpu_sample: dict[str, Any] | None = None,
    thermal_zones: list[dict[str, Any]] | None = None,
    now: float | None = None,
    stat_reader: Callable[[], tuple[int | None, int | None, str]] | None = None,
    epoch_reader: Callable[[], tuple[str, str]] | None = None,
    cold_delta_wait_s: float = 0.2,
) -> dict[str, Any]:
    p = paths or resolve_paths()
    p.ensure_dirs()
    c = cfg if cfg is not None else load_config(p)
    wcfg = (c.get("modules") or {}).get("watcher_cpu") or {}
    cpu_warn = float(wcfg.get("cpu_threshold_pct", 90.0))
    temp_warn = float(wcfg.get("temp_threshold_c", 70.0))
    streaks_needed = max(1, int(wcfg.get("streaks", 3)))
    cooldown_s = max(30, int(wcfg.get("cooldown_s", 600)))

    ts = time.time() if now is None else float(now)

    state_file = p.state_dir / "watcher_cpu.json"
    state = load_json_safe(state_file, default={"cpu_streak": 0, "last_cpu_alert": 0.0, "last_temp_alert": 0.0})
    if not isinstance(state, dict):
        state = {"cpu_streak": 0, "last_cpu_alert": 0.0, "last_temp_alert": 0.0}

    if cpu_sample is not None:
        cpu = cpu_sample
    else:
        reader = stat_reader or (lambda: read_proc_stat_counters(allow_root=False))
        ep_reader = epoch_reader or (lambda: resolve_session_epoch(p, create_if_missing=True))
        cpu, new_prev = _compute_persisted_cpu_sample(
            state,
            p,
            ts=ts,
            stat_reader=reader,
            epoch_reader=ep_reader,
            cold_delta_wait_s=cold_delta_wait_s,
        )
        if new_prev is not None:
            state["prev_stat"] = new_prev
        else:
            state.pop("prev_stat", None)

    thermals = thermal_zones if thermal_zones is not None else get_thermal_zones()

    alerts: list[str] = []
    usage = cpu.get("usage_pct") if cpu.get("available") else None
    if usage is not None and float(usage) >= cpu_warn:
        state["cpu_streak"] = int(state.get("cpu_streak") or 0) + 1
        if state["cpu_streak"] >= streaks_needed and (ts - float(state.get("last_cpu_alert") or 0.0)) >= cooldown_s:
            msg = f"Omega CPU Alert: sustained {usage:.1f}% CPU ({state['cpu_streak']} consecutive samples)."
            Notifier(p).send(msg)
            alerts.append(msg)
            state["last_cpu_alert"] = ts
    else:
        state["cpu_streak"] = 0

    max_temp = max((z["temp_c"] for z in thermals), default=None)
    if max_temp is not None and max_temp >= temp_warn:
        if (ts - float(state.get("last_temp_alert") or 0.0)) >= cooldown_s:
            hottest = max(thermals, key=lambda z: z["temp_c"])
            msg = f"Omega Thermal Alert: {hottest['name']} at {hottest['temp_c']:.1f}°C (threshold {temp_warn:.1f}°C)."
            Notifier(p).send(msg)
            alerts.append(msg)
            state["last_temp_alert"] = ts

    atomic_write_json(state_file, state, mode=0o600)
    return {
        "cpu_available": bool(cpu.get("available")),
        "cpu_pct": usage,
        "cpu_source": cpu.get("source", "unknown"),
        "sample_mode": cpu.get("sample_mode", "injected"),
        "cpu_streak": state["cpu_streak"],
        "thermal_available": bool(thermals),
        "max_temp_c": max_temp,
        "alerts": alerts,
    }


if __name__ == "__main__":
    import json
    print(json.dumps(run_once(), indent=2))
