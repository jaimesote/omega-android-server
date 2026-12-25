"""Daily health digest watcher (M3): bilingual EN/ES summary with honest metrics & schedule gating."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from omega_server.core.config import OmegaPaths, atomic_write_json, load_config, load_json_safe, resolve_paths
from omega_server.core.i18n import normalize_lang
from omega_server.core.notifier import Notifier
from omega_server.modules.monitor import (
    get_battery_info,
    get_memory_info,
    get_storage_info,
    get_uptime_human,
    sample_cpu_blocking,
)
from omega_server.modules.services import list_services_status


def parse_daily_schedule(schedule: str) -> tuple[int, int] | None:
    """Parse a daily 5-field cron expression 'M H * * *' into (hour, minute)."""
    parts = str(schedule or "").strip().split()
    if len(parts) != 5:
        return None
    min_s, hour_s, dom_s, mon_s, dow_s = parts
    if (dom_s, mon_s, dow_s) != ("*", "*", "*"):
        return None
    if not (min_s.isdigit() and hour_s.isdigit()):
        return None
    minute, hour = int(min_s), int(hour_s)
    if not (0 <= minute <= 59 and 0 <= hour <= 23):
        return None
    return hour, minute


def build_daily_report(cfg: dict[str, Any] | None = None, paths: OmegaPaths | None = None) -> str:
    p = paths or resolve_paths()
    c = cfg if cfg is not None else load_config(p)
    lang = normalize_lang(c.get("language"))
    na = "No disponible" if lang == "es" else "Not available"
    name = str(c.get("server_name") or "Omega Server")

    uptime = get_uptime_human() or na
    cpu = sample_cpu_blocking(window_s=0.2, allow_root=False)
    mem = get_memory_info()
    disk = get_storage_info()
    bat = get_battery_info()
    services = list_services_status(c, p)

    cpu_s = f"{cpu['usage_pct']}%" if cpu.get("available") and cpu.get("usage_pct") is not None else na
    mem_s = f"{mem['used']} / {mem['total']} ({mem['usage_pct']}%)" if mem.get("available") else na
    disk_s = f"{disk['used']} / {disk['total']} ({disk['usage_pct']}%)" if disk.get("available") else na
    bat_s = (
        f"{bat['percentage']}% ({bat.get('status') or ('AC' if bat.get('plugged') else 'BAT')})"
        if bat.get("available") and bat.get("percentage") is not None
        else na
    )
    active_count = sum(1 for s in services if s.get("active"))
    total_count = len(services)

    if lang == "es":
        return (
            f"📊 Informe diario — {name}\n"
            f"• Tiempo encendido: {uptime}\n"
            f"• Servicios activos: {active_count}/{total_count}\n"
            f"• CPU: {cpu_s}\n"
            f"• RAM: {mem_s}\n"
            f"• Almacenamiento: {disk_s}\n"
            f"• Batería: {bat_s}"
        )
    return (
        f"📊 Daily Report — {name}\n"
        f"• Uptime: {uptime}\n"
        f"• Active services: {active_count}/{total_count}\n"
        f"• CPU: {cpu_s}\n"
        f"• RAM: {mem_s}\n"
        f"• Storage: {disk_s}\n"
        f"• Battery: {bat_s}"
    )


def run_once(
    *,
    cfg: dict[str, Any] | None = None,
    paths: OmegaPaths | None = None,
    force: bool = False,
    now: datetime | None = None,
    notifier: Any = None,
) -> dict[str, Any]:
    p = paths or resolve_paths()
    p.ensure_dirs()
    c = cfg if cfg is not None else load_config(p)
    dcfg = (c.get("modules") or {}).get("daily_report") or {}
    schedule = str(dcfg.get("schedule") or "30 12 * * *").strip()
    dt = now if now is not None else datetime.now()
    today = dt.strftime("%Y-%m-%d")
    state_file = p.state_dir / "watcher_daily_report.json"

    if not force:
        if not bool(dcfg.get("enabled", False)):
            return {"sent": False, "skipped": True, "reason": "disabled"}
        parsed = parse_daily_schedule(schedule)
        if parsed is None:
            return {"sent": False, "skipped": True, "reason": "invalid_schedule", "schedule": schedule}
        sched_hour, sched_min = parsed
        if (dt.hour, dt.minute) < (sched_hour, sched_min):
            return {"sent": False, "skipped": True, "reason": "before_schedule", "schedule": schedule}
        state = load_json_safe(state_file, default={})
        if isinstance(state, dict) and state.get("last_sent_date") == today:
            return {
                "sent": False,
                "skipped": True,
                "reason": "already_sent_today",
                "last_sent_date": today,
                "schedule": schedule,
            }

    text = build_daily_report(c, p)
    sender = notifier if notifier is not None else Notifier(p)
    sent = bool(sender.send(text))
    if sent:
        atomic_write_json(
            state_file,
            {"last_sent_date": today, "last_sent_ts": int(dt.timestamp()), "schedule": schedule},
            mode=0o600,
        )
    return {"sent": sent, "skipped": False, "date": today, "schedule": schedule, "report": text}


if __name__ == "__main__":
    import json
    print(json.dumps(run_once(), indent=2, ensure_ascii=False))
