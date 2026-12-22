"""Daily health digest watcher (M3): bilingual EN/ES summary with honest metrics."""

from __future__ import annotations

from typing import Any

from omega_server.core.config import OmegaPaths, load_config, resolve_paths
from omega_server.core.i18n import normalize_lang
from omega_server.core.notifier import Notifier
from omega_server.modules.monitor import (
    get_battery_info,
    get_memory_info,
    get_storage_info,
    get_uptime_human,
    sample_cpu_once,
)
from omega_server.modules.services import list_services_status


def build_daily_report(cfg: dict[str, Any] | None = None, paths: OmegaPaths | None = None) -> str:
    p = paths or resolve_paths()
    c = cfg if cfg is not None else load_config(p)
    lang = normalize_lang(c.get("language"))
    na = "No disponible" if lang == "es" else "Not available"
    name = str(c.get("server_name") or "Omega Server")

    uptime = get_uptime_human() or na
    cpu = sample_cpu_once(allow_root=False)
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


def run_once(*, cfg: dict[str, Any] | None = None, paths: OmegaPaths | None = None) -> dict[str, Any]:
    p = paths or resolve_paths()
    c = cfg if cfg is not None else load_config(p)
    text = build_daily_report(c, p)
    sent = Notifier(p).send(text)
    return {"sent": sent, "report": text}


if __name__ == "__main__":
    import json
    print(json.dumps(run_once(), indent=2, ensure_ascii=False))
