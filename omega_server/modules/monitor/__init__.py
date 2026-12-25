"""Honest System Monitor panel (127.0.0.1:8090) — never fabricates restricted Android metrics."""

from __future__ import annotations

import html
import json
import os
import platform
import shutil
import subprocess
import sys
import threading
import time
from datetime import timedelta
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from omega_server.core.capabilities import detect_capabilities
from omega_server.core.config import OmegaPaths, load_config, resolve_paths
from omega_server.core.i18n import normalize_lang
from omega_server.core.server import OmegaRequestHandler
from omega_server.core.web_panel import (
    enforce_hub_auth,
    localized_panel_title,
    run_loopback_server,
    send_panel_html,
    serve_shared_asset,
)

_LOCK = threading.Lock()
_CPU_STATE: dict[str, Any] = {
    "available": False,
    "usage_pct": None,
    "cores": os.cpu_count() or 1,
    "load_available": False,
    "load_1m": None,
    "load_5m": None,
    "load_15m": None,
    "source": "initializing",
}
_PROC_BLOCKED_UNTIL: dict[str, float] = {"stat": 0.0, "loadavg": 0.0}
_PREV_STAT: tuple[int, int] | None = None


def _fmt_bytes(n: float) -> str:
    val = float(max(0.0, n))
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if val < 1024.0 or unit == "TB":
            return f"{val:.2f} {unit}"
        val /= 1024.0
    return f"{val:.2f} TB"


def _read_text(path: str) -> str | None:
    try:
        return Path(path).read_text(encoding="utf-8", errors="ignore").strip()
    except OSError:
        return None


def get_uptime_human() -> str | None:
    secs: float | None = None
    raw = _read_text("/proc/uptime")
    if raw:
        try:
            secs = float(raw.split()[0])
        except ValueError:
            secs = None
    if secs is None:
        clk = getattr(time, "CLOCK_BOOTTIME", getattr(time, "CLOCK_MONOTONIC", None))
        if clk is not None:
            try:
                secs = float(time.clock_gettime(clk))
            except OSError:
                secs = None
    if secs is None:
        return None
    delta = timedelta(seconds=int(secs))
    h, rem = divmod(delta.seconds, 3600)
    m, s = divmod(rem, 60)
    return f"{delta.days}d {h}h {m}m" if delta.days else f"{h}h {m}m {s}s"


def _read_proc_stat_first_line(allow_root: bool) -> tuple[str | None, str]:
    now = time.monotonic()
    if now >= _PROC_BLOCKED_UNTIL["stat"]:
        try:
            with open("/proc/stat", "r", encoding="utf-8") as handle:
                line = handle.readline()
            if line.startswith("cpu "):
                return line, "proc"
        except OSError:
            _PROC_BLOCKED_UNTIL["stat"] = now + 600.0
    if allow_root and shutil.which("su"):
        try:
            proc = subprocess.run(
                ["su", "-c", "head -n 1 /proc/stat"],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=2,
            )
            if proc.returncode == 0 and proc.stdout.startswith("cpu "):
                return proc.stdout.strip(), "root-proc"
        except (OSError, subprocess.SubprocessError):
            pass
    return None, "unavailable"


def _read_loadavg() -> tuple[tuple[float, float, float] | None, str]:
    now = time.monotonic()
    if now >= _PROC_BLOCKED_UNTIL["loadavg"]:
        try:
            l1, l5, l15 = os.getloadavg()
            return (round(l1, 2), round(l5, 2), round(l15, 2)), "proc"
        except (OSError, AttributeError):
            _PROC_BLOCKED_UNTIL["loadavg"] = now + 600.0
    return None, "unavailable"


def read_proc_stat_counters(allow_root: bool = False) -> tuple[int | None, int | None, str]:
    """Read raw (total_ticks, idle_ticks, source) from /proc/stat without fabricating blocked values."""
    line, src = _read_proc_stat_first_line(allow_root)
    if not line:
        return None, None, "unavailable"
    parts = [int(x) for x in line.split()[1:] if x.isdigit()]
    if len(parts) < 4:
        return None, None, "invalid"
    idle = parts[3] + (parts[4] if len(parts) > 4 else 0)
    total = sum(parts)
    if total <= 0:
        return None, None, "invalid"
    return total, idle, src


def sample_cpu_once(allow_root: bool = False) -> dict[str, Any]:
    """Read honest CPU usage and load average. Returns None when OS/SELinux denies access."""
    global _PREV_STAT
    cores = os.cpu_count() or 1
    total, idle, src = read_proc_stat_counters(allow_root)
    loads, load_src = _read_loadavg()

    with _LOCK:
        usage: float | None = None
        cpu_avail = False
        effective_src = "unavailable"

        if total is not None and idle is not None:
            if _PREV_STAT is not None:
                dt = total - _PREV_STAT[0]
                di = idle - _PREV_STAT[1]
                if dt > 0 and 0 <= di <= dt:
                    usage = round(max(0.0, min(100.0, 100.0 * (1.0 - di / dt))), 1)
                    cpu_avail = True
                    effective_src = src
                    _PREV_STAT = (total, idle)
                elif dt == 0:
                    if _CPU_STATE.get("available") and _CPU_STATE.get("usage_pct") is not None:
                        usage = _CPU_STATE["usage_pct"]
                        cpu_avail = True
                        effective_src = str(_CPU_STATE.get("source") or src)
                    else:
                        effective_src = "measuring"
                else:
                    _PREV_STAT = (total, idle)
                    effective_src = "measuring"
            else:
                _PREV_STAT = (total, idle)
                effective_src = "measuring"

        snapshot = {
            "available": cpu_avail,
            "usage_pct": usage,
            "cores": cores,
            "load_available": loads is not None,
            "load_1m": loads[0] if loads is not None else None,
            "load_5m": loads[1] if loads is not None else None,
            "load_15m": loads[2] if loads is not None else None,
            "source": effective_src,
            "load_source": load_src,
        }
        _CPU_STATE.update(snapshot)
        return dict(snapshot)


def sample_cpu_blocking(window_s: float = 0.2, allow_root: bool = False) -> dict[str, Any]:
    """Return a live CPU sample even from a cold CLI process via a short blocking delta."""
    first = sample_cpu_once(allow_root=allow_root)
    if first.get("available") or first.get("source") == "unavailable":
        return first
    time.sleep(max(0.05, min(1.0, float(window_s))))
    return sample_cpu_once(allow_root=allow_root)


def get_memory_info() -> dict[str, Any]:
    total = avail = 0
    raw = _read_text("/proc/meminfo")
    if raw:
        for line in raw.splitlines():
            if line.startswith("MemTotal:"):
                total = int(line.split()[1]) * 1024
            elif line.startswith("MemAvailable:"):
                avail = int(line.split()[1]) * 1024
    if total <= 0:
        return {"available": False, "total": None, "used": None, "free": None, "usage_pct": None}
    used = max(0, total - avail)
    return {
        "available": True,
        "total": _fmt_bytes(total),
        "used": _fmt_bytes(used),
        "free": _fmt_bytes(avail),
        "usage_pct": round((used / total) * 100.0, 1),
    }


def get_battery_info() -> dict[str, Any]:
    cap = _read_text("/sys/class/power_supply/battery/capacity")
    status = _read_text("/sys/class/power_supply/battery/status")
    temp = _read_text("/sys/class/power_supply/battery/temp")
    volt = _read_text("/sys/class/power_supply/battery/voltage_now")
    usb_online = _read_text("/sys/class/power_supply/usb/online")

    if cap is not None and cap.isdigit():
        t_c = None
        if temp and temp.lstrip("-").isdigit():
            tv = float(temp)
            t_c = round(tv / 10.0, 1) if abs(tv) > 100 else round(tv, 1)
        v_v = None
        if volt and volt.isdigit():
            vv = float(volt)
            v_v = round(vv / 1_000_000.0, 2) if vv > 10000 else round(vv / 1000.0, 2)
        plugged = usb_online == "1" or (status or "").lower() in ("charging", "full", "not charging")
        return {
            "available": True,
            "percentage": int(cap),
            "status": status or None,
            "plugged": plugged,
            "usb_online": usb_online == "1" if usb_online is not None else None,
            "temperature_c": t_c,
            "voltage_v": v_v,
            "source": "sysfs",
        }

    if shutil.which("termux-battery-status"):
        try:
            proc = subprocess.run(["termux-battery-status"], capture_output=True, text=True, timeout=3)
            if proc.returncode == 0:
                j = json.loads(proc.stdout)
                volt_v: float | None = None
                raw_v = j.get("voltage")
                if raw_v is not None:
                    try:
                        vv = float(raw_v)
                        if vv > 0:
                            if vv > 100_000:
                                volt_v = round(vv / 1_000_000.0, 2)
                            elif vv > 100:
                                volt_v = round(vv / 1000.0, 2)
                            else:
                                volt_v = round(vv, 2)
                    except (TypeError, ValueError):
                        volt_v = None
                return {
                    "available": True,
                    "percentage": int(j.get("percentage")) if j.get("percentage") is not None else None,
                    "status": str(j.get("status")) if j.get("status") else None,
                    "plugged": str(j.get("plugged", "UNPLUGGED")).upper() != "UNPLUGGED",
                    "usb_online": None,
                    "temperature_c": j.get("temperature"),
                    "voltage_v": volt_v,
                    "source": "termux-api",
                }
        except (OSError, subprocess.SubprocessError, ValueError):
            pass

    return {
        "available": False,
        "percentage": None,
        "status": None,
        "plugged": None,
        "usb_online": None,
        "temperature_c": None,
        "voltage_v": None,
        "source": "unavailable",
    }


def get_storage_info() -> dict[str, Any]:
    target = "/sdcard" if os.path.isdir("/sdcard") else str(Path.home())
    try:
        st = os.statvfs(target)
        total = st.f_blocks * st.f_frsize
        free = st.f_bavail * st.f_frsize
        used = max(0, total - free)
        if total <= 0:
            raise OSError("zero storage size")
        return {
            "available": True,
            "path": target,
            "total": _fmt_bytes(total),
            "used": _fmt_bytes(used),
            "free": _fmt_bytes(free),
            "usage_pct": round((used / total) * 100.0, 1),
        }
    except OSError:
        return {"available": False, "path": target, "total": None, "used": None, "free": None, "usage_pct": None}


def get_thermal_zones(limit: int = 5) -> list[dict[str, Any]]:
    zones: list[dict[str, Any]] = []
    base = Path("/sys/class/thermal")
    if not base.is_dir():
        return zones
    for z in sorted(base.glob("thermal_zone*")):
        ztype = _read_text(str(z / "type"))
        ztemp = _read_text(str(z / "temp"))
        if not ztype or not ztemp or not ztemp.lstrip("-").isdigit():
            continue
        raw = float(ztemp)
        if raw <= 0:
            continue
        val_c = round(raw / 1000.0, 1) if raw > 1000 else (round(raw / 10.0, 1) if raw > 150 else round(raw, 1))
        if 0.0 < val_c < 130.0:
            zones.append({"name": ztype, "temp_c": val_c})
    zones.sort(key=lambda item: -item["temp_c"])
    return zones[:limit]


def collect_metrics(caps_dict: dict[str, Any], allow_root: bool = False) -> dict[str, Any]:
    sample_cpu_once(allow_root=allow_root)
    with _LOCK:
        cpu = dict(_CPU_STATE)
    thermals = get_thermal_zones()
    return {
        "device": {
            "model": caps_dict.get("device_model") or platform.node(),
            "os": caps_dict.get("os_name") or platform.system(),
            "kernel": caps_dict.get("kernel") or platform.release(),
            "arch": caps_dict.get("arch") or platform.machine(),
            "has_root": bool(caps_dict.get("has_root")),
            "session_epoch_mode": caps_dict.get("session_epoch_mode") or "unknown",
        },
        "uptime": get_uptime_human(),
        "cpu": cpu,
        "memory": get_memory_info(),
        "battery": get_battery_info(),
        "storage": get_storage_info(),
        "thermals": thermals,
        "thermals_available": len(thermals) > 0,
        "timestamp": time.strftime("%H:%M:%S"),
    }


def _render_html(cfg: dict[str, Any]) -> str:
    lang = normalize_lang(cfg.get("language"))
    server_name_raw = str(cfg.get("server_name") or "Omega Server")
    server_name = html.escape(server_name_raw)
    server_name_js = json.dumps(server_name_raw).replace("<", "\\u003c")
    page_title = localized_panel_title(cfg, "System Monitor", "Monitor del Sistema")
    return f"""<!DOCTYPE html>
<html lang="{lang}">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>{page_title}</title>
<link rel="stylesheet" href="shared/theme.css">
<style>
  .big-val{{font-size:1.75rem;font-weight:700;display:flex;align-items:baseline;gap:8px;flex-wrap:wrap}}
  .big-val small{{font-size:.86rem;color:var(--omega-text-muted);font-weight:400}}
  .kv{{display:flex;justify-content:space-between;gap:10px;font-size:.83rem;color:var(--omega-text-muted)}}
  .kv strong{{color:var(--omega-text);text-align:right}}
  .thermals-wrap{{display:flex;flex-wrap:wrap;gap:10px;font-size:.83rem;color:var(--omega-text-muted)}}
</style>
</head>
<body>
<div class="omega-container">
  <div class="omega-topbar">
    <a class="omega-back" href="/">← <span data-en="Back to Hub" data-es="Volver al Hub">Back to Hub</span></a>
    <div class="omega-lang-switch" role="group" aria-label="Language">
      <button id="lang-en" type="button">EN</button>
      <button id="lang-es" type="button">ES</button>
    </div>
  </div>
  <header class="omega-header">
    <div>
      <h1>📊 <span id="dev-name">{server_name}</span></h1>
      <p id="dev-sub">...</p>
    </div>
    <span id="live-badge" class="omega-badge omega-badge--green">● <span id="ts">--:--:--</span></span>
  </header>

  <main class="omega-main">
    <div class="omega-grid">
      <div class="omega-card">
        <div class="omega-card-header"><strong data-en="Processor (CPU)" data-es="Procesador (CPU)">CPU</strong><span class="omega-badge omega-badge--blue" id="cpu-cores">—</span></div>
        <div class="big-val"><span id="cpu-pct">—</span></div>
        <div class="omega-progress-bg"><div class="omega-progress-fill" id="cpu-bar" style="width:0%"></div></div>
        <div class="kv"><span data-en="Load (1m / 5m)" data-es="Carga (1m / 5m)">Load (1m / 5m)</span><strong id="cpu-load">—</strong></div>
        <div class="kv"><span data-en="Uptime" data-es="Encendido">Uptime</span><strong id="uptime">—</strong></div>
      </div>

      <div class="omega-card">
        <div class="omega-card-header"><strong data-en="Memory (RAM)" data-es="Memoria (RAM)">RAM</strong><span class="omega-badge omega-badge--blue">RAM</span></div>
        <div class="big-val"><span id="ram-pct">—</span> <small id="ram-sub"></small></div>
        <div class="omega-progress-bg"><div class="omega-progress-fill" id="ram-bar" style="width:0%;background:var(--omega-purple)"></div></div>
        <div class="kv"><span data-en="Available" data-es="Disponible">Available</span><strong id="ram-free">—</strong></div>
      </div>

      <div class="omega-card">
        <div class="omega-card-header"><strong data-en="Battery & Power" data-es="Batería y Energía">Battery</strong><span class="omega-badge omega-badge--muted" id="bat-status">—</span></div>
        <div class="big-val"><span id="bat-pct">—</span> <small id="bat-volt"></small></div>
        <div class="omega-progress-bg"><div class="omega-progress-fill" id="bat-bar" style="width:0%;background:var(--omega-success)"></div></div>
        <div class="kv"><span data-en="Temperature" data-es="Temperatura">Temperature</span><strong id="bat-temp">—</strong></div>
        <div class="kv"><span data-en="Power source" data-es="Alimentación">Power</span><strong id="bat-usb">—</strong></div>
      </div>

      <div class="omega-card">
        <div class="omega-card-header"><strong data-en="Storage" data-es="Almacenamiento">Storage</strong><span class="omega-badge omega-badge--muted" id="st-path">—</span></div>
        <div class="big-val"><span id="st-pct">—</span> <small id="st-sub"></small></div>
        <div class="omega-progress-bg"><div class="omega-progress-fill" id="st-bar" style="width:0%;background:var(--omega-accent)"></div></div>
        <div class="kv"><span data-en="Available" data-es="Disponible">Available</span><strong id="st-free">—</strong></div>
      </div>
    </div>

    <div class="omega-card">
      <div class="omega-card-header"><strong data-en="Thermal Sensors" data-es="Sensores Térmicos">Thermal Sensors</strong></div>
      <div id="thermals" class="thermals-wrap">—</div>
    </div>
  </main>
</div>
<script src="shared/common.js"></script>
<script>
const lang = OmegaUI.getLang("{lang}");
const SERVER_NAME = {server_name_js};
const NA = lang === "es" ? "No disponible" : "Not available";
document.documentElement.lang = lang;
document.title = SERVER_NAME + " · " + (lang === "es" ? "Monitor del Sistema" : "System Monitor");
document.getElementById("lang-" + lang).classList.add("active");
document.getElementById("lang-en").addEventListener("click", () => OmegaUI.setLang("en"));
document.getElementById("lang-es").addEventListener("click", () => OmegaUI.setLang("es"));
document.querySelectorAll("[data-en]").forEach(el => el.textContent = el.getAttribute("data-" + lang));

function usageColor(pct, baseColor) {{
  if (pct >= 92) return "var(--omega-danger)";
  if (pct >= 80) return "var(--omega-warning)";
  return baseColor;
}}

function batteryColor(pct) {{
  if (pct <= 20) return "var(--omega-danger)";
  if (pct <= 35) return "var(--omega-warning)";
  return "var(--omega-success)";
}}

function localizeBatStatus(raw) {{
  if (!raw) return NA;
  if (lang !== "es") return raw;
  const map = {{
    "CHARGING": "Cargando",
    "DISCHARGING": "Descargando",
    "FULL": "Completa",
    "NOT CHARGING": "Sin cargar",
    "NOT_CHARGING": "Sin cargar",
    "UNKNOWN": "Desconocido"
  }};
  return map[String(raw).trim().toUpperCase()] || raw;
}}

function setOfflineState(isOffline) {{
  const badge = document.getElementById("live-badge");
  const ts = document.getElementById("ts");
  if (isOffline) {{
    badge.className = "omega-badge omega-badge--red";
    ts.textContent = lang === "es" ? "Sin conexión" : "Offline";
  }} else {{
    badge.className = "omega-badge omega-badge--green";
  }}
}}

let inFlight = false;

function refresh() {{
  if (inFlight) return;
  inFlight = true;
  OmegaUI.apiFetch("api/metrics").then(res => {{
    if (!res.ok) {{
      setOfflineState(true);
      return;
    }}
    const d = res.data;
    setOfflineState(false);
    document.getElementById("ts").textContent = d.timestamp;
    document.getElementById("dev-name").textContent = d.device.model;
    const rootLbl = d.device.has_root ? (lang === "es" ? "sí" : "yes") : "no";
    document.getElementById("dev-sub").textContent = `${{d.device.os}} · ${{d.device.kernel}} (${{d.device.arch}}) · root=${{rootLbl}} · epoch=${{d.device.session_epoch_mode}}`;

    document.getElementById("cpu-cores").textContent = d.cpu.cores + (lang === "es" ? " núcleos" : " cores");
    const cpuBar = document.getElementById("cpu-bar");
    if (d.cpu.available && d.cpu.usage_pct != null) {{
      document.getElementById("cpu-pct").textContent = d.cpu.usage_pct + "%";
      cpuBar.style.width = Math.min(100, d.cpu.usage_pct) + "%";
      cpuBar.style.background = usageColor(d.cpu.usage_pct, "var(--omega-accent)");
    }} else {{
      document.getElementById("cpu-pct").textContent = d.cpu.source === "measuring" ? (lang === "es" ? "Midiendo..." : "Measuring...") : NA;
      cpuBar.style.width = "0%";
      cpuBar.style.background = "var(--omega-accent)";
    }}
    document.getElementById("cpu-load").textContent = d.cpu.load_available ? `${{d.cpu.load_1m}} / ${{d.cpu.load_5m}}` : NA;
    document.getElementById("uptime").textContent = d.uptime || NA;

    const ramBar = document.getElementById("ram-bar");
    if (d.memory.available) {{
      document.getElementById("ram-pct").textContent = d.memory.usage_pct + "%";
      document.getElementById("ram-sub").textContent = `${{d.memory.used}} / ${{d.memory.total}}`;
      ramBar.style.width = Math.min(100, d.memory.usage_pct) + "%";
      ramBar.style.background = usageColor(d.memory.usage_pct, "var(--omega-purple)");
      document.getElementById("ram-free").textContent = d.memory.free;
    }} else {{
      document.getElementById("ram-pct").textContent = NA;
      document.getElementById("ram-sub").textContent = "";
      ramBar.style.width = "0%";
      ramBar.style.background = "var(--omega-purple)";
      document.getElementById("ram-free").textContent = NA;
    }}

    const b = d.battery;
    const batBar = document.getElementById("bat-bar");
    if (b.available) {{
      document.getElementById("bat-status").textContent = localizeBatStatus(b.status);
      document.getElementById("bat-status").className = (b.percentage != null && b.percentage <= 20) ? "omega-badge omega-badge--red" : "omega-badge omega-badge--green";
      document.getElementById("bat-pct").textContent = b.percentage != null ? (b.percentage + "%") : NA;
      batBar.style.width = (b.percentage || 0) + "%";
      batBar.style.background = b.percentage != null ? batteryColor(b.percentage) : "var(--omega-success)";
      document.getElementById("bat-volt").textContent = b.voltage_v != null ? (b.voltage_v + " V") : "";
      document.getElementById("bat-temp").textContent = b.temperature_c != null ? (b.temperature_c + " °C") : NA;
      document.getElementById("bat-usb").textContent = b.plugged == null ? NA : (b.plugged ? (lang === "es" ? "Cargador" : "Plugged") : (lang === "es" ? "Batería" : "Battery"));
    }} else {{
      document.getElementById("bat-status").textContent = NA;
      document.getElementById("bat-status").className = "omega-badge omega-badge--muted";
      document.getElementById("bat-pct").textContent = NA;
      batBar.style.width = "0%";
      batBar.style.background = "var(--omega-success)";
      document.getElementById("bat-volt").textContent = "";
      document.getElementById("bat-temp").textContent = NA;
      document.getElementById("bat-usb").textContent = NA;
    }}

    const s = d.storage;
    const stBar = document.getElementById("st-bar");
    document.getElementById("st-path").textContent = s.path || NA;
    if (s.available) {{
      document.getElementById("st-pct").textContent = s.usage_pct + "%";
      document.getElementById("st-sub").textContent = `${{s.used}} / ${{s.total}}`;
      stBar.style.width = Math.min(100, s.usage_pct) + "%";
      stBar.style.background = usageColor(s.usage_pct, "var(--omega-accent)");
      document.getElementById("st-free").textContent = s.free;
    }} else {{
      document.getElementById("st-pct").textContent = NA;
      document.getElementById("st-sub").textContent = "";
      stBar.style.width = "0%";
      stBar.style.background = "var(--omega-accent)";
      document.getElementById("st-free").textContent = NA;
    }}

    const tBox = document.getElementById("thermals");
    tBox.textContent = "";
    if (d.thermals_available && d.thermals.length) {{
      d.thermals.forEach(z => {{
        const chip = document.createElement("span");
        chip.className = "omega-badge omega-badge--muted";
        chip.appendChild(document.createTextNode(String(z.name || "") + ": "));
        const strong = document.createElement("strong");
        strong.textContent = String(z.temp_c) + " °C";
        chip.appendChild(strong);
        tBox.appendChild(chip);
      }});
    }} else {{
      const empty = document.createElement("span");
      empty.textContent = NA;
      tBox.appendChild(empty);
    }}
  }}).catch(() => setOfflineState(true)).finally(() => {{ inFlight = false; }});
}}

refresh();
setInterval(() => {{ if (!document.hidden) refresh(); }}, 3000);
document.addEventListener("visibilitychange", () => {{ if (!document.hidden) refresh(); }});
</script>
</body>
</html>"""


class MonitorHandler(OmegaRequestHandler):
    startup_caps: dict[str, Any] | None = None

    def do_GET(self) -> None:
        path = urlsplit(self.path).path
        if serve_shared_asset(self, path):
            return
        paths: OmegaPaths = getattr(self.server, "omega_paths", resolve_paths())
        if not enforce_hub_auth(self, paths=paths, is_api=path.startswith("/api/")):
            return
        cfg = load_config(paths)
        if path in ("/", "/index.html"):
            send_panel_html(self, _render_html(cfg))
            return
        if path == "/api/metrics":
            caps = getattr(self.server, "omega_caps", None)
            if caps is None:
                caps = self.startup_caps or detect_capabilities(check_root=True).to_dict()
                self.server.omega_caps = caps  # type: ignore[attr-defined]
            self.send_json(200, collect_metrics(caps, allow_root=bool(caps.get("has_root"))))
            return
        self.send_json(404, {"error": "Not found."})


def _start_background_sampler(stop_event: threading.Event, allow_root: bool) -> threading.Thread:
    def _loop() -> None:
        sample_cpu_once(allow_root=allow_root)
        while not stop_event.wait(2.0):
            sample_cpu_once(allow_root=allow_root)

    t = threading.Thread(target=_loop, daemon=True)
    t.start()
    return t


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    port = int(args[0]) if args and args[0].isdigit() else None
    caps = detect_capabilities(check_root=True)
    MonitorHandler.startup_caps = caps.to_dict()
    stop_ev = threading.Event()
    _start_background_sampler(stop_ev, allow_root=bool(caps.has_root))
    try:
        run_loopback_server(MonitorHandler, module_id="monitor", default_port=8090, port_override=port)
    finally:
        stop_ev.set()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
