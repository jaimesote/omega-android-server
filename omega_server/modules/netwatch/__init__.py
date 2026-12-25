"""LAN Network Watch (M3): RFC1918 ARP/neighbor inventory and unknown device alerts."""

from __future__ import annotations

import html
import ipaddress
import json
import re
import socket
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from omega_server.core.auth import expected_hub_origin, hub_origin_ok
from omega_server.core.config import (
    OmegaPaths,
    atomic_write_json,
    load_config,
    load_json_safe,
    resolve_paths,
)
from omega_server.core.i18n import normalize_lang
from omega_server.core.network import detect_lan_network, is_private_lan_ip, validate_private_subnet
from omega_server.core.server import OmegaRequestHandler
from omega_server.core.web_panel import (
    enforce_hub_auth,
    localized_panel_title,
    run_loopback_server,
    send_panel_html,
    serve_shared_asset,
)

MAC_RE = re.compile(r"^([0-9A-Fa-f]{2}[:\-]){5}[0-9A-Fa-f]{2}$")
NEIGH_LINE_RE = re.compile(
    r"^(\d+\.\d+\.\d+\.\d+)\s+dev\s+(\S+)\s+lladdr\s+([0-9a-fA-F:]{17})(?:\s+router)?\s+(\S+)"
)


def known_devices_file(paths: OmegaPaths) -> Path:
    return paths.data_dir / "netwatch_devices.json"


def last_scan_file(paths: OmegaPaths) -> Path:
    return paths.state_dir / "netwatch_last.json"


def load_known_devices(paths: OmegaPaths | None = None) -> dict[str, dict[str, Any]]:
    p = paths or resolve_paths()
    raw = load_json_safe(known_devices_file(p), default={})
    return raw if isinstance(raw, dict) else {}


def save_known_devices(devices: dict[str, dict[str, Any]], paths: OmegaPaths | None = None) -> None:
    p = paths or resolve_paths()
    p.ensure_dirs()
    atomic_write_json(known_devices_file(p), devices, mode=0o600)


def set_device_trust(
    mac: str,
    *,
    trusted: bool,
    label: str = "",
    paths: OmegaPaths | None = None,
) -> dict[str, Any]:
    raw_mac = str(mac or "").strip()
    if not MAC_RE.fullmatch(raw_mac):
        raise ValueError("Invalid MAC address.")
    norm = raw_mac.replace("-", ":").upper()
    p = paths or resolve_paths()
    known = load_known_devices(p)
    entry = dict(known.get(norm) or {})
    entry["mac"] = norm
    entry["trusted"] = bool(trusted)
    if label.strip():
        entry["label"] = label.strip()[:64]
    elif "label" not in entry:
        entry["label"] = ""
    entry["updated_at"] = int(time.time())
    known[norm] = entry
    save_known_devices(known, p)
    return entry


def read_neighbor_table() -> tuple[list[dict[str, str]], str]:
    """Read local ARP/neighbor table safely without root (ip neigh -> /proc/net/arp)."""
    entries: dict[str, dict[str, str]] = {}
    source = "unavailable"

    # 1. `ip -4 neigh show`
    try:
        proc = subprocess.run(["ip", "-4", "neigh", "show"], capture_output=True, text=True, timeout=3)
        if proc.returncode == 0:
            source = "ip_neigh"
            for line in proc.stdout.splitlines():
                m = NEIGH_LINE_RE.match(line.strip())
                if not m:
                    continue
                ip_str, iface, mac, state = m.groups()
                if not is_private_lan_ip(ip_str):
                    continue
                mac_u = mac.upper()
                if mac_u == "00:00:00:00:00:00":
                    continue
                if state.upper() == "FAILED":
                    continue
                entries[mac_u] = {"ip": ip_str, "mac": mac_u, "interface": iface, "state": state.upper()}
    except (OSError, subprocess.SubprocessError):
        pass

    # 2. `/proc/net/arp` fallback (may be blocked by SELinux on modern Android)
    if not entries:
        try:
            text = Path("/proc/net/arp").read_text(encoding="utf-8", errors="replace")
            if source == "unavailable":
                source = "proc_net_arp"
            for line in text.splitlines()[1:]:
                parts = line.split()
                if len(parts) < 6:
                    continue
                ip_str, _hw, flags, mac, _mask, iface = parts[:6]
                if flags == "0x0" or not is_private_lan_ip(ip_str):
                    continue
                mac_u = mac.upper()
                if not MAC_RE.fullmatch(mac_u) or mac_u == "00:00:00:00:00:00":
                    continue
                entries[mac_u] = {"ip": ip_str, "mac": mac_u, "interface": iface, "state": "REACHABLE"}
        except OSError:
            pass

    return list(entries.values()), source


def _warm_arp_udp(ip_str: str) -> None:
    """Send a single harmless UDP probe to encourage kernel ARP resolution inside RFC1918 subnet."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(0.1)
            s.sendto(b"", (ip_str, 9))
    except OSError:
        pass


def scan_lan_devices(
    cfg: dict[str, Any] | None = None,
    paths: OmegaPaths | None = None,
    *,
    active_sweep: bool = False,
) -> dict[str, Any]:
    """Discover RFC1918 LAN devices and compare against known trusted inventory."""
    p = paths or resolve_paths()
    c = cfg if cfg is not None else load_config(p)
    net_cfg = c.get("network") or {}
    subnet_str = str(net_cfg.get("lan_subnet") or "").strip()
    if not subnet_str:
        detected = detect_lan_network(preferred_interface=str(net_cfg.get("wifi_interface") or ""))
        subnet_str = detected.get("lan_subnet") or ""

    validated_net: ipaddress.IPv4Network | None = None
    if subnet_str:
        try:
            validated_net = validate_private_subnet(subnet_str)
        except ValueError:
            validated_net = None

    if active_sweep and validated_net is not None:
        # Cap active sweep to at most 254 hosts to protect low-end Android devices
        hosts = [str(h) for _, h in zip(range(254), validated_net.hosts())]
        if hosts:
            with ThreadPoolExecutor(max_workers=24) as pool:
                list(pool.map(_warm_arp_udp, hosts))
            time.sleep(0.15)

    raw_entries, source = read_neighbor_table()
    known = load_known_devices(p)
    now = int(time.time())
    devices: list[dict[str, Any]] = []
    unknown_count = 0

    for item in raw_entries:
        if validated_net is not None:
            try:
                if ipaddress.IPv4Address(item["ip"]) not in validated_net:
                    continue
            except ValueError:
                continue
        mac = item["mac"]
        meta = known.get(mac) or {}
        trusted = bool(meta.get("trusted", False))
        if not trusted:
            unknown_count += 1
        devices.append({
            "ip": item["ip"],
            "mac": mac,
            "interface": item["interface"],
            "state": item["state"],
            "trusted": trusted,
            "label": str(meta.get("label") or ""),
            "seen_at": now,
        })

    devices.sort(key=lambda d: (d["trusted"], tuple(int(x) for x in d["ip"].split("."))))
    result = {
        "available": source != "unavailable",
        "source": source,
        "subnet": str(validated_net) if validated_net else None,
        "scanned_at": now,
        "active_sweep": bool(active_sweep),
        "total": len(devices),
        "unknown_count": unknown_count,
        "devices": devices,
    }
    p.ensure_dirs()
    atomic_write_json(last_scan_file(p), result, mode=0o600)
    return result


def _render_html(cfg: dict[str, Any]) -> str:
    lang = normalize_lang(cfg.get("language"))
    server_name_raw = str(cfg.get("server_name") or "Omega Server")
    server_name_js = json.dumps(server_name_raw).replace("<", "\\u003c")
    page_title = localized_panel_title(cfg, "LAN Network Watch", "Vigía de Red LAN")
    return f"""<!DOCTYPE html>
<html lang="{lang}">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>{page_title}</title>
<link rel="stylesheet" href="shared/theme.css">
<style>
  .nw-summary{{display:flex;gap:10px;flex-wrap:wrap}}
  .nw-row{{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;padding:12px;border:1px solid var(--omega-border);border-radius:10px;background:rgba(255,255,255,.015)}}
  .nw-info{{display:flex;flex-direction:column;gap:3px;min-width:190px}}
  .nw-info small{{color:var(--omega-text-muted);font-size:.78rem}}
  .nw-controls{{display:flex;gap:8px;align-items:center;flex-wrap:wrap}}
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
      <h1>👁️ <span data-en="LAN Network Watch" data-es="Vigía de Red LAN">LAN Network Watch</span></h1>
      <p data-en="RFC1918 local network inventory, ARP/neighbor table and unknown MAC detection" data-es="Inventario de red local RFC1918, tabla ARP/vecinos y detección de MACs desconocidas"></p>
    </div>
    <button id="scanBtn" class="omega-btn" type="button">🔎 <span data-en="Scan LAN" data-es="Escanear LAN">Scan LAN</span></button>
  </header>

  <main class="omega-main">
    <section class="omega-card">
      <div id="summary" class="nw-summary"></div>
      <div id="devicesList" style="display:flex;flex-direction:column;gap:10px"></div>
    </section>
  </main>
</div>
<script src="shared/common.js"></script>
<script>
const lang = OmegaUI.getLang("{lang}");
const SERVER_NAME = {server_name_js};
document.documentElement.lang = lang;
document.title = SERVER_NAME + " · " + (lang === "es" ? "Vigía de Red LAN" : "LAN Network Watch");
document.getElementById("lang-" + lang).classList.add("active");
document.getElementById("lang-en").addEventListener("click", () => OmegaUI.setLang("en"));
document.getElementById("lang-es").addEventListener("click", () => OmegaUI.setLang("es"));
document.querySelectorAll("[data-en]").forEach(el => el.textContent = el.getAttribute("data-" + lang));
function esc(s){{return String(s||"").replace(/[&<>"']/g,m=>({{"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}}[m]));}}
const NET_ERR = lang === "es" ? "Error de red" : "Network error";

function renderScan(d) {{
  const na = lang === "es" ? "No disponible" : "Not available";
  const sum = document.getElementById("summary");
  sum.innerHTML = `
    <span class="omega-badge omega-badge--blue">${{lang==="es"?"Subred":"Subnet"}}: ${{esc(d.subnet || na)}}</span>
    <span class="omega-badge omega-badge--muted">${{lang==="es"?"Fuente":"Source"}}: ${{esc(d.available ? d.source : na)}}</span>
    <span class="omega-badge omega-badge--green">${{lang==="es"?"Detectados":"Detected"}}: ${{d.total || 0}}</span>
    <span class="omega-badge ${{d.unknown_count ? "omega-badge--amber" : "omega-badge--muted"}}">${{lang==="es"?"Desconocidos":"Unknown"}}: ${{d.unknown_count || 0}}</span>
  `;
  const box = document.getElementById("devicesList");
  if (!d.available) {{
    box.innerHTML = `<p style="color:var(--omega-text-muted)">${{lang==="es"?"Tabla ARP/vecinos no disponible en este entorno (posible restricción SELinux en Android sin root).":"ARP/neighbor table not available in this environment (likely Android SELinux restriction without root)."}}</p>`;
    return;
  }}
  if (!(d.devices || []).length) {{
    box.innerHTML = `<p style="color:var(--omega-text-muted)">${{lang==="es"?"No se encontraron vecinos activos en la subred privada.":"No active neighbors found on the private subnet."}}</p>`;
    return;
  }}
  box.innerHTML = d.devices.map(dev => {{
    const badge = dev.trusted
      ? `<span class="omega-badge omega-badge--green">${{lang==="es"?"Confiable":"Trusted"}}</span>`
      : `<span class="omega-badge omega-badge--amber">${{lang==="es"?"Desconocido":"Unknown"}}</span>`;
    return `<div class="nw-row">
      <div class="nw-info">
        <strong>${{esc(dev.label || dev.ip)}} ${{badge}}</strong>
        <small>IP: ${{esc(dev.ip)}} · MAC: ${{esc(dev.mac)}} · ${{esc(dev.interface)}} (${{esc(dev.state)}})</small>
      </div>
      <div class="nw-controls">
        ${{dev.trusted
          ? `<button type="button" class="omega-btn omega-btn--ghost" data-action="untrust" data-mac="${{esc(dev.mac)}}">${{lang==="es"?"Marcar desconocido":"Untrust"}}</button>`
          : `<button type="button" class="omega-btn omega-btn--green" data-action="trust" data-mac="${{esc(dev.mac)}}" data-label="${{esc(dev.label || dev.ip)}}">${{lang==="es"?"Confiar / Etiquetar":"Trust / Label"}}</button>`}}
      </div>
    </div>`;
  }}).join("");
}}

function loadScan() {{
  OmegaUI.apiFetch("api/devices").then(r => {{
    if (!r.ok) {{
      OmegaUI.toast((r.data && r.data.error) || NET_ERR);
      return;
    }}
    renderScan(r.data);
  }}).catch(() => OmegaUI.toast(NET_ERR));
}}

function runScan(active) {{
  const btn = document.getElementById("scanBtn");
  btn.disabled = true;
  OmegaUI.toast(lang === "es" ? "Escaneando red local..." : "Scanning local network...");
  OmegaUI.apiFetch("api/scan", {{method: "POST", body: JSON.stringify({{active_sweep: !!active}})}})
    .then(r => {{
      if (r.ok) {{
        renderScan(r.data);
        OmegaUI.toast(lang === "es" ? "Escaneo completado" : "Scan completed");
      }} else {{
        OmegaUI.toast((r.data && r.data.error) || (lang === "es" ? "Error al escanear" : "Scan failed"));
      }}
    }})
    .catch(() => OmegaUI.toast(NET_ERR))
    .finally(() => {{ btn.disabled = false; }});
}}

function trustPrompt(mac, fallback) {{
  const label = window.prompt(lang === "es" ? "Etiqueta para este dispositivo:" : "Label for this device:", fallback || "");
  if (label === null) return;
  setTrust(mac, true, label);
}}

function setTrust(mac, trusted, label) {{
  OmegaUI.apiFetch("api/devices/trust", {{method: "POST", body: JSON.stringify({{mac, trusted, label}})}})
    .then(r => {{
      if (r.ok) {{
        OmegaUI.toast(lang === "es" ? "Actualizado" : "Updated");
        loadScan();
      }} else {{
        OmegaUI.toast((r.data && r.data.error) || (lang === "es" ? "Error al actualizar" : "Update failed"));
      }}
    }})
    .catch(() => OmegaUI.toast(NET_ERR));
}}

document.getElementById("scanBtn").addEventListener("click", () => runScan(true));
document.getElementById("devicesList").addEventListener("click", ev => {{
  const btn = ev.target.closest("button[data-action]");
  if (!btn) return;
  const mac = btn.dataset.mac || "";
  if (btn.dataset.action === "untrust") {{
    setTrust(mac, false, "");
  }} else if (btn.dataset.action === "trust") {{
    trustPrompt(mac, btn.dataset.label || "");
  }}
}});

loadScan();
</script>
</body>
</html>"""


class NetwatchHandler(OmegaRequestHandler):
    def _paths(self) -> OmegaPaths:
        return getattr(self.server, "omega_paths", resolve_paths())

    def _cfg(self) -> dict[str, Any]:
        return load_config(self._paths())

    def do_GET(self) -> None:
        path = urlsplit(self.path).path
        if serve_shared_asset(self, path):
            return
        paths = self._paths()
        cfg = self._cfg()
        if not enforce_hub_auth(self, paths=paths, is_api=path.startswith("/api/")):
            return
        if path in ("/", "/index.html"):
            send_panel_html(self, _render_html(cfg))
            return
        if path == "/api/devices":
            self.send_json(200, scan_lan_devices(cfg, paths, active_sweep=False))
            return
        self.send_json(404, {"error": "Not found."})

    def do_POST(self) -> None:
        path = urlsplit(self.path).path
        paths = self._paths()
        cfg = self._cfg()
        if not enforce_hub_auth(self, paths=paths, is_api=True):
            return
        if not hub_origin_ok(self, expected_hub_origin(cfg)):
            self.send_json(403, {"error": "Origin mismatch."})
            return
        if path == "/api/scan":
            body, status, err = self.read_json_body(max_bytes=2048)
            if body is None:
                self.send_json(status, {"error": err})
                return
            res = scan_lan_devices(cfg, paths, active_sweep=bool(body.get("active_sweep", False)))
            self.send_json(200, res)
            return
        if path == "/api/devices/trust":
            body, status, err = self.read_json_body(max_bytes=2048)
            if body is None:
                self.send_json(status, {"error": err})
                return
            try:
                entry = set_device_trust(
                    str(body.get("mac") or ""),
                    trusted=bool(body.get("trusted", True)),
                    label=str(body.get("label") or ""),
                    paths=paths,
                )
            except ValueError as exc:
                self.send_json(400, {"error": str(exc)})
                return
            self.send_json(200, {"ok": True, "device": entry})
            return
        self.send_json(404, {"error": "Not found."})


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    port = int(args[0]) if args and args[0].isdigit() else None
    run_loopback_server(NetwatchHandler, module_id="netwatch", default_port=8097, port_override=port)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
