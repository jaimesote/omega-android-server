"""Hosts & Wake-on-LAN module (M3 + M8 hardening): distinct create/edit, unique slugs & stdlib UDP WoL."""

from __future__ import annotations

import html
import json
import re
import socket
import subprocess
import sys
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
from omega_server.core.network import compute_broadcast, is_private_lan_ip, send_wake_on_lan
from omega_server.core.notifier import Notifier
from omega_server.core.server import OmegaRequestHandler
from omega_server.core.web_panel import (
    enforce_hub_auth,
    localized_panel_title,
    run_loopback_server,
    send_panel_html,
    serve_shared_asset,
)

SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
MAC_RE = re.compile(r"^([0-9A-Fa-f]{2}[:\-]){5}[0-9A-Fa-f]{2}$")
USER_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")


def hosts_file(paths: OmegaPaths) -> Path:
    return paths.config_dir / "hosts.json"


def normalize_mac(mac: str) -> str:
    raw = str(mac or "").strip()
    if not MAC_RE.fullmatch(raw):
        raise ValueError("Invalid MAC address (expected AA:BB:CC:DD:EE:FF).")
    return raw.replace("-", ":").upper()


def _base_slug(name: str) -> str:
    slug = re.sub(r"[^a-z0-9_-]+", "-", name.lower()).strip("-_")[:32]
    if not slug or not slug[0].isalnum():
        slug = f"host-{slug}"[:32].rstrip("-_")
    return slug or "host"


def _allocate_unique_slug(base_slug: str, existing_ids: set[str]) -> str:
    if base_slug not in existing_ids:
        return base_slug
    for idx in range(2, 1000):
        suffix = f"-{idx}"
        cand = f"{base_slug[: 32 - len(suffix)].rstrip('-_')}{suffix}"
        if cand not in existing_ids and SLUG_RE.fullmatch(cand):
            return cand
    raise ValueError("Could not allocate unique host identifier.")


def validate_host_entry(raw: dict[str, Any], *, forced_id: str | None = None) -> dict[str, Any]:
    """Validate and normalize a LAN host record (strictly RFC1918 private IPs)."""
    if not isinstance(raw, dict):
        raise ValueError("Host entry must be a JSON object.")

    name = str(raw.get("name") or "").strip()
    if not name or len(name) > 64:
        raise ValueError("Host name is required (1-64 chars).")

    raw_id = (forced_id if forced_id is not None else str(raw.get("id") or "")).strip().lower()
    if not raw_id:
        raw_id = _base_slug(name)
    if not SLUG_RE.fullmatch(raw_id):
        raise ValueError("Host id must match ^[a-z0-9][a-z0-9_-]{0,31}$.")

    ip = str(raw.get("ip") or "").strip()
    if not is_private_lan_ip(ip):
        raise ValueError("Host IP must be a valid RFC1918 private LAN IPv4 address.")

    mac = normalize_mac(str(raw.get("mac") or ""))

    probe_port = raw.get("probe_port", 22)
    try:
        probe_port_int = int(probe_port)
    except (TypeError, ValueError) as exc:
        raise ValueError("probe_port must be an integer (1-65535).") from exc
    if not (1 <= probe_port_int <= 65535):
        raise ValueError("probe_port must be between 1 and 65535.")

    wol_port = raw.get("wol_port", 9)
    try:
        wol_port_int = int(wol_port)
    except (TypeError, ValueError) as exc:
        raise ValueError("wol_port must be an integer (1-65535).") from exc
    if not (1 <= wol_port_int <= 65535):
        raise ValueError("wol_port must be between 1 and 65535.")

    notes = str(raw.get("notes") or "").strip()[:160]
    ssh_user = str(raw.get("ssh_user") or "").strip()
    if ssh_user and not USER_RE.fullmatch(ssh_user):
        raise ValueError("ssh_user must be a valid POSIX username.")

    return {
        "id": raw_id,
        "name": name,
        "ip": ip,
        "mac": mac,
        "probe_port": probe_port_int,
        "wol_port": wol_port_int,
        "ssh_user": ssh_user,
        "notes": notes,
    }


def load_hosts(paths: OmegaPaths | None = None) -> list[dict[str, Any]]:
    p = paths or resolve_paths()
    raw = load_json_safe(hosts_file(p), default={"hosts": []})
    items = raw.get("hosts") if isinstance(raw, dict) else raw
    if not isinstance(items, list):
        return []
    valid: list[dict[str, Any]] = []
    for item in items:
        try:
            valid.append(validate_host_entry(item))
        except ValueError:
            continue
    return valid


def save_hosts(hosts: list[dict[str, Any]], paths: OmegaPaths | None = None) -> None:
    p = paths or resolve_paths()
    p.ensure_dirs()
    cleaned = [validate_host_entry(h) for h in hosts]
    atomic_write_json(hosts_file(p), {"schema_version": 1, "hosts": cleaned}, mode=0o600)


def create_host(entry: dict[str, Any], paths: OmegaPaths | None = None) -> dict[str, Any]:
    """Create a new LAN host with guaranteed unique ID — NEVER silently overwrites an existing host."""
    p = paths or resolve_paths()
    hosts = load_hosts(p)
    existing_ids = {h["id"] for h in hosts}

    explicit_id = str(entry.get("id") or "").strip().lower() if isinstance(entry, dict) else ""
    if explicit_id:
        if explicit_id in existing_ids:
            raise FileExistsError(f"Host id '{explicit_id}' already exists; use update/PUT to edit it.")
        validated = validate_host_entry(entry, forced_id=explicit_id)
    else:
        prelim = validate_host_entry(entry)
        unique_id = _allocate_unique_slug(prelim["id"], existing_ids)
        validated = validate_host_entry(entry, forced_id=unique_id)

    hosts.append(validated)
    save_hosts(hosts, p)
    return validated


def update_host(host_id: str, entry: dict[str, Any], paths: OmegaPaths | None = None) -> dict[str, Any]:
    """Explicitly edit an existing LAN host by its stable ID while preserving omitted optional fields."""
    if not isinstance(entry, dict):
        raise ValueError("Host entry must be a JSON object.")
    p = paths or resolve_paths()
    hosts = load_hosts(p)
    for idx, existing in enumerate(hosts):
        if existing["id"] == host_id:
            merged = dict(entry)
            if "wol_port" not in merged:
                merged["wol_port"] = existing.get("wol_port", 9)
            if "ssh_user" not in merged:
                merged["ssh_user"] = existing.get("ssh_user", "")
            validated = validate_host_entry(merged, forced_id=host_id)
            hosts[idx] = validated
            save_hosts(hosts, p)
            return validated
    raise KeyError(f"Host id '{host_id}' not found.")


def upsert_host(entry: dict[str, Any], paths: OmegaPaths | None = None) -> dict[str, Any]:
    """Safe wrapper: updates ONLY when an explicit existing `id` is provided; otherwise creates with unique slug."""
    p = paths or resolve_paths()
    explicit_id = str(entry.get("id") or "").strip().lower() if isinstance(entry, dict) else ""
    if explicit_id and any(h["id"] == explicit_id for h in load_hosts(p)):
        return update_host(explicit_id, entry, p)
    return create_host(entry, p)


def delete_host(host_id: str, paths: OmegaPaths | None = None) -> bool:
    p = paths or resolve_paths()
    hosts = load_hosts(p)
    remaining = [h for h in hosts if h["id"] != host_id]
    if len(remaining) == len(hosts):
        return False
    save_hosts(remaining, p)
    return True


def probe_host(host: dict[str, Any], *, timeout: float = 0.8) -> dict[str, Any]:
    """Check reachability using non-root TCP connect first, with bounded ping fallback."""
    ip = str(host.get("ip") or "")
    port = int(host.get("probe_port") or 22)
    if not is_private_lan_ip(ip):
        return {"online": False, "method": "rejected_non_private"}

    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return {"online": True, "method": f"tcp:{port}"}
    except ConnectionRefusedError:
        return {"online": True, "method": f"tcp_rst:{port}"}
    except OSError:
        pass

    try:
        proc = subprocess.run(
            ["ping", "-c", "1", "-W", "1", ip],
            capture_output=True,
            text=True,
            timeout=2.0,
        )
        if proc.returncode == 0:
            return {"online": True, "method": "icmp"}
    except (OSError, subprocess.SubprocessError):
        pass

    return {"online": False, "method": "timeout"}


def wake_host_by_id(
    host_id: str,
    *,
    cfg: dict[str, Any] | None = None,
    paths: OmegaPaths | None = None,
    broadcast_override: str | None = None,
) -> tuple[bool, str]:
    p = paths or resolve_paths()
    c = cfg if cfg is not None else load_config(p)
    hosts = load_hosts(p)
    target = next((h for h in hosts if h["id"] == host_id), None)
    if target is None:
        return False, f"Unknown host id: {host_id}"

    broadcast = broadcast_override or "255.255.255.255"
    if not broadcast_override:
        subnet = str((c.get("network") or {}).get("lan_subnet") or "").strip()
        if subnet:
            try:
                broadcast = compute_broadcast(subnet)
            except ValueError:
                broadcast = "255.255.255.255"

    ok, msg = send_wake_on_lan(target["mac"], broadcast=broadcast, port=int(target.get("wol_port") or 9))
    if ok:
        Notifier(p).send(f"Wake-on-LAN sent to {target['name']} ({target['mac']} via {broadcast}).")
    return ok, msg


def _render_html(cfg: dict[str, Any]) -> str:
    lang = normalize_lang(cfg.get("language"))
    server_name_raw = str(cfg.get("server_name") or "Omega Server")
    server_name_js = json.dumps(server_name_raw).replace("<", "\\u003c")
    page_title = localized_panel_title(cfg, "Hosts & Wake-on-LAN", "Equipos y Wake-on-LAN")
    ph_name = "Estación" if lang == "es" else "Workstation"
    ph_notes = "PC escritorio" if lang == "es" else "Desk PC"
    return f"""<!DOCTYPE html>
<html lang="{lang}">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>{page_title}</title>
<link rel="stylesheet" href="shared/theme.css">
<style>
  .host-meta{{display:flex;gap:12px;flex-wrap:wrap;font-size:.8rem;color:var(--omega-text-muted);background:rgba(0,0,0,.22);padding:8px 10px;border-radius:8px}}
  .host-meta strong{{color:var(--omega-text)}}
  .host-actions{{display:flex;gap:8px;flex-wrap:wrap}}
  .host-actions button{{flex:1;min-width:86px}}
  label.fld{{display:flex;flex-direction:column;gap:4px;font-size:.78rem;color:var(--omega-text-muted);min-width:0}}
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
      <h1>⚡ <span data-en="Hosts & Wake-on-LAN" data-es="Equipos y Wake-on-LAN">Hosts &amp; Wake-on-LAN</span></h1>
      <p data-en="Manage LAN devices and send Wake-on-LAN magic packets (RFC1918 private IPs only)" data-es="Gestiona equipos de la red local y envía paquetes Wake-on-LAN (solo IPs privadas RFC1918)"></p>
    </div>
    <button id="probeAllBtn" class="omega-btn omega-btn--ghost" type="button">🔄 <span data-en="Probe All" data-es="Comprobar todos">Probe All</span></button>
  </header>

  <main class="omega-main">
    <section class="omega-card">
      <div class="omega-card-header">
        <strong id="formTitle" data-en="Add LAN Host" data-es="Añadir equipo LAN">Add LAN Host</strong>
        <button id="cancelEditBtn" class="omega-btn omega-btn--ghost" type="button" hidden data-en="Cancel edit" data-es="Cancelar edición">Cancel edit</button>
      </div>
      <form id="hostForm" class="form-grid">
        <input id="fEditId" type="hidden" value="">
        <label class="fld"><span data-en="Name" data-es="Nombre">Name</span><input id="fName" class="omega-input" required maxlength="64" placeholder="{html.escape(ph_name)}" data-ph-en="Workstation" data-ph-es="Estación"></label>
        <label class="fld"><span data-en="Private IP (RFC1918)" data-es="IP Privada (RFC1918)">Private IP</span><input id="fIp" class="omega-input" required placeholder="192.168.1.50"></label>
        <label class="fld"><span>MAC</span><input id="fMac" class="omega-input" required placeholder="AA:BB:CC:DD:EE:FF"></label>
        <label class="fld"><span data-en="TCP Probe Port" data-es="Puerto TCP de prueba">TCP Probe Port</span><input id="fPort" class="omega-input" type="number" min="1" max="65535" value="22"></label>
        <label class="fld"><span data-en="Notes (optional)" data-es="Notas (opcional)">Notes</span><input id="fNotes" class="omega-input" maxlength="160" placeholder="{html.escape(ph_notes)}" data-ph-en="Desk PC" data-ph-es="PC escritorio"></label>
        <div style="display:flex;align-items:flex-end"><button id="saveBtn" class="omega-btn" type="submit" style="width:100%" data-en="Create Host" data-es="Crear equipo">Create Host</button></div>
      </form>
    </section>

    <div id="hostsGrid" class="omega-grid"></div>
  </main>
</div>
<script src="shared/common.js"></script>
<script>
const lang = OmegaUI.getLang("{lang}");
const SERVER_NAME = {server_name_js};
const NET_ERR = lang === "es" ? "Error de red" : "Network error";
document.documentElement.lang = lang;
document.title = SERVER_NAME + " · " + (lang === "es" ? "Equipos y Wake-on-LAN" : "Hosts & Wake-on-LAN");
document.getElementById("lang-" + lang).classList.add("active");
document.getElementById("lang-en").addEventListener("click", () => OmegaUI.setLang("en"));
document.getElementById("lang-es").addEventListener("click", () => OmegaUI.setLang("es"));
document.querySelectorAll("[data-en]").forEach(el => el.textContent = el.getAttribute("data-" + lang));
document.querySelectorAll("[data-ph-en]").forEach(el => {{ el.placeholder = el.getAttribute("data-ph-" + lang) || el.placeholder; }});
function esc(s){{return String(s||"").replace(/[&<>"']/g,m=>({{"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}}[m]));}}

let currentHosts = [];

function renderHosts() {{
  const grid = document.getElementById("hostsGrid");
  if (!currentHosts.length) {{
    grid.innerHTML = `<div class="omega-card"><p style="color:var(--omega-text-muted)">${{lang==="es"?"No hay equipos configurados todavía. Añade uno arriba con su IP privada y dirección MAC.":"No LAN hosts configured yet. Add one above with its private IP and MAC address."}}</p></div>`;
    return;
  }}
  const delAria = lang === "es" ? "Eliminar equipo" : "Delete host";
  grid.innerHTML = currentHosts.map(h => {{
    const st = h.status;
    const badge = !st
      ? `<span class="omega-badge omega-badge--muted">${{lang==="es"?"Sin comprobar":"Not checked"}}</span>`
      : (st.online
          ? `<span class="omega-badge omega-badge--green">${{lang==="es"?"En línea":"Online"}} (${{esc(st.method)}})</span>`
          : `<span class="omega-badge omega-badge--red">${{lang==="es"?"Sin respuesta":"Offline"}}</span>`);
    return `<div class="omega-card">
      <div class="omega-card-header"><strong>🖥️ ${{esc(h.name)}}</strong>${{badge}}</div>
      ${{h.notes ? `<p style="font-size:.82rem;color:var(--omega-text-muted)">${{esc(h.notes)}}</p>` : ""}}
      <div class="host-meta">
        <span>ID: <strong>${{esc(h.id)}}</strong></span>
        <span>IP: <strong>${{esc(h.ip)}}</strong></span>
        <span>MAC: <strong>${{esc(h.mac)}}</strong></span>
        <span>TCP: <strong>:${{h.probe_port}}</strong></span>
      </div>
      <div class="host-actions">
        <button type="button" class="omega-btn omega-btn--green" data-action="wake" data-id="${{esc(h.id)}}">⚡ ${{lang==="es"?"Despertar":"Wake"}}</button>
        <button type="button" class="omega-btn omega-btn--ghost" data-action="probe" data-id="${{esc(h.id)}}">🔎 ${{lang==="es"?"Estado":"Probe"}}</button>
        <button type="button" class="omega-btn omega-btn--ghost" data-action="edit" data-id="${{esc(h.id)}}">✏️ ${{lang==="es"?"Editar":"Edit"}}</button>
        <button type="button" class="omega-btn omega-btn--red" data-action="delete" data-id="${{esc(h.id)}}" aria-label="${{esc(delAria + ' ' + h.name)}}" title="${{esc(delAria)}}">🗑️</button>
      </div>
    </div>`;
  }}).join("");
}}

function startEdit(id) {{
  const h = currentHosts.find(x => x.id === id);
  if (!h) return;
  document.getElementById("fEditId").value = h.id;
  document.getElementById("fName").value = h.name;
  document.getElementById("fIp").value = h.ip;
  document.getElementById("fMac").value = h.mac;
  document.getElementById("fPort").value = String(h.probe_port || 22);
  document.getElementById("fNotes").value = h.notes || "";
  document.getElementById("formTitle").textContent = (lang==="es" ? "Editando equipo: " : "Editing host: ") + h.id;
  document.getElementById("saveBtn").textContent = lang==="es" ? "Guardar cambios" : "Save changes";
  document.getElementById("cancelEditBtn").hidden = false;
}}

function cancelEdit() {{
  document.getElementById("fEditId").value = "";
  document.getElementById("hostForm").reset();
  document.getElementById("fPort").value = "22";
  document.getElementById("formTitle").textContent = lang==="es" ? "Añadir equipo LAN" : "Add LAN Host";
  document.getElementById("saveBtn").textContent = lang==="es" ? "Crear equipo" : "Create Host";
  document.getElementById("cancelEditBtn").hidden = true;
}}

function loadHosts(probe) {{
  const url = probe ? "api/hosts?probe=1" : "api/hosts";
  OmegaUI.apiFetch(url).then(res => {{
    if (!res.ok) {{
      OmegaUI.toast((res.data && res.data.error) || NET_ERR);
      return;
    }}
    currentHosts = res.data.hosts || [];
    renderHosts();
  }}).catch(() => OmegaUI.toast(NET_ERR));
}}

function saveHost(ev) {{
  ev.preventDefault();
  const editId = document.getElementById("fEditId").value.trim();
  const payload = {{
    name: document.getElementById("fName").value.trim(),
    ip: document.getElementById("fIp").value.trim(),
    mac: document.getElementById("fMac").value.trim(),
    probe_port: Number(document.getElementById("fPort").value || 22),
    notes: document.getElementById("fNotes").value.trim()
  }};
  const url = editId ? ("api/hosts/" + encodeURIComponent(editId)) : "api/hosts";
  const method = editId ? "PUT" : "POST";
  OmegaUI.apiFetch(url, {{method, body: JSON.stringify(payload)}}).then(res => {{
    if (res.ok) {{
      cancelEdit();
      OmegaUI.toast(editId ? (lang==="es"?"Equipo actualizado":"Host updated") : (lang==="es"?"Equipo creado":"Host created"));
      loadHosts(false);
    }} else {{
      OmegaUI.toast((res.data && res.data.error) || "Error");
    }}
  }}).catch(() => OmegaUI.toast(NET_ERR));
}}

function wakeHost(id) {{
  OmegaUI.apiFetch("api/hosts/" + encodeURIComponent(id) + "/wake", {{method: "POST", body: "{{}}"}})
    .then(res => OmegaUI.toast((res.data && (res.data.message || res.data.error)) || (res.ok ? "Done" : "Error")))
    .catch(() => OmegaUI.toast(NET_ERR));
}}

function probeHost(id) {{
  OmegaUI.apiFetch("api/hosts/" + encodeURIComponent(id) + "/probe", {{method: "POST", body: "{{}}"}})
    .then(res => {{
      if (!res.ok) {{
        OmegaUI.toast((res.data && res.data.error) || (lang === "es" ? "Error al comprobar" : "Probe failed"));
        return;
      }}
      const st = res.data.status || {{}};
      const target = currentHosts.find(x => x.id === id);
      if (target) {{
        target.status = st;
        renderHosts();
      }}
      OmegaUI.toast((st.online ? (lang==="es"?"En línea":"Online") : (lang==="es"?"Sin respuesta":"Offline")) + " (" + (st.method||"") + ")");
    }})
    .catch(() => OmegaUI.toast(NET_ERR));
}}

function delHost(id) {{
  const target = currentHosts.find(x => x.id === id);
  const label = target ? target.name : id;
  const confirmMsg = lang === "es"
    ? `¿Eliminar el equipo "${{label}}"?`
    : `Delete host "${{label}}"?`;
  if (!window.confirm(confirmMsg)) return;
  OmegaUI.apiFetch("api/hosts/" + encodeURIComponent(id), {{method: "DELETE"}}).then(res => {{
    if (res.ok) {{
      OmegaUI.toast(lang==="es"?"Equipo eliminado":"Host removed");
      loadHosts(false);
    }} else {{
      OmegaUI.toast((res.data && res.data.error) || "Error");
    }}
  }}).catch(() => OmegaUI.toast(NET_ERR));
}}

document.getElementById("probeAllBtn").addEventListener("click", () => loadHosts(true));
document.getElementById("cancelEditBtn").addEventListener("click", cancelEdit);
document.getElementById("hostForm").addEventListener("submit", saveHost);
document.getElementById("hostsGrid").addEventListener("click", ev => {{
  const btn = ev.target.closest("button[data-action]");
  if (!btn) return;
  const id = btn.dataset.id || "";
  const action = btn.dataset.action;
  if (action === "wake") wakeHost(id);
  else if (action === "probe") probeHost(id);
  else if (action === "edit") startEdit(id);
  else if (action === "delete") delHost(id);
}});

loadHosts(false);
</script>
</body>
</html>"""


class HostsHandler(OmegaRequestHandler):
    def _paths(self) -> OmegaPaths:
        return getattr(self.server, "omega_paths", resolve_paths())

    def _cfg(self) -> dict[str, Any]:
        return load_config(self._paths())

    def do_GET(self) -> None:
        parsed = urlsplit(self.path)
        path = parsed.path
        if serve_shared_asset(self, path):
            return
        paths = self._paths()
        cfg = self._cfg()
        if not enforce_hub_auth(self, paths=paths, is_api=path.startswith("/api/")):
            return
        if path in ("/", "/index.html"):
            send_panel_html(self, _render_html(cfg))
            return
        if path == "/api/hosts":
            hosts = load_hosts(paths)
            do_probe = "probe=1" in (parsed.query or "")
            if do_probe and hosts:
                with ThreadPoolExecutor(max_workers=min(8, len(hosts))) as pool:
                    statuses = list(pool.map(probe_host, hosts))
                enriched = [{**h, "status": st} for h, st in zip(hosts, statuses)]
            else:
                enriched = hosts
            self.send_json(200, {"hosts": enriched})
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

        if path == "/api/hosts":
            body, status, err = self.read_json_body(max_bytes=8192)
            if body is None:
                self.send_json(status, {"error": err})
                return
            try:
                saved = create_host(body, paths)
            except FileExistsError as exc:
                self.send_json(409, {"error": str(exc)})
                return
            except ValueError as exc:
                self.send_json(400, {"error": str(exc)})
                return
            self.send_json(201, {"ok": True, "host": saved})
            return

        parts = [p for p in path.split("/") if p]
        if len(parts) == 4 and parts[0] == "api" and parts[1] == "hosts":
            host_id, action = parts[2], parts[3]
            if action == "wake":
                ok, msg = wake_host_by_id(host_id, cfg=cfg, paths=paths)
                self.send_json(200 if ok else 400, {"ok": ok, "message": msg})
                return
            if action == "probe":
                target = next((h for h in load_hosts(paths) if h["id"] == host_id), None)
                if target is None:
                    self.send_json(404, {"error": "Host not found."})
                    return
                self.send_json(200, {"ok": True, "status": probe_host(target)})
                return
        self.send_json(404, {"error": "Not found."})

    def do_PUT(self) -> None:
        path = urlsplit(self.path).path
        paths = self._paths()
        cfg = self._cfg()
        if not enforce_hub_auth(self, paths=paths, is_api=True):
            return
        if not hub_origin_ok(self, expected_hub_origin(cfg)):
            self.send_json(403, {"error": "Origin mismatch."})
            return
        parts = [p for p in path.split("/") if p]
        if len(parts) == 3 and parts[0] == "api" and parts[1] == "hosts":
            body, status, err = self.read_json_body(max_bytes=8192)
            if body is None:
                self.send_json(status, {"error": err})
                return
            try:
                updated = update_host(parts[2], body, paths)
            except KeyError as exc:
                self.send_json(404, {"error": str(exc)})
                return
            except ValueError as exc:
                self.send_json(400, {"error": str(exc)})
                return
            self.send_json(200, {"ok": True, "host": updated})
            return
        self.send_json(404, {"error": "Not found."})

    def do_DELETE(self) -> None:
        path = urlsplit(self.path).path
        paths = self._paths()
        cfg = self._cfg()
        if not enforce_hub_auth(self, paths=paths, is_api=True):
            return
        if not hub_origin_ok(self, expected_hub_origin(cfg)):
            self.send_json(403, {"error": "Origin mismatch."})
            return
        parts = [p for p in path.split("/") if p]
        if len(parts) == 3 and parts[0] == "api" and parts[1] == "hosts":
            if delete_host(parts[2], paths):
                self.send_json(200, {"ok": True})
            else:
                self.send_json(404, {"error": "Host not found."})
            return
        self.send_json(404, {"error": "Not found."})


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    port = int(args[0]) if args and args[0].isdigit() else None
    run_loopback_server(HostsHandler, module_id="hosts", default_port=8085, port_override=port)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
