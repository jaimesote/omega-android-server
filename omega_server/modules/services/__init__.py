"""Service & Port Manager + Hub SSO v2 session issuer (127.0.0.1:8080)."""

from __future__ import annotations

import html
import json
import os
import shutil
import subprocess
import sys
import time
from typing import Any
from urllib.parse import urlsplit

from omega_server.core.auth import (
    expected_hub_origin,
    has_pin,
    hub_gate,
    hub_origin_ok,
    issue_hub_token,
    make_hub_clear_cookie,
    make_hub_set_cookie,
    read_hub_secrets,
    verify_pin,
)
from omega_server.core.config import OmegaPaths, load_config, resolve_paths
from omega_server.core.i18n import normalize_lang
from omega_server.core.network import can_bind_port, is_port_in_use
from omega_server.core.process import (
    find_binary_pids,
    find_module_pids,
    is_manually_stopped,
    named_lock,
    read_process_rss_mb,
    set_manual_stop,
    spawn_module,
    terminate_pids,
)
from omega_server.core.registry import MODULES, MODULES_BY_ID, enabled_modules, module_port
from omega_server.core.server import OmegaRequestHandler
from omega_server.core.web_panel import (
    enforce_hub_auth,
    localized_panel_title,
    run_loopback_server,
    send_panel_html,
    serve_shared_asset,
)
from omega_server.modules.adguard import (
    adguard_status,
    find_adguard_binary,
    find_adguard_binary_pids,
    start_adguard_binary,
    stop_adguard_binary,
    sync_adguard_config,
    ensure_adguard_tls_cert,
)
from omega_server.modules.hub import caddy_env, resolve_hub_engine, write_hub_artifacts


def _service_pids(module_id: str, cfg: dict[str, Any], paths: OmegaPaths, *,
                  unknown: list[int] | None = None) -> list[int]:
    spec = MODULES_BY_ID.get(module_id)
    if spec is None or not spec.implemented:
        return []
    if module_id == "hub":
        caddy_pids = [pid for pid, _ in find_binary_pids("caddy", match_arg=str(paths.caddyfile))]
        py_pids = [pid for pid, _ in find_module_pids("omega_server.modules.hub.proxy", config_dir=paths.config_dir, unknown=unknown)]
        return sorted(set(caddy_pids + py_pids))
    if module_id == "adguard":
        proxy_pids = [pid for pid, _ in find_module_pids("omega_server.modules.adguard", config_dir=paths.config_dir, unknown=unknown)]
        bin_pids = find_adguard_binary_pids(paths)
        return sorted(set(proxy_pids + bin_pids))
    if spec.entrypoint:
        return [pid for pid, _ in find_module_pids(spec.entrypoint, config_dir=paths.config_dir, unknown=unknown, include_self=True)]
    return []


def find_all_instance_processes(cfg: dict[str, Any], paths: OmegaPaths, *,
                                unknown: list[int] | None = None) -> dict[str, list[int]]:
    """Scan ALL known modules (enabled OR disabled) for live processes belonging to THIS instance."""
    found: dict[str, list[int]] = {}
    for spec in MODULES:
        if not spec.implemented:
            continue
        pids = _service_pids(spec.id, cfg, paths, unknown=unknown)
        if pids:
            found[spec.id] = pids
    return found


def find_orphan_disabled_processes(cfg: dict[str, Any], paths: OmegaPaths) -> dict[str, list[int]]:
    """Return any module disabled in config.json that still has live processes belonging to this instance."""
    enabled_ids = {m.id for m in enabled_modules(cfg, only_implemented=True)}
    all_running = find_all_instance_processes(cfg, paths)
    return {mid: pids for mid, pids in all_running.items() if mid not in enabled_ids}


def service_status(module_id: str, cfg: dict[str, Any], paths: OmegaPaths) -> dict[str, Any]:
    spec = MODULES_BY_ID[module_id]
    port = module_port(cfg, module_id)
    pids = _service_pids(module_id, cfg, paths)
    lan_ip = (cfg.get("network") or {}).get("lan_ip") or "127.0.0.1"
    bind_host = lan_ip if module_id in ("hub", "adguard") else "127.0.0.1"
    port_open = is_port_in_use(port, bind_host) if port else False
    rss_values = [r for pid in pids if (r := read_process_rss_mb(pid)) is not None]
    rss_mb = round(sum(rss_values), 2) if rss_values else None
    manual_stop = is_manually_stopped(spec.id, paths)
    engine_label = resolve_hub_engine(cfg) if module_id == "hub" else ("python_tls" if module_id == "adguard" else "python")

    extra: dict[str, Any] = {}
    if module_id == "adguard":
        ag_st = adguard_status(cfg, paths, probe_dns=True)
        # NEVER declare AdGuard operational solely because the HTTPS proxy is listening!
        active = ag_st["overall_state"] == "operational"
        if active:
            op_state = "running"
        elif manual_stop and not ag_st["proxy"]["running"] and not ag_st["backend"]["running"]:
            op_state = "manual_stop"
        elif ag_st["overall_state"].startswith("degraded"):
            op_state = ag_st["overall_state"]
        else:
            op_state = "stopped"
        engine_label = f"{resolve_hub_engine(cfg)}+adguard_bin" if ag_st["installed"] else f"{resolve_hub_engine(cfg)}_proxy_only"
        extra["adguard"] = ag_st
    elif module_id == "telegram_bot":
        from omega_server.modules.telegram_bot import telegram_config_status
        tg_st = telegram_config_status(cfg, paths)
        active = bool(pids) and tg_st["configured"]
        if not tg_st["configured"]:
            op_state = "unconfigured"
        elif active:
            op_state = "running"
        elif manual_stop:
            op_state = "manual_stop"
        else:
            op_state = "stopped"
        extra["telegram"] = tg_st
    else:
        active = bool(pids) and (port_open if port else True)
        if active:
            op_state = "running"
        elif manual_stop:
            op_state = "manual_stop"
        else:
            op_state = "stopped"

    return {
        "id": spec.id,
        "name_en": spec.name_en,
        "name_es": spec.name_es,
        "desc_en": spec.desc_en,
        "desc_es": spec.desc_es,
        "icon": spec.icon,
        "category": spec.category,
        "port": port,
        "proxy_path": spec.proxy_path,
        "active": active,
        "operational_state": op_state,
        "port_open": port_open,
        "pids": pids,
        "rss_mb": rss_mb,
        "manual_stop": manual_stop,
        "engine": engine_label,
        **extra,
    }


def list_services_status(cfg: dict[str, Any], paths: OmegaPaths) -> list[dict[str, Any]]:
    return [service_status(mod.id, cfg, paths) for mod in enabled_modules(cfg, only_implemented=True)]


def start_service(module_id: str, cfg: dict[str, Any], paths: OmegaPaths) -> tuple[bool, str]:
    spec = MODULES_BY_ID.get(module_id)
    if spec is None:
        return False, f"Unknown module: {module_id}"
    if not spec.implemented:
        return False, f"Module '{module_id}' is planned for {spec.milestone} and not implemented yet."
    mod_cfg = (cfg.get("modules") or {}).get(module_id) or {}
    if not bool(mod_cfg.get("enabled", False)):
        return False, f"Module '{module_id}' is disabled in config.json (enable it first with: omega-ctl modules --enable {module_id})."

    with named_lock("service-control", paths):
        set_manual_stop(module_id, False, paths)

        if module_id == "telegram_bot":
            from omega_server.modules.telegram_bot import telegram_config_status
            tg_st = telegram_config_status(cfg, paths)
            if not tg_st["configured"]:
                return False, tg_st["reason"]

        if module_id == "adguard":
            sync_adguard_config(cfg, paths)
            ok_cert, _crt, _key, msg_cert = ensure_adguard_tls_cert(cfg, paths)
            if not ok_cert:
                return False, f"AdGuard TLS certificate failed: {msg_cert}"
            lan_ip = (cfg.get("network") or {}).get("lan_ip") or "127.0.0.1"
            port = module_port(cfg, "adguard")
            engine = resolve_hub_engine(cfg)
            proxy_msg = ""
            if engine == "caddy":
                proxy_msg = "HTTPS origin managed by Caddy"
            else:
                py_pids = [pid for pid, _ in find_module_pids("omega_server.modules.adguard", config_dir=paths.config_dir)]
                if not py_pids:
                    if port and (is_port_in_use(port, lan_ip) or not can_bind_port(port, lan_ip)):
                        return False, f"Port conflict: {lan_ip}:{port} is already in use by another process."
                    ag_proc = spawn_module("omega_server.modules.adguard", service_id="adguard", paths=paths, extra_args=[str(port)])
                    deadline = time.monotonic() + 6.0
                    while time.monotonic() < deadline and not is_port_in_use(port, lan_ip):
                        if ag_proc.poll() is not None:
                            return False, f"AdGuard isolated HTTPS proxy exited early with code {ag_proc.returncode} (see {paths.logs_dir / 'adguard.log'})."
                        time.sleep(0.15)
                    if not is_port_in_use(port, lan_ip):
                        return False, f"AdGuard isolated HTTPS proxy failed to open {lan_ip}:{port}."
                proxy_msg = f"isolated HTTPS proxy up on {lan_ip}:{port}"

            # Also manage the real AdGuardHome binary when installed
            if find_adguard_binary(paths) is not None:
                ok_bin, msg_bin = start_adguard_binary(cfg, paths)
                if not ok_bin:
                    return False, f"{proxy_msg}, but AdGuardHome binary failed: {msg_bin}"
                st_ag = adguard_status(cfg, paths, probe_dns=True)
                if st_ag["dns"]["operational"]:
                    return True, f"AdGuard operational ({proxy_msg}; {msg_bin}; DNS :{st_ag['dns']['port']} OK)."
                return False, f"AdGuard degraded ({proxy_msg}; {msg_bin}; DNS probe failed: {st_ag['dns'].get('probe_error')})."
            return True, f"AdGuard degraded (proxy_only): {proxy_msg}; AdGuardHome binary not installed so DNS is NOT active."

        st = service_status(module_id, cfg, paths)
        if st["active"]:
            return True, f"Module '{module_id}' is already running."

        port = module_port(cfg, module_id)
        lan_ip = (cfg.get("network") or {}).get("lan_ip") or "127.0.0.1"
        bind_host = lan_ip if module_id == "hub" else "127.0.0.1"
        if port and (is_port_in_use(port, bind_host) or not can_bind_port(port, bind_host)):
            return False, f"Port conflict: {bind_host}:{port} is already in use by another process."

        proc: subprocess.Popen | None = None
        if module_id == "hub":
            if read_hub_secrets(paths) is None:
                return False, "Hub keys missing or insecure permissions (fail-closed)."
            write_hub_artifacts(cfg, paths)
            engine = resolve_hub_engine(cfg)
            if engine == "caddy":
                caddy_bin = shutil.which("caddy")
                if not caddy_bin:
                    return False, "Configured hub_proxy_engine='caddy' but caddy binary is not installed."
                env = {**os.environ, **caddy_env(paths)}
                paths.ensure_dirs()
                with open(paths.logs_dir / "hub.log", "a", encoding="utf-8") as logf:
                    proc = subprocess.Popen(
                        [caddy_bin, "run", "--config", str(paths.caddyfile)],
                        stdin=subprocess.DEVNULL,
                        stdout=logf,
                        stderr=logf,
                        env=env,
                        start_new_session=True,
                        close_fds=True,
                    )
            else:
                proc = spawn_module("omega_server.modules.hub.proxy", service_id="hub", paths=paths, extra_args=[str(port)])
        elif spec.entrypoint:
            proc = spawn_module(spec.entrypoint, service_id=module_id, paths=paths, extra_args=[str(port)] if port else None)
        else:
            return False, f"Module '{module_id}' has no runnable entrypoint."

        deadline = time.monotonic() + 6.0
        while time.monotonic() < deadline:
            if proc is not None and proc.poll() is not None:
                return False, f"Module '{module_id}' exited early with code {proc.returncode} (see {paths.logs_dir / (module_id + '.log')})."
            if service_status(module_id, cfg, paths)["active"]:
                return True, f"Started '{module_id}' on {bind_host}:{port}." if port else f"Started '{module_id}'."
            time.sleep(0.15)
        return False, f"Module '{module_id}' did not start cleanly in time (see {paths.logs_dir / (module_id + '.log')})."


def stop_service(module_id: str, cfg: dict[str, Any], paths: OmegaPaths, *, mark_manual: bool = True) -> tuple[bool, str]:
    spec = MODULES_BY_ID.get(module_id)
    if spec is None:
        return False, f"Unknown module: {module_id}"
    with named_lock("service-control", paths):
        if mark_manual:
            set_manual_stop(module_id, True, paths)
        unknown: list[int] = []

        def scan():
            instances = find_module_pids(spec.entrypoint, config_dir=paths.config_dir,
                                         include_self=True, unknown=unknown) if spec.entrypoint else []
            if module_id == "hub":
                instances += find_binary_pids("caddy", match_arg=str(paths.caddyfile))
            return dict(instances)

        targets = scan()
        if scan() != targets or unknown:
            return False, f"Unable to confirm process identity for '{module_id}'."
        if module_id == "adguard":
            ok_bin, msg_bin = stop_adguard_binary(paths)
            if not ok_bin:
                return False, msg_bin
        if targets and not terminate_pids(list(targets), expected=targets):
            return False, f"Failed to terminate PIDs {list(targets)} for '{module_id}'."
        remaining = scan()
        if remaining or unknown or (module_id == "adguard" and find_adguard_binary_pids(paths)):
            return False, f"Cannot confirm clean stop of '{module_id}'."
        return True, f"Stopped '{module_id}'." if targets or module_id == "adguard" else f"Module '{module_id}' already stopped."


def stop_all_instance_services(
    cfg: dict[str, Any],
    paths: OmegaPaths,
    *,
    mark_manual: bool = True,
) -> tuple[bool, dict[str, Any]]:
    """Stop every enabled module AND any disabled-but-still-running orphan processes of THIS instance."""
    enabled_ids = [m.id for m in enabled_modules(cfg, only_implemented=True)]
    running_map = find_all_instance_processes(cfg, paths)
    all_targets = list(dict.fromkeys(enabled_ids + list(running_map.keys())))
    # Stop hub first, then backends/orphans
    all_targets = sorted(all_targets, key=lambda mid: 0 if mid == "hub" else 1)

    stopped: list[str] = []
    errors: list[str] = []
    for mid in all_targets:
        ok, msg = stop_service(mid, cfg, paths, mark_manual=mark_manual and (mid in enabled_ids))
        if ok:
            stopped.append(mid)
        else:
            errors.append(f"{mid}: {msg}")

    unknown: list[int] = []
    residual = find_all_instance_processes(cfg, paths, unknown=unknown)
    if unknown:
        errors.append(f"Cannot verify instance ownership for PIDs {unknown}")
    if residual:
        errors.append(f"Residual instance processes still running: {residual}")
    actually_stopped = [mid for mid in stopped if mid in running_map and mid not in residual]
    return len(errors) == 0 and not residual, {
        "stopped": stopped,
        "actually_stopped": actually_stopped,
        "was_running": sorted(running_map.keys()),
        "errors": errors,
        "residual": residual,
    }


def restart_service(module_id: str, cfg: dict[str, Any], paths: OmegaPaths) -> tuple[bool, str]:
    ok_stop, msg_stop = stop_service(module_id, cfg, paths, mark_manual=False)
    if not ok_stop:
        return False, msg_stop
    time.sleep(0.25)
    return start_service(module_id, cfg, paths)


def _render_html(cfg: dict[str, Any]) -> str:
    lang = normalize_lang(cfg.get("language"))
    server_name_raw = str(cfg.get("server_name") or "Omega Server")
    server_name_js = json.dumps(server_name_raw).replace("<", "\\u003c")
    page_title = localized_panel_title(cfg, "Service & Port Manager", "Gestor de Servicios y Puertos")
    refresh_aria = "Actualizar servicios" if lang == "es" else "Refresh services"
    return f"""<!DOCTYPE html>
<html lang="{lang}">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>{page_title}</title>
<link rel="stylesheet" href="shared/theme.css">
<style>
  .srv-meta{{display:flex;gap:12px;flex-wrap:wrap;font-size:.8rem;color:var(--omega-text-muted);background:rgba(0,0,0,.22);padding:8px 10px;border-radius:8px}}
  .srv-meta strong{{color:var(--omega-text)}}
  .srv-actions{{display:flex;gap:8px;flex-wrap:wrap;margin-top:4px}}
  .srv-actions button{{flex:1;min-width:84px}}
  .srv-diag{{font-size:.78rem;color:#fbbf24;background:rgba(245,158,11,.08);border:1px solid rgba(245,158,11,.3);border-radius:8px;padding:8px 10px}}
  .srv-orphans{{border-color:rgba(245,158,11,.45);background:rgba(245,158,11,.08)}}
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
      <h1>📡 <span data-en="Service & Port Manager" data-es="Gestor de Servicios y Puertos">Service &amp; Port Manager</span></h1>
      <p data-en="Control active modules, inspect live sockets and memory usage" data-es="Controla módulos activos, inspecciona sockets en vivo y uso de memoria"></p>
    </div>
    <button id="refreshBtn" class="omega-btn omega-btn--ghost" type="button" aria-label="{html.escape(refresh_aria)}" title="{html.escape(refresh_aria)}">🔄</button>
  </header>
  <main class="omega-main">
    <section id="orphansBanner" class="omega-card srv-orphans" hidden role="alert"></section>
    <div id="grid" class="omega-grid"></div>
  </main>
</div>
<script src="shared/common.js"></script>
<script>
const lang = OmegaUI.getLang("{lang}");
const SERVER_NAME = {server_name_js};
document.documentElement.lang = lang;
document.title = SERVER_NAME + " · " + (lang === "es" ? "Gestor de Servicios y Puertos" : "Service & Port Manager");
document.getElementById("lang-" + lang).classList.add("active");
document.getElementById("lang-en").addEventListener("click", () => OmegaUI.setLang("en"));
document.getElementById("lang-es").addEventListener("click", () => OmegaUI.setLang("es"));
document.querySelectorAll("[data-en]").forEach(el => el.textContent = el.getAttribute("data-" + lang));
const refreshBtn = document.getElementById("refreshBtn");
const refreshLabel = lang === "es" ? "Actualizar servicios" : "Refresh services";
refreshBtn.setAttribute("aria-label", refreshLabel);
refreshBtn.title = refreshLabel;

function esc(s){{return String(s||"").replace(/[&<>"']/g,m=>({{"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}}[m]));}}

let isLoading = false;
const pendingIds = new Set();

function renderOrphans(orphans) {{
  const banner = document.getElementById("orphansBanner");
  const entries = Object.entries(orphans || {{}}).filter(([, pids]) => Array.isArray(pids) && pids.length > 0);
  if (!entries.length) {{
    banner.hidden = true;
    banner.innerHTML = "";
    return;
  }}
  const heading = lang === "es"
    ? "⚠️ Procesos huérfanos de módulos desactivados detectados"
    : "⚠️ Orphan processes detected for disabled modules";
  const detail = entries.map(([mid, pids]) => `${{esc(mid)}} (PIDs: ${{esc(pids.join(", "))}})`).join(" · ");
  const hint = lang === "es"
    ? "Ejecuta omega-ctl supervise o omega-ctl stop para limpiarlos."
    : "Run omega-ctl supervise or omega-ctl stop to clean them up.";
  banner.innerHTML = `<strong>${{heading}}</strong><div style="font-size:.83rem">${{detail}}</div><small style="color:var(--omega-text-muted)">${{hint}}</small>`;
  banner.hidden = false;
}}

function formatDegradationNote(s) {{
  if (s.adguard && !s.active) {{
    const ag = s.adguard;
    const stateMap = {{
      degraded_no_binary: lang === "es" ? "Binario AdGuardHome no instalado (DNS inactivo)." : "AdGuardHome binary not installed (DNS inactive).",
      degraded_proxy_only: lang === "es" ? "Proxy HTTPS activo pero backend AdGuardHome detenido." : "HTTPS proxy running, but AdGuardHome backend is stopped.",
      degraded_dns_unreachable: lang === "es" ? "Backend activo pero la sonda DNS UDP falló." : "Backend running, but UDP DNS probe failed.",
      degraded_proxy_stopped: lang === "es" ? "Backend activo pero proxy HTTPS aislado detenido." : "Backend running, but isolated HTTPS proxy is stopped.",
      stopped: lang === "es" ? "Proxy HTTPS y binario AdGuardHome detenidos." : "HTTPS proxy and AdGuardHome binary are stopped."
    }};
    const parts = [stateMap[ag.overall_state] || ag.overall_state];
    if (ag.dns && ag.dns.probe_error && ag.overall_state === "degraded_dns_unreachable") {{
      parts.push(`DNS: ${{ag.dns.probe_error}}`);
    }}
    return `<div class="srv-diag">⚠️ ${{esc(parts.join(" "))}}</div>`;
  }}
  if (s.telegram && s.operational_state === "unconfigured") {{
    return `<div class="srv-diag">ℹ️ ${{esc(s.telegram.reason || "")}}</div>`;
  }}
  return "";
}}

function loadServices() {{
  if (isLoading) return;
  isLoading = true;
  OmegaUI.apiFetch("api/services").then(res => {{
    if (!res.ok) return;
    renderOrphans(res.data.orphans);
    const grid = document.getElementById("grid");
    const na = lang === "es" ? "No disponible" : "Not available";
    grid.innerHTML = (res.data.services || []).map(s => {{
      const name = lang === "es" ? s.name_es : s.name_en;
      const desc = lang === "es" ? s.desc_es : s.desc_en;
      const isBusy = pendingIds.has(s.id);
      let badge;
      if (s.active) {{
        badge = `<span class="omega-badge omega-badge--green">${{lang==="es"?"Activo":"Active"}}</span>`;
      }} else if ((s.operational_state || "").startsWith("degraded")) {{
        badge = `<span class="omega-badge omega-badge--amber">${{lang==="es"?"Degradado":"Degraded"}}</span>`;
      }} else if (s.operational_state === "unconfigured") {{
        badge = `<span class="omega-badge omega-badge--muted">${{lang==="es"?"Sin configurar":"Unconfigured"}}</span>`;
      }} else if (s.manual_stop) {{
        badge = `<span class="omega-badge omega-badge--amber">${{lang==="es"?"Parada manual":"Manual stop"}}</span>`;
      }} else {{
        badge = `<span class="omega-badge omega-badge--red">${{lang==="es"?"Detenido":"Stopped"}}</span>`;
      }}
      const portTxt = s.port ? `:${{s.port}}` : "—";
      const rssTxt = s.rss_mb != null ? `${{s.rss_mb}} MB` : na;
      const openLink = s.proxy_path ? `<a class="omega-badge omega-badge--blue" style="text-decoration:none" href="${{esc(s.proxy_path)}}">${{esc(s.proxy_path)}} ↗</a>` : "";
      const disableSelf = (s.id === "services" || s.id === "hub");
      const diagHtml = formatDegradationNote(s);
      return `<div class="omega-card">
        <div class="omega-card-header"><strong>${{esc(s.icon)}} ${{esc(name)}}</strong><span style="display:flex;gap:6px;align-items:center">${{openLink}}${{badge}}</span></div>
        <p style="font-size:.83rem;color:var(--omega-text-muted)">${{esc(desc)}}</p>
        ${{diagHtml}}
        <div class="srv-meta">
          <span>${{lang==="es"?"Puerto":"Port"}}: <strong>${{esc(portTxt)}}</strong></span>
          <span>PIDs: <strong>${{esc((s.pids||[]).join(",")||"—")}}</strong></span>
          <span>RAM: <strong>${{esc(rssTxt)}}</strong></span>
        </div>
        <div class="srv-actions">
          <button type="button" class="omega-btn omega-btn--green" data-id="${{esc(s.id)}}" data-action="start" ${{(s.active || isBusy)?"disabled":""}}>${{lang==="es"?"Iniciar":"Start"}}</button>
          <button type="button" class="omega-btn omega-btn--red" data-id="${{esc(s.id)}}" data-action="stop" ${{((!s.active && !(s.pids||[]).length) || disableSelf || isBusy)?"disabled":""}}>${{lang==="es"?"Parar":"Stop"}}</button>
          <button type="button" class="omega-btn omega-btn--ghost" data-id="${{esc(s.id)}}" data-action="restart" ${{(disableSelf || isBusy)?"disabled":""}}>${{lang==="es"?"Reiniciar":"Restart"}}</button>
        </div>
      </div>`;
    }}).join("");
  }}).catch(() => {{}}).finally(() => {{ isLoading = false; }});
}}

function act(id, action, triggerBtn) {{
  if (pendingIds.has(id)) return;
  pendingIds.add(id);
  const card = triggerBtn ? triggerBtn.closest(".omega-card") : null;
  if (card) card.querySelectorAll("button[data-action]").forEach(b => b.disabled = true);
  OmegaUI.toast((lang === "es" ? "Ejecutando " : "Running ") + action + "...");
  OmegaUI.apiFetch("api/services/" + encodeURIComponent(id) + "/" + encodeURIComponent(action), {{method: "POST", body: "{{}}"}})
    .then(res => {{
      OmegaUI.toast((res.data && (res.data.message || res.data.error)) || (lang === "es" ? "Completado" : "Done"));
    }})
    .catch(() => OmegaUI.toast(lang === "es" ? "Error de red" : "Network error"))
    .finally(() => {{
      pendingIds.delete(id);
      loadServices();
    }});
}}

refreshBtn.addEventListener("click", loadServices);
document.getElementById("grid").addEventListener("click", ev => {{
  const btn = ev.target.closest("button[data-action]");
  if (!btn || btn.disabled) return;
  act(btn.dataset.id || "", btn.dataset.action || "", btn);
}});

loadServices();
setInterval(() => {{ if (!document.hidden) loadServices(); }}, 8000);
document.addEventListener("visibilitychange", () => {{ if (!document.hidden) loadServices(); }});
</script>
</body>
</html>"""


class ServicesHandler(OmegaRequestHandler):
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

        if path == "/api/hub/status":
            gate = hub_gate(self, paths=paths)
            if gate == "invalid":
                self.send_json(403, {"error": "Invalid Hub provenance header."})
                return
            enabled = bool((cfg.get("security") or {}).get("hub_sso_enabled", True)) and read_hub_secrets(paths) is not None and has_pin(paths)
            self.send_json(200, {"enabled": enabled, "authenticated": gate == "ok"})
            return

        is_api = path.startswith("/api/")
        if not enforce_hub_auth(self, paths=paths, is_api=is_api):
            return

        if path in ("/", "/index.html"):
            send_panel_html(self, _render_html(cfg))
            return

        if path == "/api/services":
            self.send_json(200, {
                "services": list_services_status(cfg, paths),
                "orphans": find_orphan_disabled_processes(cfg, paths),
            })
            return

        self.send_json(404, {"error": "Not found."})

    def do_POST(self) -> None:
        path = urlsplit(self.path).path
        paths = self._paths()
        cfg = self._cfg()
        sec_cfg = cfg.get("security") or {}
        origin = expected_hub_origin(cfg)

        if path == "/api/hub/login":
            gate = hub_gate(self, paths=paths)
            if gate == "invalid":
                self.send_json(403, {"error": "Invalid Hub provenance header."})
                return
            if not hub_origin_ok(self, origin):
                self.send_json(403, {"error": "Origin mismatch."})
                return
            body, status, err = self.read_json_body(max_bytes=2048)
            if body is None:
                self.send_json(status, {"error": err})
                return
            pin = str(body.get("pin") or "")
            ok, msg = verify_pin(
                pin,
                paths=paths,
                max_attempts=int(sec_cfg.get("pin_max_attempts", 5)),
                lockout_seconds=int(sec_cfg.get("pin_lockout_seconds", 60)),
            )
            if not ok:
                self.send_json(401, {"error": msg})
                return
            ttl = int(sec_cfg.get("session_ttl_hours", 8)) * 3600
            token = issue_hub_token(paths=paths, ttl_seconds=ttl)
            self.send_json(200, {"ok": True}, extra_headers={"Set-Cookie": make_hub_set_cookie(token, ttl)})
            return

        if path == "/api/hub/logout":
            gate = hub_gate(self, paths=paths)
            if gate == "invalid":
                self.send_json(403, {"error": "Invalid Hub provenance header."})
                return
            if not hub_origin_ok(self, origin):
                self.send_json(403, {"error": "Origin mismatch."})
                return
            self.send_json(200, {"ok": True}, extra_headers={"Set-Cookie": make_hub_clear_cookie()})
            return

        if not enforce_hub_auth(self, paths=paths, is_api=True):
            return
        if not hub_origin_ok(self, origin):
            self.send_json(403, {"error": "Origin mismatch."})
            return

        parts = [p for p in path.split("/") if p]
        if len(parts) == 4 and parts[0] == "api" and parts[1] == "services":
            mod_id, action = parts[2], parts[3]
            if mod_id in ("services", "hub") and action in ("stop", "restart"):
                self.send_json(400, {"error": f"Cannot {action} core module '{mod_id}' from the web panel; use omega-ctl."})
                return
            if action == "start":
                ok, msg = start_service(mod_id, cfg, paths)
            elif action == "stop":
                ok, msg = stop_service(mod_id, cfg, paths, mark_manual=True)
            elif action == "restart":
                ok, msg = restart_service(mod_id, cfg, paths)
            else:
                self.send_json(400, {"error": "Unsupported action."})
                return
            self.send_json(200 if ok else 400, {"ok": ok, "message": msg})
            return

        self.send_json(404, {"error": "Not found."})


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    port = int(args[0]) if args and args[0].isdigit() else None
    run_loopback_server(ServicesHandler, module_id="services", default_port=8080, port_override=port)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
