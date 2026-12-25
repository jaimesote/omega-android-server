"""Central Hub: dynamic Caddyfile & responsive Omega Central Hub dashboard renderer."""

from __future__ import annotations

import html
import json
import shutil
from pathlib import Path
from typing import Any

from omega_server.core.auth import read_hub_secrets
from omega_server.core.config import OmegaPaths, atomic_write_text, load_config, resolve_paths
from omega_server.core.i18n import normalize_lang, t
from omega_server.core.registry import enabled_modules, module_port
from omega_server.core.web_panel import PANEL_CSP, SHARED_WEB_DIR, localized_panel_title


def resolve_hub_engine(cfg: dict[str, Any]) -> str:
    """Resolve effective HTTPS proxy engine: 'caddy' when selected & available, else 'python_tls'."""
    req = str((cfg.get("network") or {}).get("hub_proxy_engine") or "auto").strip()
    if req == "python_tls":
        return "python_tls"
    if req == "caddy":
        return "caddy"
    return "caddy" if shutil.which("caddy") else "python_tls"


def render_caddyfile(cfg: dict[str, Any], paths: OmegaPaths) -> str:
    """Render a secure Caddy v2 Caddyfile with loopback-only backends and X-Omega-Hub provenance."""
    net = cfg.get("network") or {}
    lan_ip = (net.get("lan_ip") or "127.0.0.1").strip()
    hub_port = int(net.get("hub_port") or 8443)
    tls_mode = (net.get("tls_mode") or "custom_cert").strip()
    tls_cert = (net.get("tls_cert") or "").strip()
    tls_key = (net.get("tls_key") or "").strip()

    lines: list[str] = [
        "# Generated automatically by Omega Server — do not edit manually.",
        "# Regenerate via: omega-ctl render",
        "",
        "{",
    ]
    if tls_mode == "caddy_local":
        lines.append("\tlocal_certs")
    lines.extend([
        "\tauto_https disable_redirects",
        "\tadmin off",
        "}",
        "",
        f"https://{lan_ip}:{hub_port} {{",
        f"\tbind {lan_ip}",
    ])
    if tls_mode == "custom_cert" and tls_cert and tls_key:
        lines.append(f'\ttls "{tls_cert}" "{tls_key}"')
    elif tls_mode == "caddy_local":
        lines.append("\ttls internal")

    lines.extend([
        "",
        "\t# Strip any client-supplied X-Omega-Hub before routing (defense-in-depth)",
        "\trequest_header -X-Omega-Hub",
        "",
        "\theader {",
        "\t\tX-Content-Type-Options nosniff",
        "\t\tX-Frame-Options DENY",
        "\t\tReferrer-Policy no-referrer",
        "\t\tStrict-Transport-Security \"max-age=31536000\"",
        f'\t\tContent-Security-Policy "{PANEL_CSP}"',
        "\t}",
        "",
        "\thandle / {",
        f'\t\troot * "{paths.hub_www_dir}"',
        "\t\tfile_server",
        "\t}",
        "\thandle /shared/* {",
        f'\t\troot * "{paths.hub_www_dir}"',
        "\t\tfile_server",
        "\t}",
    ])

    for mod in enabled_modules(cfg, only_implemented=True):
        if mod.id == "hub" or not mod.proxy_path or mod.separate_origin:
            continue
        port = module_port(cfg, mod.id)
        if not port:
            continue
        prefix = mod.proxy_path.rstrip("/")
        lines.extend([
            "",
            f"\t# ---- {mod.name_en} (127.0.0.1:{port}) ----",
            f"\tredir {prefix} {prefix}/ permanent",
            f"\thandle_path {prefix}/* {{",
            f"\t\treverse_proxy 127.0.0.1:{port} {{",
            "\t\t\theader_up X-Omega-Hub {env.OMEGA_HUB_PROVENANCE}",
            "\t\t}",
            "\t}",
        ])

    lines.extend(["}", ""])
    if bool(((cfg.get("modules") or {}).get("adguard") or {}).get("enabled")):
        from omega_server.modules.adguard import render_adguard_caddy_block
        lines.append(render_adguard_caddy_block(cfg, paths))
    return "\n".join(lines)


def render_hub_index(cfg: dict[str, Any], paths: OmegaPaths | None = None) -> str:
    """Render Omega Central Hub responsive index.html (mobile + desktop, EN/ES, zero CDN)."""
    lang = normalize_lang(cfg.get("language"))
    net = cfg.get("network") or {}
    lan_ip = html.escape((net.get("lan_ip") or "127.0.0.1").strip())
    hub_port = int(net.get("hub_port") or 8443)
    server_name_raw = str(cfg.get("server_name") or "Omega Server")
    server_name = html.escape(server_name_raw)
    server_name_js = json.dumps(server_name_raw).replace("<", "\\u003c")
    page_title = localized_panel_title(cfg, "Central Hub", "Hub Central")

    cards_html: list[str] = []
    for mod in enabled_modules(cfg, only_implemented=True):
        if mod.id == "hub":
            continue
        if mod.id == "adguard" and mod.separate_origin:
            from omega_server.modules.adguard import find_adguard_binary
            ag = (cfg.get("modules") or {}).get("adguard") or {}
            ag_host = html.escape(str(ag.get("admin_https_hostname") or "adguard.omega.local"))
            ag_port = int(ag.get("admin_https_port") or 8444)
            ag_url = f"https://{ag_host}:{ag_port}/"
            ag_installed = find_adguard_binary(paths or resolve_paths()) is not None
            ag_note = (
                ""
                if ag_installed
                else '<small class="ag-note" data-en="AdGuardHome binary not installed yet" data-es="Binario AdGuardHome aún no instalado">'
                + ("Binario AdGuardHome aún no instalado" if lang == "es" else "AdGuardHome binary not installed yet")
                + "</small>"
            )
            ag_badge = (
                f'<span class="badge">HTTPS :{ag_port}</span>'
                if ag_installed
                else f'<span class="badge-stack"><span class="badge">HTTPS :{ag_port}</span><span class="badge badge--warn" data-en="Not installed" data-es="Sin binario">'
                + ("Sin binario" if lang == "es" else "Not installed")
                + "</span></span>"
            )
            cards_html.append(
                f'      <a class="hub-link" href="{ag_url}" target="_blank" rel="noopener noreferrer">'
                f'<span class="ico">{mod.icon}</span>'
                f'<span class="hub-link-body">'
                f'<strong data-en="{html.escape(mod.name_en)}" data-es="{html.escape(mod.name_es)}">{html.escape(mod.title(lang))}</strong>'
                f'<small data-en="{html.escape(mod.desc_en)}" data-es="{html.escape(mod.desc_es)}">{html.escape(mod.description(lang))}</small>'
                f'{ag_note}'
                f'</span>'
                f'{ag_badge}</a>'
            )
            continue
        if not mod.proxy_path:
            continue
        path_esc = html.escape(mod.proxy_path)
        cards_html.append(
            f'      <a class="hub-link" href="{path_esc}">'
            f'<span class="ico">{mod.icon}</span>'
            f'<span class="hub-link-body">'
            f'<strong data-en="{html.escape(mod.name_en)}" data-es="{html.escape(mod.name_es)}">{html.escape(mod.title(lang))}</strong>'
            f'<small data-en="{html.escape(mod.desc_en)}" data-es="{html.escape(mod.desc_es)}">{html.escape(mod.description(lang))}</small>'
            f'</span>'
            f'<span class="badge">{path_esc}</span></a>'
        )
    cards_block = "\n".join(cards_html)

    return f"""<!DOCTYPE html>
<html lang="{lang}">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>{page_title}</title>
<link rel="stylesheet" href="/shared/theme.css">
<style>
  body{{display:flex;flex-direction:column;align-items:center;justify-content:center;padding:24px 16px}}
  .hub-shell{{width:100%;max-width:680px;display:flex;flex-direction:column;gap:16px}}
  .hub-card{{background:var(--omega-surface);border:1px solid var(--omega-border);border-radius:var(--omega-radius);padding:26px;box-shadow:var(--omega-shadow)}}
  .card-top{{display:flex;justify-content:space-between;align-items:flex-start;gap:12px;margin-bottom:6px;flex-wrap:wrap}}
  h1{{margin:0;font-size:clamp(1.25rem,3vw,1.5rem);color:var(--omega-accent);display:flex;align-items:center;gap:10px}}
  p.sub{{margin:0 0 20px;color:var(--omega-text-muted);font-size:0.86rem}}
  .hub-sso{{margin:0 0 20px;padding:16px;border:1px solid var(--omega-border);border-radius:12px;background:var(--omega-surface-inset)}}
  .hub-sso h2{{margin:0 0 10px;font-size:0.75rem;color:var(--omega-text-muted);font-weight:700;text-transform:uppercase;letter-spacing:.06em}}
  .sso-row{{display:flex;gap:10px;flex-wrap:wrap}}
  .sso-row input{{flex:1;min-width:180px;letter-spacing:.22em}}
  .sso-row button{{min-width:120px}}
  .hub-sso p{{margin:8px 0 0;font-size:0.8rem;min-height:18px;color:var(--omega-text-muted)}}
  .hub-sso p.err{{color:#f87171}}
  .ok{{color:#34d399}}
  .links-grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:10px}}
  a.hub-link{{display:flex;align-items:center;gap:12px;padding:14px 16px;border:1px solid var(--omega-border);border-radius:12px;color:var(--omega-text);text-decoration:none;background:rgba(255,255,255,.015);transition:.15s}}
  a.hub-link:hover{{background:var(--omega-surface-elevated);border-color:var(--omega-accent);transform:translateY(-1px)}}
  .ico{{font-size:22px;width:32px;text-align:center;flex-shrink:0}}
  .hub-link-body{{display:flex;flex-direction:column;gap:2px;min-width:0}}
  .hub-link-body strong{{font-size:0.93rem;font-weight:600}}
  .hub-link-body small{{font-size:0.76rem;color:var(--omega-text-muted);line-height:1.3}}
  .hub-link-body small.ag-note{{color:#fbbf24}}
  .badge-stack{{margin-left:auto;display:flex;flex-direction:column;align-items:flex-end;gap:4px;flex-shrink:0}}
  .badge{{margin-left:auto;font-size:0.72rem;color:#60a5fa;background:rgba(59,130,246,.12);padding:3px 9px;border-radius:20px;border:1px solid rgba(59,130,246,.3);flex-shrink:0}}
  .badge--warn{{color:#fbbf24;background:rgba(245,158,11,.14);border-color:rgba(245,158,11,.35)}}
  @media (max-width:480px){{.hub-card{{padding:20px 16px}}.sso-row button{{width:100%}}}}
</style>
</head>
<body>
<div class="hub-shell">
  <main class="hub-card">
    <div class="card-top">
      <h1>🛰️ {server_name}</h1>
      <div class="omega-lang-switch" role="group" aria-label="Language">
        <button id="lang-en" type="button">EN</button>
        <button id="lang-es" type="button">ES</button>
      </div>
    </div>
    <p class="sub" data-en="{html.escape(t('hub.subtitle', 'en'))}" data-es="{html.escape(t('hub.subtitle', 'es'))}">{html.escape(t('hub.subtitle', lang))}</p>

    <div class="hub-sso" id="hub" hidden>
      <h2 data-en="{html.escape(t('hub.sso_heading', 'en'))}" data-es="{html.escape(t('hub.sso_heading', 'es'))}">{html.escape(t('hub.sso_heading', lang))}</h2>
      <div id="hubLogin" class="sso-row">
        <input id="pin" class="omega-input" type="password" inputmode="numeric" autocomplete="current-password" aria-label="{html.escape(t('hub.pin_placeholder', lang))}" placeholder="{html.escape(t('hub.pin_placeholder', lang))}">
        <button id="entrar" class="omega-btn" type="button" data-en="{html.escape(t('hub.login_btn', 'en'))}" data-es="{html.escape(t('hub.login_btn', 'es'))}">{html.escape(t('hub.login_btn', lang))}</button>
      </div>
      <div id="hubSesion" hidden>
        <div style="display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap">
          <span class="ok" style="font-size:.86rem;font-weight:600" data-en="{html.escape(t('hub.session_active', 'en'))}" data-es="{html.escape(t('hub.session_active', 'es'))}">{html.escape(t('hub.session_active', lang))}</span>
          <button class="omega-btn omega-btn--ghost" id="salir" type="button" data-en="{html.escape(t('hub.logout_btn', 'en'))}" data-es="{html.escape(t('hub.logout_btn', 'es'))}">{html.escape(t('hub.logout_btn', lang))}</button>
        </div>
      </div>
      <div id="hubErrorActions" hidden style="margin-top:8px">
        <button class="omega-btn omega-btn--ghost" id="hubRetry" type="button" data-en="Retry" data-es="Reintentar">Retry</button>
      </div>
      <p id="hubMsg" role="status" aria-live="polite"></p>
    </div>

    <div class="links-grid">
{cards_block}
    </div>
  </main>
  <footer class="omega-footer">{server_name} · https://{lan_ip}:{hub_port}/ · Hub SSO v2</footer>
</div>

<script src="/shared/common.js"></script>
<script>
(function () {{
  var SERVER_NAME = {server_name_js};
  var lang = OmegaUI.getLang("{lang}");
  function applyLang(code) {{
    lang = code;
    document.documentElement.lang = code;
    document.title = SERVER_NAME + " · " + (code === "es" ? "Hub Central" : "Central Hub");
    document.getElementById("lang-en").classList.toggle("active", code === "en");
    document.getElementById("lang-es").classList.toggle("active", code === "es");
    document.querySelectorAll("[data-en]").forEach(function (el) {{
      el.textContent = el.getAttribute("data-" + code) || el.textContent;
    }});
    var pinEl = document.getElementById("pin");
    if (pinEl) {{
      var ph = code === "es" ? "Introduce el PIN" : "Enter Hub PIN";
      pinEl.placeholder = ph;
      pinEl.setAttribute("aria-label", ph);
    }}
  }}
  function setHubLang(code) {{
    try {{ localStorage.setItem("omega_lang", code); }} catch (_) {{}}
    applyLang(code);
  }}
  document.getElementById("lang-en").addEventListener("click", function () {{ setHubLang("en"); }});
  document.getElementById("lang-es").addEventListener("click", function () {{ setHubLang("es"); }});
  applyLang(lang);

  var box = document.getElementById("hub");
  var form = document.getElementById("hubLogin");
  var sesion = document.getElementById("hubSesion");
  var errActions = document.getElementById("hubErrorActions");
  var msg = document.getElementById("hubMsg");
  var pin = document.getElementById("pin");
  var entrar = document.getElementById("entrar");

  function say(text, isErr) {{
    msg.textContent = text || "";
    msg.className = isErr ? "err" : "";
  }}

  function showStatusError() {{
    box.hidden = false;
    form.hidden = true;
    sesion.hidden = true;
    errActions.hidden = false;
    say(
      lang === "es"
        ? "No se pudo comprobar la sesión del Hub (servicio Services no disponible)."
        : "Unable to check Hub session status (Services backend unavailable).",
      true
    );
  }}

  function refreshStatus() {{
    errActions.hidden = true;
    fetch("/services/api/hub/status", {{credentials: "same-origin", cache: "no-store"}})
      .then(function (r) {{
        if (!r.ok) {{
          showStatusError();
          return null;
        }}
        return r.json();
      }})
      .then(function (d) {{
        if (d === null) return;
        if (!d.enabled) {{ box.hidden = true; return; }}
        box.hidden = false;
        errActions.hidden = true;
        var authed = !!d.authenticated;
        form.hidden = authed;
        sesion.hidden = !authed;
        if (authed) say("");
      }})
      .catch(function () {{ showStatusError(); }});
  }}

  document.getElementById("hubRetry").addEventListener("click", refreshStatus);

  entrar.addEventListener("click", function () {{
    var val = pin.value || "";
    if (!val) {{ say(lang === "es" ? "Escribe el PIN." : "Please enter your PIN.", true); return; }}
    if (val !== val.trim()) {{ say(lang === "es" ? "El PIN no puede empezar ni terminar con espacios." : "PIN cannot start or end with spaces.", true); return; }}
    say(lang === "es" ? "Comprobando..." : "Verifying...");
    fetch("/services/api/hub/login", {{
      method: "POST",
      credentials: "same-origin",
      headers: {{"Content-Type": "application/json"}},
      body: JSON.stringify({{pin: val}})
    }}).then(function (r) {{
      return r.json().catch(function () {{ return {{}}; }}).then(function (d) {{ return {{ok: r.ok, data: d}}; }});
    }}).then(function (res) {{
      if (res.ok) {{ pin.value = ""; say(""); refreshStatus(); }}
      else {{
        var errTxt = (res.data && res.data.error) || "";
        if (lang === "es" && errTxt === "Invalid PIN.") errTxt = "PIN incorrecto.";
        say(errTxt || (lang === "es" ? "Error de autenticación." : "Authentication failed."), true);
      }}
    }}).catch(function () {{ say(lang === "es" ? "Error de red." : "Network error.", true); }});
  }});

  document.getElementById("salir").addEventListener("click", function () {{
    fetch("/services/api/hub/logout", {{
      method: "POST",
      credentials: "same-origin",
      headers: {{"Content-Type": "application/json"}},
      body: "{{}}"
    }}).then(function (r) {{
      return r.json().catch(function () {{ return {{}}; }}).then(function (d) {{ return {{ok: r.ok, data: d}}; }});
    }}).then(function (res) {{
      if (res.ok) {{
        say("");
        refreshStatus();
      }} else {{
        say((res.data && res.data.error) || (lang === "es" ? "No se pudo cerrar sesión." : "Sign out failed."), true);
      }}
    }}).catch(function () {{ say(lang === "es" ? "Error de red." : "Network error.", true); }});
  }});

  pin.addEventListener("keydown", function (e) {{
    if (e.key === "Enter") {{ e.preventDefault(); entrar.click(); }}
  }});

  refreshStatus();
}})();
</script>
</body>
</html>
"""


def write_hub_artifacts(cfg: dict[str, Any] | None = None, paths: OmegaPaths | None = None) -> tuple[Path, Path]:
    """Write Caddyfile, index.html, and shared static web assets into runtime dirs."""
    p = paths or resolve_paths()
    p.ensure_dirs()
    c = cfg if cfg is not None else load_config(p)

    caddy_text = render_caddyfile(c, p)
    atomic_write_text(p.caddyfile, caddy_text, mode=0o600)

    index_html = render_hub_index(c, p)
    index_path = p.hub_www_dir / "index.html"
    atomic_write_text(index_path, index_html, mode=0o644)

    shared_dest = p.hub_www_dir / "shared"
    shared_dest.mkdir(parents=True, exist_ok=True)
    for asset in ("theme.css", "common.js"):
        src = SHARED_WEB_DIR / asset
        if src.is_file():
            shutil.copy2(src, shared_dest / asset)

    if bool(((c.get("modules") or {}).get("adguard") or {}).get("enabled")):
        from omega_server.modules.adguard import ensure_adguard_tls_cert, sync_adguard_config
        sync_adguard_config(c, p)
        ensure_adguard_tls_cert(c, p)

    return p.caddyfile, index_path


def caddy_env(paths: OmegaPaths) -> dict[str, str]:
    """Return environment variables required for Caddy to inject X-Omega-Hub."""
    sec = read_hub_secrets(paths)
    if sec is None:
        return {}
    return {"OMEGA_HUB_PROVENANCE": sec["provenance"].decode("ascii")}
