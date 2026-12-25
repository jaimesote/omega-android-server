"""Shared helpers for loopback-only Omega Server web panels behind Caddy Hub SSO."""

from __future__ import annotations

import html
import signal
import sys
import threading
from pathlib import Path
from typing import Any

from omega_server.core.auth import hub_gate
from omega_server.core.config import OmegaPaths, load_config, resolve_paths
from omega_server.core.i18n import normalize_lang
from omega_server.core.server import OmegaHTTPServer, OmegaRequestHandler

SHARED_WEB_DIR = Path(__file__).resolve().parents[1] / "web" / "shared"
PANEL_CSP = (
    "default-src 'self'; "
    "script-src 'self' 'unsafe-inline'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; "
    "media-src 'self'; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "frame-ancestors 'none'"
)


def localized_panel_title(cfg: dict[str, Any], title_en: str, title_es: str) -> str:
    """Return an HTML-escaped localized `<title>` value (`<Server Name> · <Panel>`)."""
    lang = normalize_lang(cfg.get("language"))
    server_name = str(cfg.get("server_name") or "Omega Server")
    panel = title_es if lang == "es" else title_en
    return html.escape(f"{server_name} · {panel}")


def wrap_main_landmark(content_html: str) -> str:
    """Wrap panel body sections in an accessible `<main>` landmark."""
    return f'<main class="omega-main">\n{content_html}\n</main>'


def send_panel_html(handler: OmegaRequestHandler, html_text: str, status: int = 200) -> None:
    """Send panel HTML with consistent Content-Security-Policy header."""
    handler.send_html(status, html_text, extra_headers={"Content-Security-Policy": PANEL_CSP})


def serve_shared_asset(handler: OmegaRequestHandler, path: str) -> bool:
    """Serve /shared/theme.css or /shared/common.js safely without path traversal."""
    if path == "/shared/theme.css":
        data = (SHARED_WEB_DIR / "theme.css").read_bytes()
        handler.send_bytes(200, data, "text/css; charset=utf-8", cache="public, max-age=300")
        return True
    if path == "/shared/common.js":
        data = (SHARED_WEB_DIR / "common.js").read_bytes()
        handler.send_bytes(200, data, "application/javascript; charset=utf-8", cache="public, max-age=300")
        return True
    return False


def enforce_hub_auth(
    handler: OmegaRequestHandler,
    *,
    paths: OmegaPaths,
    is_api: bool,
) -> bool:
    """Enforce Hub SSO v2 on every panel request (fail-closed).

    Returns True when authorized, otherwise sends 403/401/302 and returns False.
    """
    gate = hub_gate(handler, paths=paths)
    if gate == "ok":
        return True
    if gate == "invalid":
        handler.send_json(403, {"error": "Forbidden: missing or invalid Hub provenance header."})
        return False
    # gate == "anonymous"
    if is_api:
        handler.send_json(401, {"error": "Authentication required."})
    else:
        handler.send_redirect("/")
    return False


def run_loopback_server(
    handler_cls: type[OmegaRequestHandler],
    *,
    module_id: str,
    default_port: int,
    paths: OmegaPaths | None = None,
    port_override: int | None = None,
) -> None:
    """Start an OmegaHTTPServer bound strictly to 127.0.0.1 with clean SIGTERM handling."""
    p = paths or resolve_paths()
    cfg = load_config(p)
    bind_host = (cfg.get("network") or {}).get("bind_backends_host") or "127.0.0.1"
    # Never expose internal backend panels directly on LAN interfaces by default
    if bind_host not in ("127.0.0.1", "::1", "localhost"):
        bind_host = "127.0.0.1"
    mod_cfg = (cfg.get("modules") or {}).get(module_id) or {}
    port = int(port_override or mod_cfg.get("port") or default_port)

    server = OmegaHTTPServer((bind_host, port), handler_cls)
    server.omega_paths = p  # type: ignore[attr-defined]
    server.omega_config = cfg  # type: ignore[attr-defined]

    def _shutdown(_signum: int, _frame: Any) -> None:
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)
    print(f"[omega:{module_id}] listening on http://{bind_host}:{port} (loopback behind Caddy)", flush=True)
    try:
        server.serve_forever()
    finally:
        server.server_close()
        sys.stdout.flush()
