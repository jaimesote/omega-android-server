"""Built-in stdlib HTTPS Reverse Proxy for Central Hub (TLS 1.2/1.3 + X-Omega-Hub anti-spoofing).

Used automatically when Caddy is not installed (or when hub_proxy_engine='python_tls'),
enabling full end-to-end strict-TLS HTTPS operation and isolated verification with zero global installs.
"""

from __future__ import annotations

import http.client
import signal
import ssl
import sys
import threading
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from omega_server.core.auth import HUB_HEADER, read_hub_secrets
from omega_server.core.config import OmegaPaths, load_config, resolve_paths
from omega_server.core.registry import enabled_modules, module_port
from omega_server.core.server import OmegaHTTPServer, OmegaRequestHandler
from omega_server.core.tls import ensure_tls_certificate
from omega_server.modules.hub import write_hub_artifacts

HOP_BY_HOP = frozenset({
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
    "host",
})


class HubTLSProxyHandler(OmegaRequestHandler):
    max_body_bytes = 16 * 1024 * 1024  # Matches speedtest upload cap; JSON backends enforce tight per-endpoint limits

    def _paths(self) -> OmegaPaths:
        return getattr(self.server, "omega_paths", resolve_paths())

    def _cfg(self) -> dict[str, Any]:
        return load_config(self._paths())

    def _routes(self, cfg: dict[str, Any]) -> dict[str, int]:
        routes: dict[str, int] = {}
        for mod in enabled_modules(cfg, only_implemented=True):
            if mod.id == "hub" or not mod.proxy_path or mod.separate_origin:
                continue
            port = module_port(cfg, mod.id)
            if port:
                routes[mod.proxy_path.rstrip("/")] = port
        return routes

    def _serve_static(self, path: str, paths: OmegaPaths) -> bool:
        if path in ("/", "/index.html"):
            idx = paths.hub_www_dir / "index.html"
            if not idx.is_file():
                self.send_json(503, {"error": "Hub index not rendered."})
                return True
            self.send_html(200, idx.read_text(encoding="utf-8"), extra_headers={"Strict-Transport-Security": "max-age=31536000"})
            return True
        if path in ("/shared/theme.css", "/shared/common.js"):
            fname = path.split("/")[-1]
            target = (paths.hub_www_dir / "shared" / fname).resolve()
            if target.is_file():
                ctype = "text/css; charset=utf-8" if fname.endswith(".css") else "application/javascript; charset=utf-8"
                self.send_bytes(200, target.read_bytes(), ctype, cache="public, max-age=300")
                return True
        return False

    def _proxy(self, method: str) -> None:
        parsed = urlsplit(self.path)
        path = parsed.path
        paths = self._paths()
        cfg = self._cfg()

        if method == "GET" and self._serve_static(path, paths):
            return

        routes = self._routes(cfg)
        for prefix in routes:
            if path == prefix:
                self.send_redirect(prefix + "/", status=301)
                return

        matched_prefix = ""
        backend_port: int | None = None
        for prefix, port in routes.items():
            if path.startswith(prefix + "/"):
                matched_prefix = prefix
                backend_port = port
                break

        if backend_port is None:
            self.send_json(404, {"error": "Not found."})
            return

        sec = read_hub_secrets(paths)
        if sec is None:
            self.send_json(503, {"error": "Hub secrets unavailable (fail-closed)."})
            return

        upstream_path = path[len(matched_prefix) :] or "/"
        if parsed.query:
            upstream_path = f"{upstream_path}?{parsed.query}"

        body = b""
        raw_len = self.headers.get("Content-Length", "0").strip()
        if raw_len.isdigit() and int(raw_len) > 0:
            length = int(raw_len)
            if length > self.max_body_bytes:
                self.send_json(413, {"error": "Payload too large."})
                return
            body = self.rfile.read(length)

        # Strip any client-supplied X-Omega-Hub to block header spoofing, then inject trusted provenance
        fwd_headers: dict[str, str] = {}
        for k, v in self.headers.items():
            kl = k.lower()
            if kl in HOP_BY_HOP or kl == HUB_HEADER.lower():
                continue
            fwd_headers[k] = v
        fwd_headers[HUB_HEADER] = sec["provenance"].decode("ascii")
        fwd_headers["X-Forwarded-Proto"] = "https"

        conn = http.client.HTTPConnection("127.0.0.1", backend_port, timeout=15)
        try:
            conn.request(method, upstream_path, body=body if body else None, headers=fwd_headers)
            resp = conn.getresponse()
            self.send_response(resp.status)
            self.send_header("Strict-Transport-Security", "max-age=31536000")
            has_content_len = False
            for k, v in resp.getheaders():
                kl = k.lower()
                if kl in HOP_BY_HOP:
                    continue
                if kl == "content-length":
                    has_content_len = True
                self.send_header(k, v)
            if not has_content_len:
                self.send_header("Connection", "close")
                self.close_connection = True
            self.end_headers()
            if method != "HEAD":
                while True:
                    chunk = resp.read(65536)
                    if not chunk:
                        break
                    try:
                        self.wfile.write(chunk)
                    except (BrokenPipeError, ConnectionResetError, TimeoutError, OSError):
                        break
        except (BrokenPipeError, ConnectionResetError):
            pass
        except OSError:
            try:
                self.send_json(502, {"error": "Bad Gateway: upstream module unreachable."})
            except OSError:
                pass
        finally:
            conn.close()

    def do_GET(self) -> None:
        self._proxy("GET")

    def do_POST(self) -> None:
        self._proxy("POST")

    def do_PUT(self) -> None:
        self._proxy("PUT")

    def do_DELETE(self) -> None:
        self._proxy("DELETE")

    def do_HEAD(self) -> None:
        self._proxy("HEAD")


def build_tls_context(cert_path: Path, key_path: Path) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
    return ctx


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    paths = resolve_paths()
    cfg = load_config(paths)
    net = cfg.get("network") or {}
    bind_host = (net.get("lan_ip") or "127.0.0.1").strip()
    port = int(args[0]) if args and args[0].isdigit() else int(net.get("hub_port") or 8443)

    cert_p = Path(net.get("tls_cert") or (paths.certs_dir / "omega-server.crt"))
    key_p = Path(net.get("tls_key") or (paths.certs_dir / "omega-server.key"))
    if not (cert_p.is_file() and key_p.is_file()):
        ok, cert_p, key_p, msg = ensure_tls_certificate(bind_host, paths=paths)
        if not ok:
            print(f"[omega:hub-proxy] ERROR: TLS certificate unavailable ({msg}); failing closed.", file=sys.stderr)
            return 1

    write_hub_artifacts(cfg, paths)
    ctx = build_tls_context(cert_p, key_p)

    server = OmegaHTTPServer((bind_host, port), HubTLSProxyHandler)
    server.socket = ctx.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
    server.omega_paths = paths  # type: ignore[attr-defined]
    server.omega_config = cfg  # type: ignore[attr-defined]

    def _shutdown(_sig: int, _frame: Any) -> None:
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)
    print(f"[omega:hub-proxy] HTTPS listening on https://{bind_host}:{port}/ (TLS 1.2+)", flush=True)
    try:
        server.serve_forever()
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
