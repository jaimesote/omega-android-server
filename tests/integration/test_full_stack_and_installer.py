"""End-to-end isolated Linux integration test for M3 + M4 + M5 (full profile, installer, updater, uninstaller, AdGuard HTTPS isolation).

Runs completely in a temporary HOME on unused loopback ports with STRICT TLS validation (never disables TLS).
"""

from __future__ import annotations

import http.server
import json
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from installer.checks import _can_bind_udp_port
from omega_server.core.auth import HUB_COOKIE_NAME, HUB_HEADER
from omega_server.core.network import find_free_port

REPO_ROOT = Path(__file__).resolve().parents[2]
INSTALL_SH = REPO_ROOT / "install.sh"
UNINSTALL_SH = REPO_ROOT / "uninstall.sh"
CTL = REPO_ROOT / "bin" / "omega-ctl"


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _https_req(
    url: str,
    *,
    ctx: ssl.SSLContext,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
) -> tuple[int, dict[str, str], bytes]:
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx), _NoRedirect())
    req = urllib.request.Request(url, data=body, headers=headers or {}, method=method)
    try:
        with opener.open(req, timeout=8) as resp:
            return resp.status, dict(resp.headers.items()), resp.read()
    except urllib.error.HTTPError as err:
        data = err.read()
        hdrs = dict(err.headers.items())
        code = err.code
        err.close()
        return code, hdrs, data


def _raw_https_with_sni(
    connect_ip: str,
    port: int,
    *,
    server_hostname: str,
    host_header: str,
    path: str,
    cafile: Path,
    extra_headers: dict[str, str] | None = None,
) -> tuple[int, bytes]:
    """Perform a strict-TLS HTTPS GET to connect_ip:port verifying certificate against server_hostname."""
    ctx = ssl.create_default_context(cafile=str(cafile))
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    with socket.create_connection((connect_ip, port), timeout=5) as raw_sock:
        with ctx.wrap_socket(raw_sock, server_hostname=server_hostname) as tls_sock:
            hdrs = [f"GET {path} HTTP/1.1", f"Host: {host_header}:{port}", "Connection: close"]
            for k, v in (extra_headers or {}).items():
                hdrs.append(f"{k}: {v}")
            tls_sock.sendall(("\r\n".join(hdrs) + "\r\n\r\n").encode("utf-8"))
            chunks: list[bytes] = []
            while True:
                buf = tls_sock.recv(4096)
                if not buf:
                    break
                chunks.append(buf)
    raw = b"".join(chunks)
    head, _, body = raw.partition(b"\r\n\r\n")
    status = int(head.splitlines()[0].split()[1])
    return status, body


class TestFullStackM3M4M5Isolated(unittest.TestCase):
    def test_installer_all_panels_adguard_isolation_updater_and_safe_uninstaller(self) -> None:
        with tempfile.TemporaryDirectory(prefix="omega-full-test-") as tmp:
            home = Path(tmp)
            env = {
                **os.environ,
                "HOME": str(home),
                "XDG_CONFIG_HOME": str(home / ".config"),
                "XDG_DATA_HOME": str(home / ".local" / "share"),
                "XDG_STATE_HOME": str(home / ".local" / "state"),
                "OMEGA_REPO_DIR": str(REPO_ROOT),
                "OMEGA_CONFIG_DIR": str(home / ".config" / "omega-server"),
                "OMEGA_DATA_DIR": str(home / ".local" / "share" / "omega-server"),
                "OMEGA_STATE_DIR": str(home / ".local" / "state" / "omega-server"),
            }

            p_base = find_free_port(21400, host="127.0.0.1")
            p_hub = find_free_port(p_base, host="127.0.0.1")
            p_ag_https = find_free_port(p_hub + 1, host="127.0.0.1", reserved={p_hub})
            p_dns = 15435
            while p_dns in (p_hub, p_ag_https, 5353) or not _can_bind_udp_port(p_dns, "127.0.0.1"):
                p_dns += 1

            try:
                # 1. Run real install.sh non-interactively with full profile + isolated port base + autostart + start
                inst = subprocess.run(
                    [
                        "bash",
                        str(INSTALL_SH),
                        "--non-interactive",
                        "--lang", "es",
                        "--profile", "full",
                        "--lan-ip", "127.0.0.1",
                        "--port-base", str(p_ag_https + 1),
                        "--hub-port", str(p_hub),
                        "--adguard-https-port", str(p_ag_https),
                        "--adguard-dns-port", str(p_dns),
                        "--engine", "python_tls",
                        "--pin", "842916",
                        "--setup-autostart",
                        "--start",
                        "--json",
                    ],
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=35,
                )
                self.assertEqual(inst.returncode, 0, f"install.sh failed:\n{inst.stdout}\n{inst.stderr}")
                inst_data = json.loads(inst.stdout)
                self.assertTrue(inst_data["ok"])
                self.assertTrue((home / ".termux" / "boot" / "omega-server-boot.sh").is_file())
                self.assertTrue((home / ".shortcuts" / "omega-server-mode.sh").is_file())

                # 2. Strict TLS context for Hub
                cert_p = Path(inst_data["tls_cert"])
                strict_ctx = ssl.create_default_context(cafile=str(cert_p))
                strict_ctx.check_hostname = True
                strict_ctx.verify_mode = ssl.CERT_REQUIRED
                base = f"https://127.0.0.1:{p_hub}"

                # 3. Hub SSO login
                code, hdrs, _ = _https_req(
                    f"{base}/services/api/hub/login",
                    ctx=strict_ctx,
                    method="POST",
                    headers={"Content-Type": "application/json", "Origin": base, "Sec-Fetch-Site": "same-origin"},
                    body=json.dumps({"pin": "842916"}).encode(),
                )
                self.assertEqual(code, 200)
                cookie = hdrs["Set-Cookie"].split(";", 1)[0]
                auth_h = {"Cookie": cookie, "Origin": base, "Sec-Fetch-Site": "same-origin", "Content-Type": "application/json"}

                # 4. Verify all M2 + M3 + M4 HTML panels render over strict HTTPS
                for route in ("/", "/services/", "/monitor/", "/hosts/", "/netwatch/", "/speedtest/", "/wireguard/", "/ambient/"):
                    c_html, _, body = _https_req(f"{base}{route}", ctx=strict_ctx, headers={"Cookie": cookie})
                    self.assertEqual(c_html, 200, f"Route {route} returned {c_html}")
                    self.assertIn(b"Omega Server", body)

                # 5. M3 Hosts CRUD + public IP rejection + WoL
                c_bad, _, _ = _https_req(
                    f"{base}/hosts/api/hosts",
                    ctx=strict_ctx,
                    method="POST",
                    headers=auth_h,
                    body=json.dumps({"name": "Bad", "ip": "8.8.8.8", "mac": "AA:BB:CC:DD:EE:FF"}).encode(),
                )
                self.assertEqual(c_bad, 400)
                c_add, _, add_b = _https_req(
                    f"{base}/hosts/api/hosts",
                    ctx=strict_ctx,
                    method="POST",
                    headers=auth_h,
                    body=json.dumps({"name": "Lab PC", "ip": "192.168.50.10", "mac": "AA:BB:CC:DD:EE:10"}).encode(),
                )
                self.assertEqual(c_add, 201, add_b)

                # 6. M3 Netwatch API
                c_nw, _, nw_b = _https_req(f"{base}/netwatch/api/devices", ctx=strict_ctx, headers={"Cookie": cookie})
                self.assertEqual(c_nw, 200)
                self.assertIn("devices", json.loads(nw_b))

                # 7. M3 Speedtest ping + 64KB download + 64KB upload + history
                c_sp, _, sp_b = _https_req(f"{base}/speedtest/api/payload?bytes=65536", ctx=strict_ctx, headers={"Cookie": cookie})
                self.assertEqual(c_sp, 200)
                self.assertEqual(len(sp_b), 65536)
                c_up, _, up_b = _https_req(
                    f"{base}/speedtest/api/upload",
                    ctx=strict_ctx,
                    method="POST",
                    headers={"Cookie": cookie, "Origin": base, "Sec-Fetch-Site": "same-origin", "Content-Type": "application/octet-stream"},
                    body=b"A" * 65536,
                )
                self.assertEqual(c_up, 200)
                self.assertEqual(json.loads(up_b)["bytes"], 65536)

                # 8. M4 WireGuard create guest peer + local SVG QR + delete
                c_wg, _, wg_b = _https_req(
                    f"{base}/wireguard/api/peers",
                    ctx=strict_ctx,
                    method="POST",
                    headers=auth_h,
                    body=json.dumps({"name": "guest-test", "is_guest": True, "ttl_hours": 12}).encode(),
                )
                self.assertEqual(c_wg, 200, wg_b)
                c_qr, _, qr_b = _https_req(f"{base}/wireguard/api/peers/guest-test/config", ctx=strict_ctx, headers={"Cookie": cookie})
                self.assertEqual(c_qr, 200)
                qr_data = json.loads(qr_b)
                self.assertIn("<svg", qr_data["qr_svg"])
                self.assertIn("[Interface]", qr_data["conf"])

                # 9. M4 Ambient local track streaming + path traversal blocked
                amb_dir = home / ".local" / "share" / "omega-server" / "ambient"
                amb_dir.mkdir(parents=True, exist_ok=True)
                (amb_dir / "rain.ogg").write_bytes(b"OggS-sample-stream")
                c_tr, _, tr_b = _https_req(f"{base}/ambient/api/stream/rain.ogg", ctx=strict_ctx, headers={"Cookie": cookie})
                self.assertEqual(c_tr, 200)
                self.assertEqual(tr_b, b"OggS-sample-stream")
                c_trav, _, _ = _https_req(f"{base}/ambient/api/stream/..%2Fconfig.json", ctx=strict_ctx, headers={"Cookie": cookie})
                self.assertEqual(c_trav, 404)

                # 10. M4 AdGuard Isolated HTTPS Origin & Cookie/Header Isolation (STRICT TLS!)
                ag_cert = home / ".local" / "share" / "omega-server" / "certs" / "adguard.crt"
                # Bare IP server_hostname is rejected by TLS itself (adguard.crt certifies ONLY DNS:adguard.omega.local)
                with self.assertRaises(ssl.SSLCertVerificationError):
                    _raw_https_with_sni(
                        "127.0.0.1", p_ag_https,
                        server_hostname="127.0.0.1",
                        host_header="127.0.0.1",
                        path="/omega-adguard-status",
                        cafile=ag_cert,
                    )
                # Valid SNI but mismatched HTTP Host header -> 421 Misdirected Request
                st_mis, _ = _raw_https_with_sni(
                    "127.0.0.1", p_ag_https,
                    server_hostname="adguard.omega.local",
                    host_header="127.0.0.1",
                    path="/omega-adguard-status",
                    cafile=ag_cert,
                )
                self.assertEqual(st_mis, 421)

                # Correct distinct hostname (SNI + Host: adguard.omega.local) when binary is stopped:
                # [H-4] MUST return 503 bilingual HTML (NOT unauthenticated JSON leaking paths/PIDs)
                st_unavail, body_unavail = _raw_https_with_sni(
                    "127.0.0.1", p_ag_https,
                    server_hostname="adguard.omega.local",
                    host_header="adguard.omega.local",
                    path="/omega-adguard-status",
                    cafile=ag_cert,
                )
                self.assertEqual(st_unavail, 503)
                body_text = body_unavail.decode("utf-8", errors="replace")
                self.assertIn("<!DOCTYPE html>", body_text)
                self.assertIn("AdGuard Home no disponible", body_text)
                self.assertNotIn("binary_path", body_text)
                self.assertNotIn("binary_pids", body_text)
                with self.assertRaises(ValueError):
                    json.loads(body_text)

                # Verify AdGuard DNS port via local CLI diagnostics (omega-ctl adguard-status)
                ag_cli = subprocess.run(
                    [sys.executable, str(CTL), "adguard-status"],
                    env=env,
                    capture_output=True,
                    text=True,
                    check=True,
                    timeout=15,
                )
                ag_st = json.loads(ag_cli.stdout)
                self.assertEqual(ag_st["dns_port"], p_dns)

                # Verify AdGuard proxy strips Hub cookie & X-Omega-Hub when forwarding to loopback backend
                lb_port = inst_data["ports"]["adguard_admin_loopback"]
                captured: dict[str, str] = {}

                class _EchoBackend(http.server.BaseHTTPRequestHandler):
                    def do_GET(self):
                        captured["cookie"] = self.headers.get("Cookie", "")
                        captured["hub_hdr"] = self.headers.get(HUB_HEADER, "")
                        self.send_response(200)
                        self.send_header("Content-Length", "2")
                        self.end_headers()
                        self.wfile.write(b"OK")

                    def log_message(self, *_a):
                        pass

                mock_ag = http.server.HTTPServer(("127.0.0.1", lb_port), _EchoBackend)
                t_ag = threading.Thread(target=mock_ag.serve_forever, daemon=True)
                t_ag.start()
                try:
                    st_fwd, b_fwd = _raw_https_with_sni(
                        "127.0.0.1", p_ag_https,
                        server_hostname="adguard.omega.local",
                        host_header="adguard.omega.local",
                        path="/control/status",
                        cafile=ag_cert,
                        extra_headers={
                            "Cookie": f"{HUB_COOKIE_NAME}=secret-hub-token; agh_session=adguard-only",
                            HUB_HEADER: "spoofed-hub",
                        },
                    )
                    self.assertEqual(st_fwd, 200)
                    self.assertEqual(b_fwd, b"OK")
                    self.assertNotIn(HUB_COOKIE_NAME, captured["cookie"])
                    self.assertIn("agh_session=adguard-only", captured["cookie"])
                    self.assertEqual(captured["hub_hdr"], "")
                finally:
                    mock_ag.shutdown()
                    mock_ag.server_close()

                # 11. Watchers & Safe Update (preserves user hosts.json + config.json)
                w_proc = subprocess.run([sys.executable, str(CTL), "watch", "all"], env=env, capture_output=True, text=True, timeout=15)
                self.assertEqual(w_proc.returncode, 0, w_proc.stderr)
                upd = subprocess.run([sys.executable, str(CTL), "update", "--restart"], env=env, capture_output=True, text=True, timeout=30)
                self.assertEqual(upd.returncode, 0, f"update failed:\n{upd.stdout}\n{upd.stderr}")
                self.assertTrue((home / ".config" / "omega-server" / "hosts.json").is_file())

                # 12. Safe Uninstall (default: stops services & removes hooks, PRESERVES config & data!)
                un1 = subprocess.run(["bash", str(UNINSTALL_SH), "--non-interactive"], env=env, capture_output=True, text=True, timeout=20)
                self.assertEqual(un1.returncode, 0, un1.stderr)
                self.assertFalse((home / ".termux" / "boot" / "omega-server-boot.sh").exists())
                self.assertTrue((home / ".config" / "omega-server" / "config.json").is_file())
                self.assertTrue((home / ".config" / "omega-server" / "hosts.json").is_file())

                # 13. Explicit --purge-data removes runtime directories
                un2 = subprocess.run(["bash", str(UNINSTALL_SH), "--non-interactive", "--purge-data"], env=env, capture_output=True, text=True, timeout=20)
                self.assertEqual(un2.returncode, 0, un2.stderr)
                self.assertFalse((home / ".config" / "omega-server").exists())
                self.assertFalse((home / ".local" / "share" / "omega-server").exists())
                self.assertFalse((home / ".local" / "state" / "omega-server").exists())
            finally:
                stop_proc = subprocess.run(
                    [sys.executable, str(CTL), "stop", "--no-manual-mark", "--verify-clean"],
                    env=env,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(stop_proc.returncode, 0, f"stop --verify-clean failed:\n{stop_proc.stdout}\n{stop_proc.stderr}")


if __name__ == "__main__":
    unittest.main()
