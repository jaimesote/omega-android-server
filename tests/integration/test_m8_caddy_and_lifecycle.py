"""M8 end-to-end isolated Linux integration tests (Real Caddy 2.6.2 + python_tls parity, AdGuard binary/DNS, orphans, Range streaming).

Runs strictly in temporary HOME directories on loopback ports with STRICT TLS verification.
Never touches real devices, routers, or kernel WireGuard interfaces.
"""

from __future__ import annotations

import http.server
import json
import os
import shutil
import signal
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time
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
LOCAL_CADDY_HINT = Path("/tmp/omega-m8-caddy/rootfs/usr/bin/caddy")


def _locate_caddy() -> Path | None:
    on_path = shutil.which("caddy")
    if on_path:
        return Path(on_path)
    if LOCAL_CADDY_HINT.is_file() and os.access(LOCAL_CADDY_HINT, os.X_OK):
        return LOCAL_CADDY_HINT
    return None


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
    extra_headers: dict[str, str] | list[tuple[str, str]] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    ctx = ssl.create_default_context(cafile=str(cafile))
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    with socket.create_connection((connect_ip, port), timeout=5) as raw_sock:
        with ctx.wrap_socket(raw_sock, server_hostname=server_hostname) as tls_sock:
            hdrs = [f"GET {path} HTTP/1.1", f"Host: {host_header}:{port}", "Connection: close"]
            pairs = extra_headers.items() if isinstance(extra_headers, dict) else (extra_headers or [])
            for k, v in pairs:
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
    lines = head.decode("utf-8", errors="replace").splitlines()
    status = int(lines[0].split()[1])
    parsed_hdrs: dict[str, str] = {}
    for ln in lines[1:]:
        if ":" in ln:
            k, _, v = ln.partition(":")
            parsed_hdrs[k.strip().lower()] = v.strip()
    return status, parsed_hdrs, body


def _make_fake_adguard_binary(path: Path) -> None:
    """Create an isolated synthetic AdGuardHome executable double (loopback HTTP admin + UDP RFC 1035 DNS)."""
    path.write_text(
        """#!/usr/bin/env python3
import http.server, re, signal, socket, struct, sys, threading
from pathlib import Path

yaml_path = None
for idx, arg in enumerate(sys.argv[1:]):
    if arg == "-c" and idx + 2 < len(sys.argv):
        yaml_path = Path(sys.argv[idx + 2])
        break
txt = yaml_path.read_text(encoding="utf-8") if yaml_path and yaml_path.is_file() else ""
m_http = re.search(r"address:\\s*127\\.0\\.0\\.1:(\\d+)", txt)
m_dns = re.search(r"\\bport:\\s*(\\d+)", txt)
http_port = int(m_http.group(1)) if m_http else 3000
dns_port = int(m_dns.group(1)) if m_dns else 5335

stop_ev = threading.Event()
captured_file = yaml_path.parent / "fake_adguard_captured.txt"

class AdminH(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        cookies = self.headers.get_all("Cookie") or []
        cookie_joined = "; ".join(c for c in cookies if c)
        captured_file.write_text(
            f"COOKIE={cookie_joined}\\nCOOKIES_JSON={__import__('json').dumps(cookies)}\\nHUB={self.headers.get('X-Omega-Hub','')}\\n",
            encoding="utf-8",
        )
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        body = b'{"running":true,"protection_enabled":true}'
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *_a):
        pass

http_srv = http.server.HTTPServer(("127.0.0.1", http_port), AdminH)
dns_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
dns_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
dns_sock.bind(("127.0.0.1", dns_port))
dns_sock.settimeout(0.2)

def dns_loop():
    while not stop_ev.is_set():
        try:
            pkt, addr = dns_sock.recvfrom(512)
        except OSError:
            continue
        if len(pkt) >= 12:
            resp = pkt[:2] + struct.pack("!HHHHH", 0x8180, 1, 0, 0, 0) + pkt[12:]
            dns_sock.sendto(resp, addr)

threading.Thread(target=dns_loop, daemon=True).start()

def _shutdown(*_a):
    stop_ev.set()
    threading.Thread(target=http_srv.shutdown, daemon=True).start()

signal.signal(signal.SIGTERM, _shutdown)
signal.signal(signal.SIGINT, _shutdown)
try:
    http_srv.serve_forever()
finally:
    stop_ev.set()
    http_srv.server_close()
    dns_sock.close()
""",
        encoding="utf-8",
    )
    os.chmod(path, stat.S_IRWXU)


class TestM8EndToEndEnginesAndLifecycle(unittest.TestCase):
    def _run_engine_parity_scenario(self, engine: str, extra_path_dir: str = "") -> None:
        with tempfile.TemporaryDirectory(prefix=f"omega-m8-{engine}-") as tmp:
            home = Path(tmp)
            fake_ag = home / "AdGuardHome-double"
            _make_fake_adguard_binary(fake_ag)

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
                "OMEGA_ADGUARD_BIN": str(fake_ag),
            }
            if extra_path_dir:
                env["PATH"] = f"{extra_path_dir}:{env.get('PATH', '')}"

            base_seed = 22400 if engine == "python_tls" else 22500
            p_hub = find_free_port(base_seed, host="127.0.0.1")
            p_ag = find_free_port(p_hub + 1, host="127.0.0.1", reserved={p_hub})
            p_dns = 15335 if engine == "python_tls" else 15365
            while p_dns in (p_hub, p_ag, 5353) or not _can_bind_udp_port(p_dns, "127.0.0.1"):
                p_dns += 1

            try:
                # 1. Full install with selected engine (caddy or python_tls) + isolated port base + synthetic AdGuard binary
                inst = subprocess.run(
                    [
                        "bash", str(INSTALL_SH),
                        "--non-interactive", "--lang", "es", "--profile", "full",
                        "--lan-ip", "127.0.0.1", "--port-base", str(p_ag + 1),
                        "--hub-port", str(p_hub),
                        "--adguard-https-port", str(p_ag), "--adguard-dns-port", str(p_dns),
                        "--engine", engine, "--pin", "739150",
                        "--setup-autostart", "--start", "--json",
                    ],
                    env=env, capture_output=True, text=True, timeout=40,
                )
                self.assertEqual(inst.returncode, 0, f"[{engine}] install failed:\n{inst.stdout}\n{inst.stderr}")
                inst_d = json.loads(inst.stdout)
                self.assertTrue(inst_d["ok"], inst_d)
                self.assertTrue(inst_d["install_ok"])
                self.assertTrue(inst_d["start_ok"])
                # F10: unconfigured telegram_bot left disabled transparently
                self.assertIn("telegram_bot", inst_d["optional_unconfigured"])
                self.assertNotIn("telegram_bot", inst_d["selected_modules"])

                cert_p = Path(inst_d["tls_cert"])
                strict_ctx = ssl.create_default_context(cafile=str(cert_p))
                strict_ctx.check_hostname = True
                strict_ctx.verify_mode = ssl.CERT_REQUIRED
                base = f"https://127.0.0.1:{p_hub}"

                # Hub security header parity: X-Frame-Options MUST be DENY on both Caddy and python_tls
                c_idx, h_idx, _ = _https_req(f"{base}/", ctx=strict_ctx)
                self.assertEqual(c_idx, 200)
                xfo = next((v for k, v in h_idx.items() if k.lower() == "x-frame-options"), "")
                self.assertEqual(xfo.upper(), "DENY", f"[{engine}] Expected X-Frame-Options: DENY, got {xfo!r}")

                # 2. F1: Hub SSO login MUST return 200 on BOTH Caddy 2.6.2 AND python_tls!
                code_login, login_hdrs, login_body = _https_req(
                    f"{base}/services/api/hub/login",
                    ctx=strict_ctx,
                    method="POST",
                    headers={"Content-Type": "application/json", "Origin": base, "Sec-Fetch-Site": "same-origin"},
                    body=json.dumps({"pin": "739150"}).encode(),
                )
                self.assertEqual(code_login, 200, f"[{engine}] login failed: {code_login} {login_body}")
                cookie = login_hdrs["Set-Cookie"].split(";", 1)[0]

                # 3. F1: Spoofed X-Omega-Hub from client MUST NOT bypass cookie auth (401, not 200 or 403!)
                code_spoof, _, _ = _https_req(
                    f"{base}/monitor/api/metrics",
                    ctx=strict_ctx,
                    headers={HUB_HEADER: "attacker-spoofed-header"},
                )
                self.assertEqual(code_spoof, 401, f"[{engine}] spoof check returned {code_spoof}")

                # 4. Authenticated access to panels works on BOTH engines
                code_mon, _, _ = _https_req(f"{base}/monitor/api/metrics", ctx=strict_ctx, headers={"Cookie": cookie})
                self.assertEqual(code_mon, 200)

                # 5. F8: Hosts create ("PC Sala" & "PC-Sala") + 409 duplicate + PUT edit over HTTPS
                auth_h = {"Cookie": cookie, "Origin": base, "Sec-Fetch-Site": "same-origin", "Content-Type": "application/json"}
                c1, _, b1 = _https_req(
                    f"{base}/hosts/api/hosts", ctx=strict_ctx, method="POST", headers=auth_h,
                    body=json.dumps({"name": "PC Sala", "ip": "192.168.10.10", "mac": "AA:BB:CC:DD:EE:11"}).encode(),
                )
                c2, _, b2 = _https_req(
                    f"{base}/hosts/api/hosts", ctx=strict_ctx, method="POST", headers=auth_h,
                    body=json.dumps({"name": "PC-Sala", "ip": "192.168.10.11", "mac": "AA:BB:CC:DD:EE:12"}).encode(),
                )
                self.assertEqual(c1, 201, b1)
                self.assertEqual(c2, 201, b2)
                self.assertEqual(json.loads(b1)["host"]["id"], "pc-sala")
                self.assertEqual(json.loads(b2)["host"]["id"], "pc-sala-2")
                c_dup, _, _ = _https_req(
                    f"{base}/hosts/api/hosts", ctx=strict_ctx, method="POST", headers=auth_h,
                    body=json.dumps({"id": "pc-sala", "name": "Dup", "ip": "192.168.10.12", "mac": "AA:BB:CC:DD:EE:13"}).encode(),
                )
                self.assertEqual(c_dup, 409)
                c_put, _, b_put = _https_req(
                    f"{base}/hosts/api/hosts/pc-sala", ctx=strict_ctx, method="PUT", headers=auth_h,
                    body=json.dumps({"name": "PC Sala Updated", "ip": "192.168.10.99", "mac": "AA:BB:CC:DD:EE:11"}).encode(),
                )
                self.assertEqual(c_put, 200, b_put)
                self.assertEqual(json.loads(b_put)["host"]["ip"], "192.168.10.99")

                # 6. F9: Ambient progressive streaming + Range (206) + 416 + 4 MiB file + client cancel
                amb_dir = home / ".local" / "share" / "omega-server" / "ambient"
                amb_dir.mkdir(parents=True, exist_ok=True)
                big_track = amb_dir / "large-rain.ogg"
                buf = bytearray(4 * 1024 * 1024)
                buf[0:8] = b"HEADMARK"
                buf[2 * 1024 * 1024 : 2 * 1024 * 1024 + 16] = b"MID_SEEK_MARKER!"
                big_track.write_bytes(buf)

                c_head, h_head, _ = _https_req(f"{base}/ambient/api/stream/large-rain.ogg", ctx=strict_ctx, method="HEAD", headers={"Cookie": cookie})
                self.assertEqual(c_head, 200)
                self.assertEqual(h_head.get("Accept-Ranges") or h_head.get("accept-ranges"), "bytes")

                c_rng, h_rng, b_rng = _https_req(
                    f"{base}/ambient/api/stream/large-rain.ogg",
                    ctx=strict_ctx,
                    headers={"Cookie": cookie, "Range": f"bytes={2 * 1024 * 1024}-{2 * 1024 * 1024 + 15}"},
                )
                self.assertEqual(c_rng, 206, f"[{engine}] Range failed: {c_rng}")
                self.assertEqual(b_rng, b"MID_SEEK_MARKER!")
                cr_val = h_rng.get("Content-Range") or h_rng.get("content-range") or ""
                self.assertIn(f"bytes {2 * 1024 * 1024}-{2 * 1024 * 1024 + 15}/{4 * 1024 * 1024}", cr_val)

                c_416, _, _ = _https_req(
                    f"{base}/ambient/api/stream/large-rain.ogg",
                    ctx=strict_ctx,
                    headers={"Cookie": cookie, "Range": "bytes=9999999-"},
                )
                self.assertEqual(c_416, 416)

                # Simulate mid-stream client cancellation (read 4 KB and drop TCP socket), then verify proxy still healthy!
                with socket.create_connection(("127.0.0.1", p_hub), timeout=5) as raw_s:
                    with strict_ctx.wrap_socket(raw_s, server_hostname="127.0.0.1") as ts:
                        ts.sendall(f"GET /ambient/api/stream/large-rain.ogg HTTP/1.1\r\nHost: 127.0.0.1:{p_hub}\r\nCookie: {cookie}\r\n\r\n".encode())
                        _ = ts.recv(4096)
                c_after_cancel, _, _ = _https_req(f"{base}/ambient/api/tracks", ctx=strict_ctx, headers={"Cookie": cookie})
                self.assertEqual(c_after_cancel, 200)

                # 7. F3 & F11: AdGuard binary + live UDP DNS + isolated HTTPS origin parity on BOTH Caddy AND python_tls!
                ag_st = json.loads(subprocess.run([sys.executable, str(CTL), "adguard-status"], env=env, capture_output=True, text=True, check=True).stdout)
                self.assertEqual(ag_st["overall_state"], "operational", ag_st)
                self.assertTrue(ag_st["dns"]["operational"], ag_st)

                ag_cert = home / ".local" / "share" / "omega-server" / "certs" / "adguard.crt"
                # Wrong Host header -> 421 Misdirected Request on BOTH Caddy AND python_tls!
                st_421, _, _ = _raw_https_with_sni(
                    "127.0.0.1", p_ag,
                    server_hostname="adguard.omega.local",
                    host_header="127.0.0.1",
                    path="/control/status",
                    cafile=ag_cert,
                )
                self.assertEqual(st_421, 421, f"[{engine}] AdGuard wrong Host did not return 421")

                # Correct hostname -> strips __Host-omega_sess & X-Omega-Hub across all cookie edge cases, preserves agh_session!
                cap_file = home / ".config" / "omega-server" / "fake_adguard_captured.txt"
                cookie_matrix: list[tuple[str, list[tuple[str, str]], list[str], list[str]]] = [
                    (
                        "hub_first_then_agh",
                        [("Cookie", f"{HUB_COOKIE_NAME}=secret-hub; agh_session=keep-adguard"), (HUB_HEADER, "spoofed-hub")],
                        ["agh_session=keep-adguard"],
                        [f"{HUB_COOKIE_NAME}=", "secret-hub", "^;\\s*"],
                    ),
                    (
                        "agh_first_then_dup_hub",
                        [("Cookie", f"agh_session=keep-adguard; {HUB_COOKIE_NAME}=s1; {HUB_COOKIE_NAME}=s2")],
                        ["agh_session=keep-adguard"],
                        [f"{HUB_COOKIE_NAME}=", "s1", "s2"],
                    ),
                    (
                        "only_agh_cookie",
                        [("Cookie", "agh_session=solo-adguard")],
                        ["agh_session=solo-adguard"],
                        [HUB_COOKIE_NAME, "^;\\s*"],
                    ),
                    (
                        "only_hub_cookie",
                        [("Cookie", f"{HUB_COOKIE_NAME}=only-hub")],
                        ["COOKIE=\n"],
                        [HUB_COOKIE_NAME, "only-hub", "^;\\s*"],
                    ),
                    (
                        "no_cookie_header",
                        [],
                        ["COOKIE=\n"],
                        [HUB_COOKIE_NAME, "^;\\s*"],
                    ),
                    (
                        "prefix_and_suffix_collision",
                        [("Cookie", f"my{HUB_COOKIE_NAME}=keep1; {HUB_COOKIE_NAME}_extra=keep2; {HUB_COOKIE_NAME}=drop; agh_session=keep3")],
                        [f"my{HUB_COOKIE_NAME}=keep1", f"{HUB_COOKIE_NAME}_extra=keep2", "agh_session=keep3"],
                        [f"{HUB_COOKIE_NAME}=drop"],
                    ),
                    # Multiple Cookie header lines sent over an HTTP/1.1 TLS socket (validates
                    # repeated-header combining/stripping in both Caddy and python_tls; not native HTTP/2 HPACK).
                    (
                        "multiple_cookie_headers_http11",
                        [("Cookie", f"{HUB_COOKIE_NAME}=secret-multi-hdr"), ("Cookie", "agh_session=keep-multi-hdr")],
                        ["agh_session=keep-multi-hdr"],
                        [f"{HUB_COOKIE_NAME}=", "secret-multi-hdr"],
                    ),
                ]
                for case_name, req_hdrs, must_have, must_not_have in cookie_matrix:
                    st_ag_ok, _, ag_body = _raw_https_with_sni(
                        "127.0.0.1", p_ag,
                        server_hostname="adguard.omega.local",
                        host_header="adguard.omega.local",
                        path="/control/status",
                        cafile=ag_cert,
                        extra_headers=req_hdrs,
                    )
                    self.assertEqual(st_ag_ok, 200, f"[{engine}:{case_name}] AdGuard valid host returned {st_ag_ok}: {ag_body}")
                    cap_txt = cap_file.read_text(encoding="utf-8")
                    self.assertIn("HUB=\n", cap_txt, f"[{engine}:{case_name}] X-Omega-Hub leaked to AdGuard: {cap_txt}")
                    for expected_tok in must_have:
                        self.assertIn(expected_tok, cap_txt, f"[{engine}:{case_name}] Missing {expected_tok!r}: {cap_txt}")
                    for forbidden_tok in must_not_have:
                        self.assertNotIn(forbidden_tok, cap_txt, f"[{engine}:{case_name}] Forbidden {forbidden_tok!r} present: {cap_txt}")

                # Verify 503 bilingual HTML when AdGuardHome upstream is stopped on BOTH Caddy AND python_tls!
                for bpid in ag_st["backend"]["pids"]:
                    os.kill(int(bpid), signal.SIGTERM)
                deadline_down = time.monotonic() + 4.0
                while time.monotonic() < deadline_down:
                    if not any(Path(f"/proc/{int(bpid)}").exists() for bpid in ag_st["backend"]["pids"]):
                        break
                    time.sleep(0.1)
                st_503, hdrs_503, body_503 = _raw_https_with_sni(
                    "127.0.0.1", p_ag,
                    server_hostname="adguard.omega.local",
                    host_header="adguard.omega.local",
                    path="/control/status",
                    cafile=ag_cert,
                )
                self.assertEqual(st_503, 503, f"[{engine}] Expected 503 when upstream stopped, got {st_503}")
                self.assertIn("text/html", hdrs_503.get("content-type", ""), f"[{engine}] 503 headers: {hdrs_503}")
                self.assertIn(b"AdGuard Home no disponible", body_503)
                # Restart AdGuardHome binary so subsequent steps verify running stack
                up_ag = subprocess.run([sys.executable, str(CTL), "start", "adguard"], env=env, capture_output=True, text=True, timeout=20)
                self.assertEqual(up_ag.returncode, 0, f"[{engine}] restart adguard failed:\n{up_ag.stdout}\n{up_ag.stderr}")

                # 8. F2: Custom AdGuardHome.yaml preserved across render, restart, update & boot!
                ag_yaml = home / ".config" / "omega-server" / "AdGuardHome.yaml"
                ag_yaml.write_text(ag_yaml.read_text(encoding="utf-8") + "users:\n  - name: persistcheck\n", encoding="utf-8")
                for cmd in (["render"], ["restart", "adguard"], ["update", "--restart"]):
                    pr = subprocess.run([sys.executable, str(CTL), *cmd], env=env, capture_output=True, text=True, timeout=30)
                    self.assertEqual(pr.returncode, 0, f"[{engine}] omega-ctl {cmd} failed:\n{pr.stdout}\n{pr.stderr}")
                    self.assertIn("persistcheck", ag_yaml.read_text(encoding="utf-8"), f"[{engine}] lost YAML on {cmd}")

                # 9. F5: Disabling a running module stops its PID immediately (zero orphans!)
                st_live = json.loads(subprocess.run([sys.executable, str(CTL), "status", "--json"], env=env, capture_output=True, text=True, check=True).stdout)
                hosts_pids = next(s["pids"] for s in st_live if s["id"] == "hosts")
                self.assertTrue(hosts_pids)
                dis = subprocess.run([sys.executable, str(CTL), "modules", "--disable", "hosts"], env=env, capture_output=True, text=True, timeout=15)
                self.assertEqual(dis.returncode, 0, dis.stderr)
                for pid in hosts_pids:
                    self.assertFalse(Path(f"/proc/{pid}").exists(), f"Orphan hosts PID {pid} survived disable!")

                # 10. F5: Even if an orphan process is manually spawned for a disabled module, uninstall.sh stops it cleanly!
                orphan_port = find_free_port(25085, host="127.0.0.1")
                orphan_proc = subprocess.Popen(
                    [sys.executable, "-m", "omega_server.modules.hosts", str(orphan_port)],
                    cwd=str(REPO_ROOT),
                    env={**env, "PYTHONPATH": str(REPO_ROOT)},
                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                )
                time.sleep(0.4)
                try:
                    # F6: Doctor catches the disabled orphan and returns non-zero!
                    doc_orph = subprocess.run([sys.executable, str(CTL), "doctor", "--json"], env=env, capture_output=True, text=True)
                    self.assertNotEqual(doc_orph.returncode, 0)
                    self.assertFalse(json.loads(doc_orph.stdout)["operational_ok"])

                    # uninstall.sh stops ALL instance processes including the disabled orphan & AdGuard binary!
                    un_proc = subprocess.run(["bash", str(UNINSTALL_SH), "--non-interactive"], env=env, capture_output=True, text=True, timeout=25)
                    self.assertEqual(un_proc.returncode, 0, f"[{engine}] uninstall failed:\n{un_proc.stdout}\n{un_proc.stderr}")
                    # Reap zombie child from our Popen handle and verify it terminated
                    orphan_proc.wait(timeout=3)
                    self.assertIsNotNone(orphan_proc.poll(), "Orphan process did not terminate!")
                    # User config & custom AdGuardHome.yaml preserved by default
                    self.assertIn("persistcheck", ag_yaml.read_text(encoding="utf-8"))
                finally:
                    if orphan_proc.poll() is None:
                        orphan_proc.kill()
                    orphan_proc.wait(timeout=3)
            finally:
                stop_proc = subprocess.run(
                    [sys.executable, str(CTL), "stop", "--no-manual-mark", "--verify-clean"],
                    env=env,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(stop_proc.returncode, 0, f"[{engine}] stop --verify-clean failed:\n{stop_proc.stdout}\n{stop_proc.stderr}")

    def test_m8_full_parity_python_tls(self) -> None:
        self._run_engine_parity_scenario("python_tls")

    def test_m8_full_parity_real_caddy_2_6_2(self) -> None:
        caddy_bin = _locate_caddy()
        if caddy_bin is None:
            self.skipTest("caddy binary not available locally (run with caddy on PATH or /tmp/omega-m8-caddy)")
        self._run_engine_parity_scenario("caddy", extra_path_dir=str(caddy_bin.parent))

    def test_m8_install_start_failure_never_reports_false_success(self) -> None:
        """Finding #6: if --start fails due to port conflict after install, installer exits non-zero with start_ok=False."""
        with tempfile.TemporaryDirectory(prefix="omega-m8-f6-") as tmp:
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
            p_hub = find_free_port(23443, host="127.0.0.1")
            try:
                # Explicitly request telegram_bot (unconfigured!) with --start -> MUST fail honestly!
                inst = subprocess.run(
                    [
                        "bash", str(INSTALL_SH),
                        "--non-interactive", "--lang", "en",
                        "--modules", "hub,services,monitor,telegram_bot",
                        "--lan-ip", "127.0.0.1", "--port-base", str(p_hub + 1),
                        "--hub-port", str(p_hub),
                        "--engine", "python_tls", "--pin", "739150", "--start", "--json",
                    ],
                    env=env, capture_output=True, text=True, timeout=30,
                )
                self.assertNotEqual(inst.returncode, 0)
                data = json.loads(inst.stdout)
                self.assertTrue(data["install_ok"])
                self.assertFalse(data["start_ok"])
                self.assertFalse(data["ok"])
                self.assertIn("telegram_bot", data["failed_starts"])
            finally:
                stop_proc = subprocess.run(
                    [sys.executable, str(CTL), "stop", "--no-manual-mark", "--verify-clean"],
                    env=env,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(stop_proc.returncode, 0, f"stop --verify-clean failed:\n{stop_proc.stdout}\n{stop_proc.stderr}")

    def test_m8_uninstall_aborts_purge_when_stop_fails(self) -> None:
        """Finding #5: uninstall.sh --purge-data MUST abort and preserve data if stop cannot be guaranteed."""
        with tempfile.TemporaryDirectory(prefix="omega-m8-f5-abort-") as tmp:
            home = Path(tmp)
            fake_repo = home / "fake-repo"
            (fake_repo / "bin").mkdir(parents=True)
            # Copy real uninstall.sh next to a failing bin/omega-ctl double
            shutil.copy2(UNINSTALL_SH, fake_repo / "uninstall.sh")
            fake_ctl = fake_repo / "bin" / "omega-ctl"
            fake_ctl.write_text("#!/usr/bin/env python3\nimport sys\nsys.stderr.write('Simulated stuck process\\n')\nsys.exit(1)\n", encoding="utf-8")
            os.chmod(fake_ctl, stat.S_IRWXU)

            cfg_dir = home / ".config" / "omega-server"
            cfg_dir.mkdir(parents=True)
            sentinel = cfg_dir / "config.json"
            sentinel.write_text('{"preserve": true}\n', encoding="utf-8")
            boot_hook = home / ".termux" / "boot" / "omega-server-boot.sh"
            boot_hook.parent.mkdir(parents=True)
            boot_hook.write_text("#!/usr/bin/env bash\n", encoding="utf-8")

            env = {
                **os.environ,
                "HOME": str(home),
                "OMEGA_CONFIG_DIR": str(cfg_dir),
                "OMEGA_DATA_DIR": str(home / ".local" / "share" / "omega-server"),
                "OMEGA_STATE_DIR": str(home / ".local" / "state" / "omega-server"),
                "XDG_CONFIG_HOME": str(home / ".config"),
                "XDG_DATA_HOME": str(home / ".local" / "share"),
                "XDG_STATE_HOME": str(home / ".local" / "state"),
            }
            res = subprocess.run(["bash", str(fake_repo / "uninstall.sh"), "--non-interactive", "--purge-data"], env=env, capture_output=True, text=True, timeout=10)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("Aborting uninstall", res.stderr)
            # Both config and hooks preserved because clean stop could not be guaranteed
            self.assertTrue(sentinel.is_file())
            self.assertTrue(boot_hook.is_file())


if __name__ == "__main__":
    unittest.main()
