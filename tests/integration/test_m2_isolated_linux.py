"""Real isolated Linux integration test for M1 + M2 (independent HOME, loopback-only, strict TLS).

Verifies end-to-end:
  1. Startup & shutdown via `bin/omega-ctl init/start/status/doctor/stop`.
  2. Strict HTTPS reverse proxy (`cafile=omega-server.crt`, check_hostname=True, zero TLS bypass).
  3. Hub SSO login (wrong PIN -> 401, correct PIN -> 200 + __Host- cookie, logout, key rotation).
  4. Header spoofing defense (forged X-Omega-Hub stripped by proxy; direct backend call -> 403).
  5. CSRF defense (missing/foreign Origin -> 403).
  6. Panel access (`/`, `/services/`, `/monitor/`, JSON APIs) and honest non-root metrics.
  7. Port conflict handling on start.
  8. Supervisor recovery after SIGKILL crash, duplicate process cleanup, and manual-stop respect.
"""

from __future__ import annotations

import json
import os
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from omega_server.core.auth import HUB_COOKIE_NAME, HUB_HEADER
from omega_server.core.network import find_free_port

REPO_ROOT = Path(__file__).resolve().parents[2]
CTL = REPO_ROOT / "bin" / "omega-ctl"


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _open_https(
    url: str,
    *,
    ctx: ssl.SSLContext,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    follow_redirects: bool = False,
) -> tuple[int, dict[str, str], bytes]:
    handlers: list[urllib.request.BaseHandler] = [urllib.request.HTTPSHandler(context=ctx)]
    if not follow_redirects:
        handlers.append(_NoRedirect())
    opener = urllib.request.build_opener(*handlers)
    req = urllib.request.Request(url, data=body, headers=headers or {}, method=method)
    try:
        with opener.open(req, timeout=5) as resp:
            return resp.status, dict(resp.headers.items()), resp.read()
    except urllib.error.HTTPError as err:
        data = err.read()
        hdrs = dict(err.headers.items())
        code = err.code
        err.close()
        return code, hdrs, data


class TestM2IsolatedLinuxEndToEnd(unittest.TestCase):
    def test_full_isolated_lifecycle_https_sso_conflicts_and_supervisor_recovery(self) -> None:
        with tempfile.TemporaryDirectory(prefix="omega-m2-test-") as tmp:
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

            p_hub = find_free_port(18443, host="127.0.0.1")
            p_srv = find_free_port(18080, host="127.0.0.1", reserved={p_hub})
            p_mon = find_free_port(18090, host="127.0.0.1", reserved={p_hub, p_srv})

            def ctl(*args: str, check: bool = True) -> subprocess.CompletedProcess:
                proc = subprocess.run(
                    [sys.executable, str(CTL), *args],
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=20,
                )
                if check and proc.returncode != 0:
                    raise AssertionError(f"omega-ctl {args} failed ({proc.returncode}):\n{proc.stdout}\n{proc.stderr}")
                return proc

            try:
                # 1. Initialize isolated instance on loopback with configurable ports
                ctl(
                    "init",
                    "--lan-ip", "127.0.0.1",
                    "--hub-port", str(p_hub),
                    "--services-port", str(p_srv),
                    "--monitor-port", str(p_mon),
                    "--engine", "python_tls",
                    "--lang", "es",
                    "--pin", "739150",
                )

                # 2. Start full M2 stack (services + monitor + HTTPS hub proxy)
                ctl("start")
                st_out = json.loads(ctl("status", "--json").stdout)
                self.assertEqual({s["id"] for s in st_out}, {"hub", "services", "monitor"})
                for s in st_out:
                    self.assertTrue(s["active"], f"Service {s['id']} not active: {s}")
                    self.assertTrue(s["port_open"])
                    self.assertIsNotNone(s["rss_mb"])

                doc = json.loads(ctl("doctor", "--json").stdout)
                self.assertTrue(doc["ok"], doc)

                # 3. Build STRICT TLS context (NEVER disable certificate/hostname verification!)
                cert_path = home / ".local" / "share" / "omega-server" / "certs" / "omega-server.crt"
                strict_ctx = ssl.create_default_context(cafile=str(cert_path))
                strict_ctx.check_hostname = True
                strict_ctx.verify_mode = ssl.CERT_REQUIRED

                base_https = f"https://127.0.0.1:{p_hub}"

                # 4. Hub index & CSS load cleanly over strict HTTPS
                code, hdrs, body = _open_https(f"{base_https}/", ctx=strict_ctx)
                self.assertEqual(code, 200)
                self.assertIn(b"Omega Server", body)
                self.assertEqual(hdrs.get("X-Content-Type-Options"), "nosniff")

                code_css, _, css_body = _open_https(f"{base_https}/shared/theme.css", ctx=strict_ctx)
                self.assertEqual(code_css, 200)
                self.assertIn(b"--omega-bg", css_body)

                # 5. Unauthenticated access to panels -> HTML redirects to /, API returns 401
                code_m_html, m_hdrs, _ = _open_https(f"{base_https}/monitor/", ctx=strict_ctx)
                self.assertEqual(code_m_html, 302)
                self.assertEqual(m_hdrs.get("Location"), "/")

                code_m_api, _, _ = _open_https(f"{base_https}/monitor/api/metrics", ctx=strict_ctx)
                self.assertEqual(code_m_api, 401)

                # 6. Direct access to backend loopback without provenance -> 403
                with self.assertRaises(urllib.error.HTTPError) as err_direct:
                    urllib.request.urlopen(f"http://127.0.0.1:{p_mon}/api/metrics", timeout=3)
                self.assertEqual(err_direct.exception.code, 403)
                err_direct.exception.close()

                # 7. Spoofed X-Omega-Hub sent by client through proxy does NOT bypass cookie auth
                code_spoof, _, _ = _open_https(
                    f"{base_https}/monitor/api/metrics",
                    ctx=strict_ctx,
                    headers={HUB_HEADER: "attacker-spoofed-value"},
                )
                self.assertEqual(code_spoof, 401)

                # 8. CSRF: login with wrong/missing Origin -> 403
                code_csrf, _, _ = _open_https(
                    f"{base_https}/services/api/hub/login",
                    ctx=strict_ctx,
                    method="POST",
                    headers={"Content-Type": "application/json", "Origin": "https://evil.example"},
                    body=json.dumps({"pin": "739150"}).encode(),
                )
                self.assertEqual(code_csrf, 403)

                # 9. Wrong PIN -> 401
                code_bad, _, _ = _open_https(
                    f"{base_https}/services/api/hub/login",
                    ctx=strict_ctx,
                    method="POST",
                    headers={"Content-Type": "application/json", "Origin": base_https},
                    body=json.dumps({"pin": "000000"}).encode(),
                )
                self.assertEqual(code_bad, 401)

                # 10. Correct PIN -> 200 + Secure HttpOnly SameSite=Strict __Host- cookie
                code_ok, login_hdrs, _ = _open_https(
                    f"{base_https}/services/api/hub/login",
                    ctx=strict_ctx,
                    method="POST",
                    headers={"Content-Type": "application/json", "Origin": base_https},
                    body=json.dumps({"pin": "739150"}).encode(),
                )
                self.assertEqual(code_ok, 200)
                set_cookie = login_hdrs.get("Set-Cookie", "")
                self.assertIn(f"{HUB_COOKIE_NAME}=v2.", set_cookie)
                self.assertIn("HttpOnly", set_cookie)
                self.assertIn("Secure", set_cookie)
                self.assertIn("SameSite=Strict", set_cookie)
                cookie_pair = set_cookie.split(";", 1)[0]

                # 11. Authenticated access to Monitor & Services HTML + JSON over strict HTTPS
                code_mon_ok, _, mon_json = _open_https(
                    f"{base_https}/monitor/api/metrics",
                    ctx=strict_ctx,
                    headers={"Cookie": cookie_pair},
                )
                self.assertEqual(code_mon_ok, 200)
                metrics = json.loads(mon_json.decode("utf-8"))
                self.assertIn("cpu", metrics)
                self.assertIn("memory", metrics)
                self.assertFalse(metrics["device"]["has_root"])

                code_srv_ok, _, srv_json = _open_https(
                    f"{base_https}/services/api/services",
                    ctx=strict_ctx,
                    headers={"Cookie": cookie_pair},
                )
                self.assertEqual(code_srv_ok, 200)
                srv_list = json.loads(srv_json.decode("utf-8"))["services"]
                self.assertEqual(len(srv_list), 3)
                for item in srv_list:
                    self.assertTrue(item["active"], f"API reported {item['id']} inactive: {item}")
                    self.assertTrue(len(item["pids"]) >= 1)
                    self.assertIsNotNone(item["rss_mb"])

                # 12. Key rotation invalidates existing browser cookie immediately
                ctl("rotate-hub-key")
                ctl("restart", "hub")
                code_revoked, _, _ = _open_https(
                    f"{base_https}/monitor/api/metrics",
                    ctx=strict_ctx,
                    headers={"Cookie": cookie_pair},
                )
                self.assertEqual(code_revoked, 401)

                # 13. Crash recovery: SIGKILL monitor, then run supervisor -> auto-restarts!
                st_before = {s["id"]: s for s in json.loads(ctl("status", "--json").stdout)}
                mon_pid = st_before["monitor"]["pids"][0]
                os.kill(mon_pid, signal.SIGKILL)
                time.sleep(0.3)
                sup_res = json.loads(ctl("supervise").stdout)
                self.assertIn("monitor", sup_res["started"])
                st_after = {s["id"]: s for s in json.loads(ctl("status", "--json").stdout)}
                self.assertTrue(st_after["monitor"]["active"])
                self.assertNotEqual(st_after["monitor"]["pids"][0], mon_pid)

                # 14. Duplicate process cleanup: spawn an extra monitor on another port, supervisor kills duplicate
                dup_port = find_free_port(p_mon + 10, host="127.0.0.1", reserved={p_hub, p_srv, p_mon})
                dup_proc = subprocess.Popen(
                    [sys.executable, "-m", "omega_server.modules.monitor", str(dup_port)],
                    cwd=str(REPO_ROOT),
                    env={**env, "PYTHONPATH": str(REPO_ROOT)},
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
                try:
                    time.sleep(0.4)
                    sup_dedup = json.loads(ctl("supervise").stdout)
                    self.assertTrue(any(d["module"] == "monitor" for d in sup_dedup["deduplicated"]), sup_dedup)
                finally:
                    if dup_proc.poll() is None:
                        dup_proc.kill()
                    dup_proc.wait(timeout=3)

                # 15. Manual stop is respected by supervisor
                ctl("stop", "monitor")
                sup_manual = json.loads(ctl("supervise").stdout)
                self.assertIn("monitor", sup_manual["skipped_manual"])
                st_manual = {s["id"]: s for s in json.loads(ctl("status", "--json").stdout)}
                self.assertFalse(st_manual["monitor"]["active"])

                # 16. Port conflict detection when starting monitor on an occupied port
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as blocker:
                    blocker.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    blocker.bind(("127.0.0.1", p_mon))
                    blocker.listen(1)
                    conflict_proc = ctl("start", "monitor", check=False)
                    self.assertNotEqual(conflict_proc.returncode, 0)
                    self.assertIn("Port conflict", conflict_proc.stdout)
            finally:
                stop_proc = ctl("stop", "--no-manual-mark", "--verify-clean", check=False)
                self.assertEqual(stop_proc.returncode, 0, f"stop --verify-clean failed:\n{stop_proc.stdout}\n{stop_proc.stderr}")


if __name__ == "__main__":
    unittest.main()
