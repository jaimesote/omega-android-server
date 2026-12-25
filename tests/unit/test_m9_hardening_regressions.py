"""M9 hardening & Wave-1 comprehensive unit and security regression suite.

Covers M9-F01..M9-F10, H-2..H-6, M-1..M-5, and functional regressions across
installer, backup/restore, diagnostics, AdGuard, Telegram, NetWatch, auth,
HTTP headers, WireGuard, Monitor, Services, Hosts, Ambient, scripts, and supervisor.
"""

from __future__ import annotations

import argparse
import http.client
import io
import json
import os
import re
import shlex
import shutil
import socket
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from installer.checks import missing_termux_packages
from installer.wizard import install_autostart_scripts, run_install
from omega_server.core.auth import (
    HUB_COOKIE_NAME,
    HUB_HEADER,
    allowed_hub_origins,
    expected_hub_origin,
    generate_hub_keys,
    hub_origin_ok,
    init_session_epoch,
    issue_hub_token,
    set_pin,
    verify_pin,
)
from omega_server.core.config import (
    OmegaPaths,
    load_config,
    resolve_paths,
    save_config,
    validate_config,
    write_env_file,
)
from omega_server.core.registry import MODULES_BY_ID
from omega_server.core.server import OmegaHTTPServer, OmegaRequestHandler
from omega_server.core.tls import ensure_tls_certificate
from omega_server.core.web_panel import PANEL_CSP, send_panel_html
from omega_server.modules import ambient as ambient_mod
from omega_server.modules import monitor as monitor_mod
from omega_server.modules.adguard import (
    AdGuardIsolatedHTTPSHandler,
    _update_yaml_section_scalar,
    render_adguard_caddy_block,
)
from omega_server.modules.ambient import AmbientHandler, start_server_playback, stop_server_playback
from omega_server.modules.hosts import create_host, update_host
from omega_server.modules.hub import render_caddyfile, write_hub_artifacts
from omega_server.modules.netwatch import (
    NEIGH_LINE_RE,
    _render_html as render_netwatch_html,
    read_neighbor_table,
    set_device_trust,
)
from omega_server.modules.services import start_service
from omega_server.modules.telegram_bot import allowed_user_ids, is_authorized_sender
from omega_server.modules.watchers import daily_report
from omega_server.modules.wireguard import IFACE_RE, _next_peer_ip, update_wg_settings
from omega_server.ops.backup import create_backup, restore_backup
from omega_server.ops.diagnostics import run_doctor
from omega_server.ops.supervisor import supervise_once

REPO_ROOT = Path(__file__).resolve().parents[2]
UNINSTALL_SH = REPO_ROOT / "uninstall.sh"
WG_GUEST_SH = REPO_ROOT / "installer" / "templates" / "wireguard" / "omega-wg-guest.sh"
WG_SWEEP_SH = REPO_ROOT / "installer" / "templates" / "wireguard" / "omega-wg-guest-sweep.sh"


def _tmp_paths(tmp: str, *, repo_dir: Path | None = None) -> OmegaPaths:
    base = Path(tmp)
    p = resolve_paths(
        repo_dir=repo_dir or REPO_ROOT,
        config_dir=base / "cfg",
        data_dir=base / "data",
        state_dir=base / "state",
    )
    p.ensure_dirs()
    return p


class TestM9HardeningRegressions(unittest.TestCase):
    # --- M9-F01: Termux openssl-tool package mapping ---
    def test_m9_f01_termux_openssl_tool_package_mapping(self) -> None:
        hub_pkgs = MODULES_BY_ID["hub"].termux_packages
        self.assertIn("openssl-tool", hub_pkgs)
        self.assertNotIn("openssl", hub_pkgs)

        with mock.patch("installer.checks.shutil.which", return_value=None):
            missing = missing_termux_packages({"hub"})
        self.assertIn("openssl-tool", missing)
        self.assertNotIn("openssl", missing)

        def _which_present(cmd: str) -> str | None:
            return f"/usr/bin/{cmd}" if cmd in ("openssl", "caddy") else None

        with mock.patch("installer.checks.shutil.which", side_effect=_which_present):
            self.assertEqual(missing_termux_packages({"hub"}), [])

    # --- M9-F02 + H-6: Termux:Boot & Termux:Widget script hardening & shell quoting ---
    def test_m9_f02_h6_termux_autostart_scripts_shebang_path_log_and_quoting(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            fake_prefix = base / "com.termux" / "files" / "usr"
            (fake_prefix / "bin").mkdir(parents=True)
            (fake_prefix / "bin" / "bash").write_text("#!/bin/sh\n", encoding="utf-8")
            os.chmod(fake_prefix / "bin" / "bash", 0o700)

            evil_repo = base / 'repo"; echo PWN #'
            tpl_dst = evil_repo / "installer" / "templates" / "shortcuts"
            shutil.copytree(REPO_ROOT / "installer" / "templates" / "shortcuts", tpl_dst)

            p = resolve_paths(
                repo_dir=evil_repo,
                config_dir=base / 'cfg"; echo PWN #',
                data_dir=base / 'data"; echo PWN #',
                state_dir=base / 'state"; echo PWN #',
            )
            p.ensure_dirs()
            home_dir = base / "home"
            home_dir.mkdir()

            with mock.patch.dict(os.environ, {"PREFIX": str(fake_prefix), "TERMUX_VERSION": "0.118.0"}, clear=False):
                created = install_autostart_scripts(p, home_dir=home_dir)

            self.assertIn("termux_boot", created)
            self.assertIn("omega-server-mode.sh", created)
            self.assertIn("omega-normal-mode.sh", created)

            boot_path = Path(created["termux_boot"])
            boot_txt = boot_path.read_text(encoding="utf-8")
            self.assertTrue(boot_txt.startswith(f"#!{fake_prefix}/bin/bash\n"))
            self.assertIn('export PATH="$PREFIX/bin:${PATH:-}"', boot_txt)
            self.assertIn('exec >>"$OMEGA_STATE_DIR/logs/boot.log" 2>&1', boot_txt)
            self.assertIn(f"export OMEGA_CONFIG_DIR={shlex.quote(str(p.config_dir))}", boot_txt)
            self.assertIn(f"export OMEGA_REPO_DIR={shlex.quote(str(p.repo_dir))}", boot_txt)

            for label, script_str in created.items():
                sp = Path(script_str)
                self.assertEqual(stat.S_IMODE(sp.stat().st_mode), 0o700, label)
                txt = sp.read_text(encoding="utf-8")
                self.assertTrue(txt.startswith(f"#!{fake_prefix}/bin/bash\n"), label)
                self.assertIn('export PATH="$PREFIX/bin:${PATH:-}"', txt, label)
                chk = subprocess.run(["bash", "-n", str(sp)], capture_output=True, text=True)
                self.assertEqual(chk.returncode, 0, f"bash -n failed for {label}: {chk.stderr}")

            # Verify evaluating only the export lines assigns exact literal paths and NEVER executes `echo PWN`
            export_lines = "\n".join(ln for ln in boot_txt.splitlines() if ln.startswith("export OMEGA_"))
            eval_res = subprocess.run(
                ["bash", "-c", f'{export_lines}\nprintf "%s" "$OMEGA_CONFIG_DIR"'],
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertNotIn("PWN\n", eval_res.stdout)
            self.assertEqual(eval_res.stdout, str(p.config_dir))

    # --- M9-F03 + H-5 + M9-F10: Backup secret exclusions, 0600 perms, speedtest_history & validated restore ---
    def test_m9_f03_h5_m9_f10_backup_and_validated_restore(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = _tmp_paths(tmp)
            cfg = load_config(p)
            save_config(cfg, p)
            (p.config_dir / "hosts.json").write_text('{"schema_version": 1, "hosts": []}\n', encoding="utf-8")
            (p.config_dir / "Caddyfile").write_text("header_up X-Omega-Hub supersecret\n", encoding="utf-8")
            (p.config_dir / "AdGuardHome.yaml").write_text("users:\n  - name: admin\n", encoding="utf-8")
            (p.config_dir / "AdGuardHome.yaml.bak").write_text("users:\n  - name: old\n", encoding="utf-8")
            (p.config_dir / "AdGuardHome.yaml.corrupt.123").write_text("corrupt\n", encoding="utf-8")
            (p.config_dir / "extra.key").write_text("SECRETKEY\n", encoding="utf-8")
            (p.config_dir / "extra.pem").write_text("SECRETPEM\n", encoding="utf-8")
            (p.data_dir / "speedtest_history.json").write_text('[{"ping_ms": 1.2}]\n', encoding="utf-8")

            # Default backup (include_secrets=False): mode 0600, excludes all secrets, includes speedtest_history.json
            arch_safe = create_backup(paths=p, include_secrets=False)
            self.assertEqual(stat.S_IMODE(arch_safe.stat().st_mode), 0o600)
            with tarfile.open(arch_safe, "r:gz") as tar:
                names = set(tar.getnames())
            self.assertIn("config/config.json", names)
            self.assertIn("config/hosts.json", names)
            self.assertIn("data/speedtest_history.json", names)
            for forbidden in (
                "config/Caddyfile",
                "config/AdGuardHome.yaml",
                "config/AdGuardHome.yaml.bak",
                "config/AdGuardHome.yaml.corrupt.123",
                "config/extra.key",
                "config/extra.pem",
            ):
                self.assertNotIn(forbidden, names)

            # Secret-inclusive backup: ALSO mode 0600 and includes secrets
            arch_full = create_backup(paths=p, include_secrets=True)
            self.assertEqual(stat.S_IMODE(arch_full.stat().st_mode), 0o600)
            with tarfile.open(arch_full, "r:gz") as tar:
                full_names = set(tar.getnames())
            self.assertIn("config/Caddyfile", full_names)
            self.assertIn("config/AdGuardHome.yaml", full_names)
            self.assertIn("config/extra.key", full_names)
            self.assertIn("config/extra.pem", full_names)

            # restore_backup() rejects path traversal (../evil)
            trav_tar = Path(tmp) / "traversal.tar.gz"
            with tarfile.open(trav_tar, "w:gz") as tar:
                info = tarfile.TarInfo(name="../evil")
                payload = b"pwn"
                info.size = len(payload)
                tar.addfile(info, io.BytesIO(payload))
            with self.assertRaises(ValueError):
                restore_backup(trav_tar, paths=p)

            # restore_backup() rejects symlinks in tarballs
            sym_tar = Path(tmp) / "symlink.tar.gz"
            with tarfile.open(sym_tar, "w:gz") as tar:
                info = tarfile.TarInfo(name="config/link.json")
                info.type = tarfile.SYMTYPE
                info.linkname = "/etc/passwd"
                tar.addfile(info)
            with self.assertRaises(ValueError):
                restore_backup(sym_tar, paths=p)

            # dry_run=True validates without modifying disk or creating safety backup
            (p.config_dir / "hosts.json").write_text('{"modified": true}\n', encoding="utf-8")
            dry = restore_backup(arch_safe, paths=p, dry_run=True)
            self.assertTrue(dry["ok"])
            self.assertTrue(dry["dry_run"])
            self.assertIsNone(dry["safety_backup"])
            self.assertIn("config/hosts.json", dry["restored"])
            self.assertIn('"modified": true', (p.config_dir / "hosts.json").read_text(encoding="utf-8"))

            # Live restore creates a pre-restore safety backup (0600) and restores files with strict modes
            live = restore_backup(arch_safe, paths=p, dry_run=False)
            self.assertTrue(live["ok"])
            self.assertFalse(live["dry_run"])
            safety = Path(live["safety_backup"])
            self.assertTrue(safety.is_file())
            self.assertEqual(stat.S_IMODE(safety.stat().st_mode), 0o600)
            with tarfile.open(safety, "r:gz") as tar:
                saved_hosts = tar.extractfile("config/hosts.json").read().decode("utf-8")
            self.assertIn('"modified": true', saved_hosts)
            self.assertEqual(
                (p.config_dir / "hosts.json").read_text(encoding="utf-8"),
                '{"schema_version": 1, "hosts": []}\n',
            )
            self.assertEqual(stat.S_IMODE((p.config_dir / "hosts.json").stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE((p.data_dir / "speedtest_history.json").stat().st_mode), 0o644)

    # --- M9-F04: doctor flags duplicate_pids & wizard rejects unknown --modules ---
    def test_m9_f04_doctor_duplicate_pids_and_wizard_unknown_modules(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = _tmp_paths(tmp)
            cfg = load_config(p)
            save_config(cfg, p)
            set_pin("739150", paths=p)
            generate_hub_keys(p)
            init_session_epoch(p)
            ok_t, crt, key, _ = ensure_tls_certificate("127.0.0.1", paths=p)
            self.assertTrue(ok_t)
            cfg["network"]["tls_cert"] = str(crt)
            cfg["network"]["tls_key"] = str(key)
            save_config(cfg, p)
            write_hub_artifacts(cfg, p)

            fake_services = [
                {"id": "hub", "active": True, "operational_state": "running", "port": 8443, "pids": [1001], "rss_mb": 12.0},
                {"id": "services", "active": True, "operational_state": "running", "port": 8080, "pids": [1002], "rss_mb": 10.0},
                {"id": "monitor", "active": True, "operational_state": "running", "port": 8090, "pids": [1003, 1004], "rss_mb": 18.0},
            ]
            with mock.patch("omega_server.ops.diagnostics.list_services_status", return_value=fake_services), \
                 mock.patch("omega_server.ops.diagnostics.find_orphan_disabled_processes", return_value={}):
                doc = run_doctor(p, config_only=False)

            self.assertTrue(doc["config_ok"], doc)
            self.assertFalse(doc["operational_ok"])
            self.assertFalse(doc["ok"])
            self.assertEqual(doc["services_summary"]["duplicate_pids"], {"monitor": [1003, 1004]})
            dup_chk = next(c for c in doc["checks"] if c["name"] == "duplicate_pids")
            self.assertFalse(dup_chk["ok"])

            # Wizard rejects unknown --modules with ValueError
            bad_args = argparse.Namespace(
                lang="en",
                non_interactive=True,
                server_name="Omega Server",
                lan_ip="127.0.0.1",
                lan_subnet="",
                gateway="",
                profile="minimal",
                modules="hub,does_not_exist",
                engine="python_tls",
                hub_port=0,
                services_port=0,
                monitor_port=0,
                adguard_dns_port=None,
                adguard_https_port=None,
                adguard_hostname=None,
                adguard_root=False,
                pin="739150",
                pin_stdin=False,
                setup_autostart=False,
                install_termux_deps=False,
                start=False,
                json=True,
            )
            env_patch = {
                "OMEGA_CONFIG_DIR": str(p.config_dir),
                "OMEGA_DATA_DIR": str(p.data_dir),
                "OMEGA_STATE_DIR": str(p.state_dir),
            }
            with mock.patch.dict(os.environ, env_patch, clear=False):
                with self.assertRaises(ValueError) as ctx:
                    run_install(bad_args)
            self.assertIn("does_not_exist", str(ctx.exception))

    # --- M9-F05 + H-4 + M-4: AdGuard Caddy block, YAML nested key safety, 413 limit, no unauth JSON ---
    def test_m9_f05_h4_m4_adguard_caddy_yaml_and_handler_hardening(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = _tmp_paths(tmp)
            cfg = load_config(p)
            cfg["language"] = "en"
            cfg["network"]["lan_ip"] = "192.168.50.25"
            cfg["modules"]["adguard"]["enabled"] = True

            # 1. Caddy block: bind <lan_ip>, route-ordered non-empty "$1" cookie replace (Caddy 2.6.2 safe), handle_errors 503 HTML
            block = render_adguard_caddy_block(cfg, p)
            self.assertIn("\tbind 192.168.50.25", block)
            self.assertIn("\t\troute {", block)
            self.assertIn(f'\t\t\trequest_header Cookie "()(?:^|;)\\s*{HUB_COOKIE_NAME}\\s*=[^;]*" "$1"', block)
            self.assertNotIn(f'request_header Cookie "(?:^|;\\s*){HUB_COOKIE_NAME}=[^;]*" ""', block)
            self.assertIn("\t\t\t@no_remaining_cookie not header_regexp Cookie \\S", block)
            self.assertIn("\t\t\trequest_header @no_remaining_cookie -Cookie", block)
            self.assertIn("\thandle_errors {", block)
            self.assertIn("`{http.error.status_code} in [502, 503, 504]`", block)
            self.assertIn("503", block)
            self.assertIn("AdGuard Home Unavailable", block)

            # When real caddy is available (e.g., CI caddy-integration), validate FULL Caddyfile via `caddy adapt`
            caddy_bin = shutil.which("caddy")
            if caddy_bin:
                full_cfg = load_config(p)
                full_cfg["network"]["lan_ip"] = "127.0.0.1"
                full_cfg["network"]["hub_proxy_engine"] = "caddy"
                full_cfg["modules"]["adguard"]["enabled"] = True
                ok_t, crt_p, key_p, _ = ensure_tls_certificate("127.0.0.1", paths=p)
                self.assertTrue(ok_t)
                full_cfg["network"]["tls_cert"] = str(crt_p)
                full_cfg["network"]["tls_key"] = str(key_p)
                from omega_server.modules.adguard import ensure_adguard_tls_cert
                ok_ag, _, _, _ = ensure_adguard_tls_cert(full_cfg, p)
                self.assertTrue(ok_ag)
                cf_path = p.config_dir / "Caddyfile"
                cf_path.write_text(render_caddyfile(full_cfg, p), encoding="utf-8")
                ad_proc = subprocess.run([caddy_bin, "adapt", "--config", str(cf_path), "--adapter", "caddyfile"], capture_output=True, text=True, timeout=15)
                self.assertEqual(ad_proc.returncode, 0, ad_proc.stderr)
                val_proc = subprocess.run([caddy_bin, "validate", "--config", str(cf_path), "--adapter", "caddyfile"], capture_output=True, text=True, timeout=15)
                self.assertEqual(val_proc.returncode, 0, val_proc.stderr)
                adapted = json.loads(ad_proc.stdout)
                servers = adapted["apps"]["http"]["servers"]
                srv0_txt = json.dumps(servers["srv0"])
                srv1_txt = json.dumps(servers["srv1"])
                self.assertIn('"X-Frame-Options": ["DENY"]', srv0_txt)
                self.assertNotIn('"set": {"Cookie":', srv1_txt)
                self.assertIn('"replace": {"Cookie":', srv1_txt)
                self.assertIn('"delete": ["X-Omega-Hub"]', srv1_txt)

            # 2. _update_yaml_section_scalar updates 2-space dns.port without corrupting 4-space nested port
            sample_yaml = [
                "dns:",
                "  bind_hosts:",
                "    - 127.0.0.1",
                "  port: 5335",
                "  upstream_extra:",
                "    port: 9999",
            ]
            updated_lines = _update_yaml_section_scalar(sample_yaml, "dns", "port", "5340")
            self.assertEqual(updated_lines[3], "  port: 5340")
            self.assertEqual(updated_lines[5], "    port: 9999")

            # 3. AdGuardIsolatedHTTPSHandler: no unauth JSON on /omega-adguard-status & 413 on >1 MiB Content-Length
            cfg["network"]["lan_ip"] = "127.0.0.1"
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as dummy_sock:
                dummy_sock.bind(("127.0.0.1", 0))
                closed_port = dummy_sock.getsockname()[1]
            cfg["modules"]["adguard"]["admin_loopback_port"] = closed_port
            save_config(cfg, p)

            srv = OmegaHTTPServer(("127.0.0.1", 0), AdGuardIsolatedHTTPSHandler)
            srv.omega_paths = p  # type: ignore[attr-defined]
            srv_port = srv.server_address[1]
            th = threading.Thread(target=srv.serve_forever, daemon=True)
            th.start()
            try:
                # Backend stopped -> /omega-adguard-status MUST return 503 HTML, NOT JSON
                conn = http.client.HTTPConnection("127.0.0.1", srv_port, timeout=5)
                try:
                    conn.request("GET", "/omega-adguard-status", headers={"Host": f"adguard.omega.local:{srv_port}"})
                    resp = conn.getresponse()
                    raw = resp.read().decode("utf-8", errors="replace")
                    self.assertEqual(resp.status, 503)
                    self.assertIn("text/html", resp.getheader("Content-Type", ""))
                    self.assertIn("AdGuard Home Unavailable", raw)
                    self.assertNotIn("binary_path", raw)
                    with self.assertRaises(ValueError):
                        json.loads(raw)
                finally:
                    conn.close()

                # Backend listening -> Content-Length > 1 MiB MUST be rejected with 413
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as fake_backend:
                    fake_backend.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    fake_backend.bind(("127.0.0.1", 0))
                    fake_backend.listen(5)
                    cfg["modules"]["adguard"]["admin_loopback_port"] = fake_backend.getsockname()[1]
                    save_config(cfg, p)

                    conn2 = http.client.HTTPConnection("127.0.0.1", srv_port, timeout=5)
                    try:
                        conn2.putrequest("POST", "/control/test", skip_host=True)
                        conn2.putheader("Host", f"adguard.omega.local:{srv_port}")
                        conn2.putheader("Content-Length", str(2 * 1024 * 1024))
                        conn2.endheaders()
                        resp2 = conn2.getresponse()
                        body2 = resp2.read()
                        self.assertEqual(resp2.status, 413, body2)
                    finally:
                        conn2.close()
            finally:
                srv.shutdown()
                srv.server_close()
                th.join(timeout=3)

    # --- H-2: Telegram bot negative group chat ID exclusion & user_id-only auth ---
    def test_h2_telegram_ignores_negative_group_id_and_enforces_user_id(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = _tmp_paths(tmp)
            cfg = load_config(p)
            cfg["modules"]["telegram_bot"]["allowed_user_ids"] = []
            write_env_file({"TELEGRAM_CHAT_ID": "-100123456"}, paths=p)

            clean_env = {k: v for k, v in os.environ.items() if k != "TELEGRAM_CHAT_ID"}
            with mock.patch.dict(os.environ, clean_env, clear=True):
                self.assertEqual(allowed_user_ids(cfg, p), set())

                # Even if negative ID is placed in config list, it is ignored
                cfg["modules"]["telegram_bot"]["allowed_user_ids"] = ["-100123456", "55555"]
                self.assertEqual(allowed_user_ids(cfg, p), {"55555"})

            # Unauthorized user_id rejected even when chat_id IS in allowlist
            allow = {"55555"}
            self.assertFalse(is_authorized_sender(user_id="99999", chat_id="55555", allowlist=allow))
            self.assertFalse(is_authorized_sender(user_id=None, chat_id="55555", allowlist=allow))
            self.assertFalse(is_authorized_sender(user_id="-55555", chat_id="55555", allowlist=allow))
            self.assertTrue(is_authorized_sender(user_id="55555", chat_id="-100123456", allowlist=allow))

    # --- H-3: NetWatch XSS-safe DOM data-* attributes & NEIGH_LINE_RE router parsing ---
    def test_h3_netwatch_no_inline_onclick_xss_safe_and_router_neigh_regex(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = _tmp_paths(tmp)
            cfg = load_config(p)
            html_txt = render_netwatch_html(cfg)

            self.assertIsNone(re.search(r"\bonclick\s*=", html_txt, re.I))
            self.assertIn('data-action="trust"', html_txt)
            self.assertIn('data-mac="', html_txt)
            self.assertIn('data-label="', html_txt)
            self.assertIn('addEventListener("click"', html_txt)

            # Store an XSS / apostrophe label cleanly
            xss_label = "Bob's PC');alert(1);//<img src=x>"
            ent = set_device_trust("AA:BB:CC:11:22:33", trusted=False, label=xss_label, paths=p)
            self.assertEqual(ent["label"], xss_label)

            # Verify the panel's own JS esc() safely neutralizes quotes & tags in data-label
            m_esc = re.search(r"^function esc\(s\).+$", html_txt, re.M)
            self.assertIsNotNone(m_esc)
            node = shutil.which("node")
            if node:
                probe_js = (
                    f"{m_esc.group(0)}\n"
                    f"const out = esc({json.dumps(xss_label)});\n"
                    "if (out.includes(\"'\") || out.includes('\"') || out.includes('<') || out.includes('>')) process.exit(1);\n"
                    "console.log(out);\n"
                )
                run_js = subprocess.run([node, "-e", probe_js], capture_output=True, text=True)
                self.assertEqual(run_js.returncode, 0, run_js.stderr)
                self.assertIn("&#39;", run_js.stdout)
                self.assertIn("&lt;img", run_js.stdout)

            # NEIGH_LINE_RE parses `router REACHABLE` and drops `router FAILED`
            m_ok = NEIGH_LINE_RE.match("192.168.1.1 dev wlan0 lladdr aa:bb:cc:dd:ee:01 router REACHABLE")
            self.assertIsNotNone(m_ok)
            self.assertEqual(m_ok.groups(), ("192.168.1.1", "wlan0", "aa:bb:cc:dd:ee:01", "REACHABLE"))
            m_fail = NEIGH_LINE_RE.match("192.168.1.2 dev wlan0 lladdr aa:bb:cc:dd:ee:02 router FAILED")
            self.assertIsNotNone(m_fail)
            self.assertEqual(m_fail.group(4), "FAILED")

            fake_proc = SimpleNamespace(
                returncode=0,
                stdout=(
                    "192.168.1.1 dev wlan0 lladdr aa:bb:cc:dd:ee:01 router REACHABLE\n"
                    "192.168.1.2 dev wlan0 lladdr aa:bb:cc:dd:ee:02 router FAILED\n"
                ),
            )
            with mock.patch("omega_server.modules.netwatch.subprocess.run", return_value=fake_proc):
                entries, src = read_neighbor_table()
            self.assertEqual(src, "ip_neigh")
            self.assertEqual(len(entries), 1)
            self.assertEqual(entries[0]["ip"], "192.168.1.1")
            self.assertEqual(entries[0]["state"], "REACHABLE")

    # --- M-1 + M-3 + M-5: Config invariants, hub_origin_ok, PIN exponential backoff, CSP & X-Frame-Options ---
    def test_m1_m3_m5_config_validation_origins_backoff_and_security_headers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = _tmp_paths(tmp)

            # M-1: validate_config rejects malformed/public lan_ip, IP literal AdGuard hostname, hub_sso_enabled=False, allow_insecure_http_lan=True
            for bad_ip in ("not-an-ip", "8.8.8.8", " 192.168.1.5 ", "192.168.1.5/24"):
                cfg = load_config(p)
                cfg["network"]["lan_ip"] = bad_ip
                self.assertTrue(any("lan_ip" in e for e in validate_config(cfg)), bad_ip)

            for ag_enabled in (True, False):
                cfg = load_config(p)
                cfg["modules"]["adguard"]["enabled"] = ag_enabled
                cfg["modules"]["adguard"]["admin_https_hostname"] = "192.168.1.50"
                self.assertTrue(any("admin_https_hostname" in e for e in validate_config(cfg)), f"enabled={ag_enabled}")

            cfg_sso = load_config(p)
            cfg_sso["security"]["hub_sso_enabled"] = False
            self.assertTrue(any("hub_sso_enabled" in e for e in validate_config(cfg_sso)))

            cfg_http = load_config(p)
            cfg_http["security"]["allow_insecure_http_lan"] = True
            self.assertTrue(any("allow_insecure_http_lan" in e for e in validate_config(cfg_http)))

            # M-3: hub_origin_ok accepts localhost & 127.0.0.1 and omits :443 on port 443
            cfg_8443 = load_config(p)
            cfg_8443["network"]["lan_ip"] = "192.168.1.50"
            cfg_8443["network"]["hub_port"] = 8443
            exp_8443 = expected_hub_origin(cfg_8443, environ={})
            self.assertEqual(exp_8443, "https://192.168.1.50:8443")
            for ok_origin in ("https://192.168.1.50:8443", "https://localhost:8443", "https://127.0.0.1:8443"):
                req = SimpleNamespace(headers={"Origin": ok_origin, "Sec-Fetch-Site": "same-origin"})
                self.assertTrue(hub_origin_ok(req, exp_8443), ok_origin)
            self.assertFalse(
                hub_origin_ok(SimpleNamespace(headers={"Origin": "https://evil.test:8443", "Sec-Fetch-Site": "same-origin"}), exp_8443)
            )

            cfg_443 = load_config(p)
            cfg_443["network"]["lan_ip"] = "192.168.1.50"
            cfg_443["network"]["hub_port"] = 443
            self.assertEqual(expected_hub_origin(cfg_443, environ={}), "https://192.168.1.50")
            self.assertEqual(
                allowed_hub_origins(cfg_443, environ={}),
                {"https://192.168.1.50", "https://localhost", "https://127.0.0.1"},
            )
            self.assertTrue(hub_origin_ok(SimpleNamespace(headers={"Origin": "https://localhost", "Sec-Fetch-Site": "same-origin"}), cfg_443))
            self.assertFalse(hub_origin_ok(SimpleNamespace(headers={"Origin": "https://localhost:443", "Sec-Fetch-Site": "same-origin"}), cfg_443))

            # M-5: verify_pin exponential backoff (60s -> 120s -> 300s) and reset on valid login
            self.assertTrue(set_pin("739150", paths=p)[0])
            t = 1000.0
            # Strike 1 -> 60s
            self.assertFalse(verify_pin("000000", paths=p, max_attempts=2, lockout_seconds=60, now=t)[0])
            ok1, msg1 = verify_pin("000000", paths=p, max_attempts=2, lockout_seconds=60, now=t + 1)[0:2]
            self.assertFalse(ok1)
            self.assertIn("60s", msg1)
            self.assertFalse(verify_pin("739150", paths=p, max_attempts=2, lockout_seconds=60, now=t + 59)[0])

            # Strike 2 -> 120s
            t2 = t + 65
            self.assertFalse(verify_pin("000000", paths=p, max_attempts=2, lockout_seconds=60, now=t2)[0])
            ok2, msg2 = verify_pin("000000", paths=p, max_attempts=2, lockout_seconds=60, now=t2 + 1)[0:2]
            self.assertFalse(ok2)
            self.assertIn("120s", msg2)
            self.assertFalse(verify_pin("739150", paths=p, max_attempts=2, lockout_seconds=60, now=t2 + 119)[0])

            # Strike 3 -> 300s
            t3 = t2 + 125
            self.assertFalse(verify_pin("000000", paths=p, max_attempts=2, lockout_seconds=60, now=t3)[0])
            ok3, msg3 = verify_pin("000000", paths=p, max_attempts=2, lockout_seconds=60, now=t3 + 1)[0:2]
            self.assertFalse(ok3)
            self.assertIn("300s", msg3)
            self.assertFalse(verify_pin("739150", paths=p, max_attempts=2, lockout_seconds=60, now=t3 + 299)[0])

            # Valid login after lockout resets strikes back to 0 -> next lockout is 60s again
            t4 = t3 + 305
            self.assertTrue(verify_pin("739150", paths=p, max_attempts=2, lockout_seconds=60, now=t4)[0])
            self.assertFalse(verify_pin("000000", paths=p, max_attempts=2, lockout_seconds=60, now=t4 + 1)[0])
            _, msg_reset = verify_pin("000000", paths=p, max_attempts=2, lockout_seconds=60, now=t4 + 2)
            self.assertIn("60s", msg_reset)

            # server.py / web_panel.py emit Content-Security-Policy and X-Frame-Options: DENY
            class _HeaderCheckHandler(OmegaRequestHandler):
                def do_GET(self):
                    if self.path == "/json":
                        self.send_json(200, {"ok": True})
                    else:
                        send_panel_html(self, "<!DOCTYPE html><html><body>OK</body></html>")

            srv = OmegaHTTPServer(("127.0.0.1", 0), _HeaderCheckHandler)
            srv_port = srv.server_address[1]
            th = threading.Thread(target=srv.serve_forever, daemon=True)
            th.start()
            try:
                for route in ("/json", "/panel"):
                    conn = http.client.HTTPConnection("127.0.0.1", srv_port, timeout=5)
                    try:
                        conn.request("GET", route)
                        resp = conn.getresponse()
                        resp.read()
                        self.assertEqual(resp.status, 200)
                        self.assertEqual(resp.getheader("X-Frame-Options"), "DENY", route)
                        csp_headers = resp.headers.get_all("Content-Security-Policy") or []
                        self.assertEqual(len(csp_headers), 1, f"{route} emitted duplicate CSP: {csp_headers}")
                        csp = csp_headers[0]
                        self.assertIn("default-src 'self'", csp, route)
                        self.assertIn("frame-ancestors 'none'", csp, route)
                        if route == "/panel":
                            self.assertEqual(csp, PANEL_CSP)
                    finally:
                        conn.close()
            finally:
                srv.shutdown()
                srv.server_close()
                th.join(timeout=3)

    # --- Functional regression: WireGuard lazy /8 allocator & IFACE_RE ---
    def test_func_wireguard_next_peer_ip_slash8_fast_and_iface_re(self) -> None:
        t0 = time.monotonic()
        ip_alloc = _next_peer_ip({"subnet": "10.0.0.0/8", "peers": []})
        elapsed = time.monotonic() - t0
        self.assertEqual(ip_alloc, "10.0.0.2/32")
        self.assertLess(elapsed, 0.2, f"_next_peer_ip on /8 took {elapsed:.3f}s")

        self.assertIsNone(IFACE_RE.fullmatch("-wg0"))
        self.assertIsNotNone(IFACE_RE.fullmatch("wg0"))
        with tempfile.TemporaryDirectory() as tmp:
            p = _tmp_paths(tmp)
            with self.assertRaises(ValueError):
                update_wg_settings({"interface": "-wg0"}, p)

    # --- Functional regression: Monitor dt==0, thermals, battery voltage, daily_report ---
    def test_func_monitor_dt_zero_thermals_battery_and_daily_report(self) -> None:
        saved_prev = monitor_mod._PREV_STAT
        saved_state = dict(monitor_mod._CPU_STATE)
        saved_blocked = dict(monitor_mod._PROC_BLOCKED_UNTIL)
        try:
            monitor_mod._PREV_STAT = None
            monitor_mod._CPU_STATE.update({"available": False, "usage_pct": None, "source": "initializing"})
            readings = iter([(1000, 800, "proc"), (2000, 1200, "proc"), (2000, 1200, "proc")])
            with mock.patch("omega_server.modules.monitor.read_proc_stat_counters", side_effect=lambda *_: next(readings)), \
                 mock.patch("omega_server.modules.monitor._read_loadavg", return_value=((0.5, 0.4, 0.3), "proc")):
                r1 = monitor_mod.sample_cpu_once(allow_root=False)
                self.assertFalse(r1["available"])
                r2 = monitor_mod.sample_cpu_once(allow_root=False)
                self.assertTrue(r2["available"])
                self.assertEqual(r2["usage_pct"], 60.0)
                # dt == 0 MUST preserve last valid CPU %
                r3 = monitor_mod.sample_cpu_once(allow_root=False)
                self.assertTrue(r3["available"])
                self.assertEqual(r3["usage_pct"], 60.0)

            # get_thermal_zones parses 42 -> 42.0, 425 -> 42.5, 42500 -> 42.5
            with tempfile.TemporaryDirectory() as tmp:
                fake_thermal = Path(tmp) / "thermal"
                for idx, (zname, raw_val) in enumerate((("deg", "42"), ("deci", "425"), ("milli", "42500"))):
                    zd = fake_thermal / f"thermal_zone{idx}"
                    zd.mkdir(parents=True)
                    (zd / "type").write_text(zname, encoding="utf-8")
                    (zd / "temp").write_text(raw_val, encoding="utf-8")

                real_path = Path
                with mock.patch(
                    "omega_server.modules.monitor.Path",
                    side_effect=lambda arg: fake_thermal if str(arg) == "/sys/class/thermal" else real_path(arg),
                ):
                    zones = {z["name"]: z["temp_c"] for z in monitor_mod.get_thermal_zones(limit=10)}
                self.assertEqual(zones, {"deg": 42.0, "deci": 42.5, "milli": 42.5})

            # termux-battery-status voltage: 5000 -> 5.0 V
            fake_bat_proc = SimpleNamespace(
                returncode=0,
                stdout=json.dumps({"percentage": 88, "status": "CHARGING", "plugged": "PLUGGED_AC", "temperature": 31.2, "voltage": 5000}),
            )
            with mock.patch("omega_server.modules.monitor._read_text", return_value=None), \
                 mock.patch("omega_server.modules.monitor.shutil.which", return_value="/usr/bin/termux-battery-status"), \
                 mock.patch("omega_server.modules.monitor.subprocess.run", return_value=fake_bat_proc):
                bat = monitor_mod.get_battery_info()
            self.assertTrue(bat["available"])
            self.assertEqual(bat["voltage_v"], 5.0)
            self.assertEqual(bat["percentage"], 88)

            # daily_report returns non-null CPU from a cold baseline when /proc/stat is readable
            monitor_mod._PREV_STAT = None
            monitor_mod._CPU_STATE.update({"available": False, "usage_pct": None, "source": "initializing"})
            monitor_mod._PROC_BLOCKED_UNTIL.update({"stat": 0.0, "loadavg": 0.0})
            with tempfile.TemporaryDirectory() as tmp:
                p = _tmp_paths(tmp)
                cfg = load_config(p)
                report = daily_report.build_daily_report(cfg, p)
                cpu_line = next(ln for ln in report.splitlines() if "CPU:" in ln)
                if os.access("/proc/stat", os.R_OK):
                    self.assertRegex(cpu_line, r"CPU:\s+\d+(?:\.\d+)?%")
                else:
                    self.assertIn("Not available", cpu_line)
        finally:
            monitor_mod._PREV_STAT = saved_prev
            monitor_mod._CPU_STATE.clear()
            monitor_mod._CPU_STATE.update(saved_state)
            monitor_mod._PROC_BLOCKED_UNTIL.clear()
            monitor_mod._PROC_BLOCKED_UNTIL.update(saved_blocked)

    # --- Functional regression: Services refuses starting disabled module ---
    def test_func_services_refuses_starting_disabled_module(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = _tmp_paths(tmp)
            cfg = load_config(p)
            cfg["modules"]["hosts"]["enabled"] = False
            ok, msg = start_service("hosts", cfg, p)
            self.assertFalse(ok)
            self.assertIn("disabled", msg.lower())

    # --- Functional regression: Hosts update preserves omitted wol_port and ssh_user ---
    def test_func_hosts_update_preserves_omitted_wol_port_and_ssh_user(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = _tmp_paths(tmp)
            created = create_host(
                {
                    "name": "Studio PC",
                    "ip": "192.168.10.20",
                    "mac": "AA:BB:CC:DD:EE:10",
                    "wol_port": 7,
                    "ssh_user": "media_ops",
                },
                p,
            )
            updated = update_host(
                created["id"],
                {
                    "name": "Studio PC Renamed",
                    "ip": "192.168.10.21",
                    "mac": "AA:BB:CC:DD:EE:10",
                },
                p,
            )
            self.assertEqual(updated["wol_port"], 7)
            self.assertEqual(updated["ssh_user"], "media_ops")
            self.assertEqual(updated["name"], "Studio PC Renamed")

    # --- Functional regression: Ambient termux-media-player stop & invalid volume/timer 400 ---
    def test_func_ambient_termux_stop_and_invalid_params_400(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = _tmp_paths(tmp)
            amb_dir = p.data_dir / "ambient"
            amb_dir.mkdir(parents=True, exist_ok=True)
            (amb_dir / "rain.ogg").write_bytes(b"OggS-test")

            calls: list[list[str]] = []

            def _fake_which(tool: str) -> str | None:
                return "/fake/termux-media-player" if tool == "termux-media-player" else None

            def _fake_run(cmd, **_kwargs):
                calls.append(list(cmd))
                out = "Status: Playing" if len(cmd) > 1 and cmd[1] == "info" else ""
                return SimpleNamespace(returncode=0, stdout=out, stderr="")

            try:
                with mock.patch("omega_server.modules.ambient.shutil.which", side_effect=_fake_which), \
                     mock.patch("omega_server.modules.ambient.subprocess.run", side_effect=_fake_run):
                    ok_play, msg_play = start_server_playback("rain.ogg", paths=p)
                    self.assertTrue(ok_play, msg_play)
                    stop_server_playback()
                self.assertTrue(any(c[:2] == ["/fake/termux-media-player", "stop"] for c in calls), calls)
            finally:
                with ambient_mod._PLAYER_LOCK:
                    ambient_mod._PLAYER_STATE.update({
                        "proc": None,
                        "backend": None,
                        "termux_playing": False,
                        "track": None,
                        "started_at": None,
                        "stop_at": None,
                        "timer": None,
                    })

            # HTTP 400 on invalid volume / timer_minutes
            cfg = load_config(p)
            save_config(cfg, p)
            keys = generate_hub_keys(p)
            init_session_epoch(p)
            token = issue_hub_token(paths=p)
            origin = expected_hub_origin(cfg, environ={})

            srv = OmegaHTTPServer(("127.0.0.1", 0), AmbientHandler)
            srv.omega_paths = p  # type: ignore[attr-defined]
            srv_port = srv.server_address[1]
            th = threading.Thread(target=srv.serve_forever, daemon=True)
            th.start()
            try:
                hdrs = {
                    "Content-Type": "application/json",
                    "Origin": origin,
                    "Sec-Fetch-Site": "same-origin",
                    HUB_HEADER: keys["HUB_PROVENANCE"],
                    "Cookie": f"{HUB_COOKIE_NAME}={token}",
                }
                for bad_payload in (
                    {"track": "rain.ogg", "volume": "loud"},
                    {"track": "rain.ogg", "volume": True},
                    {"track": "rain.ogg", "timer_minutes": "not-an-int"},
                    {"track": "rain.ogg", "timer_minutes": False},
                ):
                    conn = http.client.HTTPConnection("127.0.0.1", srv_port, timeout=5)
                    try:
                        conn.request("POST", "/api/play", body=json.dumps(bad_payload).encode("utf-8"), headers=hdrs)
                        resp = conn.getresponse()
                        body = resp.read()
                        self.assertEqual(resp.status, 400, f"{bad_payload} -> {resp.status} {body!r}")
                    finally:
                        conn.close()
            finally:
                srv.shutdown()
                srv.server_close()
                th.join(timeout=3)

    # --- Functional regression: omega-wg-guest.sh runs cleanly from /tmp outside repo root ---
    def test_func_wg_guest_scripts_work_from_tmp_without_pythonpath(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = _tmp_paths(tmp)
            clean_env = {
                k: v
                for k, v in os.environ.items()
                if k not in ("PYTHONPATH", "OMEGA_REPO_DIR")
            }
            clean_env.update({
                "HOME": tmp,
                "OMEGA_CONFIG_DIR": str(p.config_dir),
                "OMEGA_DATA_DIR": str(p.data_dir),
                "OMEGA_STATE_DIR": str(p.state_dir),
            })

            res = subprocess.run(
                ["bash", str(WG_GUEST_SH), "tmp-guest", "2"],
                cwd="/tmp",
                env=clean_env,
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(res.returncode, 0, f"stderr={res.stderr}\nstdout={res.stdout}")
            self.assertNotIn("ModuleNotFoundError", res.stderr)
            self.assertIn("[Interface]", res.stdout)
            self.assertIn("[Peer]", res.stdout)

            sw = subprocess.run(
                ["bash", str(WG_SWEEP_SH)],
                cwd="/tmp",
                env=clean_env,
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(sw.returncode, 0, f"stderr={sw.stderr}\nstdout={sw.stdout}")
            self.assertNotIn("ModuleNotFoundError", sw.stderr)
            self.assertEqual(json.loads(sw.stdout)["mode"], "profile_only")

    # --- Functional regression: uninstall.sh flag validation & dangerous purge guard ---
    def test_func_uninstall_unknown_flag_and_root_purge_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env_base = {
                **os.environ,
                "HOME": tmp,
                "OMEGA_CONFIG_DIR": str(Path(tmp) / "cfg"),
                "OMEGA_DATA_DIR": str(Path(tmp) / "data"),
                "OMEGA_STATE_DIR": str(Path(tmp) / "state"),
            }
            bad_flag = subprocess.run(
                ["bash", str(UNINSTALL_SH), "--non-interactive", "--purge"],
                env=env_base,
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(bad_flag.returncode, 2, bad_flag.stderr)
            self.assertIn("Unknown option", bad_flag.stderr)

            root_purge = subprocess.run(
                ["bash", str(UNINSTALL_SH), "--non-interactive", "--purge-data"],
                env={**env_base, "OMEGA_CONFIG_DIR": "/"},
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertNotEqual(root_purge.returncode, 0)
            self.assertIn("Refusing to purge", root_purge.stderr)

    # --- Functional regression: supervisor respects ops.supervisor_enabled = False ---
    def test_func_supervisor_disabled_skips_starting_services(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = _tmp_paths(tmp)
            cfg = load_config(p)
            cfg["ops"]["supervisor_enabled"] = False
            save_config(cfg, p)

            with mock.patch("omega_server.ops.supervisor.start_service") as mock_start:
                res = supervise_once(p)
            self.assertTrue(res["ok"])
            self.assertEqual(res["skipped"], "supervisor_disabled")
            self.assertEqual(res["started"], [])
            mock_start.assert_not_called()

    # --- Regression: python_tls AdGuard proxy combines multiple Cookie headers without Hub leak ---
    def test_adguard_python_tls_combines_multiple_cookie_headers_without_hub_leak(self) -> None:
        import http.server

        with tempfile.TemporaryDirectory() as tmp:
            p = _tmp_paths(tmp)
            cfg = load_config(p)
            cfg["network"]["lan_ip"] = "127.0.0.1"
            cfg["modules"]["adguard"]["enabled"] = True

            received: list[dict[str, str]] = []

            class _Echo(http.server.BaseHTTPRequestHandler):
                def do_GET(self):
                    received.append({
                        "cookie": self.headers.get("Cookie", ""),
                        "hub": self.headers.get(HUB_HEADER, ""),
                    })
                    self.send_response(200)
                    self.send_header("Content-Length", "2")
                    self.end_headers()
                    self.wfile.write(b"OK")

                def log_message(self, *_a):
                    pass

            backend = http.server.HTTPServer(("127.0.0.1", 0), _Echo)
            cfg["modules"]["adguard"]["admin_loopback_port"] = backend.server_address[1]
            save_config(cfg, p)
            th_be = threading.Thread(target=backend.serve_forever, daemon=True)
            th_be.start()

            proxy = OmegaHTTPServer(("127.0.0.1", 0), AdGuardIsolatedHTTPSHandler)
            proxy.omega_paths = p  # type: ignore[attr-defined]
            proxy_port = proxy.server_address[1]
            th_px = threading.Thread(target=proxy.serve_forever, daemon=True)
            th_px.start()
            try:
                raw_req = (
                    f"GET /control/status HTTP/1.1\r\n"
                    f"Host: adguard.omega.local:{proxy_port}\r\n"
                    f"Cookie: {HUB_COOKIE_NAME}=secret-1; a=1\r\n"
                    f"Cookie: agh_session=keep-me; {HUB_COOKIE_NAME}=secret-2\r\n"
                    f"{HUB_HEADER}: spoofed\r\n"
                    f"Connection: close\r\n\r\n"
                ).encode("utf-8")
                with socket.create_connection(("127.0.0.1", proxy_port), timeout=5) as s:
                    s.sendall(raw_req)
                    resp = b""
                    while chunk := s.recv(4096):
                        resp += chunk
                self.assertIn(b"200 OK", resp)
                self.assertEqual(len(received), 1)
                self.assertNotIn(HUB_COOKIE_NAME, received[0]["cookie"])
                self.assertIn("a=1", received[0]["cookie"])
                self.assertIn("agh_session=keep-me", received[0]["cookie"])
                self.assertEqual(received[0]["hub"], "")
            finally:
                proxy.shutdown()
                proxy.server_close()
                backend.shutdown()
                backend.server_close()
                th_px.join(timeout=3)
                th_be.join(timeout=3)

    # --- Regression: wizard --port-base isolation & TOCTOU port-conflict retry for auto-allocated ports ---
    def test_wizard_port_base_and_toctou_port_conflict_retry(self) -> None:
        from installer.checks import resolve_non_conflicting_ports

        # 1. port_base shifts all non-overridden ports out of default 8080/8090/3000/5335 range
        allocated = resolve_non_conflicting_ports(
            {"hub", "services", "monitor", "hosts", "adguard"},
            lan_ip="127.0.0.1",
            port_base=27100,
        )
        self.assertGreaterEqual(allocated["hub"], 27100)
        self.assertGreaterEqual(allocated["services"], 27101)
        self.assertGreaterEqual(allocated["monitor"], 27102)
        self.assertGreaterEqual(allocated["hosts"], 27103)
        self.assertGreaterEqual(allocated["adguard_admin_loopback"], 27108)
        self.assertGreaterEqual(allocated["adguard_admin_https"], 27109)
        self.assertGreaterEqual(allocated["adguard_dns"], 27110)
        self.assertEqual(len(set(allocated.values())), len(allocated))

        # 2. Simulated TOCTOU port conflict on auto-allocated monitor -> retries on a fresh port and succeeds
        with tempfile.TemporaryDirectory() as tmp:
            p = _tmp_paths(tmp)
            env_patch = {
                "HOME": tmp,
                "OMEGA_CONFIG_DIR": str(p.config_dir),
                "OMEGA_DATA_DIR": str(p.data_dir),
                "OMEGA_STATE_DIR": str(p.state_dir),
            }
            calls: list[tuple[str, int]] = []

            def _fake_start(mid: str, cfg_arg: dict, _paths):
                port_val = int(cfg_arg["modules"][mid]["port"])
                calls.append((mid, port_val))
                if mid == "monitor" and sum(1 for m, _ in calls if m == "monitor") == 1:
                    return False, f"Port conflict: 127.0.0.1:{port_val} is already in use by another process."
                return True, f"Started '{mid}' on 127.0.0.1:{port_val}."

            fake_doctor = {
                "ok": True,
                "config_ok": True,
                "operational_ok": True,
                "services_summary": {"optional_unavailable": []},
                "advisories": [],
            }
            args_auto = argparse.Namespace(
                lang="en",
                non_interactive=True,
                server_name="Omega Server",
                lan_ip="127.0.0.1",
                lan_subnet="",
                gateway="",
                profile="minimal",
                modules="",
                engine="python_tls",
                hub_port=0,
                services_port=0,
                monitor_port=0,
                port_base=27200,
                adguard_dns_port=None,
                adguard_https_port=None,
                adguard_hostname=None,
                adguard_root=False,
                pin="739150",
                pin_stdin=False,
                setup_autostart=False,
                install_termux_deps=False,
                start=True,
                json=True,
            )
            with mock.patch.dict(os.environ, env_patch, clear=False), \
                 mock.patch("installer.wizard.start_service", side_effect=_fake_start), \
                 mock.patch("installer.wizard.run_doctor", return_value=fake_doctor), \
                 mock.patch("sys.stdout", new_callable=io.StringIO):
                res_auto = run_install(args_auto)

            self.assertTrue(res_auto["ok"], res_auto)
            self.assertEqual(res_auto["failed_starts"], [])
            mon_attempts = [pt for m, pt in calls if m == "monitor"]
            self.assertEqual(len(mon_attempts), 2)
            self.assertNotEqual(mon_attempts[0], mon_attempts[1])
            saved_cfg = load_config(p)
            self.assertEqual(saved_cfg["modules"]["monitor"]["port"], mon_attempts[1])
            self.assertIn(f"127.0.0.1:{mon_attempts[1]}", p.caddyfile.read_text(encoding="utf-8"))

            # 3. Explicitly forced --monitor-port MUST NOT silently reallocate on conflict
            p2 = _tmp_paths(str(Path(tmp) / "forced"))
            env_patch2 = {
                "HOME": str(Path(tmp) / "forced"),
                "OMEGA_CONFIG_DIR": str(p2.config_dir),
                "OMEGA_DATA_DIR": str(p2.data_dir),
                "OMEGA_STATE_DIR": str(p2.state_dir),
            }
            forced_calls: list[tuple[str, int]] = []

            def _fake_start_forced(mid: str, cfg_arg: dict, _paths):
                port_val = int(cfg_arg["modules"][mid]["port"])
                forced_calls.append((mid, port_val))
                if mid == "monitor":
                    return False, f"Port conflict: 127.0.0.1:{port_val} is already in use by another process."
                return True, f"Started '{mid}'."

            args_forced = argparse.Namespace(**{**vars(args_auto), "monitor_port": 27302, "port_base": 27300})
            with mock.patch.dict(os.environ, env_patch2, clear=False), \
                 mock.patch("installer.wizard.start_service", side_effect=_fake_start_forced), \
                 mock.patch("installer.wizard.run_doctor", return_value={**fake_doctor, "ok": False, "operational_ok": False}), \
                 mock.patch("sys.stdout", new_callable=io.StringIO):
                res_forced = run_install(args_forced)

            self.assertFalse(res_forced["ok"])
            self.assertEqual(res_forced["failed_starts"], ["monitor"])
            self.assertEqual([pt for m, pt in forced_calls if m == "monitor"], [27302])

    # --- Regression: strict explicit ports fail informatively while auto ports reassign & reinstalls reclaim ---
    def test_explicit_ports_fail_on_conflict_and_auto_or_reinstall_succeed(self) -> None:
        from installer.checks import resolve_non_conflicting_ports, run_preflight
        from omega_server.core.network import find_free_port

        # 1. Unit checks on resolve_non_conflicting_ports with a live busy TCP socket & busy UDP socket
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as busy_tcp, \
             socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as busy_udp:
            busy_tcp.bind(("127.0.0.1", 0))
            busy_tcp.listen(1)
            busy_tcp_port = busy_tcp.getsockname()[1]

            busy_udp.bind(("127.0.0.1", 0))
            busy_udp_port = busy_udp.getsockname()[1]

            # 1a. Automatic (non-strict) allocation reassigns cleanly around busy TCP port
            auto_ports = resolve_non_conflicting_ports(
                {"hub", "services", "monitor"},
                lan_ip="127.0.0.1",
                overrides={"hub": busy_tcp_port},
            )
            self.assertNotEqual(auto_ports["hub"], busy_tcp_port)

            # 1b. Explicit (strict) busy TCP port raises informative RuntimeError for every explicit TCP option
            for key in ("hub", "services", "monitor", "adguard_admin_https"):
                with self.assertRaises(RuntimeError) as ctx:
                    resolve_non_conflicting_ports(
                        {"hub", "services", "monitor", "adguard"},
                        lan_ip="127.0.0.1",
                        overrides={key: busy_tcp_port},
                        strict_keys={key},
                        port_base=27400,
                    )
                self.assertIn(str(busy_tcp_port), str(ctx.exception))
                self.assertIn("already in use", str(ctx.exception))

            # 1c. Explicit busy UDP port for adguard_dns raises informative RuntimeError
            with self.assertRaises(RuntimeError) as ctx_udp:
                resolve_non_conflicting_ports(
                    {"hub", "services", "monitor", "adguard"},
                    lan_ip="127.0.0.1",
                    overrides={"adguard_dns": busy_udp_port},
                    strict_keys={"adguard_dns"},
                    port_base=27420,
                )
            self.assertIn(str(busy_udp_port), str(ctx_udp.exception))
            self.assertIn("already in use", str(ctx_udp.exception))

            # 1d. Explicit invalid ports (5353 mDNS without root, out-of-range TCP, colliding explicit flags) raise
            with self.assertRaises(ValueError):
                resolve_non_conflicting_ports(
                    {"hub", "services", "monitor", "adguard"},
                    lan_ip="127.0.0.1",
                    overrides={"adguard_dns": 5353},
                    strict_keys={"adguard_dns"},
                    port_base=27440,
                )
            with self.assertRaises(ValueError):
                resolve_non_conflicting_ports(
                    {"hub", "services", "monitor"},
                    lan_ip="127.0.0.1",
                    overrides={"hub": 80},
                    strict_keys={"hub"},
                )
            free_dup = find_free_port(27460, host="127.0.0.1")
            with self.assertRaises(RuntimeError):
                resolve_non_conflicting_ports(
                    {"hub", "services", "monitor"},
                    lan_ip="127.0.0.1",
                    overrides={"services": free_dup, "monitor": free_dup},
                    strict_keys={"services", "monitor"},
                )

            # 1e. Explicit monitor port matching auto services default (port_base+1) reserves monitor first & shifts services
            base_probe = find_free_port(27500, host="127.0.0.1")
            target_svc_default = find_free_port(base_probe + 1, host="127.0.0.1")
            res_priority = resolve_non_conflicting_ports(
                {"hub", "services", "monitor"},
                lan_ip="127.0.0.1",
                overrides={"monitor": target_svc_default},
                strict_keys={"monitor"},
                port_base=base_probe,
            )
            self.assertEqual(res_priority["monitor"], target_svc_default)
            self.assertNotEqual(res_priority["services"], target_svc_default)

            # 2. Real installer CLI subprocess: explicit busy --hub-port & --monitor-port MUST fail (exit != 0)
            with tempfile.TemporaryDirectory(prefix="omega-strict-port-") as tmp:
                env_inst = {
                    **os.environ,
                    "HOME": tmp,
                    "XDG_CONFIG_HOME": str(Path(tmp) / ".config"),
                    "XDG_DATA_HOME": str(Path(tmp) / ".local" / "share"),
                    "XDG_STATE_HOME": str(Path(tmp) / ".local" / "state"),
                    "OMEGA_REPO_DIR": str(REPO_ROOT),
                    "OMEGA_CONFIG_DIR": str(Path(tmp) / ".config" / "omega-server"),
                    "OMEGA_DATA_DIR": str(Path(tmp) / ".local" / "share" / "omega-server"),
                    "OMEGA_STATE_DIR": str(Path(tmp) / ".local" / "state" / "omega-server"),
                }
                for flag_name in ("--hub-port", "--monitor-port"):
                    proc_fail = subprocess.run(
                        [
                            "bash",
                            str(REPO_ROOT / "install.sh"),
                            "--non-interactive",
                            "--profile", "minimal",
                            "--lan-ip", "127.0.0.1",
                            "--port-base", str(find_free_port(27600, host="127.0.0.1")),
                            flag_name, str(busy_tcp_port),
                            "--engine", "python_tls",
                            "--pin", "739150",
                        ],
                        env=env_inst,
                        capture_output=True,
                        text=True,
                        timeout=25,
                    )
                    self.assertNotEqual(proc_fail.returncode, 0, f"{flag_name} should fail on busy port {busy_tcp_port}")
                    self.assertIn(str(busy_tcp_port), proc_fail.stderr)
                    self.assertIn("already in use", proc_fail.stderr)

                # 3. Reinstall on same explicit --hub-port stops its own running instance first and reclaims cleanly
                reinstall_hub = find_free_port(27700, host="127.0.0.1")
                reinstall_base = find_free_port(reinstall_hub + 1, host="127.0.0.1", reserved={reinstall_hub})
                try:
                    for pass_idx in range(2):
                        proc_ok = subprocess.run(
                            [
                                "bash",
                                str(REPO_ROOT / "install.sh"),
                                "--non-interactive",
                                "--profile", "minimal",
                                "--lan-ip", "127.0.0.1",
                                "--port-base", str(reinstall_base),
                                "--hub-port", str(reinstall_hub),
                                "--engine", "python_tls",
                                "--pin", "739150",
                                "--start",
                                "--json",
                            ],
                            env=env_inst,
                            capture_output=True,
                            text=True,
                            timeout=30,
                        )
                        self.assertEqual(proc_ok.returncode, 0, f"pass {pass_idx} failed:\n{proc_ok.stdout}\n{proc_ok.stderr}")
                        data_ok = json.loads(proc_ok.stdout)
                        self.assertTrue(data_ok["ok"], data_ok)
                        self.assertEqual(data_ok["ports"]["hub"], reinstall_hub)
                finally:
                    stop_res = subprocess.run(
                        [sys.executable, str(REPO_ROOT / "bin" / "omega-ctl"), "stop", "--no-manual-mark", "--verify-clean"],
                        env=env_inst,
                        capture_output=True,
                        text=True,
                        timeout=20,
                    )
                    self.assertEqual(stop_res.returncode, 0, f"stop --verify-clean failed:\n{stop_res.stdout}\n{stop_res.stderr}")

        # 4. Python 3.11+ minimum check & CI matrix 3.11–3.14
        from collections import namedtuple

        FakeVer = namedtuple("FakeVer", "major minor micro")
        with mock.patch("installer.checks.sys.version_info", FakeVer(3, 10, 14)):
            self.assertFalse(run_preflight()["python_ok"])
        with mock.patch("installer.checks.sys.version_info", FakeVer(3, 11, 0)):
            self.assertTrue(run_preflight()["python_ok"])
        ci_txt = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        self.assertIn('python-version: ["3.11", "3.12", "3.13", "3.14"]', ci_txt)

    def test_hermes_reinstall_validates_before_stopping_and_rolls_back_on_failure(self) -> None:
        from installer.wizard import run_install
        from omega_server.core.network import find_free_port
        from omega_server.modules.services import find_all_instance_processes

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as blocker:
            blocker.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            blocker.bind(("127.0.0.1", 0))
            blocker.listen(1)
            busy_port = blocker.getsockname()[1]

            with tempfile.TemporaryDirectory(prefix="omega-reinst-safe-") as tmp:
                env = {
                    **os.environ,
                    "HOME": tmp,
                    "XDG_CONFIG_HOME": str(Path(tmp) / ".config"),
                    "XDG_DATA_HOME": str(Path(tmp) / ".local" / "share"),
                    "XDG_STATE_HOME": str(Path(tmp) / ".local" / "state"),
                    "OMEGA_REPO_DIR": str(REPO_ROOT),
                    "OMEGA_CONFIG_DIR": str(Path(tmp) / ".config" / "omega-server"),
                    "OMEGA_DATA_DIR": str(Path(tmp) / ".local" / "share" / "omega-server"),
                    "OMEGA_STATE_DIR": str(Path(tmp) / ".local" / "state" / "omega-server"),
                    "OMEGA_SKIP_SYSTEMD": "1",
                }
                hub_p = find_free_port(27900, host="127.0.0.1", reserved={busy_port})
                base_p = find_free_port(hub_p + 1, host="127.0.0.1", reserved={busy_port, hub_p})
                try:
                    # 1. Start valid initial minimal instance
                    r0 = subprocess.run(
                        [
                            "bash", str(REPO_ROOT / "install.sh"),
                            "--non-interactive", "--profile", "minimal",
                            "--lan-ip", "127.0.0.1", "--port-base", str(base_p),
                            "--hub-port", str(hub_p), "--engine", "python_tls",
                            "--pin", "739150", "--start", "--json",
                        ],
                        env=env, capture_output=True, text=True, timeout=30,
                    )
                    self.assertEqual(r0.returncode, 0, r0.stdout + r0.stderr)
                    paths = OmegaPaths(
                        repo_dir=REPO_ROOT,
                        config_dir=Path(tmp) / ".config" / "omega-server",
                        data_dir=Path(tmp) / ".local" / "share" / "omega-server",
                        state_dir=Path(tmp) / ".local" / "state" / "omega-server",
                    )
                    cfg0 = load_config(paths)
                    # Loopback sandbox install must NOT inherit host LAN gateway
                    self.assertEqual(cfg0["network"]["gateway"], "")
                    orig_cfg_bytes = paths.config_file.read_bytes()
                    orig_procs = find_all_instance_processes(cfg0, paths)
                    self.assertTrue({"hub", "services", "monitor"}.issubset(set(orig_procs.keys())), orig_procs)

                    # 2. Invalid reinstalls (bad PIN, busy external port, invalid lan-ip 0.0.0.0) MUST fail BEFORE stopping live PIDs!
                    bad_cases = [
                        ("short_pin", ["--hub-port", str(hub_p), "--pin", "123"]),
                        ("busy_external_port", ["--hub-port", str(busy_port), "--pin", "739150"]),
                        ("invalid_lan_ip", ["--lan-ip", "0.0.0.0", "--hub-port", str(hub_p), "--pin", "739150"]),
                    ]
                    for label, extra_args in bad_cases:
                        with self.subTest(case=label):
                            cmd = [
                                "bash", str(REPO_ROOT / "install.sh"),
                                "--non-interactive", "--profile", "minimal",
                                "--port-base", str(base_p), "--engine", "python_tls",
                                "--start",
                            ]
                            if "--lan-ip" not in extra_args:
                                cmd.extend(["--lan-ip", "127.0.0.1"])
                            cmd.extend(extra_args)
                            rb = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=25)
                            self.assertNotEqual(rb.returncode, 0, f"{label} should have failed")
                            # Exact same PIDs must STILL be alive (never stopped!)
                            self.assertEqual(find_all_instance_processes(cfg0, paths), orig_procs)
                            self.assertEqual(paths.config_file.read_bytes(), orig_cfg_bytes)

                    # 3. Stop failure prevents reinstall from mutating config
                    import argparse
                    ns = argparse.Namespace(
                        lang="en", non_interactive=True, server_name="Broken", lan_ip="127.0.0.1",
                        lan_subnet="", gateway="", profile="minimal", modules="", engine="python_tls",
                        hub_port=hub_p, services_port=0, monitor_port=0, port_base=base_p,
                        adguard_dns_port=None, adguard_https_port=None, adguard_hostname=None,
                        adguard_root=False, pin="739150", pin_stdin=False, setup_autostart=False,
                        install_termux_deps=False, start=True, json=False,
                    )
                    with mock.patch("installer.wizard.resolve_paths", return_value=paths), \
                         mock.patch("installer.wizard.stop_all_instance_services", return_value=(False, {"errors": ["simulated stuck pid"]})):
                        with self.assertRaises(RuntimeError) as ctx_stop:
                            run_install(ns)
                        self.assertIn("could not be stopped", str(ctx_stop.exception))
                    self.assertEqual(paths.config_file.read_bytes(), orig_cfg_bytes)

                    # 4. Post-stop failure triggers rollback of config & restarts previous services
                    with mock.patch("installer.wizard.resolve_paths", return_value=paths), \
                         mock.patch("installer.wizard.ensure_tls_certificate", side_effect=RuntimeError("simulated tls failure")):
                        with self.assertRaises(RuntimeError):
                            run_install(ns)
                    self.assertEqual(paths.config_file.read_bytes(), orig_cfg_bytes)
                    after_rb = find_all_instance_processes(cfg0, paths)
                    self.assertTrue({"hub", "services", "monitor"}.issubset(set(after_rb.keys())), after_rb)
                finally:
                    subprocess.run(
                        [sys.executable, str(REPO_ROOT / "bin" / "omega-ctl"), "stop", "--no-manual-mark", "--verify-clean"],
                        env=env, capture_output=True, text=True, timeout=20,
                    )

    def test_hermes_daily_report_schedule_dedup_and_connectivity_gateway_isolation(self) -> None:
        from datetime import datetime
        from omega_server.modules.watchers import connectivity

        with tempfile.TemporaryDirectory(prefix="omega-daily-sched-") as tmp:
            p = _tmp_paths(tmp)
            cfg = load_config(p)
            sent_messages: list[str] = []

            class _FakeNotifier:
                def send(self, text: str) -> bool:
                    sent_messages.append(text)
                    return True

            fake_notif = _FakeNotifier()
            # 1. Disabled by default -> never sends on 15-min ticks
            r_dis = daily_report.run_once(cfg=cfg, paths=p, now=datetime(2026, 12, 25, 12, 30), notifier=fake_notif)
            self.assertFalse(r_dis["sent"])
            self.assertEqual(r_dis["reason"], "disabled")
            self.assertEqual(sent_messages, [])

            # 2. Enabled at 12:30 -> skipped at 12:15, sent ONCE at 12:30, skipped at 12:45, sent again next day
            cfg["modules"]["daily_report"]["enabled"] = True
            cfg["modules"]["daily_report"]["schedule"] = "30 12 * * *"

            r_pre = daily_report.run_once(cfg=cfg, paths=p, now=datetime(2026, 12, 25, 12, 15), notifier=fake_notif)
            self.assertFalse(r_pre["sent"])
            self.assertEqual(r_pre["reason"], "before_schedule")

            r_due = daily_report.run_once(cfg=cfg, paths=p, now=datetime(2026, 12, 25, 12, 30), notifier=fake_notif)
            self.assertTrue(r_due["sent"])
            self.assertEqual(len(sent_messages), 1)

            r_dup = daily_report.run_once(cfg=cfg, paths=p, now=datetime(2026, 12, 25, 12, 45), notifier=fake_notif)
            self.assertFalse(r_dup["sent"])
            self.assertEqual(r_dup["reason"], "already_sent_today")
            self.assertEqual(len(sent_messages), 1)

            r_next = daily_report.run_once(cfg=cfg, paths=p, now=datetime(2026, 12, 26, 12, 30), notifier=fake_notif)
            self.assertTrue(r_next["sent"])
            self.assertEqual(len(sent_messages), 2)

            # 3. force=True overrides disabled/already_sent_today for manual invocation
            cfg["modules"]["daily_report"]["enabled"] = False
            r_force = daily_report.run_once(cfg=cfg, paths=p, force=True, now=datetime(2026, 12, 26, 9, 0), notifier=fake_notif)
            self.assertTrue(r_force["sent"])
            self.assertEqual(len(sent_messages), 3)

            # 4. Connectivity watcher MUST NOT probe host LAN gateway in loopback sandbox (lan_ip=127.0.0.1, gateway="")
            cfg["network"]["lan_ip"] = "127.0.0.1"
            cfg["network"]["gateway"] = ""
            with mock.patch("omega_server.modules.watchers.connectivity.detect_default_gateway", side_effect=AssertionError("must not probe host gateway")):
                c_res = connectivity.run_once(cfg=cfg, paths=p)
            self.assertFalse(c_res["available"])
            self.assertEqual(c_res["status"], "unavailable")

    def test_hermes_uninstall_blocks_cron_and_systemd_relaunch_and_docs_hardened(self) -> None:
        from omega_server.core.network import find_free_port

        with tempfile.TemporaryDirectory(prefix="omega-uninst-cron-") as tmp:
            home = Path(tmp)
            env = {
                **os.environ,
                "HOME": tmp,
                "XDG_CONFIG_HOME": str(home / ".config"),
                "XDG_DATA_HOME": str(home / ".local" / "share"),
                "XDG_STATE_HOME": str(home / ".local" / "state"),
                "OMEGA_REPO_DIR": str(REPO_ROOT),
                "OMEGA_CONFIG_DIR": str(home / ".config" / "omega-server"),
                "OMEGA_DATA_DIR": str(home / ".local" / "share" / "omega-server"),
                "OMEGA_STATE_DIR": str(home / ".local" / "state" / "omega-server"),
                "OMEGA_SKIP_SYSTEMD": "1",
            }
            hub_p = find_free_port(28100, host="127.0.0.1")
            base_p = find_free_port(hub_p + 1, host="127.0.0.1", reserved={hub_p})
            try:
                r_in = subprocess.run(
                    [
                        "bash", str(REPO_ROOT / "install.sh"),
                        "--non-interactive", "--profile", "minimal",
                        "--lan-ip", "127.0.0.1", "--port-base", str(base_p),
                        "--hub-port", str(hub_p), "--engine", "python_tls",
                        "--pin", "739150", "--start",
                    ],
                    env=env, capture_output=True, text=True, timeout=30,
                )
                self.assertEqual(r_in.returncode, 0, r_in.stdout + r_in.stderr)

                # Simulate installed user systemd unit
                unit_p = home / ".config" / "systemd" / "user" / "omega-server.service"
                unit_p.parent.mkdir(parents=True, exist_ok=True)
                unit_p.write_text("[Unit]\nDescription=Omega Server\n", encoding="utf-8")

                # Safe uninstall preserving config/data
                r_un = subprocess.run(["bash", str(UNINSTALL_SH), "--non-interactive"], env=env, capture_output=True, text=True, timeout=20)
                self.assertEqual(r_un.returncode, 0, r_un.stdout + r_un.stderr)
                self.assertFalse(unit_p.exists(), "uninstall.sh should remove user systemd unit")
                self.assertTrue((home / ".local" / "state" / "omega-server" / "uninstalled.flag").is_file())
                cfg_after = json.loads((home / ".config" / "omega-server" / "config.json").read_text(encoding="utf-8"))
                self.assertFalse(cfg_after["ops"]["supervisor_enabled"])

                # Cron (`omega-ctl supervise`) and `omega-ctl boot` MUST NOT relaunch anything!
                r_sup = subprocess.run([sys.executable, str(REPO_ROOT / "bin" / "omega-ctl"), "supervise"], env=env, capture_output=True, text=True, timeout=15)
                self.assertEqual(r_sup.returncode, 0, r_sup.stderr)
                sup_data = json.loads(r_sup.stdout)
                self.assertEqual(sup_data.get("skipped"), "uninstalled")
                self.assertEqual(sup_data.get("started"), [])

                r_boot = subprocess.run([sys.executable, str(REPO_ROOT / "bin" / "omega-ctl"), "boot"], env=env, capture_output=True, text=True, timeout=15)
                self.assertEqual(r_boot.returncode, 0, r_boot.stderr)
                self.assertIn("uninstalled", r_boot.stdout.lower())

                # Reinstall cleanly removes uninstalled.flag and re-enables supervisor
                r_re = subprocess.run(
                    [
                        "bash", str(REPO_ROOT / "install.sh"),
                        "--non-interactive", "--profile", "minimal",
                        "--lan-ip", "127.0.0.1", "--port-base", str(base_p),
                        "--hub-port", str(hub_p), "--engine", "python_tls",
                        "--pin", "739150", "--start",
                    ],
                    env=env, capture_output=True, text=True, timeout=30,
                )
                self.assertEqual(r_re.returncode, 0, r_re.stdout + r_re.stderr)
                self.assertFalse((home / ".local" / "state" / "omega-server" / "uninstalled.flag").exists())
                cfg_re = json.loads((home / ".config" / "omega-server" / "config.json").read_text(encoding="utf-8"))
                self.assertTrue(cfg_re["ops"]["supervisor_enabled"])
            finally:
                subprocess.run(
                    [sys.executable, str(REPO_ROOT / "bin" / "omega-ctl"), "stop", "--no-manual-mark", "--verify-clean"],
                    env=env, capture_output=True, text=True, timeout=20,
                )

        # Verify README demo commands & INSTALLATION.md hardening
        for fname in ("README.md", "README.es.md"):
            txt = (REPO_ROOT / fname).read_text(encoding="utf-8")
            self.assertNotIn("/tmp/omega-server", txt, f"{fname} must not use fixed /tmp/omega-server path")
            self.assertIn('DEMO_DIR="$(mktemp -d)"', txt)
            self.assertIn('rm -rf -- "$DEMO_DIR"', txt)
        inst_doc = (REPO_ROOT / "docs" / "INSTALLATION.md").read_text(encoding="utf-8")
        self.assertIn("./bin/omega-ctl update --pull --restart", inst_doc)
        self.assertIn("systemctl --user disable --now omega-server.service", inst_doc)

    def test_hermes_reinstall_partial_stop_residuals_stopped_services_rollback_errors_and_no_duplicates(self) -> None:
        """Exhaustive rollback matrix covering all 7 Hermes closing-round scenarios."""
        import argparse
        from installer.wizard import run_install
        from omega_server.core.network import find_free_port
        from omega_server.modules.services import (
            find_all_instance_processes,
            stop_all_instance_services as real_stop_all,
            stop_service as real_stop_service,
            start_service as real_start_service,
        )

        with tempfile.TemporaryDirectory(prefix="omega-rb-matrix-") as tmp:
            home = Path(tmp)
            env = {
                **os.environ,
                "HOME": tmp,
                "XDG_CONFIG_HOME": str(home / ".config"),
                "XDG_DATA_HOME": str(home / ".local" / "share"),
                "XDG_STATE_HOME": str(home / ".local" / "state"),
                "OMEGA_REPO_DIR": str(REPO_ROOT),
                "OMEGA_CONFIG_DIR": str(home / ".config" / "omega-server"),
                "OMEGA_DATA_DIR": str(home / ".local" / "share" / "omega-server"),
                "OMEGA_STATE_DIR": str(home / ".local" / "state" / "omega-server"),
                "OMEGA_SKIP_SYSTEMD": "1",
            }
            paths = OmegaPaths(
                repo_dir=REPO_ROOT,
                config_dir=home / ".config" / "omega-server",
                data_dir=home / ".local" / "share" / "omega-server",
                state_dir=home / ".local" / "state" / "omega-server",
            )
            hub_p = find_free_port(28300, host="127.0.0.1")
            base_p = find_free_port(hub_p + 1, host="127.0.0.1", reserved={hub_p})

            def _make_ns(pin="739150", name="ReinstallNew"):
                return argparse.Namespace(
                    lang="en", non_interactive=True, server_name=name, lan_ip="127.0.0.1",
                    lan_subnet="", gateway="", profile="minimal", modules="", engine="python_tls",
                    hub_port=hub_p, services_port=0, monitor_port=0, port_base=base_p,
                    adguard_dns_port=None, adguard_https_port=None, adguard_hostname=None,
                    adguard_root=False, pin=pin, pin_stdin=False, setup_autostart=False,
                    install_termux_deps=False, start=True, json=False,
                )

            try:
                # 0. Start initial minimal instance (hub, services, monitor)
                r0 = subprocess.run(
                    [
                        "bash", str(REPO_ROOT / "install.sh"),
                        "--non-interactive", "--profile", "minimal",
                        "--lan-ip", "127.0.0.1", "--port-base", str(base_p),
                        "--hub-port", str(hub_p), "--engine", "python_tls",
                        "--pin", "739150", "--start",
                    ],
                    env=env, capture_output=True, text=True, timeout=30,
                )
                self.assertEqual(r0.returncode, 0, r0.stdout + r0.stderr)
                cfg0 = load_config(paths)
                orig_cfg_bytes = paths.config_file.read_bytes()
                orig_auth_bytes = paths.auth_file.read_bytes()

                # 1. Partial stop failure: stops hub & services for real, FAILS to stop monitor (leaves monitor alive)
                #    Rollback MUST restart hub & services, keep monitor WITHOUT duplicate PID, and raise explicit error!
                before_partial = find_all_instance_processes(cfg0, paths)
                self.assertEqual(set(before_partial.keys()), {"hub", "services", "monitor"})
                monitor_pid_before = before_partial["monitor"][:]

                def _partial_stop_all(cfg_arg, paths_arg, *, mark_manual=False):
                    real_stop_service("hub", cfg_arg, paths_arg, mark_manual=False)
                    real_stop_service("services", cfg_arg, paths_arg, mark_manual=False)
                    residual = find_all_instance_processes(cfg_arg, paths_arg)
                    return False, {
                        "stopped": ["hub", "services"],
                        "errors": ["monitor: simulated stuck process"],
                        "residual": residual,
                    }

                with mock.patch("installer.wizard.resolve_paths", return_value=paths), \
                     mock.patch("installer.wizard.stop_all_instance_services", side_effect=_partial_stop_all):
                    with self.assertRaises(RuntimeError) as ctx_partial:
                        run_install(_make_ns())
                self.assertIn("could not be stopped cleanly", str(ctx_partial.exception))
                self.assertIn("Rollback succeeded", str(ctx_partial.exception))

                after_partial = find_all_instance_processes(cfg0, paths)
                self.assertEqual(set(after_partial.keys()), {"hub", "services", "monitor"})
                # Monitor was kept running without spawning any duplicate PID!
                self.assertEqual(after_partial["monitor"], monitor_pid_before)
                for mid, pids in after_partial.items():
                    self.assertEqual(len(pids), 1, f"Duplicate PIDs for {mid} after partial-stop rollback: {pids}")
                self.assertEqual(paths.config_file.read_bytes(), orig_cfg_bytes)
                self.assertEqual(paths.auth_file.read_bytes(), orig_auth_bytes)

                # 2. Residual process reported by stop_all_instance_services after stopping hub -> rollback restores hub cleanly
                def _residual_stop_all(cfg_arg, paths_arg, *, mark_manual=False):
                    real_stop_service("hub", cfg_arg, paths_arg, mark_manual=False)
                    res_map = find_all_instance_processes(cfg_arg, paths_arg)
                    return False, {"stopped": ["hub"], "errors": [f"Residual instance processes still running: {res_map}"], "residual": res_map}

                with mock.patch("installer.wizard.resolve_paths", return_value=paths), \
                     mock.patch("installer.wizard.stop_all_instance_services", side_effect=_residual_stop_all):
                    with self.assertRaises(RuntimeError) as ctx_res:
                        run_install(_make_ns())
                self.assertIn("Residual", str(ctx_res.exception))
                self.assertIn("Rollback succeeded", str(ctx_res.exception))
                after_res = find_all_instance_processes(cfg0, paths)
                self.assertEqual(set(after_res.keys()), {"hub", "services", "monitor"})
                for mid, pids in after_res.items():
                    self.assertEqual(len(pids), 1, f"Duplicate PIDs for {mid}: {pids}")

                # 3. Post-stop write error (save_config raises OSError AFTER auth.json was updated with a new PIN)
                #    Rollback MUST restore BOTH config.json AND auth.json to original bytes and restart services!
                with mock.patch("installer.wizard.resolve_paths", return_value=paths), \
                     mock.patch("installer.wizard.save_config", side_effect=OSError("simulated disk full")):
                    with self.assertRaises(RuntimeError) as ctx_write:
                        run_install(_make_ns(pin="888999"))
                self.assertIn("simulated disk full", str(ctx_write.exception))
                self.assertIn("Rollback succeeded", str(ctx_write.exception))
                self.assertEqual(paths.config_file.read_bytes(), orig_cfg_bytes)
                self.assertEqual(paths.auth_file.read_bytes(), orig_auth_bytes)
                after_write = find_all_instance_processes(cfg0, paths)
                self.assertEqual(set(after_write.keys()), {"hub", "services", "monitor"})
                for mid, pids in after_write.items():
                    self.assertEqual(len(pids), 1, f"Duplicate PIDs for {mid}: {pids}")

                # 4. Reinstall with previously STOPPED service: stop monitor first, then fail reinstall ->
                #    Rollback MUST restore ONLY hub & services, NEVER starting monitor!
                ok_m_stop, _ = real_stop_service("monitor", cfg0, paths, mark_manual=False)
                self.assertTrue(ok_m_stop)
                self.assertEqual(set(find_all_instance_processes(cfg0, paths).keys()), {"hub", "services"})

                with mock.patch("installer.wizard.resolve_paths", return_value=paths), \
                     mock.patch("installer.wizard.ensure_tls_certificate", side_effect=RuntimeError("simulated tls err")):
                    with self.assertRaises(RuntimeError) as ctx_stopped:
                        run_install(_make_ns())
                self.assertIn("Rollback succeeded", str(ctx_stopped.exception))
                after_stopped_rb = find_all_instance_processes(cfg0, paths)
                self.assertEqual(set(after_stopped_rb.keys()), {"hub", "services"})
                self.assertNotIn("monitor", after_stopped_rb, "Rollback must NOT launch previously stopped services")

                # 5. Failure DURING rollback itself -> MUST report CRITICAL: Rollback FAILED explicitly!
                def _fail_hub_restart(mid, cfg_arg, paths_arg):
                    if mid == "hub":
                        return False, "simulated rollback start failure"
                    return real_start_service(mid, cfg_arg, paths_arg)

                with mock.patch("installer.wizard.resolve_paths", return_value=paths), \
                     mock.patch("installer.wizard.ensure_tls_certificate", side_effect=RuntimeError("boom")), \
                     mock.patch("installer.wizard.start_service", side_effect=_fail_hub_restart):
                    with self.assertRaises(RuntimeError) as ctx_rb_fail:
                        run_install(_make_ns())
                self.assertIn("CRITICAL: Rollback FAILED", str(ctx_rb_fail.exception))
                self.assertIn("simulated rollback start failure", str(ctx_rb_fail.exception))

                # 6. Clean full stop & valid reinstall succeeds cleanly with zero duplicates
                with mock.patch("installer.wizard.resolve_paths", return_value=paths):
                    res_ok = run_install(_make_ns(name="RecoveredOmega"))
                self.assertTrue(res_ok["ok"], res_ok)
                final_procs = find_all_instance_processes(load_config(paths), paths)
                self.assertEqual(set(final_procs.keys()), {"hub", "services", "monitor"})
                for mid, pids in final_procs.items():
                    self.assertEqual(len(pids), 1, f"Duplicate PIDs for {mid}: {pids}")
            finally:
                real_stop_all(load_config(paths), paths, mark_manual=False)

    def test_hermes_rollback_protects_valid_and_broken_symlinks_and_missing_files_across_critical_targets(self) -> None:
        """Hermes final finding: valid & broken symlinks on critical files must NEVER be unlinked or misreported."""
        import argparse
        from installer.wizard import run_install
        from omega_server.core.network import find_free_port
        from omega_server.modules.services import (
            find_all_instance_processes,
            stop_all_instance_services as real_stop_all,
        )

        with tempfile.TemporaryDirectory(prefix="omega-symlink-rb-") as tmp:
            home = Path(tmp)
            env = {
                **os.environ,
                "HOME": tmp,
                "XDG_CONFIG_HOME": str(home / ".config"),
                "XDG_DATA_HOME": str(home / ".local" / "share"),
                "XDG_STATE_HOME": str(home / ".local" / "state"),
                "OMEGA_REPO_DIR": str(REPO_ROOT),
                "OMEGA_CONFIG_DIR": str(home / ".config" / "omega-server"),
                "OMEGA_DATA_DIR": str(home / ".local" / "share" / "omega-server"),
                "OMEGA_STATE_DIR": str(home / ".local" / "state" / "omega-server"),
                "OMEGA_SKIP_SYSTEMD": "1",
            }
            paths = OmegaPaths(
                repo_dir=REPO_ROOT,
                config_dir=home / ".config" / "omega-server",
                data_dir=home / ".local" / "share" / "omega-server",
                state_dir=home / ".local" / "state" / "omega-server",
            )
            hub_p = find_free_port(28500, host="127.0.0.1")
            base_p = find_free_port(hub_p + 1, host="127.0.0.1", reserved={hub_p})

            def _make_ns():
                return argparse.Namespace(
                    lang="en", non_interactive=True, server_name="SymlinkCheck", lan_ip="127.0.0.1",
                    lan_subnet="", gateway="", profile="minimal", modules="", engine="python_tls",
                    hub_port=hub_p, services_port=0, monitor_port=0, port_base=base_p,
                    adguard_dns_port=None, adguard_https_port=None, adguard_hostname=None,
                    adguard_root=False, pin="739150", pin_stdin=False, setup_autostart=False,
                    install_termux_deps=False, start=True, json=False,
                )

            try:
                r0 = subprocess.run(
                    [
                        "bash", str(REPO_ROOT / "install.sh"),
                        "--non-interactive", "--profile", "minimal",
                        "--lan-ip", "127.0.0.1", "--port-base", str(base_p),
                        "--hub-port", str(hub_p), "--engine", "python_tls",
                        "--pin", "739150", "--start",
                    ],
                    env=env, capture_output=True, text=True, timeout=30,
                )
                self.assertEqual(r0.returncode, 0, r0.stdout + r0.stderr)
                cfg0 = load_config(paths)
                orig_procs = find_all_instance_processes(cfg0, paths)
                self.assertEqual(set(orig_procs.keys()), {"hub", "services", "monitor"})

                # 1. Valid symlink on .env (Hermes exact reproducer) -> MUST abort BEFORE stopping services & preserve symlink + target!
                external_env = home / "external_real.env"
                external_env.write_text("KEEP_ME=1\n", encoding="utf-8")
                paths.env_file.unlink()
                paths.env_file.symlink_to(external_env)

                with mock.patch("installer.wizard.resolve_paths", return_value=paths):
                    with self.assertRaises(RuntimeError) as ctx_sym_env:
                        run_install(_make_ns())
                self.assertIn("symlink", str(ctx_sym_env.exception).lower())
                self.assertTrue(paths.env_file.is_symlink(), "Valid .env symlink MUST be preserved")
                self.assertEqual(external_env.read_text(encoding="utf-8"), "KEEP_ME=1\n")
                self.assertEqual(find_all_instance_processes(cfg0, paths), orig_procs, "Live services MUST NOT be stopped")

                # 2. Broken symlink on .env -> MUST abort BEFORE stopping services & preserve broken symlink!
                paths.env_file.unlink()
                paths.env_file.symlink_to(home / "does_not_exist.env")
                with mock.patch("installer.wizard.resolve_paths", return_value=paths):
                    with self.assertRaises(RuntimeError) as ctx_broken:
                        run_install(_make_ns())
                self.assertIn("broken symlink", str(ctx_broken.exception).lower())
                self.assertTrue(paths.env_file.is_symlink(), "Broken .env symlink MUST be preserved")
                self.assertEqual(find_all_instance_processes(cfg0, paths), orig_procs)
                paths.env_file.unlink()  # Now genuinely missing!

                # 3. Valid symlink on another critical target (Caddyfile) -> MUST abort BEFORE stopping services & preserve symlink!
                external_cf = home / "external_caddyfile"
                external_cf.write_text(paths.caddyfile.read_text(encoding="utf-8"), encoding="utf-8")
                paths.caddyfile.unlink()
                paths.caddyfile.symlink_to(external_cf)
                with mock.patch("installer.wizard.resolve_paths", return_value=paths):
                    with self.assertRaises(RuntimeError) as ctx_cf:
                        run_install(_make_ns())
                self.assertIn("symlink", str(ctx_cf.exception).lower())
                self.assertTrue(paths.caddyfile.is_symlink())
                self.assertEqual(find_all_instance_processes(cfg0, paths), orig_procs)
                paths.caddyfile.unlink()
                paths.caddyfile.write_text(external_cf.read_text(encoding="utf-8"), encoding="utf-8")

                # 4. Truly missing .env + normal files: post-stop failure MUST cleanly remove recreated .env & restore normal files
                self.assertFalse(os.path.lexists(paths.env_file))
                orig_cfg_bytes = paths.config_file.read_bytes()
                with mock.patch("installer.wizard.resolve_paths", return_value=paths), \
                     mock.patch("installer.wizard.write_hub_artifacts", side_effect=RuntimeError("simulated render fail")):
                    with self.assertRaises(RuntimeError) as ctx_miss:
                        run_install(_make_ns())
                self.assertIn("Rollback succeeded", str(ctx_miss.exception))
                self.assertFalse(os.path.lexists(paths.env_file), "Truly absent .env recreated during failed reinstall must be cleaned up")
                self.assertEqual(paths.config_file.read_bytes(), orig_cfg_bytes)

                # 5. Defense-in-depth: if an unexpected symlink appears at .env AFTER stop before rollback, rollback MUST refuse to delete it and report FAILED!
                def _plant_symlink_then_fail(*_a, **_kw):
                    if os.path.lexists(paths.env_file):
                        paths.env_file.unlink()
                    paths.env_file.symlink_to(external_env)
                    raise RuntimeError("simulated mid-install crash")

                with mock.patch("installer.wizard.resolve_paths", return_value=paths), \
                     mock.patch("installer.wizard.ensure_tls_certificate", side_effect=_plant_symlink_then_fail):
                    with self.assertRaises(RuntimeError) as ctx_mid_sym:
                        run_install(_make_ns())
                self.assertIn("CRITICAL: Rollback FAILED", str(ctx_mid_sym.exception))
                self.assertIn("unexpected symlink", str(ctx_mid_sym.exception))
                self.assertTrue(paths.env_file.is_symlink(), "Rollback MUST NOT delete unexpected symlink")
                self.assertEqual(external_env.read_text(encoding="utf-8"), "KEEP_ME=1\n")
                paths.env_file.unlink()
            finally:
                real_stop_all(load_config(paths), paths, mark_manual=False)


if __name__ == "__main__":
    unittest.main()
