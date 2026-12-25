"""M8 regression unit & security tests covering Findings #2, #3, #4, #6, #7, #8, #9, #10, #12, and #13."""

from __future__ import annotations

import os
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

from omega_server.core.auth import set_pin, validate_pin_format, verify_pin
from omega_server.core.config import load_config, resolve_paths, save_config, write_env_file
from omega_server.modules.adguard import (
    adguard_status,
    adguard_yaml_backup_path,
    init_adguard_config,
    probe_dns_udp,
    restore_adguard_backup,
    sync_adguard_config,
)
from omega_server.modules.ambient import parse_byte_range
from omega_server.modules.hosts import create_host, load_hosts, update_host
from omega_server.modules.services import start_service
from omega_server.modules.telegram_bot import telegram_config_status
from omega_server.modules.watchers import cpu as cpu_watcher
from omega_server.modules.wireguard import (
    create_peer,
    delete_peer,
    load_wg_store,
    reconcile_interface,
    sweep_expired_guests,
    update_wg_settings,
)
from omega_server.ops.diagnostics import run_doctor

REPO_ROOT = Path(__file__).resolve().parents[2]


def _tmp_paths(tmp: str):
    base = Path(tmp)
    p = resolve_paths(repo_dir=REPO_ROOT, config_dir=base / "cfg", data_dir=base / "data", state_dir=base / "state")
    p.ensure_dirs()
    return p


class TestM8RegressionsUnit(unittest.TestCase):
    # --- Finding #2: AdGuard YAML preservation, migration, backup & corrupt recovery ---
    def test_f2_adguard_yaml_preserves_custom_settings_and_recovers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = _tmp_paths(tmp)
            cfg = load_config(p)
            cfg["modules"]["adguard"]["enabled"] = True

            y_path, mode0 = init_adguard_config(cfg, p)
            self.assertEqual(mode0, "initialized")

            # Add custom users, filters, user_rules & custom upstream
            custom = y_path.read_text(encoding="utf-8") + (
                "users:\n"
                "  - name: homeadmin\n"
                "    password: $2y$10$syntheticHashValueOnlyForUnitTesting\n"
                "filters:\n"
                "  - enabled: true\n"
                "    url: https://adguardteam.github.io/HostlistsRegistry/assets/filter_1.txt\n"
                "    name: Custom List\n"
                "    id: 1\n"
                "user_rules:\n"
                "  - '||ads.example.test^'\n"
            )
            y_path.write_text(custom, encoding="utf-8")

            # Unchanged ports -> preserved_unchanged
            _, mode1 = sync_adguard_config(cfg, p)
            self.assertEqual(mode1, "preserved_unchanged")
            self.assertIn("homeadmin", y_path.read_text(encoding="utf-8"))

            # Port change -> migrates ONLY managed transport keys, backs up, keeps custom sections!
            cfg["modules"]["adguard"]["dns_port"] = 5340
            cfg["modules"]["adguard"]["admin_loopback_port"] = 3010
            _, mode2 = sync_adguard_config(cfg, p)
            self.assertEqual(mode2, "migrated_preserved")
            self.assertTrue(adguard_yaml_backup_path(p).is_file())
            txt = y_path.read_text(encoding="utf-8")
            self.assertIn("address: 127.0.0.1:3010", txt)
            self.assertIn("port: 5340", txt)
            self.assertIn("homeadmin", txt)
            self.assertIn("Custom List", txt)
            self.assertIn("||ads.example.test^", txt)

            # Corrupt file -> quarantined & recovered from backup preserving custom users!
            y_path.write_text("\x00CORRUPT_BINARY", encoding="utf-8")
            _, mode3 = sync_adguard_config(cfg, p)
            self.assertEqual(mode3, "recovered_from_corrupt")
            self.assertTrue(list(p.config_dir.glob("AdGuardHome.yaml.corrupt.*")))
            self.assertIn("homeadmin", y_path.read_text(encoding="utf-8"))

            # Explicit backup restore works
            ok_r, _ = restore_adguard_backup(p)
            self.assertTrue(ok_r)
            self.assertIn("port: 5335", y_path.read_text(encoding="utf-8"))

    # --- Finding #3: Real UDP RFC 1035 DNS probe & honest AdGuard status ---
    def test_f3_adguard_udp_dns_probe_and_honest_degradation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = _tmp_paths(tmp)
            cfg = load_config(p)
            cfg["modules"]["adguard"]["enabled"] = True

            # Without AdGuardHome binary or UDP responder, DNS MUST NOT report operational
            st_off = adguard_status(cfg, p, probe_dns=True)
            self.assertFalse(st_off["dns"]["operational"])
            self.assertNotEqual(st_off["overall_state"], "operational")

            # Start minimal synthetic UDP RFC 1035 DNS responder on an unused loopback port
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.bind(("127.0.0.1", 0))
            dns_port = sock.getsockname()[1]
            stop_ev = threading.Event()

            def _serve_dns():
                sock.settimeout(0.2)
                while not stop_ev.is_set():
                    try:
                        pkt, addr = sock.recvfrom(512)
                    except OSError:
                        continue
                    if len(pkt) >= 12:
                        txid = pkt[:2]
                        # QR=1 response, RCODE=0, QDCOUNT=1, ANCOUNT=0
                        resp = txid + struct.pack("!HHHHH", 0x8180, 1, 0, 0, 0) + pkt[12:]
                        sock.sendto(resp, addr)

            th = threading.Thread(target=_serve_dns, daemon=True)
            th.start()
            try:
                res_ok = probe_dns_udp("127.0.0.1", dns_port)
                self.assertTrue(res_ok["operational"], res_ok)
                self.assertEqual(res_ok["rcode"], 0)
            finally:
                stop_ev.set()
                th.join(timeout=2)
                sock.close()

            # Once stopped, probe MUST return operational=False
            res_dead = probe_dns_udp("127.0.0.1", dns_port, timeout=0.25)
            self.assertFalse(res_dead["operational"])

    # --- Finding #4: WireGuard profile_only vs local_interface reconciliation & error handling ---
    def test_f4_wireguard_reconciliation_with_isolated_wg_double(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = _tmp_paths(tmp)
            state_file = Path(tmp) / "fake_wg_peers.txt"
            fail_flag = Path(tmp) / "fake_wg_fail.flag"
            fake_wg = Path(tmp) / "fake-wg"
            fake_wg.write_text(
                f"""#!/usr/bin/env python3
import sys
from pathlib import Path
st_file = Path({str(state_file)!r})
fail_f = Path({str(fail_flag)!r})
args = sys.argv[1:]
peers = dict(line.split("\\t", 1) for line in st_file.read_text().splitlines() if "\\t" in line) if st_file.exists() else {{}}
if fail_f.exists():
    sys.stderr.write("Operation not permitted\\n")
    sys.exit(1)
if args[:2] == ["show", "wgtest"] and args[2:] == ["dump"]:
    print("srvpriv\\tsrvpub\\t51820\\toff")
    for pub, ips in peers.items():
        print(f"{{pub}}\\t(none)\\t(none)\\t{{ips}}\\t1700000000\\t100\\t200\\t25")
    sys.exit(0)
if args[:2] == ["set", "wgtest"] and len(args) >= 5 and args[2] == "peer":
    pub = args[3]
    if args[4] == "remove":
        peers.pop(pub, None)
    elif args[4] == "allowed-ips" and len(args) >= 6:
        peers[pub] = args[5]
    st_file.write_text("\\n".join(f"{{k}}\\t{{v}}" for k, v in peers.items()))
    sys.exit(0)
sys.stderr.write("unsupported\\n")
sys.exit(2)
""",
                encoding="utf-8",
            )
            os.chmod(fake_wg, stat.S_IRWXU)

            old_wg = os.environ.get("OMEGA_WG_BIN")
            os.environ["OMEGA_WG_BIN"] = str(fake_wg)
            try:
                # 1. Default profile_only mode never touches kernel/wg double
                update_wg_settings({"interface": "wgtest", "apply_to_interface": False}, p)
                p_local = create_peer("local-only", paths=p)
                self.assertEqual(p_local["sync_state"], "profile_only")
                self.assertFalse(state_file.exists())
                ok_d, msg_d = delete_peer("local-only", p)
                self.assertTrue(ok_d)
                self.assertIn("profile-only", msg_d)

                # 2. Switch to local_interface mode -> peer actually applied to fake wg double!
                update_wg_settings({"interface": "wgtest", "apply_to_interface": True}, p)
                p1 = create_peer("tablet", is_guest=True, ttl_hours=1, paths=p)
                self.assertEqual(p1["sync_state"], "applied")
                self.assertIn(p1["public_key"], state_file.read_text())

                # 3. Simulate permission failure during delete -> NEVER falsely deletes/revokes!
                fail_flag.write_text("1")
                ok_fail, msg_fail = delete_peer("tablet", p)
                self.assertFalse(ok_fail)
                self.assertIn("Operation not permitted", msg_fail)
                still_tracked = [x for x in load_wg_store(p)["peers"] if x["name"] == "tablet"]
                self.assertEqual(len(still_tracked), 1)
                self.assertEqual(still_tracked[0]["sync_state"], "revoke_failed")

                # 4. Clear error & reconcile -> revocation completes and removes peer cleanly!
                fail_flag.unlink()
                rec = reconcile_interface(p)
                self.assertTrue(rec["ok"], rec)
                self.assertIn("tablet", rec["revoked"])
                self.assertEqual(load_wg_store(p)["peers"], [])
                self.assertNotIn(p1["public_key"], state_file.read_text())

                # 5. Guest expiry sweep in local_interface mode revokes on interface
                g2 = create_peer("exp-guest", is_guest=True, ttl_hours=1, paths=p)
                self.assertEqual(g2["sync_state"], "applied")
                sw = sweep_expired_guests(p, now=int(time.time()) + 7200)
                self.assertEqual(sw["mode"], "local_interface")
                self.assertEqual(sw["revoked_on_interface"], ["exp-guest"])
                self.assertEqual(load_wg_store(p)["peers"], [])
            finally:
                if old_wg is None:
                    os.environ.pop("OMEGA_WG_BIN", None)
                else:
                    os.environ["OMEGA_WG_BIN"] = old_wg

    # --- Finding #6: Doctor differentiates config_ok vs operational_ok ---
    def test_f6_doctor_never_reports_ok_when_enabled_services_are_down(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = _tmp_paths(tmp)
            cfg = load_config(p)
            save_config(cfg, p)
            set_pin("739150", paths=p)
            from omega_server.core.auth import generate_hub_keys, init_session_epoch
            from omega_server.core.tls import ensure_tls_certificate
            from omega_server.modules.hub import write_hub_artifacts

            generate_hub_keys(p)
            init_session_epoch(p)
            ok_t, crt, key, _ = ensure_tls_certificate("127.0.0.1", paths=p)
            self.assertTrue(ok_t)
            cfg["network"]["tls_cert"] = str(crt)
            cfg["network"]["tls_key"] = str(key)
            save_config(cfg, p)
            write_hub_artifacts(cfg, p)

            # With services stopped, default doctor MUST return ok=False, operational_ok=False, config_ok=True
            doc_full = run_doctor(p, config_only=False)
            self.assertTrue(doc_full["config_ok"], doc_full)
            self.assertFalse(doc_full["operational_ok"])
            self.assertFalse(doc_full["ok"])

            # With --config-only, config validity passes cleanly
            doc_cfg = run_doctor(p, config_only=True)
            self.assertTrue(doc_cfg["config_ok"])
            self.assertTrue(doc_cfg["ok"])

    # --- Finding #7: CPU watcher cross-process persistence, reboot reset & SELinux denial ---
    def test_f7_cpu_watcher_persists_across_processes_and_handles_reboots_and_selinux(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = _tmp_paths(tmp)
            cfg = load_config(p)

            # 1. Cross-process persisted delta (cold_delta_wait_s=0 forces pure persisted-state test)
            readings = iter([(1000, 800, "proc"), (2000, 1200, "proc"), (3000, 1300, "proc")])
            r1 = cpu_watcher.run_once(
                cfg=cfg, paths=p, stat_reader=lambda: next(readings),
                epoch_reader=lambda: ("boot-A", "kernel_boot_id"), now=100.0, cold_delta_wait_s=0.0,
            )
            self.assertFalse(r1["cpu_available"])  # First baseline only when cold wait=0
            r2 = cpu_watcher.run_once(
                cfg=cfg, paths=p, stat_reader=lambda: next(readings),
                epoch_reader=lambda: ("boot-A", "kernel_boot_id"), now=130.0, cold_delta_wait_s=0.0,
            )
            # dt=1000, di=400 -> 60.0% CPU!
            self.assertTrue(r2["cpu_available"])
            self.assertEqual(r2["cpu_pct"], 60.0)
            self.assertEqual(r2["sample_mode"], "persisted_delta")

            # 2. Reboot (boot_epoch changed) -> resets cleanly, never computes bogus delta!
            r3 = cpu_watcher.run_once(
                cfg=cfg, paths=p, stat_reader=lambda: next(readings),
                epoch_reader=lambda: ("boot-B", "kernel_boot_id"), now=160.0, cold_delta_wait_s=0.0,
            )
            self.assertFalse(r3["cpu_available"])
            self.assertEqual(r3["sample_mode"], "reset_after_reboot_or_invalid")

            # 3. SELinux denial -> honest unavailable
            r4 = cpu_watcher.run_once(
                cfg=cfg, paths=p, stat_reader=lambda: (None, None, "unavailable"),
                epoch_reader=lambda: ("boot-B", "kernel_boot_id"), now=190.0, cold_delta_wait_s=0.0,
            )
            self.assertFalse(r4["cpu_available"])
            self.assertIsNone(r4["cpu_pct"])

            # 4. Real separate subprocess runs of `omega-ctl watch cpu`
            env = {
                **os.environ,
                "HOME": tmp,
                "OMEGA_REPO_DIR": str(REPO_ROOT),
                "OMEGA_CONFIG_DIR": str(p.config_dir),
                "OMEGA_DATA_DIR": str(p.data_dir),
                "OMEGA_STATE_DIR": str(p.state_dir),
                "PYTHONPATH": str(REPO_ROOT),
            }
            sub1 = subprocess.run([sys.executable, str(REPO_ROOT / "bin/omega-ctl"), "watch", "cpu"], env=env, capture_output=True, text=True, check=True)
            time.sleep(0.15)
            sub2 = subprocess.run([sys.executable, str(REPO_ROOT / "bin/omega-ctl"), "watch", "cpu"], env=env, capture_output=True, text=True, check=True)
            import json
            j1, j2 = json.loads(sub1.stdout)["cpu"], json.loads(sub2.stdout)["cpu"]
            if os.access("/proc/stat", os.R_OK):
                self.assertTrue(j1["cpu_available"], j1)
                self.assertTrue(j2["cpu_available"], j2)
                self.assertEqual(j2["sample_mode"], "persisted_delta")
            else:
                self.assertFalse(j1["cpu_available"], j1)
                self.assertEqual(j1["sample_mode"], "unavailable")
                self.assertFalse(j2["cpu_available"], j2)
                self.assertEqual(j2["sample_mode"], "unavailable")

    # --- Finding #8: Hosts slug collision prevention & separate edit ---
    def test_f8_hosts_unique_slugs_and_no_silent_overwrite(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = _tmp_paths(tmp)
            h1 = create_host({"name": "PC Sala", "ip": "192.168.1.40", "mac": "AA:BB:CC:DD:EE:01"}, p)
            h2 = create_host({"name": "PC-Sala", "ip": "192.168.1.41", "mac": "AA:BB:CC:DD:EE:02"}, p)
            self.assertEqual(h1["id"], "pc-sala")
            self.assertEqual(h2["id"], "pc-sala-2")
            self.assertEqual(len(load_hosts(p)), 2)

            # Duplicate explicit ID rejected (never overwrites silently)
            with self.assertRaises(FileExistsError):
                create_host({"id": "pc-sala", "name": "Other", "ip": "192.168.1.42", "mac": "AA:BB:CC:DD:EE:03"}, p)

            # Explicit edit preserves stable ID and updates fields
            edited = update_host("pc-sala", {"name": "PC Sala Editado", "ip": "192.168.1.49", "mac": "AA:BB:CC:DD:EE:01"}, p)
            self.assertEqual(edited["id"], "pc-sala")
            self.assertEqual(edited["ip"], "192.168.1.49")
            self.assertEqual(len(load_hosts(p)), 2)

    # --- Finding #9: Ambient RFC 7233 Range parser ---
    def test_f9_ambient_byte_range_parser(self) -> None:
        self.assertIsNone(parse_byte_range(None, 1000))
        self.assertEqual(parse_byte_range("bytes=0-99", 1000), (0, 99))
        self.assertEqual(parse_byte_range("bytes=500-", 1000), (500, 999))
        self.assertEqual(parse_byte_range("bytes=-100", 1000), (900, 999))
        self.assertEqual(parse_byte_range("bytes=0-5000", 1000), (0, 999))
        self.assertEqual(parse_byte_range("bytes=1000-1005", 1000), "unsatisfiable")
        self.assertEqual(parse_byte_range("bytes=200-100", 1000), "unsatisfiable")
        self.assertEqual(parse_byte_range("items=0-5", 1000), "unsatisfiable")

    # --- Finding #10: Telegram config status & fail-closed startup ---
    def test_f10_telegram_config_status_and_refusal_when_unconfigured(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = _tmp_paths(tmp)
            cfg = load_config(p)
            cfg["modules"]["telegram_bot"]["enabled"] = True
            save_config(cfg, p)
            st0 = telegram_config_status(cfg, p)
            self.assertFalse(st0["configured"])
            ok_start, msg_start = start_service("telegram_bot", cfg, p)
            self.assertFalse(ok_start)
            self.assertIn("not configured", msg_start.lower())

            # Token alone without allowlist is STILL unconfigured (fail-closed!)
            write_env_file({"TELEGRAM_BOT_TOKEN": "123456:synthetic-token"}, paths=p)
            st1 = telegram_config_status(cfg, p)
            self.assertFalse(st1["configured"])
            self.assertIn("allowed_user_ids", st1["reason"])

            # Token + allowlist -> configured!
            cfg["modules"]["telegram_bot"]["allowed_user_ids"] = ["987654"]
            st2 = telegram_config_status(cfg, p)
            self.assertTrue(st2["configured"])

    # --- Finding #12: Unified PIN format validation (rejects outer whitespace) ---
    def test_f12_pin_validation_rejects_outer_whitespace_consistently(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = _tmp_paths(tmp)
            for bad_pin in (" 123456", "123456 ", " 123456 ", "12345\n", "12345"):
                ok_f, _ = validate_pin_format(bad_pin)
                self.assertFalse(ok_f, f"Should reject {bad_pin!r}")
                ok_s, _ = set_pin(bad_pin, paths=p)
                self.assertFalse(ok_s, f"set_pin should reject {bad_pin!r}")

            ok_good, _ = set_pin("739150", paths=p)
            self.assertTrue(ok_good)
            self.assertTrue(verify_pin("739150", paths=p)[0])
            self.assertFalse(verify_pin(" 739150 ", paths=p)[0])

    # --- Finding #13: CI checks every shell script individually & compiles bin/omega-ctl ---
    def test_f13_ci_workflow_checks_each_shell_script_individually(self) -> None:
        ci_txt = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        self.assertIn('for script in ', ci_txt)
        self.assertIn('bash -n "$script"', ci_txt)
        self.assertIn("py_compile bin/omega-ctl", ci_txt)
        self.assertIn("node --check", ci_txt)

    def test_m8_3_javascript_syntax_shared_and_inline_panels(self) -> None:
        """Validate JS syntax of common.js and every inline <script> rendered by all web panels."""
        import re
        import shutil

        node = shutil.which("node")
        if not node:
            self.skipTest("node not installed")
        # 1. Shared JS
        p_shared = subprocess.run([node, "--check", str(REPO_ROOT / "omega_server/web/shared/common.js")], capture_output=True, text=True)
        self.assertEqual(p_shared.returncode, 0, p_shared.stderr)

        # 2. Inline <script> blocks across all 8 HTML panels
        from omega_server.modules.ambient import _render_html as amb_html
        from omega_server.modules.hosts import _render_html as hosts_html
        from omega_server.modules.hub import render_hub_index
        from omega_server.modules.monitor import _render_html as mon_html
        from omega_server.modules.netwatch import _render_html as nw_html
        from omega_server.modules.services import _render_html as srv_html
        from omega_server.modules.speedtest import _render_html as sp_html
        from omega_server.modules.wireguard import _render_html as wg_html

        with tempfile.TemporaryDirectory() as tmp:
            cfg = load_config(_tmp_paths(tmp))
            for name, html_txt in (
                ("hub", render_hub_index(cfg)),
                ("services", srv_html(cfg)),
                ("monitor", mon_html(cfg)),
                ("hosts", hosts_html(cfg)),
                ("netwatch", nw_html(cfg)),
                ("speedtest", sp_html(cfg)),
                ("wireguard", wg_html(cfg)),
                ("ambient", amb_html(cfg)),
            ):
                scripts = re.findall(r"<script>(.*?)</script>", html_txt, flags=re.S)
                self.assertTrue(scripts, f"No inline <script> found in {name}")
                for idx, js_src in enumerate(scripts):
                    js_file = Path(tmp) / f"{name}_{idx}.js"
                    js_file.write_text(js_src, encoding="utf-8")
                    chk = subprocess.run([node, "--check", str(js_file)], capture_output=True, text=True)
                    self.assertEqual(chk.returncode, 0, f"JS syntax error in {name}: {chk.stderr}")


if __name__ == "__main__":
    unittest.main()
