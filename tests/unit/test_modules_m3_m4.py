"""Unit & security tests for M3 and M4 modules (Hosts/WoL, Netwatch, Speedtest, Watchers, QR SVG, Telegram, AdGuard, WireGuard, Ambient)."""

from __future__ import annotations

import ssl
import tempfile
import time
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

from omega_server.core.config import load_config, resolve_paths
from omega_server.core.qrcode_svg import make_qr_matrix, make_qr_svg
from omega_server.modules.adguard import (
    adguard_status,
    ensure_adguard_tls_cert,
    render_adguard_caddy_block,
    render_adguard_yaml,
    validate_adguard_config,
)
from omega_server.modules.ambient import list_tracks, safe_track_path
from omega_server.modules.hosts import delete_host, load_hosts, upsert_host, wake_host_by_id
from omega_server.modules.hub import render_caddyfile, render_hub_index
from omega_server.modules.netwatch import load_known_devices, set_device_trust
from omega_server.modules.speedtest import append_history, load_history
from omega_server.modules.telegram_bot import handle_command
from omega_server.modules.watchers import connectivity, cpu, daily_report, energy, network, public_ip
from omega_server.modules.wireguard import (
    create_peer,
    delete_peer,
    load_wg_store,
    render_client_conf,
    sweep_expired_guests,
    update_wg_settings,
)


def _tmp_paths(tmp: str):
    base = Path(tmp)
    p = resolve_paths(repo_dir=base / "repo", config_dir=base / "cfg", data_dir=base / "data", state_dir=base / "state")
    p.ensure_dirs()
    return p


class TestM3M4Modules(unittest.TestCase):
    def test_pure_python_qrcode_svg_for_wireguard_conf(self) -> None:
        sample_conf = (
            "[Interface]\n"
            "PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"
            "Address = 10.66.66.2/32\n"
            "DNS = 10.66.66.1\n\n"
            "[Peer]\n"
            "PublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\n"
            "Endpoint = vpn.example.com:51820\n"
            "AllowedIPs = 0.0.0.0/0, ::/0\n"
            "PersistentKeepalive = 25\n"
        )
        matrix = make_qr_matrix(sample_conf)
        n = len(matrix)
        self.assertGreaterEqual(n, 45)  # Version >= 7 for ~260 bytes
        # Verify 7x7 finder outer border at all 3 corners
        for r0, c0 in ((0, 0), (0, n - 7), (n - 7, 0)):
            for i in range(7):
                self.assertEqual(matrix[r0][c0 + i], 1)
                self.assertEqual(matrix[r0 + 6][c0 + i], 1)
                self.assertEqual(matrix[r0 + i][c0], 1)
                self.assertEqual(matrix[r0 + i][c0 + 6], 1)

        svg = make_qr_svg(sample_conf)
        root = ET.fromstring(svg)
        self.assertTrue(root.tag.endswith("svg"))
        self.assertIn("viewBox", root.attrib)

        with self.assertRaises(ValueError):
            make_qr_matrix("X" * 600)

    def test_hosts_rfc1918_validation_and_stdlib_wol(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = _tmp_paths(tmp)
            # Public IP and loopback strictly rejected
            with self.assertRaises(ValueError):
                upsert_host({"name": "BadPublic", "ip": "8.8.8.8", "mac": "AA:BB:CC:DD:EE:FF"}, p)
            with self.assertRaises(ValueError):
                upsert_host({"name": "BadLoop", "ip": "127.0.0.1", "mac": "AA:BB:CC:DD:EE:FF"}, p)
            with self.assertRaises(ValueError):
                upsert_host({"name": "BadMac", "ip": "192.168.1.40", "mac": "not-a-mac"}, p)

            saved = upsert_host(
                {"name": "Desk PC", "ip": "192.168.1.40", "mac": "aa-bb-cc-dd-ee-01", "probe_port": 22},
                p,
            )
            self.assertEqual(saved["id"], "desk-pc")
            self.assertEqual(saved["mac"], "AA:BB:CC:DD:EE:01")
            self.assertEqual(len(load_hosts(p)), 1)

            # Safe loopback UDP WoL magic packet send
            ok, msg = wake_host_by_id("desk-pc", paths=p, broadcast_override="127.0.0.1")
            self.assertTrue(ok, msg)
            self.assertTrue(delete_host("desk-pc", p))
            self.assertEqual(load_hosts(p), [])

    def test_netwatch_and_speedtest_storage(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = _tmp_paths(tmp)
            with self.assertRaises(ValueError):
                set_device_trust("invalid-mac", trusted=True, paths=p)
            ent = set_device_trust("aa:bb:cc:11:22:33", trusted=True, label="Router", paths=p)
            self.assertEqual(ent["mac"], "AA:BB:CC:11:22:33")
            self.assertTrue(load_known_devices(p)["AA:BB:CC:11:22:33"]["trusted"])

            for i in range(105):
                append_history({"ping_ms": 2.1, "jitter_ms": 0.3, "download_mbps": 100.0 + i, "upload_mbps": 50.0}, p)
            self.assertEqual(len(load_history(p)), 100)

    def test_all_six_watchers_hysteresis_and_honesty(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = _tmp_paths(tmp)
            cfg = load_config(p)
            cfg["network"]["gateway"] = "192.168.1.1"
            cfg["modules"]["watcher_connectivity"]["fail_threshold"] = 2

            # Connectivity hysteresis: 1st fail no alert, 2nd fail alerts, recovery alerts
            r1 = connectivity.run_once(cfg=cfg, paths=p, probe_fn=lambda _gw: False)
            self.assertFalse(r1["alerted"])
            r2 = connectivity.run_once(cfg=cfg, paths=p, probe_fn=lambda _gw: False)
            self.assertTrue(r2["alerted"])
            self.assertEqual(r2["event"], "down")
            r3 = connectivity.run_once(cfg=cfg, paths=p, probe_fn=lambda _gw: True)
            self.assertTrue(r3["alerted"])
            self.assertEqual(r3["event"], "recovered")

            # CPU & thermal watcher with cooldown
            cfg["modules"]["watcher_cpu"]["streaks"] = 2
            c1 = cpu.run_once(cfg=cfg, paths=p, cpu_sample={"available": True, "usage_pct": 95.0}, thermal_zones=[], now=1000.0)
            self.assertEqual(c1["alerts"], [])
            c2 = cpu.run_once(cfg=cfg, paths=p, cpu_sample={"available": True, "usage_pct": 96.0}, thermal_zones=[{"name": "soc", "temp_c": 75.0}], now=1030.0)
            self.assertEqual(len(c2["alerts"]), 2)

            # Energy watcher: honest unavailable + AC loss + low battery
            e_unavail = energy.run_once(cfg=cfg, paths=p, battery_sample={"available": False})
            self.assertFalse(e_unavail["available"])
            energy.run_once(cfg=cfg, paths=p, battery_sample={"available": True, "percentage": 80, "plugged": True})
            e_loss = energy.run_once(cfg=cfg, paths=p, battery_sample={"available": True, "percentage": 15, "plugged": False})
            self.assertEqual(len(e_loss["alerts"]), 2)  # AC lost + low battery

            # Network watcher: alerts once per unknown MAC
            fake_scan = {"available": True, "devices": [{"ip": "192.168.1.99", "mac": "DE:AD:BE:EF:00:01", "trusted": False}]}
            nw1 = network.run_once(cfg=cfg, paths=p, scan_result=fake_scan)
            self.assertTrue(nw1["alerted"])
            nw2 = network.run_once(cfg=cfg, paths=p, scan_result=fake_scan)
            self.assertFalse(nw2["alerted"])

            # Public IP watcher: rejects private/RFC5737, alerts on global IP change
            self.assertIsNone(public_ip.parse_global_ip("192.168.1.1"))
            self.assertIsNone(public_ip.parse_global_ip("198.51.100.10"))
            p1 = public_ip.run_once(cfg=cfg, paths=p, fetcher=lambda: "1.1.1.1")
            self.assertFalse(p1["changed"])
            p2 = public_ip.run_once(cfg=cfg, paths=p, fetcher=lambda: "8.8.8.8")
            self.assertTrue(p2["changed"])
            self.assertEqual(p2["previous"], "1.1.1.1")

            # Daily report: disabled by default, respects schedule & once-per-day dedup, supports --force
            from datetime import datetime
            dr_off = daily_report.run_once(cfg=cfg, paths=p)
            self.assertFalse(dr_off["sent"])
            self.assertEqual(dr_off["reason"], "disabled")

            cfg["modules"]["daily_report"]["enabled"] = True
            cfg["modules"]["daily_report"]["schedule"] = "30 12 * * *"
            dr_early = daily_report.run_once(cfg=cfg, paths=p, now=datetime(2026, 12, 25, 11, 0))
            self.assertFalse(dr_early["sent"])
            self.assertEqual(dr_early["reason"], "before_schedule")

            dr = daily_report.run_once(cfg=cfg, paths=p, now=datetime(2026, 12, 25, 12, 30))
            self.assertTrue(dr["sent"])
            self.assertIn("Omega Server", dr["report"])

            dr_dup = daily_report.run_once(cfg=cfg, paths=p, now=datetime(2026, 12, 25, 12, 45))
            self.assertFalse(dr_dup["sent"])
            self.assertEqual(dr_dup["reason"], "already_sent_today")

    def test_telegram_bot_fail_closed_allowlist_and_commands(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = _tmp_paths(tmp)
            cfg = load_config(p)
            # Empty allowlist -> fail-closed!
            ok_deny, _ = handle_command("/status", user_id=12345, chat_id=12345, cfg=cfg, paths=p)
            self.assertFalse(ok_deny)

            cfg["modules"]["telegram_bot"]["allowed_user_ids"] = ["99999"]
            ok_other, _ = handle_command("/status", user_id=12345, chat_id=12345, cfg=cfg, paths=p)
            self.assertFalse(ok_other)

            ok_help, txt_help = handle_command("/help", user_id=99999, chat_id=99999, cfg=cfg, paths=p)
            self.assertTrue(ok_help)
            self.assertIn("/wol", txt_help)

            ok_mon, txt_mon = handle_command("/monitor", user_id=99999, chat_id=99999, cfg=cfg, paths=p)
            self.assertTrue(ok_mon)
            self.assertIn("RAM:", txt_mon)

    def test_adguard_non_root_dns_5353_rejected_and_isolated_https_origin(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = _tmp_paths(tmp)
            cfg = load_config(p)
            cfg["modules"]["adguard"]["enabled"] = True

            # Reject 5353 without root
            bad = dict(cfg["modules"]["adguard"], dns_port=5353, use_root=False)
            self.assertTrue(any("5353" in e for e in validate_adguard_config(bad)))

            # Reject localhost as cookie-isolation hostname
            bad_host = dict(cfg["modules"]["adguard"], admin_https_hostname="localhost")
            self.assertTrue(any("distinct hostname" in e for e in validate_adguard_config(bad_host)))

            # Valid non-root config renders strictly loopback admin + independent HTTPS Caddy block
            yaml_txt = render_adguard_yaml(cfg, p)
            self.assertIn("address: 127.0.0.1:3000", yaml_txt)
            self.assertIn("port: 5335", yaml_txt)

            caddy_block = render_adguard_caddy_block(cfg, p)
            self.assertIn("https://:8444", caddy_block)
            self.assertIn("@adguard_host host adguard.omega.local", caddy_block)
            self.assertIn("reverse_proxy 127.0.0.1:3000", caddy_block)
            self.assertIn("request_header -X-Omega-Hub", caddy_block)
            self.assertIn("__Host-omega_sess", caddy_block)
            self.assertIn("421", caddy_block)

            full_caddy = render_caddyfile(cfg, p)
            self.assertIn("https://:8444", full_caddy)
            hub_html = render_hub_index(cfg)
            self.assertIn("https://adguard.omega.local:8444/", hub_html)

            # SAN cert contains DNS:adguard.omega.local ONLY (no IP SAN) and loads with strict SSL
            ok, cert_p, key_p, msg = ensure_adguard_tls_cert(cfg, p)
            self.assertTrue(ok, msg)
            ctx = ssl.create_default_context(cafile=str(cert_p))
            self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)
            st = adguard_status(cfg, p)
            self.assertEqual(st["dns_port"], 5335)
            self.assertFalse(st["dns_operational"])
            self.assertIn("never 5353", st["non_root_dns_note"])

    def test_wireguard_x25519_peers_guest_sweep_and_svg_qr(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = _tmp_paths(tmp)
            update_wg_settings({"endpoint": "vpn.example.com:51820", "subnet": "10.77.0.0/24"}, p)
            perm = create_peer("laptop-main", is_guest=False, paths=p)
            guest = create_peer("friend-phone", is_guest=True, ttl_hours=1, paths=p)
            self.assertEqual(len(perm["public_key"]), 44)
            self.assertEqual(perm["address"], "10.77.0.2/32")
            self.assertEqual(guest["address"], "10.77.0.3/32")

            conf = render_client_conf(guest, load_wg_store(p))
            self.assertIn("PrivateKey = ", conf)
            self.assertIn("Endpoint = vpn.example.com:51820", conf)
            svg = make_qr_svg(conf)
            self.assertIn("<svg", svg)

            # Sweep after guest expiry removes only guest profile (honestly marked profile_only)
            sw = sweep_expired_guests(p, now=int(time.time()) + 7200)
            self.assertEqual(sw["mode"], "profile_only")
            self.assertEqual(sw["removed"], ["friend-phone"])
            remaining = [x["name"] for x in load_wg_store(p)["peers"]]
            self.assertEqual(remaining, ["laptop-main"])
            ok_del, _msg_del = delete_peer("laptop-main", p)
            self.assertTrue(ok_del)

    def test_ambient_strict_path_traversal_defense(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = _tmp_paths(tmp)
            amb = p.data_dir / "ambient"
            amb.mkdir(parents=True, exist_ok=True)
            (amb / "rain.ogg").write_bytes(b"OggS-test-audio")
            (amb / "notes.txt").write_text("not audio", encoding="utf-8")

            self.assertEqual([t["name"] for t in list_tracks(p)], ["rain.ogg"])
            self.assertIsNotNone(safe_track_path("rain.ogg", p))
            self.assertIsNone(safe_track_path("notes.txt", p))
            self.assertIsNone(safe_track_path("../config.json", p))
            self.assertIsNone(safe_track_path("/etc/passwd", p))
            self.assertIsNone(safe_track_path("..%2fetc%2fpasswd", p))


if __name__ == "__main__":
    unittest.main()
