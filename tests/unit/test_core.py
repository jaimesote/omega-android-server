"""Unit tests for M1 core modules (config, ports, network, TLS SAN, capabilities, registry, honest monitor)."""

from __future__ import annotations

import socket
import ssl
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from omega_server.core.capabilities import detect_capabilities
from omega_server.core.config import (
    load_config,
    load_env_file,
    parse_env_text,
    resolve_paths,
    save_config,
    validate_config,
    write_env_file,
)
from omega_server.core.i18n import normalize_lang, t
from omega_server.core.network import (
    can_bind_port,
    compute_broadcast,
    find_free_port,
    is_ip_in_subnet,
    is_private_lan_ip,
    validate_private_subnet,
)
from omega_server.core.registry import MODULES, enabled_modules, implemented_modules
from omega_server.core.tls import ensure_tls_certificate
from omega_server.modules.hub import render_caddyfile, render_hub_index
from omega_server.modules.monitor import get_battery_info, sample_cpu_once
from omega_server.ops.logrotate import rotate_logs


class TestM1Core(unittest.TestCase):
    def test_xdg_config_versioned_and_validation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            paths = resolve_paths(
                repo_dir=base / "repo",
                config_dir=base / "cfg",
                data_dir=base / "data",
                state_dir=base / "state",
            )
            cfg = load_config(paths)
            self.assertEqual(cfg["schema_version"], 1)
            self.assertEqual(validate_config(cfg), [])
            cfg["server_name"] = "Isolated Node"
            save_config(cfg, paths)
            reloaded = load_config(paths)
            self.assertEqual(reloaded["server_name"], "Isolated Node")
            self.assertEqual(paths.config_file.stat().st_mode & 0o077, 0)

            # Port collision rejected
            bad = load_config(paths)
            bad["modules"]["monitor"]["port"] = bad["modules"]["services"]["port"]
            self.assertTrue(any("Port conflict" in e for e in validate_config(bad)))

            # AdGuard non-root port 5353 (mDNS) rejected
            bad_ag = load_config(paths)
            bad_ag["modules"]["adguard"]["enabled"] = True
            bad_ag["modules"]["adguard"]["use_root"] = False
            bad_ag["modules"]["adguard"]["dns_port"] = 5353
            self.assertTrue(any("5353" in e and "mDNS" in e for e in validate_config(bad_ag)))

            # Non-loopback backend rejected
            bad_bind = load_config(paths)
            bad_bind["network"]["bind_backends_host"] = "0.0.0.0"
            self.assertTrue(any("loopback" in e for e in validate_config(bad_bind)))

    def test_env_stdlib_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            paths = resolve_paths(repo_dir=base, config_dir=base / "c", data_dir=base / "d", state_dir=base / "s")
            paths.ensure_dirs()
            write_env_file({"ALPHA": "123", "BETA": "hello world"}, paths=paths)
            self.assertEqual(paths.env_file.stat().st_mode & 0o077, 0)
            parsed = parse_env_text(paths.env_file.read_text(encoding="utf-8"))
            self.assertEqual(parsed, {"ALPHA": "123", "BETA": "hello world"})
            loaded = load_env_file(paths=paths, allowed_keys={"ALPHA"})
            self.assertEqual(loaded, {"ALPHA": "123"})

    def test_network_private_validation_and_port_conflict_avoidance(self) -> None:
        self.assertTrue(is_private_lan_ip("10.0.0.5"))
        self.assertTrue(is_private_lan_ip("172.16.4.1"))
        self.assertFalse(is_private_lan_ip("8.8.8.8"))
        self.assertFalse(is_private_lan_ip("127.0.0.1"))
        self.assertEqual(str(validate_private_subnet("10.20.30.40/24")), "10.20.30.0/24")
        self.assertTrue(is_ip_in_subnet("10.20.30.99", "10.20.30.0/24"))
        self.assertEqual(compute_broadcast("10.20.30.0/24"), "10.20.30.255")
        with self.assertRaises(ValueError):
            validate_private_subnet("8.8.8.0/24")

        # Occupy a local loopback port and verify find_free_port skips it
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            s.listen(1)
            busy_port = s.getsockname()[1]
            self.assertFalse(can_bind_port(busy_port, "127.0.0.1"))
            alt = find_free_port(busy_port, host="127.0.0.1")
            self.assertNotEqual(alt, busy_port)

        # Even if a socket is bound with SO_REUSEADDR and not listening yet, strict probe & find_free_port skip it
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as holder:
            holder.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            holder.bind(("127.0.0.1", 0))
            bound_only_port = holder.getsockname()[1]
            self.assertFalse(can_bind_port(bound_only_port, "127.0.0.1", reuse_addr=False))
            alt2 = find_free_port(bound_only_port, host="127.0.0.1")
            self.assertNotEqual(alt2, bound_only_port)

    def test_tls_san_certificate_strict_ssl_load(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            paths = resolve_paths(repo_dir=base, config_dir=base / "c", data_dir=base / "d", state_dir=base / "s")
            ok, cert, key, msg = ensure_tls_certificate("127.0.0.1", paths=paths)
            self.assertTrue(ok, msg)
            self.assertEqual(key.stat().st_mode & 0o077, 0)
            ctx = ssl.create_default_context(cafile=str(cert))
            self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)

    def test_capabilities_and_registry_complete_modules(self) -> None:
        caps = detect_capabilities(check_root=True)
        self.assertFalse(caps.has_root)  # Running non-root in Linux sandbox
        impl_ids = {m.id for m in implemented_modules()}
        self.assertEqual(
            impl_ids,
            {
                "hub",
                "services",
                "monitor",
                "hosts",
                "netwatch",
                "speedtest",
                "wireguard",
                "ambient",
                "adguard",
                "telegram_bot",
            },
        )
        self.assertEqual(len(MODULES), len({m.id for m in MODULES}))

        with tempfile.TemporaryDirectory() as tmp:
            p = resolve_paths(repo_dir=Path(tmp), config_dir=Path(tmp) / "c", data_dir=Path(tmp) / "d", state_dir=Path(tmp) / "s")
            cfg = load_config(p)
            # Safe-by-default: only core M2 modules enabled until profile/user opts in
            self.assertEqual({m.id for m in enabled_modules(cfg, only_implemented=True)}, {"hub", "services", "monitor"})

    def test_caddyfile_strips_client_provenance_and_uses_loopback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = resolve_paths(repo_dir=Path(tmp), config_dir=Path(tmp) / "c", data_dir=Path(tmp) / "d", state_dir=Path(tmp) / "s")
            cfg = load_config(p)
            cfg["network"]["lan_ip"] = "127.0.0.1"
            cfg["network"]["hub_port"] = 18443
            cfg["modules"]["services"]["port"] = 18080
            cfg["modules"]["monitor"]["port"] = 18090
            caddy = render_caddyfile(cfg, p)
            self.assertIn("https://127.0.0.1:18443", caddy)
            self.assertIn("admin off", caddy)
            self.assertIn("X-Frame-Options DENY", caddy)
            self.assertNotIn("X-Frame-Options SAMEORIGIN", caddy)
            self.assertIn("request_header -X-Omega-Hub", caddy)
            self.assertIn("reverse_proxy 127.0.0.1:18080", caddy)
            self.assertIn("reverse_proxy 127.0.0.1:18090", caddy)
            self.assertNotIn("header_up -X-Omega-Hub", caddy)
            self.assertIn("header_up X-Omega-Hub {env.OMEGA_HUB_PROVENANCE}", caddy)
            self.assertNotIn("tls_insecure_skip_verify", caddy)
            idx = render_hub_index(cfg)
            self.assertIn("/services/", idx)
            self.assertIn("/monitor/", idx)
            self.assertNotIn("cdn.jsdelivr.net", idx)

    def test_monitor_never_fabricates_restricted_metrics(self) -> None:
        # Simulate SELinux blocking /proc/stat and os.getloadavg
        with mock.patch("omega_server.modules.monitor._read_proc_stat_first_line", return_value=(None, "unavailable")), \
             mock.patch("omega_server.modules.monitor._read_loadavg", return_value=(None, "unavailable")):
            cpu = sample_cpu_once(allow_root=False)
            self.assertFalse(cpu["available"])
            self.assertIsNone(cpu["usage_pct"])
            self.assertFalse(cpu["load_available"])
            self.assertIsNone(cpu["load_1m"])

        # Simulate no battery sysfs and no termux-battery-status
        with mock.patch("omega_server.modules.monitor._read_text", return_value=None), \
             mock.patch("shutil.which", return_value=None):
            bat = get_battery_info()
            self.assertFalse(bat["available"])
            self.assertIsNone(bat["percentage"])
            self.assertIsNone(bat["status"])

    def test_i18n_and_logrotate_inode_preservation(self) -> None:
        self.assertEqual(normalize_lang("es-ES"), "es")
        self.assertEqual(normalize_lang("en-US"), "en")
        self.assertEqual(t("common.unavailable", "es"), "No disponible")
        self.assertEqual(t("common.unavailable", "en"), "Not available")

        with tempfile.TemporaryDirectory() as tmp:
            p = resolve_paths(repo_dir=Path(tmp), config_dir=Path(tmp) / "c", data_dir=Path(tmp) / "d", state_dir=Path(tmp) / "s")
            p.ensure_dirs()
            lf = p.logs_dir / "monitor.log"
            lf.write_text("logline\n" * 150, encoding="utf-8")
            ino = lf.stat().st_ino
            rot = rotate_logs(p, max_bytes=100, keep_lines=10)
            self.assertEqual(rot, ["monitor.log"])
            self.assertEqual(lf.stat().st_ino, ino)


if __name__ == "__main__":
    unittest.main()
