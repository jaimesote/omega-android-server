"""Security tests: PIN PBKDF2 lockout, Hub SSO v2, SELinux boot_id fallback, CSRF, header spoofing."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from omega_server.core.auth import (
    HUB_COOKIE_NAME,
    HUB_HEADER,
    generate_hub_keys,
    hub_gate,
    hub_origin_ok,
    init_session_epoch,
    issue_hub_token,
    read_hub_secrets,
    resolve_session_epoch,
    set_pin,
    verify_hub_token,
    verify_pin,
)
from omega_server.core.config import resolve_paths
from omega_server.core.process import is_manually_stopped, set_manual_stop


class TestAuthSecurityAndBootIdFallback(unittest.TestCase):
    def _make_paths(self, tmp: str):
        base = Path(tmp)
        p = resolve_paths(repo_dir=base, config_dir=base / "c", data_dir=base / "d", state_dir=base / "s")
        p.ensure_dirs()
        return p

    def test_pin_min_length_and_persistent_lockout(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = self._make_paths(tmp)
            self.assertFalse(set_pin("1234", paths=p)[0])
            self.assertTrue(set_pin("654321", paths=p)[0])
            self.assertTrue(verify_pin("654321", paths=p, now=1000.0)[0])

            for i in range(3):
                self.assertFalse(verify_pin("000000", paths=p, max_attempts=3, lockout_seconds=60, now=1000.0 + i)[0])

            # Still locked even with correct PIN
            ok_locked, msg = verify_pin("654321", paths=p, max_attempts=3, lockout_seconds=60, now=1025.0)
            self.assertFalse(ok_locked)
            self.assertIn("Wait", msg)

            # Unlocked after lockout window
            self.assertTrue(verify_pin("654321", paths=p, max_attempts=3, lockout_seconds=60, now=1070.0)[0])

    def test_hub_sso_v2_with_kernel_boot_id(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = self._make_paths(tmp)
            keys = generate_hub_keys(p)
            token = issue_hub_token(paths=p, ttl_seconds=3600, now=1000, boot_id_reader=lambda: "boot-id-111111111111")

            self.assertTrue(verify_hub_token(token, paths=p, now=2000, boot_id_reader=lambda: "boot-id-111111111111"))
            # Reboot changes boot_id -> invalidates token
            self.assertFalse(verify_hub_token(token, paths=p, now=2000, boot_id_reader=lambda: "boot-id-222222222222"))
            # Expiry -> invalidates token
            self.assertFalse(verify_hub_token(token, paths=p, now=5000, boot_id_reader=lambda: "boot-id-111111111111"))

            # Missing or wrong X-Omega-Hub provenance -> invalid (403)
            self.assertEqual(hub_gate(SimpleNamespace(headers={"Cookie": f"{HUB_COOKIE_NAME}={token}"}), paths=p, now=2000, boot_id_reader=lambda: "boot-id-111111111111"), "invalid")
            self.assertEqual(hub_gate(SimpleNamespace(headers={HUB_HEADER: "forged", "Cookie": f"{HUB_COOKIE_NAME}={token}"}), paths=p, now=2000, boot_id_reader=lambda: "boot-id-111111111111"), "invalid")

            # Valid provenance + valid cookie -> ok
            self.assertEqual(hub_gate(SimpleNamespace(headers={HUB_HEADER: keys["HUB_PROVENANCE"], "Cookie": f"{HUB_COOKIE_NAME}={token}"}), paths=p, now=2000, boot_id_reader=lambda: "boot-id-111111111111"), "ok")

            # Key rotation invalidates token
            generate_hub_keys(p, rotate=True)
            self.assertFalse(verify_hub_token(token, paths=p, now=2000, boot_id_reader=lambda: "boot-id-111111111111"))

    def test_selinux_missing_boot_id_uses_ephemeral_epoch_and_invalidates_on_reboot(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = self._make_paths(tmp)
            generate_hub_keys(p)
            no_boot_id = lambda: ""

            # Verify fails closed if session_epoch.json does not exist yet
            val, src = resolve_session_epoch(p, create_if_missing=False, boot_id_reader=no_boot_id)
            self.assertEqual(val, "")
            self.assertEqual(src, "missing")

            # Issue token at wall=10000, boottime=500 (auto-creates CSPRNG 64-hex epoch)
            tok = issue_hub_token(
                paths=p,
                ttl_seconds=3600,
                now=10000.0,
                boot_id_reader=no_boot_id,
                clock_wall=lambda: 10000.0,
                clock_boot=lambda: 500.0,
            )
            self.assertTrue(p.session_epoch_file.is_file())
            self.assertEqual(p.session_epoch_file.stat().st_mode & 0o077, 0)

            # Valid 60s later in same boot (wall=10060, boottime=560)
            self.assertTrue(
                verify_hub_token(
                    tok,
                    paths=p,
                    now=10060.0,
                    boot_id_reader=no_boot_id,
                    clock_wall=lambda: 10060.0,
                    clock_boot=lambda: 560.0,
                )
            )

            # Open permissions on session_epoch.json -> fail closed!
            os.chmod(p.session_epoch_file, 0o644)
            self.assertFalse(
                verify_hub_token(
                    tok,
                    paths=p,
                    now=10060.0,
                    boot_id_reader=no_boot_id,
                    clock_wall=lambda: 10060.0,
                    clock_boot=lambda: 560.0,
                )
            )
            os.chmod(p.session_epoch_file, 0o600)

            # Simulated device reboot: wall=10200, boottime dropped back to 30s -> auto-rotates & invalidates token!
            self.assertFalse(
                verify_hub_token(
                    tok,
                    paths=p,
                    now=10200.0,
                    boot_id_reader=no_boot_id,
                    clock_wall=lambda: 10200.0,
                    clock_boot=lambda: 30.0,
                )
            )

            # Two explicit rotations produce distinct non-constant 64-hex epochs
            e1, s1 = init_session_epoch(p, force_rotate=True, boot_id_reader=no_boot_id, clock_wall=lambda: 10200.0, clock_boot=lambda: 30.0)
            e2, s2 = init_session_epoch(p, force_rotate=True, boot_id_reader=no_boot_id, clock_wall=lambda: 10205.0, clock_boot=lambda: 35.0)
            self.assertEqual(s1, "ephemeral_epoch")
            self.assertEqual(s2, "ephemeral_epoch")
            self.assertEqual(len(e1), 64)
            self.assertNotEqual(e1, e2)

    def test_manual_stop_works_without_boot_id_and_resets_on_reboot(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = self._make_paths(tmp)
            no_boot_id = lambda: ""
            set_manual_stop("monitor", True, p, boot_id_reader=no_boot_id, clock_wall=lambda: 5000.0, clock_boot=lambda: 200.0)
            self.assertTrue(is_manually_stopped("monitor", p, boot_id_reader=no_boot_id, clock_wall=lambda: 5030.0, clock_boot=lambda: 230.0))
            # After simulated reboot, manual stop resets automatically
            self.assertFalse(is_manually_stopped("monitor", p, boot_id_reader=no_boot_id, clock_wall=lambda: 5200.0, clock_boot=lambda: 15.0))

    def test_hub_key_fail_closed_on_open_permissions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = self._make_paths(tmp)
            generate_hub_keys(p)
            self.assertIsNotNone(read_hub_secrets(p))
            os.chmod(p.hub_key_file, 0o644)
            self.assertIsNone(read_hub_secrets(p))

    def test_csrf_origin_and_sec_fetch_site_protection(self) -> None:
        expected = "https://127.0.0.1:18443"
        self.assertTrue(hub_origin_ok(SimpleNamespace(headers={"Origin": expected, "Sec-Fetch-Site": "same-origin"}), expected))
        self.assertFalse(hub_origin_ok(SimpleNamespace(headers={"Origin": expected, "Sec-Fetch-Site": "cross-site"}), expected))
        self.assertFalse(hub_origin_ok(SimpleNamespace(headers={"Origin": "null"}), expected))
        self.assertFalse(hub_origin_ok(SimpleNamespace(headers={}), expected))
        self.assertFalse(hub_origin_ok(SimpleNamespace(headers={"Origin": "https://evil.example"}), expected))


if __name__ == "__main__":
    unittest.main()
