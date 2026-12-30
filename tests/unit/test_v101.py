import argparse
import io
import os
import runpy
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from omega_server.core.config import resolve_paths, load_config, save_config
from omega_server.core.registry import MODULES_BY_ID
from omega_server.modules.telegram_bot import handle_command
from omega_server.ops import backup, logrotate, supervisor as sup

ROOT = Path(__file__).resolve().parents[2]


class Maintenance(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        self.p = resolve_paths(environ={"HOME": tmp.name})
        self.p.ensure_dirs()

    def supervise(self, module, pids, stop=True, listener=False):
        with (mock.patch.object(sup, "enabled_modules", return_value=[MODULES_BY_ID[module]]),
              mock.patch.object(sup, "find_orphan_disabled_processes", return_value={}),
              mock.patch.object(sup, "check_panel_cpu_guard", return_value=[]),
              mock.patch.object(sup, "resolve_hub_engine", return_value="python_tls"),
              mock.patch.object(sup, "find_module_pids", return_value=pids),
              mock.patch.object(sup, "is_port_in_use", return_value=listener),
              mock.patch.object(sup, "terminate_pids", return_value=stop),
              mock.patch.object(sup, "start_service", return_value=(True, "started")) as start):
            report = sup.supervise_once(self.p)
        self.assertTrue(report["errors"], report)
        self.assertFalse(report["recovered_hung"])
        self.assertFalse(report["deduplicated"])
        return start

    def test_failed_duplicate_or_hung_stop_blocks_restart(self):
        for module in ("monitor", "adguard"):
            for pids in ([(42, 1)], [(42, 1), (43, 2)]):
                with self.subTest(module=module, pids=pids):
                    self.supervise(module, pids, stop=False).assert_not_called()

    def test_start_requires_observed_process(self):
        self.supervise("monitor", []).assert_called_once()

    def test_supervisor_exit_status(self):
        main = runpy.run_path(str(ROOT / "bin/omega-ctl"))["main"]
        with (mock.patch.dict(main.__globals__, supervise_once=lambda: {"errors": ["failed"]}),
              mock.patch("builtins.print", return_value=None)):
            self.assertEqual(main(["supervise"]), 1)
        with mock.patch.object(sup, "supervise_once", return_value={"errors": ["failed"]}), mock.patch("builtins.print", return_value=None):
            self.assertEqual(sup.main(), 1)

    def test_help_localized_and_authorized(self):
        for lang, word in (("es", "Ejemplo"), ("en", "Example")):
            cfg = {"language": lang, "modules": {"telegram_bot": {"allowed_user_ids": [42]}}}
            for cmd in ("/start", "/help@omega", "/ayuda"):
                ok, reply = handle_command(cmd, user_id=42, chat_id=42, cfg=cfg, paths=self.p)
                self.assertTrue(ok)
                for token in (word, "/hosts", "/wol pc", "/help", "/monitor", "/report", "/netwatch", "/status"):
                    self.assertIn(token, reply)
                self.assertFalse(handle_command(cmd, user_id=43, chat_id=42, cfg=cfg, paths=self.p)[0])
    def archive(self, entries):
        path = self.home / "backup.tar"
        with tarfile.open(path, "w") as tar:
            for name, data in entries:
                info = tarfile.TarInfo(name)
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
        return path

    def test_restore_dry_run_validates_contents_and_unique_targets(self):
        for entries in ([('config/config.json', b'{"network":{"lan_ip":"invalid"}}')],
                        [('config/hosts.json', b'{')], [('data/x', b'a')] * 2):
            with self.subTest(entries=entries), self.assertRaises(ValueError):
                backup.restore_backup(self.archive(entries), paths=self.p, dry_run=True)
        self.assertFalse((self.p.data_dir / "backups").exists())

    def test_restore_rolls_back_all_destinations_and_modes(self):
        old = self.p.data_dir / "other"
        old.write_bytes(b"old")
        old.chmod(0o640)
        path = self.archive([("data/other", b"new"), ("config/added", b"new"), ("config/last", b"x")])
        write = backup._atomic_write_bytes

        def fail_last(dest, data, mode):
            if dest.name == "last":
                raise OSError("disk full")
            write(dest, data, mode)

        with mock.patch.object(backup, "_atomic_write_bytes", side_effect=fail_last), self.assertRaises(OSError):
            backup.restore_backup(path, paths=self.p)
        self.assertEqual(old.read_bytes(), b"old")
        self.assertEqual(old.stat().st_mode & 0o777, 0o640)
        self.assertFalse((self.p.config_dir / "added").exists())
        with tarfile.open(next((self.p.data_dir / "backups").glob("*.tar.gz"))) as tar:
            self.assertEqual(tar.getnames(), ["data/other"])
            self.assertEqual(tar.extractfile("data/other").read(), b"old")

    def test_rotation_binary_snapshot_and_bounded_tail(self):
        log = self.p.logs_dir / "test.log"
        raw = b"\xff\n" + b"z" * 200000 + b"\nfinal\n"
        log.write_bytes(raw)
        inode = log.stat().st_ino
        self.assertEqual(logrotate.rotate_logs(self.p, max_bytes=100, keep_lines=2), [log.name])
        self.assertEqual(log.stat().st_ino, inode)
        self.assertEqual(log.with_suffix(".log.1").read_bytes(), raw)
        self.assertLessEqual(log.stat().st_size, 100)
        self.assertTrue(log.read_bytes().endswith(b"final\n"))

    def test_rotation_skips_changed_source(self):
        log = self.p.logs_dir / "test.log"
        log.write_bytes(b"first\nsecond\n")
        replace = os.replace

        def append(*args):
            replace(*args)
            with log.open("ab") as fp:
                fp.write(b"later\n")

        with mock.patch.object(os, "replace", side_effect=append):
            self.assertEqual(logrotate.rotate_logs(self.p, max_bytes=5, keep_lines=1), [])
        self.assertEqual(log.read_bytes(), b"first\nsecond\nlater\n")
    def test_update_pull_requires_checkout_and_runs_new_cli(self):
        update = runpy.run_path(str(ROOT / "bin/omega-ctl"))["_cmd_update"]
        args = argparse.Namespace(pull=True, restart=True)
        repo = self.home / "worktree"
        (repo / "bin").mkdir(parents=True)
        ctl = repo / "bin/omega-ctl"
        ctl.touch()
        p = resolve_paths(repo_dir=repo, environ={"HOME": str(self.home)})
        stale = mock.Mock(side_effect=AssertionError("old code continued after pull"))
        with (mock.patch.dict(update.__globals__, resolve_paths=lambda: p, load_config=stale, REPO_ROOT=repo),
              mock.patch("builtins.print"), mock.patch.object(subprocess, "run") as run):
            self.assertEqual(update(args), 1)
            run.assert_not_called()
            (repo / ".git").touch()
            run.side_effect = [subprocess.CompletedProcess([], 0, str(repo)),
                               subprocess.CompletedProcess([], 0, "updated"),
                               subprocess.CompletedProcess([], 7)]
            self.assertEqual(update(args), 7)
            self.assertEqual(run.call_args_list[1].args[0][-2:], ["pull", "--ff-only"])
            self.assertEqual(run.call_args.args[0], [sys.executable, str(ctl), "update", "--restart"])

    def test_reinstall_doctor_failure_restores_autostart(self):
        from installer import wizard
        save_config(load_config(self.p), self.p)
        boot = self.home / ".termux/boot/omega-server-boot.sh"
        boot.parent.mkdir(parents=True)
        boot.write_bytes(b"previous")
        boot.chmod(0o750)
        args = argparse.Namespace(
            lang="en", non_interactive=True, server_name="test", lan_ip="127.0.0.1",
            lan_subnet="", gateway="", profile="minimal", modules="", engine="python_tls",
            hub_port=0, services_port=0, monitor_port=0, port_base=29500,
            adguard_dns_port=None, adguard_https_port=None, adguard_hostname=None,
            adguard_root=False, pin="739150", pin_stdin=False, setup_autostart=True,
            install_termux_deps=False, start=False, json=False,
        )

        def fail(*args, **kwargs):
            self.assertNotEqual(boot.read_bytes(), b"previous")
            raise RuntimeError("doctor failed")

        with (mock.patch.dict(os.environ, {"HOME": str(self.home), "PATH": os.environ["PATH"]}, clear=True),
              mock.patch.object(wizard, "run_doctor", side_effect=fail),
              mock.patch.object(wizard, "stop_all_instance_services", return_value=(True, {})),
              mock.patch.object(wizard, "find_all_instance_processes", return_value={}),
              self.assertRaisesRegex(RuntimeError, "doctor failed")):
            wizard.run_install(args)
        self.assertEqual(boot.read_bytes(), b"previous")
        self.assertEqual(boot.stat().st_mode & 0o777, 0o750)
        for name in ("omega-server-mode.sh", "omega-normal-mode.sh"):
            self.assertFalse((self.home / ".shortcuts" / name).exists())
    def test_unreadable_matching_instance_cannot_certify_stop(self):
        from omega_server.core import process
        from omega_server.modules import services
        root = self.home / "proc"
        pid = root / "12345"
        pid.mkdir(parents=True)
        (pid / "stat").write_text("12345 (python) S " + "0 " * 18 + "99")
        (pid / "cmdline").write_bytes(b"python3\0-m\0omega_server.modules.monitor\0")
        scan = process.find_module_pids
        with (mock.patch.object(services, "find_module_pids", side_effect=lambda *a, **kw: scan(*a, proc_root=root, **kw)),
              mock.patch.object(services, "terminate_pids") as kill):
            ok, _ = services.stop_service("monitor", load_config(self.p), self.p, mark_manual=False)
            self.assertFalse(ok)
            kill.assert_not_called()
            ok, _ = services.stop_all_instance_services({"modules": {}}, self.p, mark_manual=False)
            self.assertFalse(ok)
            (pid / "environ").write_bytes(b"OMEGA_CONFIG_DIR=/other\0")
            self.assertTrue(services.stop_service("monitor", load_config(self.p), self.p, mark_manual=False)[0])
            kill.assert_not_called()

    def test_binary_config_path_must_be_an_exact_argument(self):
        from omega_server.core.process import find_binary_pids
        root = self.home / "proc"
        pid = root / "12345"
        pid.mkdir(parents=True)
        (pid / "stat").write_text("12345 (caddy) S " + "0 " * 18 + "99")
        (pid / "cmdline").write_bytes(b"caddy\0run\0--config\0/test/Caddyfile.other\0")
        self.assertEqual(find_binary_pids("caddy", proc_root=root, match_arg="/test/Caddyfile"), [])

    def test_cpu_guard_reports_failed_stop_and_never_promises_restart(self):
        cfg = load_config(self.p)
        cfg["ops"].update(cpu_panel_streaks=1, cpu_panel_threshold_pct=1)
        save_config(cfg, self.p)
        with (mock.patch.object(sup, "enabled_modules", return_value=[MODULES_BY_ID["monitor"]]),
              mock.patch.object(sup, "find_orphan_disabled_processes", return_value={}),
              mock.patch.object(sup, "find_module_pids", return_value=[(42, 1)]),
              mock.patch.object(sup, "_proc_ticks", side_effect=[1, 100000, 200000]),
              mock.patch.object(sup, "is_port_in_use", return_value=True),
              mock.patch.object(sup, "terminate_pids", side_effect=[False, True]),
              mock.patch.object(sup, "Notifier") as notifier):
            sup.check_panel_cpu_guard(cfg, self.p, now=1)
            with mock.patch.object(sup.time, "time", return_value=2):
                self.assertTrue(sup.supervise_once(self.p)["errors"])
            sup.check_panel_cpu_guard(cfg, self.p, now=3)
            self.assertIn("stopped", notifier.return_value.send.call_args.args[0])
    def test_reused_pid_is_not_signalled(self):
        from omega_server.core import process
        with (mock.patch.object(process.os, "kill") as kill,
              mock.patch.object(Path, "read_text", return_value="42 (python) S " + "0 " * 18 + "100")):
            self.assertFalse(process.terminate_pids([42], expected={42: 99}))
            kill.assert_not_called()

    def test_hung_recovery_checks_new_listener(self):
        for ready in (True, False):
            with (self.subTest(ready=ready),
                  mock.patch.object(sup, "enabled_modules", return_value=[MODULES_BY_ID["monitor"]]),
                  mock.patch.object(sup, "find_orphan_disabled_processes", return_value={}),
                  mock.patch.object(sup, "check_panel_cpu_guard", return_value=[]),
                  mock.patch.object(sup, "find_module_pids", side_effect=[[(42, 1)], [(42, 1)], [], [(43, 2)]]),
                  mock.patch.object(sup, "is_port_in_use", side_effect=[False, False, ready]),
                  mock.patch.object(sup, "terminate_pids", return_value=True),
                  mock.patch.object(sup, "start_service", return_value=(True, "started"))):
                report = sup.supervise_once(self.p)
                self.assertEqual(report["ok"], ready)
                self.assertEqual(report["recovered_hung"], ["monitor"] if ready else [])
