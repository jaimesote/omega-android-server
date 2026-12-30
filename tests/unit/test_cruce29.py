import io
import os
import signal
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from omega_server.core import process
from omega_server.core.config import resolve_paths
from omega_server.ops import backup, logrotate


class CrossReview(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        self.paths = resolve_paths(environ={'HOME': tmp.name})

    def test_exited_pid_does_not_prevent_stopping_live_peer(self):
        with subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)']) as live:
            try:
                with subprocess.Popen([sys.executable, '-c', 'pass']) as gone:
                    expected = {p.pid: int(Path(f'/proc/{p.pid}/stat').read_text().rsplit(')', 1)[1].split()[19])
                                for p in (gone, live)}
                    gone.wait(timeout=5)
                    self.assertTrue(process.terminate_pids([gone.pid, live.pid], expected=expected))
                    self.assertEqual(live.wait(timeout=2), -signal.SIGTERM)
            finally:
                if live.poll() is None:
                    live.kill()

    def test_uncertain_pids_are_not_signalled_or_allowed_to_block_legitimate_peers(self):
        def stat(path, **kwargs):
            pid = int(path.parent.name)
            if pid == 41:
                raise PermissionError('synthetic proc denial')
            if pid == 43 and kill.call_count:
                raise FileNotFoundError
            return f'{pid} (python) S ' + '0 ' * 18 + '100'

        with mock.patch.object(Path, 'read_text', stat), mock.patch.object(process.os, 'kill') as kill:
            self.assertFalse(process.terminate_pids([41, 42, 43], expected={41: 100, 42: 99, 43: 100}))
            kill.assert_called_once_with(43, signal.SIGTERM)

    def test_reserved_directory_restores_fail_before_creating_runtime(self):
        archive = self.home / 'backup.tar'
        for name in ('backups', 'certs', 'hub_www'):
            with tarfile.open(archive, 'w') as tar:
                entry = tarfile.TarInfo(f'data/{name}')
                entry.size = 1
                tar.addfile(entry, io.BytesIO(b'x'))
            for dry in (True, False):
                with self.subTest(name=name, dry=dry), self.assertRaisesRegex(ValueError, 'runtime directory'):
                    backup.restore_backup(archive, paths=self.paths, dry_run=dry)
                self.assertFalse(self.paths.data_dir.exists())

    def test_deferred_rotation_preserves_previous_snapshot_and_cleans_temporary(self):
        self.paths.ensure_dirs()
        log = self.paths.logs_dir / 'hub.log'
        previous = log.with_name('hub.log.1')
        log.write_bytes(b'old line\n')
        previous.write_bytes(b'previous snapshot')
        tail_start = logrotate._tail_start

        def append(*args):
            offset = tail_start(*args)
            with log.open('ab') as fp:
                fp.write(b'new line\n')
            return offset

        with mock.patch.object(logrotate, '_tail_start', side_effect=append):
            self.assertEqual(logrotate.rotate_logs(self.paths, max_bytes=4, keep_lines=1), [])
        self.assertEqual(log.read_bytes(), b'old line\nnew line\n')
        self.assertEqual(previous.read_bytes(), b'previous snapshot')
        self.assertEqual(set(self.paths.logs_dir.iterdir()), {log, previous})

    def test_installer_snapshots_actual_adguard_artifacts(self):
        from installer.wizard import _critical_rollback_targets
        from omega_server.modules.adguard import adguard_yaml_path
        targets = _critical_rollback_targets(self.paths, {})
        for dest in (adguard_yaml_path(self.paths), self.paths.certs_dir/'adguard.crt',
                     self.paths.certs_dir/'adguard.key'):
            self.assertIn(dest, targets)

    def test_purge_accepts_canonical_xdg_bases_with_trailing_slashes(self):
        repo = self.home / 'staged'
        repo.mkdir()
        # Stop deliberately fails before any removal; check that scope validation reaches it.
        repo.joinpath('uninstall.sh').write_bytes(Path('uninstall.sh').read_bytes())
        repo.joinpath('bin').mkdir()
        repo.joinpath('bin/omega-ctl').write_text('raise SystemExit(1)\n')
        xdg = {f'XDG_{key}_HOME': str(self.home / key.lower()) + '///'
               for key in ('CONFIG', 'DATA', 'STATE')}
        p = subprocess.run(['bash', str(repo/'uninstall.sh'), '--non-interactive', '--purge-data'],
                           env={**xdg, 'HOME': str(self.home), 'PATH': os.environ['PATH']},
                           capture_output=True, text=True, timeout=10)
        self.assertEqual(p.returncode, 1)
        self.assertIn('Aborting uninstall', p.stderr)
