import subprocess
import tempfile
import unittest
from pathlib import Path


class PurgeScope(unittest.TestCase):
    def test_only_dedicated_canonical_directory(self):
        source = (Path(__file__).resolve().parents[2] / 'uninstall.sh').read_text()
        validator = source[source.index('validate_purge_dir()'):source.index('\nCONFIG_DIR=')]
        with tempfile.TemporaryDirectory() as home:
            shared = Path(home) / 'shared'
            (shared / 'logs').mkdir(parents=True)
            target = Path(home) / '.config' / 'omega-server'
            target.mkdir(parents=True)
            alias = shared / 'omega-server'
            alias.symlink_to(target)
            for path, ok in [(shared, False), (alias, False), (target, True), (target / 'logs', False)]:
                with self.subTest(path=path):
                    result = subprocess.run(['bash','-c',validator + '\nvalidate_purge_dir CONFIG_DIR "$1"','test',str(path)],
                                            env={'HOME':home,'PATH':'/usr/bin:/bin'},capture_output=True)
                    self.assertEqual(result.returncode == 0, ok, result.stderr)
