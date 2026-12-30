import tempfile
import unittest
from pathlib import Path
from omega_server.core.process import _env_matches_config_dir


class InstanceIdentity(unittest.TestCase):
    def test_missing_environment_is_not_evidence_of_ownership(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc = Path(tmp)
            pid = proc / '42'
            pid.mkdir()
            config = proc / 'config'
            self.assertFalse(_env_matches_config_dir(42, config, proc))
            (pid / 'environ').write_bytes(f'OMEGA_CONFIG_DIR={config}\0'.encode())
            self.assertTrue(_env_matches_config_dir(42, config, proc))
            self.assertFalse(_env_matches_config_dir(42, proc / 'other', proc))
