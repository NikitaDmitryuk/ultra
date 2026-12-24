#!/usr/bin/env python3
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
PLAYBOOK = ROOT / 'deploy/ansible/playbooks/clean-reinstall-stage.yml'


class LocalStaging(unittest.TestCase):
    def test_pinned_inputs_and_mismatch(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            binary, spec = root / 'binary', root / 'spec'
            binary.write_bytes(b'synthetic binary')
            spec.write_text('{"role":"exit"}')
            preserved = {}
            for name in ('database', 'dns', 'routes', 'keyring', 'tls', 'publication', 'service-state'):
                path = root / name
                path.write_bytes(('preserve ' + name).encode())
                preserved[path] = path.read_bytes()
            digest = lambda path: hashlib.sha256(path.read_bytes()).hexdigest()
            inputs = {'clean_relay_binary': str(binary), 'clean_relay_spec': str(spec),
                      'clean_relay_binary_sha256': digest(binary), 'clean_relay_spec_sha256': digest(spec)}
            env = dict(os.environ, TMPDIR=directory, ANSIBLE_LOCAL_TEMP=directory,
                       ANSIBLE_NOCOLOR='1', ANSIBLE_CONFIG=str(ROOT / 'deploy/ansible/ansible.cfg'))

            def run():
                return subprocess.run(['ansible-playbook', '-i', 'localhost,', str(PLAYBOOK),
                                       '--extra-vars', json.dumps(inputs)], env=env,
                                      text=True, capture_output=True, timeout=60)

            result = run()
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            match = re.search(r'no installation or activation: ([^" ]+)', result.stdout)
            self.assertIsNotNone(match, result.stdout)
            stage = Path(match.group(1))
            self.assertEqual((stage / 'relay').read_bytes(), binary.read_bytes())
            self.assertEqual((stage / 'spec.json').read_bytes(), spec.read_bytes())
            self.assertEqual(stage.stat().st_mode & 0o777, 0o700)
            self.assertEqual((stage / 'relay').stat().st_mode & 0o777, 0o700)
            self.assertEqual((stage / 'spec.json').stat().st_mode & 0o777, 0o600)
            inputs['clean_relay_spec_sha256'] = '0' * 64
            before = set(root.glob('ultra-clean-stage-*'))
            self.assertNotEqual(run().returncode, 0)
            self.assertEqual(set(root.glob('ultra-clean-stage-*')), before)
            for path, contents in preserved.items():
                self.assertEqual(path.read_bytes(), contents)
            link = root / 'link'
            link.symlink_to(binary)
            inputs['clean_relay_binary'] = str(link)
            inputs['clean_relay_spec_sha256'] = digest(spec)
            self.assertNotEqual(run().returncode, 0)
            self.assertEqual(set(root.glob('ultra-clean-stage-*')), before)


if __name__ == '__main__':
    unittest.main()
