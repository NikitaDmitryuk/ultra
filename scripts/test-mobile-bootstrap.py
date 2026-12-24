#!/usr/bin/env python3
"""The legacy release bootstrap must fail without touching operator inputs."""
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class LoaderTests(unittest.TestCase):
    def test_legacy_bootstrap_fails_without_touching_inputs(self):
        with tempfile.TemporaryDirectory(prefix='ultra-mobile-loader-') as temporary:
            directory = Path(temporary)
            plan = directory / 'plan.json'
            plan.write_text('{}')
            result = subprocess.run(
                ['bash', str(ROOT / 'deploy/mobile-bootstrap.sh'), '--plan', str(plan)],
                capture_output=True, text=True,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('no longer supported', result.stderr)
            self.assertEqual(plan.read_text(), '{}')


if __name__ == '__main__':
    unittest.main()
