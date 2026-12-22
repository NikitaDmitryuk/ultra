#!/usr/bin/env python3
import importlib.util
from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('release_builder', ROOT / 'scripts/build-release.py')
builder = importlib.util.module_from_spec(spec)
spec.loader.exec_module(builder)


class AnsiblePublicationTest(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.source = self.root / 'source'
        self.source.mkdir()
        self.target = self.root / 'dist'
        self.target.mkdir()
        self.lock = self.root / 'lock'
        for name in builder.ANSIBLE_ASSETS:
            (self.source / name).write_text('new')

    def publish(self):
        builder.publish(self.source, self.target, self.lock, ansible_only=True)

    def test_new_and_repeated_partial_publication(self):
        self.publish()
        (self.source / builder.ANSIBLE_ASSETS[0]).write_text('updated')
        self.publish()
        self.assertEqual((self.target / builder.ANSIBLE_ASSETS[0]).read_text(), 'updated')
        self.assertFalse((self.target / builder.MANIFEST).exists())

    def test_full_release_unchanged(self):
        names = builder.ASSETS + [builder.MANIFEST, builder.CHECKSUMS,
                                  builder.MANIFEST + '.minisig', builder.CHECKSUMS + '.minisig']
        for name in names:
            (self.target / name).write_text('old ' + name)
        with self.assertRaisesRegex(ValueError, 'cannot publish ansible-only'):
            self.publish()
        self.assertEqual({p.name: p.read_text() for p in self.target.iterdir()},
                         {name: 'old ' + name for name in names})

    def test_each_incomplete_release_marker_blocks_publication(self):
        protected = set(builder.ASSETS) - set(builder.ANSIBLE_ASSETS)
        protected.update((builder.MANIFEST, builder.CHECKSUMS,
                          builder.MANIFEST + '.minisig', builder.CHECKSUMS + '.minisig'))
        for name in sorted(protected):
            with self.subTest(name=name):
                marker = self.target / name
                marker.symlink_to('missing')
                try:
                    with self.assertRaisesRegex(ValueError, 'cannot publish ansible-only'):
                        self.publish()
                    self.assertTrue(marker.is_symlink())
                    self.assertEqual(len(list(self.target.iterdir())), 1)
                finally:
                    marker.unlink()


if __name__ == '__main__':
    unittest.main()
