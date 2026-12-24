#!/usr/bin/env python3
import fcntl
import importlib.util
import os
from pathlib import Path
import tempfile
import unittest


spec = importlib.util.spec_from_file_location('release_snapshot', Path(__file__).with_name('release-snapshot.py'))
snapshot = importlib.util.module_from_spec(spec)
spec.loader.exec_module(snapshot)


class SnapshotTests(unittest.TestCase):
    def test_snapshot_survives_replacement_and_memfd_is_sealed(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / 'installer'
            path.write_bytes(b'original')
            captured = snapshot.capture_bundle(root, max_file_bytes=100, max_total_bytes=100, max_files=2)
            path.unlink()
            path.write_bytes(b'replaced')
            self.assertEqual(captured['installer'], b'original')
            with self.assertRaises(TypeError):
                captured['installer'] = b'changed'
            fd = snapshot.sealed_memfd(captured['installer'])
            try:
                self.assertEqual(os.read(fd, 100), b'original')
                with self.assertRaises(OSError):
                    os.write(fd, b'x')
                with self.assertRaises(OSError):
                    os.ftruncate(fd, 0)
                self.assertTrue(fcntl.fcntl(fd, fcntl.F_GET_SEALS) & fcntl.F_SEAL_WRITE)
            finally:
                os.close(fd)

    def test_limits_and_non_regular_entries_fail(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / 'a'
            path.write_bytes(b'1234')
            for limits in ((3, 10, 2), (10, 3, 2)):
                with self.assertRaises(snapshot.SnapshotError):
                    snapshot.capture_bundle(root, max_file_bytes=limits[0], max_total_bytes=limits[1], max_files=limits[2])
            (Path(root) / 'b').symlink_to(path)
            with self.assertRaises(OSError):
                snapshot.capture_bundle(root, max_file_bytes=10, max_total_bytes=10, max_files=2)
            with self.assertRaises(snapshot.SnapshotError):
                snapshot.capture_bundle(root, max_file_bytes=10, max_total_bytes=10, max_files=1)
            (Path(root) / 'b').unlink()
            os.mkfifo(Path(root) / 'b')
            with self.assertRaises(snapshot.SnapshotError):
                snapshot.capture_bundle(root, max_file_bytes=10, max_total_bytes=10, max_files=2)

    def test_invalid_limits_and_mutable_input_rejected(self):
        with tempfile.TemporaryDirectory() as root:
            with self.assertRaises(ValueError):
                snapshot.capture_bundle(root, max_file_bytes=0, max_total_bytes=1, max_files=1)
        with self.assertRaises(TypeError):
            snapshot.sealed_memfd(bytearray(b'bad'))

    def test_selected_inventory_ignores_unrelated_entries_and_rejects_bad_names(self):
        with tempfile.TemporaryDirectory() as root:
            (Path(root) / 'asset').write_bytes(b'good')
            (Path(root) / 'unrelated').symlink_to('asset')
            result = snapshot.capture_bundle(root, names={'asset'}, max_file_bytes=10,
                                             max_total_bytes=10, max_files=2)
            self.assertEqual(dict(result), {'asset': b'good'})
            for names in (['../asset'], ['asset', 'asset'], ['.']):
                with self.subTest(names=names), self.assertRaises(snapshot.SnapshotError):
                    snapshot.capture_bundle(root, names=names, max_file_bytes=10,
                                            max_total_bytes=10, max_files=2)


if __name__ == '__main__':
    unittest.main()
