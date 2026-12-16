import hashlib
import io
import json
import tempfile
import unittest
from pathlib import Path

import stage


class StagingTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name) / "root"
        self.root.mkdir(mode=0o700)
        self.identifier = "a" * 40
        self.relay = b"relay candidate"
        self.helper = b"trusted activation worker"
        self.hashes = {"ultra-relay": hashlib.sha256(self.relay).hexdigest()}
        self.stager = stage.Stager(self.root)
        self.stager.begin(self.identifier, "exit", self.hashes)

    def tearDown(self):
        self.temp.cleanup()

    def upload(self, name, data, chunk=5):
        for offset in range(0, len(data), chunk):
            part = data[offset:offset + chunk]
            self.stager.append(self.identifier, name, offset, len(part), io.BytesIO(part))

    def test_receives_chunks_and_seals_for_activation(self):
        self.upload("ultra-relay", self.relay)
        self.upload("activate.py", self.helper)
        result = self.stager.seal(self.identifier, hashlib.sha256(self.helper).hexdigest())
        stage_dir = self.root / self.identifier
        self.assertEqual("sealed", result["phase"])
        self.assertTrue((stage_dir / "ultra-relay").stat().st_mode & 0o100)
        self.assertEqual(self.hashes, stage.Stager._state(self.stager, stage_dir)["manifest"]["sha256"])
        self.assertEqual({"schema", "id", "role", "sha256"},
                         set(json.loads((stage_dir / "manifest.json").read_text())))

    def test_query_reports_resume_offset_and_exact_offset_is_required(self):
        self.stager.append(self.identifier, "ultra-relay", 0, 3, io.BytesIO(self.relay[:3]))
        self.assertEqual(3, self.stager.query(self.identifier)["offsets"]["ultra-relay"])
        with self.assertRaisesRegex(stage.StageError, "offset"):
            self.stager.append(self.identifier, "ultra-relay", 0, 1, io.BytesIO(b"x"))
        rest = self.relay[3:]
        self.stager.append(self.identifier, "ultra-relay", 3, len(rest), io.BytesIO(rest))
        self.assertEqual(len(self.relay), self.stager.query(self.identifier)["offsets"]["ultra-relay"])

    def test_chunk_is_bounded_and_must_match_declared_length(self):
        with self.assertRaisesRegex(stage.StageError, "length"):
            self.stager.append(self.identifier, "ultra-relay", 0, 4, io.BytesIO(b"abc"))
        with self.assertRaisesRegex(stage.StageError, "length"):
            self.stager.append(self.identifier, "ultra-relay", 0, stage.MAX_CHUNK + 1, io.BytesIO(b""))

    def test_seal_checks_binary_and_trusted_helper_hash(self):
        self.upload("ultra-relay", b"bad")
        self.upload("activate.py", self.helper)
        with self.assertRaisesRegex(stage.StageError, "binary checksum"):
            self.stager.seal(self.identifier, hashlib.sha256(self.helper).hexdigest())

    def test_sealed_stage_is_immutable_and_identical_seal_is_idempotent(self):
        self.upload("ultra-relay", self.relay)
        self.upload("activate.py", self.helper)
        helper_hash = hashlib.sha256(self.helper).hexdigest()
        first = self.stager.seal(self.identifier, helper_hash)
        self.assertEqual(first, self.stager.seal(self.identifier, helper_hash))
        with self.assertRaisesRegex(stage.StageError, "immutable"):
            self.stager.append(self.identifier, "ultra-relay", len(self.relay), 1, io.BytesIO(b"x"))
        with self.assertRaisesRegex(stage.StageError, "different helper"):
            self.stager.seal(self.identifier, "b" * 64)

    def test_begin_rejects_manifest_replacement_and_noncanonical_files(self):
        with self.assertRaisesRegex(stage.StageError, "different manifest"):
            self.stager.begin(self.identifier, "bridge", {
                "ultra-relay": self.hashes["ultra-relay"], "ultra-bot": "b" * 64,
            })
        with self.assertRaisesRegex(stage.StageError, "not allowed"):
            self.stager.append(self.identifier, "other", 0, 1, io.BytesIO(b"x"))

    def test_begin_recovers_interruption_before_metadata_was_written(self):
        stage_dir = self.root / self.identifier
        (stage_dir / "manifest.json").unlink()
        (stage_dir / "staging.json").unlink()
        stage_dir.rmdir()
        stage_dir.mkdir(mode=0o700)
        result = self.stager.begin(self.identifier, "exit", self.hashes)
        self.assertEqual("receiving", result["phase"])
        self.assertTrue((stage_dir / "manifest.json").is_file())

if __name__ == "__main__":
    unittest.main()
