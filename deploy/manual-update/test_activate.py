import contextlib
import io
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import activate


class ActivationTests(unittest.TestCase):
    def test_switch_and_restore_spec_preserve_installed_permissions(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            installed, candidate, previous = (root / name for name in ("spec", "candidate", "previous"))
            installed.write_text('{"exit_ping":false,"role":"exit"}')
            installed.chmod(0o640)
            previous.write_bytes(installed.read_bytes())
            candidate.write_text('{"exit_ping":true,"role":"exit"}')
            owner = installed.stat().st_uid
            with patch.object(activate, "SPEC", str(installed)), patch.object(activate, "regular"):
                activate.install_spec(candidate, activate.digest(candidate))
                self.assertEqual(candidate.read_bytes(), installed.read_bytes())
                self.assertEqual(0o640, installed.stat().st_mode & 0o777)
                self.assertEqual(owner, installed.stat().st_uid)
                activate.install_spec(previous, activate.digest(previous))
            self.assertEqual(previous.read_bytes(), installed.read_bytes())

    def test_prepare_rejects_wrong_exit_before_running_a_service_check(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            spec = root / "spec"
            spec.write_text('{"role":"exit","vless_port":443,"exit":{"tunnel_uuid":"other"}}')
            tx = activate.Transaction(root, {"role": "exit", "sha256": {"ultra-relay": ""}})
            with patch.object(activate, "SPEC", str(spec)), patch.object(tx, "validate_running") as check:
                with self.assertRaisesRegex(activate.UpdateError, "live route identity"):
                    tx.prepare({"role": "exit", "port": 443, "uuid": "wanted"})
            check.assert_not_called()

    def test_bridge_probe_binary_is_not_a_service_or_switch_target(self):
        manifest = {"sha256": {"ultra-relay": "", "ultra-bot": "", "ultra-install": ""}}
        tx = activate.Transaction(Path("/unused"), manifest)
        self.assertEqual(["ultra-bot", "ultra-relay"], tx.names)
        self.assertNotIn("ultra-install.service", tx.units)

    def test_submit_returns_without_executing_transaction(self):
        manifest = {"id": "test-version"}
        with (
            patch.object(sys, "argv", ["activate.py", "--stage", "/unused", "activate"]),
            patch.object(activate.os, "geteuid", return_value=0),
            patch.object(activate, "load_manifest", return_value=manifest),
            patch.object(activate, "command", return_value=b"") as command,
            patch.object(activate, "Transaction") as transaction,
            contextlib.redirect_stdout(io.StringIO()),
        ):
            self.assertEqual(0, activate.main())
        argv, timeout = command.call_args.args
        self.assertIn("--no-block", argv)
        self.assertIn("--unit=ultra-update-test-version-activate.service", argv)
        self.assertIn("--worker", argv)
        self.assertEqual(15, timeout)
        transaction.assert_not_called()

    def test_worker_outside_named_unit_cannot_mutate(self):
        manifest = {"id": "test-version"}
        with (
            patch.object(sys, "argv", ["activate.py", "--stage", "/unused", "--worker", "activate"]),
            patch.object(activate.os, "geteuid", return_value=0),
            patch.object(activate, "load_manifest", return_value=manifest),
            patch.object(activate, "command", return_value=b"0\n"),
            patch.object(activate, "Transaction") as transaction,
            contextlib.redirect_stderr(io.StringIO()),
        ):
            self.assertEqual(1, activate.main())
        transaction.assert_not_called()

    def test_interrupted_transaction_does_not_repeat_switch(self):
        tx = activate.Transaction(Path("/unused"), {"sha256": {"ultra-relay": ""}})
        tx.state = {"phase": "switching"}
        with patch.object(tx, "stop") as stop:
            with self.assertRaisesRegex(activate.UpdateError, "inspect status"):
                tx.activate()
        stop.assert_not_called()

    def test_failed_bridge_start_drains_candidate_before_restoring(self):
        with tempfile.TemporaryDirectory() as directory:
            stage = Path(directory)
            tx = activate.Transaction(stage, {"role": "bridge", "sha256": {"ultra-relay": ""}})
            tx.state = {"phase": "prepared", "previous": {"ultra-relay": ""}}
            with (
                patch.object(tx, "validate_originals"),
                patch.object(tx, "validate_running"),
                patch.object(tx, "stop"),
                patch.object(tx, "relay_command"),
                patch.object(tx, "start", side_effect=activate.UpdateError("bot failed")),
                patch.object(tx, "restore") as restore,
                patch.object(tx, "install_candidate_spec"),
                patch.object(activate, "copy_binary"),
            ):
                with self.assertRaisesRegex(activate.UpdateError, "activation failed"):
                    tx.activate()
            restore.assert_called_once_with(drain=True)

    def test_failed_initial_drain_does_not_attempt_candidate_drain(self):
        with tempfile.TemporaryDirectory() as directory:
            tx = activate.Transaction(Path(directory), {"role": "bridge", "sha256": {"ultra-relay": ""}})
            tx.state = {"phase": "prepared", "previous": {"ultra-relay": ""}}
            with (
                patch.object(tx, "validate_originals"),
                patch.object(tx, "validate_running"),
                patch.object(tx, "stop"),
                patch.object(tx, "relay_command", side_effect=activate.UpdateError("drain failed")),
                patch.object(tx, "restore") as restore,
            ):
                with self.assertRaisesRegex(activate.UpdateError, "activation failed"):
                    tx.activate()
            restore.assert_called_once_with(drain=False)


if __name__ == "__main__":
    unittest.main()
