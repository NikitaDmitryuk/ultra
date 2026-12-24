#!/usr/bin/env python3
import contextlib
import fcntl
import importlib.util
import io
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock


SCRIPT = Path(__file__).with_name("clean-reinstall.py")
spec = importlib.util.spec_from_file_location("clean_reinstall_fail_closed", SCRIPT)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class FailClosedTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.workspace = Path(self.temp.name)
        self.fd = module.private_directory(str(self.workspace))
        self.addCleanup(os.close, self.fd)
        for target in ("socket.socket", "socket.create_connection", "socket.getaddrinfo",
                       "subprocess.Popen", "os.system"):
            guard = mock.patch(target, side_effect=AssertionError("external access forbidden"))
            guard.start()
            self.addCleanup(guard.stop)

    def apply(self, scope):
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            return module.main(["apply", "--workspace", str(self.workspace),
                                "--approve-scope", scope])

    def test_unknown_outcome_and_candidate_active_never_authorize_retry(self):
        scope = "sha256:" + "a" * 64
        for status, outcome in (("blocked", "unknown"), ("vpn-installed", "verified"),
                                ("vpn-verified", "verified"), ("complete", "verified")):
            with self.subTest(status=status):
                run = {"scopeCandidate": {"scope": scope, "candidate": "sha256:" + "b" * 64},
                       "status": status, "evidence": {"step": "apply", "reason": "fixture",
                       "outcomes": {"sha256:" + "c" * 64: {"kind": "automation", "result": outcome}}}}
                module.create_run(self.fd, run)
                before = (self.workspace / "run.json").read_bytes()
                for approval in (scope, scope, "sha256:" + "d" * 64):
                    self.assertEqual(self.apply(approval), module.BLOCKED)
                    self.assertEqual((self.workspace / "run.json").read_bytes(), before)
                    self.assertFalse(any(p.name.startswith("event-") for p in self.workspace.iterdir()))
                (self.workspace / "run.json").unlink()

    def test_apply_blocks_while_another_descriptor_holds_workspace_lock(self):
        lock_fd = os.open(self.workspace / ".lock", os.O_CREAT | os.O_RDWR, 0o600)
        self.addCleanup(os.close, lock_fd)
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with mock.patch.object(module, "read_history", wraps=module.read_history) as read:
            self.assertEqual(self.apply("sha256:" + "a" * 64), module.BLOCKED)
            read.assert_not_called()
        self.assertEqual({p.name for p in self.workspace.iterdir()}, {".lock"})
        fcntl.flock(lock_fd, fcntl.LOCK_UN)
        with mock.patch.object(module, "read_history", wraps=module.read_history) as read:
            self.assertEqual(self.apply("sha256:" + "a" * 64), module.BLOCKED)
            read.assert_called_once()
        self.assertEqual({p.name for p in self.workspace.iterdir()}, {".lock"})

    def test_historical_unknown_followed_by_verified_does_not_authorize_retry(self):
        scope = "sha256:" + "a" * 64
        run = {"scopeCandidate": {"scope": scope, "candidate": "sha256:" + "b" * 64},
               "status": "blocked", "evidence": {"step": "apply", "reason": "fixture",
               "outcomes": {"sha256:" + "c" * 64: {"kind": "automation", "result": "unknown"}}}}
        module.create_run(self.fd, run)
        verified = {**run, "status": "vpn-verified", "evidence": {"step": "verify", "reason": "fixture",
                    "outcomes": {"sha256:" + "c" * 64: {"kind": "automation", "result": "verified"}}}}
        module.append_run(self.fd, 0, verified)
        before = {p.name: p.read_bytes() for p in self.workspace.iterdir()}
        self.assertEqual(self.apply(scope), module.BLOCKED)
        self.assertEqual(module.read_history(self.fd), [run, verified])
        self.assertEqual({p.name: p.read_bytes() for p in self.workspace.iterdir() if p.name != ".lock"}, before)

    def test_unavailable_offline_builder_never_invokes_installer_or_retains_stage(self):
        config = self.workspace / "config"
        config.write_text("synthetic\n")
        config.chmod(0o600)
        invoke = mock.Mock(side_effect=AssertionError("installer must not run"))
        with self.assertRaises(module.WorkspaceError):
            module.prepare_candidate(self.fd, str(config), self.workspace,
                                     head=lambda _: "a" * 40, invoke=invoke)
        invoke.assert_not_called()
        self.assertEqual({p.name for p in self.workspace.iterdir()}, {"config"})


if __name__ == "__main__":
    unittest.main()
