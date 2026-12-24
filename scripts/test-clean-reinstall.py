#!/usr/bin/env python3
"""Offline fixture tests only; the proposed clean-reinstall CLI is not implemented."""

import os
from pathlib import Path
import socket
import stat
import subprocess
import tempfile
import unittest
from unittest.mock import patch


# These are fixture identifiers, not addresses or resolvable hostnames.
TARGETS = frozenset({"fixture:bridge", "fixture:exit-static", "fixture:exit-managed",
                     "fixture:primary", "fixture:provider"})
SYNTHETIC_HOST_KEY = "synthetic-host-key-not-an-ssh-key"
SYNTHETIC_SUBSCRIPTION_KEY = "synthetic-subscription-key"


def require_target(target):
    if not isinstance(target, str) or target not in TARGETS:
        raise ValueError("only explicitly named fixture targets are allowed")
    return target


class FakeSSH:
    def __init__(self, target, host_key):
        self.target = require_target(target)
        if target == "fixture:provider" or host_key != SYNTHETIC_HOST_KEY:
            raise ValueError("invalid fixture host or synthetic host key")
        self.calls = []

    def inspect(self):
        self.calls.append("inspect")
        return {"target": self.target, "state": "running"}

    def mutate(self):
        self.calls.append("mutate")
        raise AssertionError("SSH mutation is forbidden in this fixture")


class FakeProvider:
    def __init__(self, target):
        if require_target(target) != "fixture:provider":
            raise ValueError("invalid fixture provider")
        self.calls = []

    def inspect(self):
        self.calls.append("inspect")
        return {"effects": "none"}

    def mutate(self):
        self.calls.append("mutate")
        raise AssertionError("provider mutation is forbidden in this fixture")


class FakeDB:
    def __init__(self, target):
        if require_target(target) != "fixture:primary":
            raise ValueError("invalid fixture database")
        self.calls = []
        self.rows = {"subscription_key": SYNTHETIC_SUBSCRIPTION_KEY}

    def inspect(self):
        self.calls.append("inspect")
        return dict(self.rows)

    def mutate(self):
        self.calls.append("mutate")
        raise AssertionError("database mutation is forbidden in this fixture")


class FixtureTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="clean-reinstall-test-")
        self.addCleanup(self.temp.cleanup)
        self.workspace = Path(self.temp.name)
        self.workspace.chmod(0o700)
        config = self.workspace / "install.config"
        fd = os.open(config, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as file:
            file.write("host_key=" + SYNTHETIC_HOST_KEY + "\n")
        self.config = config
        # Any accidental socket or process use in these fixture tests fails closed.
        for name in ("socket.socket", "socket.create_connection", "socket.getaddrinfo",
                     "subprocess.Popen", "os.system"):
            guard = patch(name, side_effect=AssertionError("external access forbidden"))
            guard.start()
            self.addCleanup(guard.stop)

    def test_workspace_and_config_are_private_and_ephemeral(self):
        self.assertEqual(stat.S_IMODE(self.workspace.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(self.config.stat().st_mode), 0o600)
        self.assertEqual(self.config.read_text(encoding="utf-8"),
                         "host_key=" + SYNTHETIC_HOST_KEY + "\n")
        self.temp.cleanup()
        self.assertFalse(self.workspace.exists())

    def test_fakes_only_record_inspection(self):
        ssh = FakeSSH("fixture:bridge", SYNTHETIC_HOST_KEY)
        provider = FakeProvider("fixture:provider")
        db = FakeDB("fixture:primary")
        self.assertEqual(ssh.inspect()["state"], "running")
        self.assertEqual(provider.inspect()["effects"], "none")
        rows = db.inspect()
        rows.clear()
        self.assertEqual(db.rows["subscription_key"], SYNTHETIC_SUBSCRIPTION_KEY)
        self.assertEqual([ssh.calls, provider.calls, db.calls], [["inspect"]] * 3)
        for adapter in (ssh, provider, db):
            with self.assertRaises(AssertionError):
                adapter.mutate()
            self.assertEqual(adapter.calls, ["inspect", "mutate"])

    def test_endpoints_and_keys_fail_closed(self):
        for target in ("192.0.2.1", "localhost", "example.com", "fixture:bridge:22",
                       "ssh://fixture:bridge", "fixture:bridge\n", "", None):
            with self.subTest(target=target), self.assertRaises(ValueError):
                FakeSSH(target, SYNTHETIC_HOST_KEY)
            with self.subTest(provider=target), self.assertRaises(ValueError):
                FakeProvider(target)
            with self.subTest(db=target), self.assertRaises(ValueError):
                FakeDB(target)
        with self.assertRaises(ValueError):
            FakeSSH("fixture:bridge", "ssh-ed25519 real-key")
        with self.assertRaises(ValueError):
            FakeSSH("fixture:provider", SYNTHETIC_HOST_KEY)
        with self.assertRaises(ValueError):
            FakeProvider("fixture:bridge")
        with self.assertRaises(ValueError):
            FakeDB("fixture:bridge")

    def test_external_access_guards(self):
        for call in (socket.socket, lambda: socket.create_connection(("localhost", 22)),
                     lambda: socket.getaddrinfo("localhost", 22),
                     lambda: subprocess.Popen(["ssh", "localhost"]),
                     lambda: os.system("true")):
            with self.subTest(call=call), self.assertRaises(AssertionError):
                call()


@unittest.skip("BLOCKED: no agreed in-process adapter for clean-reinstall contract tests")
class ReadOnlyContractTests(unittest.TestCase):
    """Pending integration: these assertions do not exercise the implementation yet.

    A future isolated driver must provide run(command), set_observation(**fields),
    approve_current_scope(), and receipt(value), returning a result with blocked,
    reason, stdout and stderr. It must inject these fake adapters and use only a
    private temporary workspace. This is a test seam, not a proposed public CLI.
    Never enable this suite against real transports or by invoking a real apply.
    """

    def setUp(self):
        self.skipTest("BLOCKED: implement and review isolated driver and mutation guards")

    def assert_no_mutations(self):
        for adapter in (self.ssh, self.provider, self.db):
            self.assertNotIn("mutate", adapter.calls)

    def test_prepare_and_inspect_do_not_mutate_remote_state(self):
        for command in ("prepare", "inspect", "status"):
            with self.subTest(command=command):
                self.driver.run(command)
                self.assert_no_mutations()

    def test_changed_or_invalid_observations_block_apply(self):
        for field, value in (("scope", "fixture:primary"),
                             ("scope", "fixture:unknown"),
                             ("route", "fixture:unexpected-route"),
                             ("schema", "incompatible"),
                             ("state", "changed")):
            with self.subTest(field=field, value=value):
                self.driver.set_observation(scope="fixture:bridge", route="fixture:physical",
                                            schema="compatible", state="baseline")
                self.driver.approve_current_scope()
                self.driver.set_observation(**{field: value})
                result = self.driver.run("apply")
                self.assertTrue(result.blocked)
                self.assertTrue(result.reason)
                self.assert_no_mutations()

    def test_legacy_receipt_is_not_a_prerequisite(self):
        for receipt in (None, b"old incompatible receipt", b"\x00corrupt"):
            with self.subTest(receipt=receipt):
                self.driver.receipt(receipt)
                for command in ("prepare", "inspect"):
                    result = self.driver.run(command)
                    self.assertFalse(result.blocked, result.reason)
                    self.assert_no_mutations()

    def test_output_and_workspace_do_not_leak_secrets_or_permissions(self):
        secret = "synthetic-secret-never-print"
        self.driver.set_observation(secret=secret)
        for command in ("prepare", "inspect", "status"):
            result = self.driver.run(command)
            self.assertNotIn(secret, result.stdout + result.stderr + result.reason)
            self.assert_no_mutations()
        for path in self.workspace.rglob("*"):
            self.assertFalse(path.is_symlink(), str(path))
            mode = stat.S_IMODE(path.stat().st_mode)
            self.assertEqual(mode & 0o077, 0, str(path))
            if path.is_file() and path.name not in self.private_inputs:
                self.assertNotIn(secret.encode(), path.read_bytes(), str(path))

    def test_insecure_input_permissions_block_without_disclosure(self):
        self.config.chmod(0o644)
        result = self.driver.run("prepare")
        self.assertTrue(result.blocked)
        self.assertTrue(result.reason)
        self.assertNotIn("synthetic-secret-never-print", result.stdout + result.stderr + result.reason)
        self.assert_no_mutations()


if __name__ == "__main__":
    unittest.main()
