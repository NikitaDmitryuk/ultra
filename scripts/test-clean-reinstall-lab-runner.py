#!/usr/bin/env python3
import importlib.util
import contextlib
import io
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import unittest
from unittest import mock


SCRIPT = Path(__file__).with_name("test-clean-reinstall-lab.py")
spec = importlib.util.spec_from_file_location("lab_runner", SCRIPT)
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)


def fixture():
    return {"lab_only": True, "targets": {
        role: f"192.0.2.{index}" for index, role in enumerate(runner.ROLES, 1)}}


class RunnerTest(unittest.TestCase):
    def test_synthetic_fixture_is_not_acceptance(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "fixture.json"
            path.write_text(json.dumps(fixture()), encoding="utf-8")
            result = subprocess.run([sys.executable, str(SCRIPT), "--fixture", str(path)],
                                    capture_output=True, text=True, check=False)
        self.assertEqual(result.returncode, 2)
        self.assertIn("no VM, SSH, systemd, DB, VPN", result.stderr)
        self.assertIn("acceptance checks run", result.stderr)

    def test_missing_fixture_is_blocked(self):
        result = subprocess.run([sys.executable, str(SCRIPT)], capture_output=True, text=True)
        self.assertEqual(result.returncode, 2)
        self.assertIn("BLOCKED", result.stderr)

    def test_preflight_lists_missing_prerequisites(self):
        data = fixture()
        data["prerequisites"] = {"isolated_linux_vms": True, "systemd_cgroup_v2": False}
        missing = runner.preflight(data)
        self.assertNotIn("isolated_linux_vms", missing)
        self.assertIn("systemd_cgroup_v2", missing)
        self.assertIn("test_postgresql_and_standby", missing)
        self.assertIn("route_capable_client", missing)
        self.assertIn("synthetic_provider_dns", missing)

    def test_declarations_are_not_lab_evidence(self):
        data = fixture()
        data["prerequisites"] = dict.fromkeys(runner.PREREQUISITES, True)
        self.assertEqual(runner.preflight(data), [])
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "fixture.json"
            path.write_text(json.dumps(data), encoding="utf-8")
            with contextlib.redirect_stderr(io.StringIO()) as stderr:
                self.assertEqual(runner.main(["--fixture", str(path)]), 2)
        self.assertIn("unverified", stderr.getvalue())
        self.assertIn("acceptance checks run", stderr.getvalue())

    def test_rejects_invalid_prerequisite_declarations(self):
        for declarations in ({"isolated_linux_vms": 1}, {"extra": True}, [], None):
            data = fixture()
            data["prerequisites"] = declarations
            with self.subTest(declarations=declarations), self.assertRaises(ValueError):
                runner.preflight(data)

    def test_rejects_non_synthetic_endpoints_and_credentials(self):
        for endpoint in ("8.8.8.8", "10.0.0.1", "localhost", "::1", "192.0.2.1:22"):
            data = fixture()
            data["targets"]["bridge"] = endpoint
            with self.subTest(endpoint=endpoint), self.assertRaises(ValueError):
                runner.validate_fixture(data)
        data = fixture()
        data["credentials"] = "not allowed"
        with self.assertRaises(ValueError):
            runner.validate_fixture(data)

    def test_fails_closed_on_missing_roles_duplicate_or_missing_ack(self):
        for mutation in (lambda x: x.pop("lab_only"),
                         lambda x: x.update(lab_only=False),
                         lambda x: x["targets"].pop("standby"),
                         lambda x: x["targets"].update(bridge=x["targets"]["operator"])):
            data = fixture()
            mutation(data)
            with self.assertRaises(ValueError):
                runner.validate_fixture(data)

    def test_no_external_actions_for_valid_or_rejected_fixture(self):
        invalid = fixture()
        invalid["targets"]["primary"] = "10.0.0.10"
        for data in (fixture(), invalid):
            with self.subTest(valid=data is not invalid), tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / "fixture.json"
                path.write_text(json.dumps(data), encoding="utf-8")
                with mock.patch.object(socket, "socket", side_effect=AssertionError("network")), \
                     mock.patch.object(socket, "create_connection", side_effect=AssertionError("network")), \
                     mock.patch.object(subprocess, "Popen", side_effect=AssertionError("process")), \
                     mock.patch.object(os, "system", side_effect=AssertionError("process")), \
                     contextlib.redirect_stderr(io.StringIO()) as stderr:
                    self.assertEqual(runner.main(["--fixture", str(path)]), 2)
                expected = "no lab checks run" if data is invalid else "acceptance checks run"
                self.assertIn(expected, stderr.getvalue())

    def test_rejected_fixture_does_not_echo_sensitive_values(self):
        data = fixture()
        data["credentials"] = "sensitive-fixture-marker"
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "fixture.json"
            path.write_text(json.dumps(data), encoding="utf-8")
            with contextlib.redirect_stderr(io.StringIO()) as stderr:
                self.assertEqual(runner.main(["--fixture", str(path)]), 2)
        self.assertNotIn("sensitive-fixture-marker", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
