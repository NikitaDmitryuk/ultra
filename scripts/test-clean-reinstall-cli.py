#!/usr/bin/env python3
import fcntl
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock


SCRIPT = Path(__file__).with_name("clean-reinstall.py")
spec = importlib.util.spec_from_file_location("clean_reinstall", SCRIPT)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


def sample():
    return {"scopeCandidate": {"scope": "sha256:" + "a" * 64, "candidate": "sha256:" + "b" * 64},
            "status": "vpn-verified", "evidence": {"step": "verify", "reason": "private detail",
            "outcomes": {"sha256:" + "c" * 64: {"kind": "vpn", "result": "verified"}}}}


class CleanReinstallCLI(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.workspace = Path(self.tmp.name) / "workspace"
        self.workspace.mkdir(mode=0o700)

    def run_cli(self, command, *args):
        return subprocess.run([sys.executable, str(SCRIPT), command, "--workspace",
                               str(self.workspace), *args], capture_output=True, text=True)

    def test_commands_fail_closed_and_status_is_local_only(self):
        original = json.dumps(sample()).encode()
        (self.workspace / "run.json").write_bytes(original)
        (self.workspace / "run.json").chmod(0o600)
        for command, args in (("prepare", ("--config", "private", "--candidate", "private")),
                              ("inspect", ()), ("apply", ("--approve-scope", "abc")),
                              ("verify", ()), ("publish", ("--approve-scope", "abc"))):
            result = self.run_cli(command, *args)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(json.loads(result.stdout)["category"], "blocked")
            self.assertEqual((self.workspace / "run.json").read_bytes(), original)
        result = self.run_cli("status")
        self.assertEqual(result.returncode, 2)
        self.assertEqual(json.loads(result.stdout)["observation"], "unknown")
        self.assertEqual(json.loads(result.stdout)["local_evidence"]["status"], "vpn-verified")
        self.assertNotIn("private detail", result.stdout)
        self.assertEqual((self.workspace / "run.json").stat().st_mode & 0o777, 0o600)

    def test_synthetic_snapshot_is_not_observation_or_execution_authority(self):
        snapshot = self.workspace / "inventory.frozen.json"
        private = "fixture-private-value"
        raw = json.dumps({"all": {"vars": {"secret": private}, "children": {
            "bridge": {"hosts": {"fixture-bridge": {"ansible_host": "192.0.2.1"}}},
            "exits": {"hosts": {}}, "databases": {"hosts": {}}}}}).encode()
        snapshot.write_bytes(raw)
        snapshot.chmod(0o600)
        for command, args in (("inspect", ()), ("status", ()),
                              ("apply", ("--approve-scope", "sha256:" + "a" * 64))):
            result = self.run_cli(command, *args)
            self.assertEqual(result.returncode, 2)
            output = result.stdout + result.stderr
            self.assertLess(len(output), 4096)
            self.assertNotIn(private, output)
            self.assertNotIn("192.0.2.1", output)
            self.assertNotIn(str(self.workspace), output)
            self.assertEqual(json.loads(result.stdout or result.stderr)["category"], "blocked")
            if command == "status":
                self.assertEqual(json.loads(result.stdout)["observation"], "unknown")
        self.assertFalse((self.workspace / "run.json").exists())
        self.assertEqual(snapshot.read_bytes(), raw)

    def test_inspect_rejects_candidate_argument_without_exposing_it(self):
        marker = self.workspace / "executed"
        candidate = self.workspace / "candidate"
        candidate.write_text("#!/bin/sh\ntouch '" + str(marker) + "'\n")
        candidate.chmod(0o700)
        result = self.run_cli("inspect", "--candidate", str(candidate))
        self.assertEqual(result.returncode, 2)
        self.assertNotIn(str(candidate), result.stdout + result.stderr)
        self.assertFalse(marker.exists())
        self.assertFalse((self.workspace / "run.json").exists())

    def test_inspect_explicitly_blocks_without_verified_candidate(self):
        result = self.run_cli("inspect")
        self.assertEqual(result.returncode, 2)
        self.assertEqual(json.loads(result.stdout)["reason"],
                         "verified candidate unavailable; local inspection not performed")
        self.assertFalse((self.workspace / "run.json").exists())

    def test_invalid_arguments_are_sanitized(self):
        result = self.run_cli("apply", "--force", "secret-token")
        self.assertEqual(result.returncode, 2)
        self.assertNotIn("secret-token", result.stderr + result.stdout)

    def test_prepare_blocks_without_retained_candidate(self):
        config = Path(self.tmp.name) / "config"
        config.write_bytes(b"synthetic input\n")
        config.chmod(0o600)
        result = self.run_cli("prepare", "--config", str(config), "--candidate", "unused")
        self.assertEqual(result.returncode, 2)
        self.assertEqual(json.loads(result.stderr)["category"], "blocked")
        frozen = self.workspace / "unverified-config"
        self.assertFalse(frozen.exists())
        self.assertFalse((self.workspace / "run.json").exists())
        self.assertEqual(self.run_cli("prepare", "--config", str(config), "--candidate", "unused").returncode, 2)

    def test_prepare_rejects_unsafe_config(self):
        config = Path(self.tmp.name) / "config"
        config.write_text("synthetic")
        config.chmod(0o644)
        self.assertEqual(self.run_cli("prepare", "--config", str(config), "--candidate", "unused").returncode, 2)
        config.chmod(0o600)
        alias = Path(self.tmp.name) / "alias"
        alias.symlink_to(config)
        self.assertEqual(self.run_cli("prepare", "--config", str(alias), "--candidate", "unused").returncode, 2)
        self.assertFalse((self.workspace / "unverified-config").exists())
        fd = module.private_directory(str(self.workspace))
        self.addCleanup(os.close, fd)
        with self.assertRaises(OSError):
            module.freeze_unverified_config(fd, str(alias))
        config.chmod(0o644)
        with self.assertRaises(module.WorkspaceError):
            module.freeze_unverified_config(fd, str(config))

    def test_tracked_head_disables_fsmonitor(self):
        repo = Path(self.tmp.name) / "repo"
        repo.mkdir()
        def git(*args):
            subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True)
        git("init", "-q")
        git("config", "user.name", "Test")
        git("config", "user.email", "test@example.invalid")
        (repo / "tracked").write_text("fixture")
        git("add", "tracked")
        git("commit", "-qm", "fixture")
        marker = repo / "marker"
        hook = repo / "monitor"
        hook.write_text("#!/bin/sh\ntouch '" + str(marker) + "'\n")
        hook.chmod(0o700)
        git("config", "core.fsmonitor", str(hook))
        with self.assertRaises((module.WorkspaceError, subprocess.SubprocessError)):
            module.tracked_head(repo)
        self.assertFalse(marker.exists())

    def test_prepare_restrictive_umask_and_write_failure(self):
        config = Path(self.tmp.name) / "config"
        config.write_text("synthetic")
        config.chmod(0o600)
        fd = module.private_directory(str(self.workspace))
        self.addCleanup(os.close, fd)
        with mock.patch.object(module.os, "fsync", side_effect=OSError("failure")):
            with self.assertRaises(OSError):
                module.freeze_unverified_config(fd, str(config))
        self.assertFalse((self.workspace / "unverified-config").exists())
        module.freeze_unverified_config(fd, str(config))
        self.assertEqual((self.workspace / "unverified-config").stat().st_mode & 0o777, 0o600)

    def test_pipeline_never_publishes_without_schema_binding(self):
        config = Path(self.tmp.name) / "config"
        config.write_text("synthetic")
        config.chmod(0o600)
        fd = module.private_directory(str(self.workspace))
        self.addCleanup(os.close, fd)
        calls = []
        def build(repo, stage, commit, version):
            bundle = stage / "bundle"
            bundle.mkdir()
            return bundle
        def invoke(command, stage):
            calls.append(command[1])
            if command[1] == "plan":
                (stage / "plan.json").write_text("plan")
            else:
                rendered = stage / "rendered"
                rendered.mkdir()
                (rendered / "bridge-spec.json").write_text("spec")
                (rendered / "install-summary.json").write_text("summary")
        with self.assertRaises(module.WorkspaceError):
            module.prepare_candidate(fd, str(config), Path(self.tmp.name),
                head=lambda repo: "a" * 40, build=build, invoke=invoke,
                verify=lambda *args: calls.append("verify"))
        self.assertEqual(calls, ["verify"])
        self.assertEqual(list(self.workspace.iterdir()), [])

    def test_prepare_never_executes_replaced_installer_or_manifest(self):
        config = Path(self.tmp.name) / "config"
        config.write_text("synthetic")
        config.chmod(0o600)
        fd = module.private_directory(str(self.workspace))
        self.addCleanup(os.close, fd)
        for replacement in ("content", "path", "manifest"):
            def build(repo, stage, commit, version):
                bundle = stage / "bundle"
                bundle.mkdir()
                (bundle / "installer").write_bytes(b"verified")
                (bundle / "release-manifest.json").write_text("{}")
                return bundle
            def verify(repo, bundle, commit, version):
                installer = bundle / "installer"
                if replacement == "content":
                    installer.write_bytes(b"replaced")
                elif replacement == "path":
                    installer.unlink()
                    installer.symlink_to("release-manifest.json")
                else:
                    (bundle / "release-manifest.json").write_text('{"changed":true}')
            with self.subTest(replacement=replacement), self.assertRaises(module.WorkspaceError):
                module.prepare_candidate(fd, str(config), Path(self.tmp.name),
                    head=lambda repo: "a" * 40, build=build, verify=verify,
                    invoke=lambda *args: self.fail("unverified execution"))
            self.assertEqual(list(self.workspace.iterdir()), [])

    def test_pipeline_build_and_verification_failures_are_cleaned(self):
        config = Path(self.tmp.name) / "config"
        config.write_text("synthetic")
        config.chmod(0o600)
        fd = module.private_directory(str(self.workspace))
        self.addCleanup(os.close, fd)
        def build(repo, stage, commit, version):
            bundle = stage / "bundle"
            bundle.mkdir()
            return bundle
        def fail(*args):
            raise module.WorkspaceError("fixture failure")
        for builder, verifier in ((fail, fail), (build, fail)):
            with self.assertRaises(module.WorkspaceError):
                module.prepare_candidate(fd, str(config), Path(self.tmp.name),
                    head=lambda repo: "a" * 40, build=builder, verify=verifier,
                    invoke=lambda *args: self.fail("unexpected installer invocation"))
            self.assertEqual(list(self.workspace.iterdir()), [])

    def test_permissions_symlink_and_bad_record_block(self):
        self.workspace.chmod(0o755)
        self.assertEqual(self.run_cli("status").returncode, 2)
        self.workspace.chmod(0o700)
        (self.workspace / "run.json").symlink_to("/dev/null")
        self.assertEqual(self.run_cli("inspect").returncode, 2)
        (self.workspace / "run.json").unlink()
        (self.workspace / "run.json").write_text('{"status":"complete"}')
        (self.workspace / "run.json").chmod(0o600)
        self.assertEqual(self.run_cli("inspect").returncode, 2)
        self.assertIn('complete', (self.workspace / "run.json").read_text())

    def test_lock_contention_blocks(self):
        lock = self.workspace / ".lock"
        fd = os.open(lock, os.O_CREAT | os.O_RDWR, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            self.assertEqual(self.run_cli("inspect").returncode, 2)
            self.assertFalse((self.workspace / "run.json").exists())
        finally:
            os.close(fd)

    def test_status_does_not_create_lock_or_modify_workspace(self):
        result = self.run_cli("status")
        self.assertEqual(result.returncode, 2)
        self.assertEqual(list(self.workspace.iterdir()), [])
        self.run_cli("inspect")
        before = {p.name: (p.stat().st_mtime_ns, p.read_bytes()) for p in self.workspace.iterdir()}
        result = self.run_cli("status")
        self.assertEqual(result.returncode, 2)
        self.assertIn("local_evidence", json.loads(result.stdout))
        self.assertEqual(before, {p.name: (p.stat().st_mtime_ns, p.read_bytes()) for p in self.workspace.iterdir()})

    def test_symlink_and_hardlink_files_and_workspace(self):
        target = Path(self.tmp.name) / "target"
        target.write_text("private")
        target.chmod(0o600)
        link = self.workspace / ".lock"
        link.symlink_to(target)
        self.assertEqual(self.run_cli("inspect").returncode, 2)
        link.unlink()
        os.link(target, link)
        self.assertEqual(self.run_cli("inspect").returncode, 2)
        link.unlink()
        record = self.workspace / "run.json"
        os.link(target, record)
        self.assertEqual(self.run_cli("inspect").returncode, 2)
        record.unlink()
        alias = Path(self.tmp.name) / "alias"
        alias.symlink_to(self.workspace, target_is_directory=True)
        result = subprocess.run([sys.executable, str(SCRIPT), "status", "--workspace", str(alias)], capture_output=True)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(target.read_text(), "private")

    def test_write_and_fsync_failures_preserve_old_or_report_uncertain(self):
        fd = module.private_directory(str(self.workspace))
        self.addCleanup(os.close, fd)
        with mock.patch.object(module.os, "fsync", side_effect=OSError("fail")):
            with self.assertRaises(OSError):
                module.create_run(fd, sample())
        self.assertFalse((self.workspace / "run.json").exists())
        with mock.patch.object(module.json, "dump", side_effect=OSError("fail")):
            with self.assertRaises(OSError):
                module.create_run(fd, sample())
        self.assertFalse((self.workspace / "run.json").exists())
        changed = sample()
        changed["status"] = "blocked"
        real_fsync = module.os.fsync
        count = 0
        def fail_directory(descriptor):
            nonlocal count
            count += 1
            if count == 2:
                raise OSError("directory fsync failed")
            real_fsync(descriptor)
        with mock.patch.object(module.os, "fsync", side_effect=fail_directory):
            with self.assertRaises(OSError):
                module.create_run(fd, changed)
        self.assertEqual(json.loads((self.workspace / "run.json").read_bytes()), changed)

    def test_all_statuses_and_invalid_data(self):
        fd = module.private_directory(str(self.workspace))
        self.addCleanup(os.close, fd)
        for status in module.STATUSES:
            run = sample()
            run["status"] = status
            module.create_run(fd, run)
            self.assertEqual(module.read_run(fd), run)
            (self.workspace / "run.json").unlink()
        invalid = sample()
        invalid["scopeCandidate"]["scope"] = "not-a-digest"
        with self.assertRaises(module.WorkspaceError):
            module.create_run(fd, invalid)

    def test_replaced_workspace_and_second_workspace_never_authorize(self):
        self.run_cli("inspect")
        moved = Path(self.tmp.name) / "moved"
        self.workspace.rename(moved)
        self.workspace.mkdir(mode=0o700)
        second = Path(self.tmp.name) / "second"
        second.mkdir(mode=0o700)
        for workspace in (moved, self.workspace, second):
            result = subprocess.run([sys.executable, str(SCRIPT), "apply", "--workspace", str(workspace),
                                     "--approve-scope", "sha256:" + "a" * 64], capture_output=True, text=True)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(json.loads(result.stdout)["category"], "blocked")
            self.assertFalse((workspace / "run.json").exists())

    def test_writer_preserves_invalid_and_linked_records(self):
        fd = module.private_directory(str(self.workspace))
        self.addCleanup(os.close, fd)
        record = self.workspace / "run.json"
        record.write_text('{"invalid": true}')
        record.chmod(0o600)
        with self.assertRaises(FileExistsError):
            module.create_run(fd, sample())
        self.assertEqual(record.read_text(), '{"invalid": true}')
        record.unlink()
        target = Path(self.tmp.name) / "target-record"
        target.write_text("do not replace")
        target.chmod(0o600)
        for make_link in (lambda: record.symlink_to(target), lambda: os.link(target, record)):
            make_link()
            with self.assertRaises((module.WorkspaceError, OSError)):
                module.create_run(fd, sample())
            self.assertEqual(target.read_text(), "do not replace")
            self.assertTrue(record.is_symlink() or record.stat().st_nlink == 2)
            record.unlink()

    def test_existing_binding_and_unresolved_evidence_are_immutable(self):
        fd = module.private_directory(str(self.workspace))
        self.addCleanup(os.close, fd)
        run = sample()
        run["status"] = "blocked"
        run["evidence"]["outcomes"]["sha256:" + "c" * 64]["result"] = "unknown"
        run["evidence"]["outcomes"]["sha256:" + "d" * 64] = {"kind": "ping", "result": "failed"}
        module.create_run(fd, run)
        old = (self.workspace / "run.json").read_bytes()
        for change in ("remove_unknown", "remove_partial", "binding", "identical"):
            candidate = json.loads(json.dumps(run))
            if change == "remove_unknown":
                del candidate["evidence"]["outcomes"]["sha256:" + "c" * 64]
            elif change == "remove_partial":
                del candidate["evidence"]["outcomes"]["sha256:" + "d" * 64]
            elif change == "binding":
                candidate["scopeCandidate"]["scope"] = "sha256:" + "e" * 64
            with self.assertRaises(FileExistsError):
                module.create_run(fd, candidate)
            self.assertEqual((self.workspace / "run.json").read_bytes(), old)

    def test_concurrent_creators_only_one_wins(self):
        fd = module.private_directory(str(self.workspace))
        self.addCleanup(os.close, fd)
        barrier = threading.Barrier(8)
        successes = []
        failures = []
        def create(index):
            run = sample()
            run["scopeCandidate"]["scope"] = "sha256:" + f"{index:064x}"
            try:
                barrier.wait()
                module.create_run(fd, run)
                successes.append(run)
            except Exception as exc:
                failures.append(exc)
        threads = [threading.Thread(target=create, args=(i,)) for i in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(len(successes), 1)
        self.assertEqual(len(failures), 7)
        self.assertTrue(all(isinstance(exc, FileExistsError) for exc in failures))
        self.assertEqual(module.read_run(fd), successes[0])

    def test_append_history_preserves_unknown_and_binding(self):
        fd = module.private_directory(str(self.workspace))
        self.addCleanup(os.close, fd)
        initial = sample()
        initial["status"] = "blocked"
        initial["evidence"]["outcomes"]["sha256:" + "c" * 64]["result"] = "unknown"
        module.create_run(fd, initial)
        next_run = sample()
        module.append_run(fd, 0, next_run)
        self.assertEqual(module.read_history(fd), [initial, next_run])
        with self.assertRaises(module.WorkspaceError):
            module.append_run(fd, 0, next_run)
        changed = sample()
        changed["scopeCandidate"]["candidate"] = "sha256:" + "f" * 64
        with self.assertRaises(module.WorkspaceError):
            module.append_run(fd, 1, changed)
        (self.workspace / ".lock").touch(mode=0o600)
        status = json.loads(self.run_cli("status").stdout)
        self.assertEqual(status["local_evidence"]["historical_unknown_count"], 1)

    def test_append_failures_and_concurrent_revision(self):
        fd = module.private_directory(str(self.workspace))
        self.addCleanup(os.close, fd)
        module.create_run(fd, sample())
        with mock.patch.object(module.os, "fsync", side_effect=OSError("fail")):
            with self.assertRaises(OSError):
                module.append_run(fd, 0, sample())
        self.assertEqual(len(module.read_history(fd)), 1)
        barrier = threading.Barrier(6)
        successes, failures = [], []
        def append(index):
            run = sample()
            run["evidence"]["reason"] = str(index)
            try:
                barrier.wait()
                module.append_run(fd, 0, run)
                successes.append(run)
            except (FileExistsError, module.WorkspaceError) as exc:
                failures.append(exc)
        threads = [threading.Thread(target=append, args=(i,)) for i in range(6)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(len(successes), 1)
        self.assertEqual(len(failures), 5)
        self.assertEqual(module.read_run(fd), successes[0])
        real_fsync = module.os.fsync
        count = 0
        def fail_directory(descriptor):
            nonlocal count
            count += 1
            if count == 2:
                raise OSError("uncertain durability")
            real_fsync(descriptor)
        with mock.patch.object(module.os, "fsync", side_effect=fail_directory):
            with self.assertRaises(OSError):
                module.append_run(fd, 1, sample())
        self.assertEqual(len(module.read_history(fd)), 3)

    def test_corrupt_or_missing_event_blocks(self):
        fd = module.private_directory(str(self.workspace))
        self.addCleanup(os.close, fd)
        module.create_run(fd, sample())
        module.append_run(fd, 0, sample())
        module.append_run(fd, 1, sample())
        (self.workspace / "event-00000001.json").unlink()
        with self.assertRaises(module.WorkspaceError):
            module.read_history(fd)

    def test_interruption_between_link_and_unlink_blocks(self):
        for is_append in (False, True):
            with self.subTest(append=is_append), tempfile.TemporaryDirectory() as directory:
                fd = module.private_directory(directory)
                try:
                    if is_append:
                        module.create_run(fd, sample())
                    real_unlink = module.os.unlink
                    def interrupted(name, *args, **kwargs):
                        if name.startswith(".run-") or name.startswith(".event-"):
                            raise OSError("simulated interruption")
                        return real_unlink(name, *args, **kwargs)
                    with mock.patch.object(module.os, "unlink", side_effect=interrupted):
                        with self.assertRaises(OSError):
                            if is_append:
                                module.append_run(fd, 0, sample())
                            else:
                                module.create_run(fd, sample())
                    with self.assertRaises(module.WorkspaceError):
                        module.read_history(fd)
                    temp = next(name for name in os.listdir(fd) if name.startswith(".event-" if is_append else ".run-"))
                    final = "event-00000001.json" if is_append else "run.json"
                    self.assertEqual(os.stat(temp, dir_fd=fd).st_ino, os.stat(final, dir_fd=fd).st_ino)
                finally:
                    os.close(fd)

    def test_deep_json_returns_sanitized_blocked(self):
        lock = self.workspace / ".lock"
        lock.touch(mode=0o600)
        record = self.workspace / "run.json"
        record.write_text("[" * 2000 + "]" * 2000)
        record.chmod(0o600)
        for command in ("status", "inspect"):
            result = self.run_cli(command)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(json.loads(result.stderr)["category"], "blocked")
            self.assertNotIn("Traceback", result.stderr)


if __name__ == "__main__":
    unittest.main()
