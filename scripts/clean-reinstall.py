#!/usr/bin/env python3
"""Fail-closed local interface for the clean reinstall workflow."""

import argparse
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile


STATUSES = frozenset(("prepared", "inspected", "maintenance", "isolated",
                      "vpn-installed", "vpn-verified", "publication-verified",
                      "complete", "blocked"))
BLOCKED = 2
PARTIAL = 3
VERIFICATION_FAILED = 4


class WorkspaceError(Exception):
    pass


def private_directory(path):
    # Open each component without following symlinks; only the workspace itself
    # must be private, since its ancestors may be shared directories.
    parts = os.path.abspath(path).split(os.sep)
    fd = os.open(os.sep, os.O_RDONLY | os.O_DIRECTORY)
    try:
        for part in filter(None, parts):
            next_fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                              dir_fd=fd)
            os.close(fd)
            fd = next_fd
        info = os.fstat(fd)
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise WorkspaceError("workspace must be owned by the current user and mode 0700")
        return fd
    except BaseException:
        os.close(fd)
        raise


def private_file(fd, name, flags, mode=0o600):
    file_fd = os.open(name, flags | os.O_NOFOLLOW | os.O_NONBLOCK, mode, dir_fd=fd)
    info = os.fstat(file_fd)
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
        os.close(file_fd)
        raise WorkspaceError("workspace file is not a private regular file")
    return file_fd


def freeze_unverified_config(workspace_fd, path):
    """Retain an unverified input only; this is not a prepared candidate."""
    parts = list(filter(None, os.path.abspath(path).split(os.sep)))
    if not parts:
        raise WorkspaceError("invalid config path")
    parent = os.open(os.sep, os.O_RDONLY | os.O_DIRECTORY)
    try:
        for part in parts[:-1]:
            next_fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
            os.close(parent)
            parent = next_fd
        source_fd = private_file(parent, parts[-1], os.O_RDONLY)
    finally:
        os.close(parent)
    try:
        before = os.fstat(source_fd)
        with os.fdopen(source_fd, "rb", closefd=False) as source:
            content = source.read(1024 * 1024 + 1)
        after = os.fstat(source_fd)
        if (len(content) > 1024 * 1024 or
                (before.st_size, before.st_mtime_ns, before.st_ctime_ns) !=
                (after.st_size, after.st_mtime_ns, after.st_ctime_ns)):
            raise WorkspaceError("config changed or too large")
    finally:
        os.close(source_fd)
    out_fd, path = tempfile.mkstemp(prefix=".unverified-config-", dir=f"/proc/self/fd/{workspace_fd}")
    name = os.path.basename(path)
    try:
        with os.fdopen(out_fd, "wb") as output:
            os.fchmod(output.fileno(), 0o600)
            output.write(content)
            output.flush()
            os.fsync(output.fileno())
        os.link(name, "unverified-config", src_dir_fd=workspace_fd, dst_dir_fd=workspace_fd,
                follow_symlinks=False)
        os.unlink(name, dir_fd=workspace_fd)
        os.fsync(workspace_fd)
    finally:
        try:
            os.unlink(name, dir_fd=workspace_fd)
        except FileNotFoundError:
            pass


def tracked_head(repo):
    def git(*args):
        return subprocess.run(["git", "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null", *args], cwd=repo, check=True, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL).stdout
    commit = git("rev-parse", "--verify", "HEAD^{commit}").decode("ascii").strip()
    if not re.fullmatch(r"[0-9a-f]{40,64}", commit) or git("status", "--porcelain", "--untracked-files=no"):
        raise WorkspaceError("tracked source is not clean")
    committed = git("show", commit + ":scripts/clean-reinstall.py")
    if committed != Path(__file__).read_bytes():
        raise WorkspaceError("prepare program differs from committed source")
    return commit


def offline_build(repo, root, commit, version):
    # The existing builder can download dependencies; no trusted network sandbox
    # is available here. Never silently fall back to a pre-existing release.
    raise WorkspaceError("offline build isolation unavailable")


def local_installer(command, cwd):
    subprocess.run(command, cwd=cwd, check=True, stdin=subprocess.DEVNULL,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def prepare_candidate(fd, config, repo, *, head=tracked_head, build=offline_build,
                      invoke=local_installer, verify=None):
    """Build in a fresh private stage; publication is not scope approval."""
    commit = head(repo)
    version = "v0.0." + str(int(commit, 16))
    with tempfile.TemporaryDirectory(prefix=".prepare-", dir=f"/proc/self/fd/{fd}") as stage_name:
        stage = Path(stage_name).resolve(strict=True)
        stage_fd = os.open(stage_name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            freeze_unverified_config(stage_fd, config)
        finally:
            os.close(stage_fd)
        bundle = Path(build(repo, stage, commit, version))
        if bundle.parent != stage or bundle.is_symlink() or not bundle.is_dir():
            raise WorkspaceError("invalid fresh bundle")
        if verify is None:
            spec = importlib.util.spec_from_file_location("manual_deploy_verify", repo / "scripts/manual-deploy.py")
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            verify = module.verify_bundle
        verify(repo, bundle, commit, version)
        # verify_bundle reopens mutable paths, including the manifest; it does not
        # return an authenticated snapshot suitable for authorizing execution.
        raise WorkspaceError("verified installer execution binding unavailable")


def read_base(fd):
    try:
        record_fd = private_file(fd, "run.json", os.O_RDONLY)
    except FileNotFoundError:
        return None
    with os.fdopen(record_fd, "rb") as record:
        raw = record.read(1024 * 1024 + 1)
    if len(raw) > 1024 * 1024:
        raise WorkspaceError("record too large")
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise WorkspaceError("duplicate record key")
            result[key] = value
        return result
    data = json.loads(raw, object_pairs_hook=unique)
    validate_run(data)
    return data


def record_hash(run):
    return hashlib.sha256(json.dumps(run, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode()).hexdigest()


def read_history(fd):
    base = read_base(fd)
    names = sorted(name for name in os.listdir(fd) if name.startswith("event-"))
    if len(names) > 4096 or (names and base is None):
        raise WorkspaceError("invalid event history")
    history = [] if base is None else [base]
    for index, name in enumerate(names, 1):
        if name != f"event-{index:08d}.json":
            raise WorkspaceError("incomplete event history")
        event_fd = private_file(fd, name, os.O_RDONLY)
        with os.fdopen(event_fd, "rb") as source:
            raw = source.read(1024 * 1024 + 1)
        if len(raw) > 1024 * 1024:
            raise WorkspaceError("event too large")
        def unique(pairs):
            result = {}
            for key, value in pairs:
                if key in result:
                    raise WorkspaceError("duplicate event key")
                result[key] = value
            return result
        event = json.loads(raw, object_pairs_hook=unique)
        if (not isinstance(event, dict) or set(event) != {"previous", "run"}
                or event["previous"] != record_hash(history[-1])):
            raise WorkspaceError("invalid event chain")
        validate_run(event["run"])
        if event["run"]["scopeCandidate"] != base["scopeCandidate"]:
            raise WorkspaceError("binding changed")
        history.append(event["run"])
    return history


def read_run(fd):
    history = read_history(fd)
    return history[-1] if history else None


def validate_run(run):
    """Validate the deliberately narrow version-1 local record format.

    Digests reference separately retained private inputs; they do not certify them.
    Values reported outward are limited to fixed enums and aggregate counts.
    """
    def require(condition):
        if not condition:
            raise WorkspaceError("invalid or unsupported local record")

    def digest(value):
        return isinstance(value, str) and re.fullmatch(r"sha256:[0-9a-f]{64}", value) is not None

    require(isinstance(run, dict) and set(run) == {"scopeCandidate", "status", "evidence"})
    binding = run["scopeCandidate"]
    require(binding is None or (isinstance(binding, dict) and
            set(binding) == {"scope", "candidate"} and digest(binding["scope"]) and digest(binding["candidate"])))
    require(isinstance(run["status"], str) and run["status"] in STATUSES)
    require(binding is not None or run["status"] == "blocked")
    evidence = run["evidence"]
    require(isinstance(evidence, dict) and set(evidence) == {"step", "reason", "outcomes"})
    require(isinstance(evidence["step"], str) and evidence["step"] in ("prepare", "inspect", "apply", "verify", "publish"))
    require(isinstance(evidence["reason"], str) and len(evidence["reason"]) <= 4096)
    outcomes = evidence["outcomes"]
    require(isinstance(outcomes, dict) and len(outcomes) <= 4096)
    for key, outcome in outcomes.items():
        require(digest(key) and isinstance(outcome, dict) and set(outcome) == {"kind", "result"})
        require(isinstance(outcome["kind"], str) and outcome["kind"] in ("vpn", "ping", "schema", "identity", "config", "automation"))
        require(isinstance(outcome["result"], str) and outcome["result"] in ("verified", "failed", "unknown", "not-requested"))


def create_run(fd, run):
    """Create one immutable record; any successor requires a future safe protocol.

    Atomic create-if-absent avoids relying on a caller-held workspace lock. A
    failed directory fsync after linking leaves creation durability uncertain.
    """
    validate_run(run)
    # tempfile uses the already-open directory via /proc, avoiding pathname swaps.
    temp_fd, path = tempfile.mkstemp(prefix=".run-", dir=f"/proc/self/fd/{fd}")
    name = os.path.basename(path)
    try:
        with os.fdopen(temp_fd, "w", encoding="utf-8") as record:
            json.dump(run, record, sort_keys=True)
            record.write("\n")
            record.flush()
            os.fsync(record.fileno())
        os.link(name, "run.json", src_dir_fd=fd, dst_dir_fd=fd, follow_symlinks=False)
        os.unlink(name, dir_fd=fd)
        os.fsync(fd)
    finally:
        try:
            os.unlink(name, dir_fd=fd)
        except FileNotFoundError:
            pass


def append_run(fd, expected_revision, run):
    """Append a whole typed observation, preserving every prior observation.

    The revision is a compare-and-create guard, not authorization to act on a
    scope. Concurrent writers for one workspace cannot replace each other.
    A crash between link and unlink may leave two links and blocks reads; an
    operator must preserve and inspect both files before any manual recovery.
    Without an independent durable head, suffix loss is not detectable; this
    local history is not an authorization or proof of complete evidence.
    """
    validate_run(run)
    history = read_history(fd)
    if (not history or type(expected_revision) is not int or expected_revision != len(history) - 1
            or len(history) > 4096 or run["scopeCandidate"] != history[0]["scopeCandidate"]):
        raise WorkspaceError("stale revision or changed binding")
    event = {"previous": record_hash(history[-1]), "run": run}
    temp_fd, path = tempfile.mkstemp(prefix=".event-", dir=f"/proc/self/fd/{fd}")
    name = os.path.basename(path)
    try:
        with os.fdopen(temp_fd, "w", encoding="utf-8") as record:
            json.dump(event, record, sort_keys=True)
            record.write("\n")
            record.flush()
            os.fsync(record.fileno())
        os.link(name, f"event-{len(history):08d}.json", src_dir_fd=fd, dst_dir_fd=fd, follow_symlinks=False)
        os.unlink(name, dir_fd=fd)
        os.fsync(fd)
    finally:
        try:
            os.unlink(name, dir_fd=fd)
        except FileNotFoundError:
            pass


class SafeParser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(BLOCKED, '{"category": "blocked", "reason": "invalid command or arguments"}\n')


def parser():
    cli = SafeParser(description="Clean reinstall (not yet operational)", allow_abbrev=False)
    commands = cli.add_subparsers(dest="command", required=True)
    for command in ("prepare", "inspect", "apply", "verify", "publish", "status"):
        sub = commands.add_parser(command, allow_abbrev=False)
        sub.add_argument("--workspace", required=True, help="existing private directory (mode 0700)")
        if command == "prepare":
            sub.add_argument("--config", required=True)
            sub.add_argument("--candidate", required=True)
        if command in ("apply", "publish"):
            sub.add_argument("--approve-scope", required=True, metavar="SCOPE_DIGEST")
    return cli


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        fd = private_directory(args.workspace)
        try:
            if args.command == "status":
                try:
                    lock_fd = private_file(fd, ".lock", os.O_RDONLY)
                except FileNotFoundError:
                    print(json.dumps({"category": "blocked", "observation": "unknown",
                                      "reason": "no local lock; local evidence unavailable"}))
                    return BLOCKED
            else:
                try:
                    lock_fd = os.open(".lock", os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=fd)
                except FileExistsError:
                    lock_fd = private_file(fd, ".lock", os.O_RDWR)
                else:
                    try:
                        os.fchmod(lock_fd, 0o600)
                    except BaseException:
                        os.close(lock_fd)
                        raise
            try:
                operation = fcntl.LOCK_SH if args.command == "status" else fcntl.LOCK_EX
                fcntl.flock(lock_fd, operation | fcntl.LOCK_NB)
                history = read_history(fd)
                run = history[-1] if history else None
                if args.command == "status":
                    summary = None if run is None else {"status": run["status"],
                              "step": run["evidence"]["step"],
                              "outcome_count": len(run["evidence"]["outcomes"]),
                              "historical_unknown_count": sum(
                                  outcome["result"] == "unknown" for item in history
                                  for outcome in item["evidence"]["outcomes"].values()),
                              "revisions": len(history)}
                    print(json.dumps({"category": "blocked", "local_evidence": summary,
                                      "observation": "unknown", "reason": "live observation not implemented"}))
                    return BLOCKED
                if args.command == "prepare" and not history:
                    prepare_candidate(fd, args.config, Path(__file__).resolve().parents[1])
                if args.command == "inspect":
                    print(json.dumps({"category": "blocked", "status": "blocked",
                                      "reason": "verified candidate unavailable; local inspection not performed"}))
                    return BLOCKED
                print(json.dumps({"category": "blocked", "status": "blocked",
                                  "reason": args.command + " not implemented; no remote action performed"}))
                return BLOCKED
            finally:
                os.close(lock_fd)
        finally:
            os.close(fd)
    except (OSError, ValueError, RecursionError, WorkspaceError, subprocess.SubprocessError):
        print(json.dumps({"category": "blocked", "reason": "workspace, lock, or local record unavailable; inspect locally"}), file=sys.stderr)
        return BLOCKED


if __name__ == "__main__":
    sys.exit(main())
