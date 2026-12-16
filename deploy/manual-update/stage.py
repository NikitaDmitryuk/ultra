#!/usr/bin/env python3
"""Receive and verify an inactive manual-update bundle on one Ultra node."""

import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile


ROOT = Path("/var/lib/ultra-update")
MAX_CHUNK = 2 * 1024 * 1024
MAX_FILE_SIZE = 128 * 1024 * 1024
HELPER = "activate.py"


class StageError(Exception):
    pass


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def regular(path):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022:
        raise StageError("expected root-owned regular file without group/other writes")
    return info


def digest(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def manifest_for(stage_id, role, hashes):
    names = {"ultra-relay", "ultra-bot"} if role == "bridge" else {"ultra-relay"}
    allowed_sets = [names, names | {"ultra-install"}] if role == "bridge" else [names]
    if role not in {"bridge", "exit"} or not isinstance(hashes, dict) or set(hashes) not in allowed_sets:
        raise StageError("invalid role or binary list")
    if any(not isinstance(value, str) or not re.fullmatch(r"[a-f0-9]{64}", value)
           for value in hashes.values()):
        raise StageError("invalid binary SHA-256")
    return {"schema": 1, "id": stage_id, "role": role,
            "sha256": dict(sorted(hashes.items()))}


class Stager:
    def __init__(self, root=ROOT):
        self.root = Path(root)

    def _stage(self, stage_id):
        if not re.fullmatch(r"[a-f0-9]{40}|[a-f0-9]{64}", stage_id):
            raise StageError("id must be a full lowercase Git commit hash")
        return self.root / stage_id

    def _check_root(self):
        info = self.root.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise StageError("staging root must be a root-owned private directory")

    def _ensure_root(self):
        if self.root.exists() or self.root.is_symlink():
            self._check_root()
            return
        if self.root != Path("/var/lib/ultra-update"):
            raise StageError("only begin may create the production staging root")
        for parent in (Path("/"), Path("/var"), Path("/var/lib")):
            info = parent.lstat()
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
                raise StageError("staging ancestors must be root-owned and not group/other writable")
        self.root.mkdir(mode=0o700)
        sync_directory(self.root.parent)
        self._check_root()

    def _read_json(self, path):
        regular(path)
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (ValueError, UnicodeError) as error:
            raise StageError("invalid staging metadata") from error

    def _state(self, stage):
        state_path = stage / "staging.json"
        if not state_path.exists():
            raise StageError("stage has not been initialized")
        state = self._read_json(state_path)
        if set(state) != {"manifest", "phase", "activate_sha256"}:
            raise StageError("invalid staging state")
        if state["phase"] not in {"receiving", "sealed"}:
            raise StageError("invalid staging phase")
        try:
            manifest = state["manifest"]
            canonical = manifest_for(manifest["id"], manifest["role"], manifest["sha256"])
        except (KeyError, TypeError, StageError) as error:
            raise StageError("invalid staged manifest") from error
        if manifest != canonical or manifest["id"] != stage.name:
            raise StageError("staged manifest identity is inconsistent")
        helper_digest = state["activate_sha256"]
        if state["phase"] == "receiving" and helper_digest is not None:
            raise StageError("invalid receiving state")
        if state["phase"] == "sealed" and (
                not isinstance(helper_digest, str) or not re.fullmatch(r"[a-f0-9]{64}", helper_digest)):
            raise StageError("invalid sealed state")
        published_manifest = self._read_json(stage / "manifest.json")
        if published_manifest != manifest:
            raise StageError("published manifest differs from staging state")
        return state

    def _snapshot(self, stage, state):
        expected = set(state["manifest"]["sha256"]) | {HELPER}
        offsets = {}
        for name in sorted(expected):
            path = stage / name
            if path.exists() or path.is_symlink():
                info = regular(path)
                offsets[name] = info.st_size
            else:
                offsets[name] = 0
        return {"id": state["manifest"]["id"], "phase": state["phase"],
                "manifest": state["manifest"], "offsets": offsets,
                "sha256": ({name: digest(stage / name) for name in sorted(expected)
                            if offsets[name] > 0} if state["phase"] == "sealed" else {})}

    def begin(self, stage_id, role, hashes):
        self._check_root()
        manifest = manifest_for(stage_id, role, hashes)
        stage = self._stage(stage_id)
        if stage.exists() or stage.is_symlink():
            self._check_stage(stage)
            state_path = stage / "staging.json"
            if state_path.exists():
                state = self._state(stage)
                if state["manifest"] != manifest:
                    raise StageError("stage already exists with a different manifest")
                if state["phase"] == "receiving":
                    self._cleanup_temps(stage)
                return self._snapshot(stage, state)
            self._cleanup_temps(stage)
            names = {path.name for path in stage.iterdir()}
            if not names <= {"manifest.json"}:
                raise StageError("uninitialized stage contains unexpected files")
            manifest_path = stage / "manifest.json"
            if manifest_path.exists():
                try:
                    existing = self._read_json(manifest_path)
                except (OSError, StageError):
                    existing = None
                if existing is not None and existing != manifest:
                    raise StageError("stage already exists with a different manifest")
                manifest_path.unlink(missing_ok=True)
            self._write_json(manifest_path, manifest)
        else:
            stage.mkdir(mode=0o700)
            self._write_json(stage / "manifest.json", manifest)
        self._write_json(stage / "staging.json", {
            "manifest": manifest, "phase": "receiving", "activate_sha256": None,
        }, exclusive=True)
        sync_directory(stage)
        sync_directory(self.root)
        return self._snapshot(stage, self._state(stage))

    def _check_stage(self, stage):
        info = stage.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) != 0o700):
            raise StageError("stage must be a root-owned mode 0700 directory")

    def _cleanup_temps(self, stage):
        removed = False
        for path in stage.glob(".staging-*"):
            path.unlink()
            removed = True
        if removed:
            sync_directory(stage)

    def _write_json(self, path, value, exclusive=False):
        fd, temporary_name = tempfile.mkstemp(prefix=".staging-", dir=path.parent)
        temporary = Path(temporary_name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as output:
                json.dump(value, output, sort_keys=True)
                output.write("\n")
                output.flush()
                os.fsync(output.fileno())
            if exclusive:
                os.link(temporary, path, follow_symlinks=False)
            else:
                os.replace(temporary, path)
        finally:
            temporary.unlink(missing_ok=True)

    def query(self, stage_id):
        self._check_root()
        stage = self._stage(stage_id)
        self._check_stage(stage)
        return self._snapshot(stage, self._state(stage))

    def append(self, stage_id, name, offset, length, source):
        self._check_root()
        stage = self._stage(stage_id)
        self._check_stage(stage)
        state = self._state(stage)
        allowed = set(state["manifest"]["sha256"]) | {HELPER}
        if name not in allowed:
            raise StageError("file is not allowed for this role")
        if state["phase"] != "receiving":
            raise StageError("sealed stage is immutable")
        self._cleanup_temps(stage)
        if type(offset) is not int or offset < 0 or type(length) is not int or not 1 <= length <= MAX_CHUNK:
            raise StageError("invalid chunk offset or length")
        path = stage / name
        if path.exists() or path.is_symlink():
            info = regular(path)
            current = info.st_size
            fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW)
        else:
            current = 0
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        if offset != current:
            os.close(fd)
            raise StageError("chunk offset does not match staged file size")
        if current + length > MAX_FILE_SIZE:
            os.close(fd)
            raise StageError("staged file exceeds the maximum size")
        written = 0
        try:
            while written < length:
                chunk = source.read(min(65536, length - written))
                if not chunk:
                    raise StageError("stdin ended before the requested chunk length")
                view = memoryview(chunk)
                while view:
                    count = os.write(fd, view)
                    view = view[count:]
                written += len(chunk)
            if source.read(1):
                raise StageError("stdin contains bytes beyond the requested chunk length")
            os.fsync(fd)
        finally:
            os.close(fd)
        return self._snapshot(stage, state)

    def seal(self, stage_id, helper_sha256):
        self._check_root()
        if not isinstance(helper_sha256, str) or not re.fullmatch(r"[a-f0-9]{64}", helper_sha256):
            raise StageError("invalid trusted activate.py SHA-256")
        stage = self._stage(stage_id)
        self._check_stage(stage)
        state = self._state(stage)
        if state["phase"] == "sealed":
            if state["activate_sha256"] != helper_sha256:
                raise StageError("sealed stage cannot be resealed with a different helper")
            return self._snapshot(stage, state)
        self._cleanup_temps(stage)
        manifest = state["manifest"]
        allowed = set(manifest["sha256"]) | {HELPER, "manifest.json", "staging.json"}
        if {path.name for path in stage.iterdir()} != allowed:
            raise StageError("staged files do not match the canonical file set")
        for name, expected in manifest["sha256"].items():
            path = stage / name
            regular(path)
            if digest(path) != expected:
                raise StageError("staged binary checksum mismatch: " + name)
            os.chmod(path, 0o755, follow_symlinks=False)
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        helper = stage / HELPER
        regular(helper)
        if digest(helper) != helper_sha256:
            raise StageError("trusted activate.py checksum mismatch")
        os.chmod(helper, 0o755, follow_symlinks=False)
        helper_fd = os.open(helper, os.O_RDONLY | os.O_NOFOLLOW)
        try:
            os.fsync(helper_fd)
        finally:
            os.close(helper_fd)
        state["phase"] = "sealed"
        state["activate_sha256"] = helper_sha256
        self._write_json(stage / "staging.json", state)
        sync_directory(stage)
        return self._snapshot(stage, state)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    begin = commands.add_parser("begin")
    begin.add_argument("--id", required=True)
    begin.add_argument("--role", required=True, choices=("bridge", "exit"))
    begin.add_argument("--sha256", required=True, help="JSON object mapping binary names to SHA-256")
    query = commands.add_parser("query")
    query.add_argument("--id", required=True)
    append = commands.add_parser("append")
    append.add_argument("--id", required=True)
    append.add_argument("--name", required=True)
    append.add_argument("--offset", required=True, type=int)
    append.add_argument("--length", required=True, type=int)
    seal = commands.add_parser("seal")
    seal.add_argument("--id", required=True)
    seal.add_argument("--activate-sha256", required=True)
    args = parser.parse_args()
    if os.geteuid() != 0:
        parser.error("must run as root on the selected node")
    try:
        stager = Stager(ROOT)
        if args.action == "begin":
            stager._ensure_root()
        else:
            stager._check_root()
        lock_path = ROOT / "stage.lock"
        read_only = args.action == "query"
        flags = (os.O_RDONLY if read_only else os.O_RDWR) | os.O_NOFOLLOW
        if args.action == "begin":
            flags |= os.O_CREAT
        lock_fd = os.open(lock_path, flags, 0o600)
        lock_info = os.fstat(lock_fd)
        if (not stat.S_ISREG(lock_info.st_mode) or lock_info.st_uid != os.geteuid()
                or lock_info.st_mode & 0o022):
            os.close(lock_fd)
            raise StageError("staging lock must be a root-owned regular file")
        with os.fdopen(lock_fd, "r" if read_only else "r+") as lock:
            fcntl.flock(lock, fcntl.LOCK_SH if read_only else fcntl.LOCK_EX)
            if args.action == "begin":
                try:
                    hashes = json.loads(args.sha256)
                except ValueError as error:
                    raise StageError("--sha256 must be a JSON object") from error
                result = stager.begin(args.id, args.role, hashes)
            elif args.action == "query":
                result = stager.query(args.id)
            elif args.action == "append":
                result = stager.append(args.id, args.name, args.offset, args.length, sys.stdin.buffer)
            else:
                result = stager.seal(args.id, args.activate_sha256)
        print(json.dumps(result, sort_keys=True))
        return 0
    except (OSError, ValueError, KeyError, StageError) as error:
        print("ultra-stage: " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
