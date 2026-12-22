#!/usr/bin/env python3
"""Build inactive manual-update bundles from a commit or a worktree snapshot."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[2]
ARCHITECTURES = ("amd64", "arm64")


def git_output(*args, env=None) -> str:
    return subprocess.check_output(["git", *args], cwd=ROOT, env=env, text=True).strip()


def archive_source(revision: str | None, archive: Path) -> dict:
    if revision is not None:
        commit = git_output("rev-parse", "--verify", "--end-of-options", revision + "^{commit}")
        git_output("archive", "-o", str(archive), commit)
        return {"commit": commit}

    objects = Path(git_output("rev-parse", "--path-format=absolute", "--git-path", "objects"))
    local_objects = archive.parent / "objects"
    local_objects.mkdir()
    env = dict(os.environ, GIT_INDEX_FILE=str(archive.parent / "index"),
               GIT_OBJECT_DIRECTORY=str(local_objects), GIT_ALTERNATE_OBJECT_DIRECTORIES=str(objects))
    base = git_output("rev-parse", "HEAD")
    git_output("read-tree", base, env=env)
    git_output("add", "-A", "--", ".", env=env)
    tree = git_output("write-tree", env=env)
    git_output("archive", "-o", str(archive), tree, env=env)
    provenance = hashlib.sha256(f"ultra-worktree-tree-v1:{tree}".encode()).hexdigest()
    return {"commit": provenance, "source_kind": "worktree", "base_commit": base, "source_tree": tree}


def build(revision: str | None, output: Path, architectures: list[str]) -> None:
    if output.exists() or output.is_symlink():
        raise FileExistsError(output)
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".ultra-build-", dir=output.parent) as temp:
        work = Path(temp)
        source = work / "source"
        source.mkdir()
        archive = work / "source.tar"
        release = archive_source(revision, archive)
        subprocess.run(["tar", "-xf", str(archive), "-C", str(source)], check=True)
        direct_ssh_helper = source / "scripts/ssh-direct-socket.py"
        if direct_ssh_helper.is_file():
            release["ssh_direct_helper_sha256"] = hashlib.sha256(direct_ssh_helper.read_bytes()).hexdigest()
        bundle = work / "bundle"
        bundle.mkdir()
        if not (source / "cmd/ultra-schema-max/main.go").is_file():
            raise ValueError("revision lacks runtime schema catalog helper; cannot build a trusted bundle")
        env = dict(os.environ, GOENV="off", GOWORK="off")
        for name in ("GOFLAGS", "GOOS", "GOARCH"):
            env.pop(name, None)
        schema_max = int(subprocess.check_output(
            ["go", "run", "./cmd/ultra-schema-max"], cwd=source, env=env, text=True).strip())
        (bundle / "release.json").write_text(
            json.dumps({**release, "database_schema_max": schema_max}) + "\n",
            encoding="utf-8",
        )
        for arch in architectures:
            binaries = work / arch
            binaries.mkdir()
            env.update(GOOS="linux", GOARCH=arch, CGO_ENABLED="0")
            subprocess.run(
                ["go", "build", "-buildvcs=false", "-trimpath",
                 "-o", str(binaries) + "/", "./cmd/ultra-relay", "./cmd/ultra-bot", "./cmd/ultra-install"],
                cwd=source, env=env, check=True,
            )
            for role, names in (
                ("exit", ("ultra-relay",)),
                ("bridge", ("ultra-relay", "ultra-bot", "ultra-install")),
            ):
                stage = bundle / arch / role
                stage.mkdir(mode=0o700, parents=True)
                digests = {}
                for name in names:
                    shutil.copy2(binaries / name, stage / name)
                    with (stage / name).open("rb") as binary:
                        digests[name] = hashlib.file_digest(binary, "sha256").hexdigest()
                if role == "bridge" and direct_ssh_helper.is_file():
                    shutil.copy2(direct_ssh_helper, stage / "ssh-direct-socket.py")
                (stage / "manifest.json").write_text(
                    json.dumps({"schema": 1, "id": release["commit"], "role": role, "sha256": digests},
                               indent=2, sort_keys=True) + "\n",
                    encoding="utf-8",
                )
        # Reserve the destination, so another run cannot be overwritten.
        output.mkdir(mode=0o700)
        try:
            (bundle / "release.json").rename(output / "release.json")
            for arch in architectures:
                (bundle / arch).rename(output / arch)
        except OSError:
            shutil.rmtree(output)
            raise


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--revision", help="Git commit, branch or tag")
    source.add_argument("--worktree", action="store_true", help="snapshot current sources for preparation only")
    parser.add_argument("--output", required=True, type=Path, help="new bundle directory")
    parser.add_argument("--arch", action="append", choices=ARCHITECTURES,
                        help="select Linux architecture, repeatable; defaults to both")
    args = parser.parse_args()
    try:
        build(args.revision, args.output.absolute(), sorted(set(args.arch or ARCHITECTURES)))
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"manual-update build: {error}\n")


if __name__ == "__main__":
    main()
