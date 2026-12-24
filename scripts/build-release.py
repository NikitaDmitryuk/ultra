#!/usr/bin/env python3
"""Build a release from an isolated checkout of the current commit."""
import argparse
import ctypes
import fcntl
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

ASSETS = [f'ultra-{app}-linux-{arch}' for arch in ('amd64', 'arm64')
          for app in ('relay', 'install', 'bot', 'client')] + [
    'ultra-recovery.tar.gz', 'mobile-bootstrap.sh', 'ssh-direct-socket.py',
    'ultra-ansible.tar.gz', 'ultra-ansible-runtime-linux-amd64.tar.gz',
    'ultra-ansible-runtime-linux-arm64.tar.gz']
ANSIBLE_ASSETS = ASSETS[-3:]
MANIFEST = 'release-manifest.json'
CHECKSUMS = 'checksums.txt'
LOCK_NAME = '.release-publish.lock'


def mount_table():
    mounts = []
    with open('/proc/self/mountinfo') as stream:
        for line in stream:
            fields = line.split()
            if len(fields) < 10 or '-' not in fields:
                raise ValueError('invalid mount table')
            def unescape(value):
                return re.sub(r'\\([0-7]{3})', lambda m: chr(int(m[1], 8)), value)
            mountpoint = Path(unescape(fields[4]))
            mounts.append((fields[2], Path(unescape(fields[3])), mountpoint))
    return mounts


def filesystem_location(path, mounts):
    path = path.resolve(strict=True)
    matches = [(len(mountpoint.parts), device, root, mountpoint) for device, root, mountpoint in mounts
               if path == mountpoint or path.is_relative_to(mountpoint)]
    if not matches:
        raise ValueError('cannot identify staging filesystem')
    depth = max(item[0] for item in matches)
    most_specific = [item for item in matches if item[0] == depth]
    if len(most_specific) != 1:
        raise ValueError('stacked mounts are unsupported')
    _, device, root, mountpoint = most_specific[0]
    return device, root / path.relative_to(mountpoint)


def offline_paths(repo, age_dir, wheels_dir, go_cache, staging):
    if not all((age_dir, wheels_dir, go_cache, staging)):
        raise ValueError('offline build requires age, wheels, Go module cache and new staging directory')
    inputs = []
    for directory in (age_dir, wheels_dir, go_cache):
        if directory.is_symlink() or not directory.is_dir():
            raise ValueError('offline input directory must exist and not be a symlink')
        inputs.append(directory.resolve(strict=True))
    parent = staging.parent.resolve(strict=True)
    target = parent / staging.name
    if os.path.lexists(target):
        raise ValueError('offline staging already exists')
    mounts = mount_table()
    for protected in (repo.resolve(), *inputs):
        if any(mountpoint != protected and mountpoint.is_relative_to(protected)
               for _, _, mountpoint in mounts):
            raise ValueError('nested mount in repository or input is unsupported')
        if target == protected or target.is_relative_to(protected) or protected.is_relative_to(target):
            raise ValueError('offline staging overlaps repository or input')
        device, location = filesystem_location(parent, mounts)
        other_device, other = filesystem_location(protected, mounts)
        candidate = location / staging.name
        if device == other_device and (candidate == other or candidate.is_relative_to(other) or other.is_relative_to(candidate)):
            raise ValueError('offline staging overlaps repository or input filesystem')
    return (*inputs, target)


def offline_git_env(home):
    # Do not inherit Git config injection, templates, alternate object stores, or hooks.
    return {'PATH': os.defpath, 'HOME': str(home), 'GIT_CONFIG_NOSYSTEM': '1',
            'GIT_CONFIG_GLOBAL': os.devnull, 'GIT_TEMPLATE_DIR': str(home),
            'GIT_CONFIG_COUNT': '2', 'GIT_CONFIG_KEY_0': 'core.hooksPath',
            'GIT_CONFIG_VALUE_0': os.devnull, 'GIT_CONFIG_KEY_1': 'protocol.file.allow',
            'GIT_CONFIG_VALUE_1': 'always', 'GIT_NO_REPLACE_OBJECTS': '1',
            'GIT_TERMINAL_PROMPT': '0', 'GIT_NO_LAZY_FETCH': '1'}


def rename_noreplace(source, target):
    libc = ctypes.CDLL(None, use_errno=True)
    rename = libc.renameat2
    rename.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
    if rename(-100, os.fsencode(source), -100, os.fsencode(target), 1):
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error), str(target))


def snapshot_cache(source, destination):
    for root, directories, files in os.walk(source, followlinks=False):
        for name in directories + files:
            path = Path(root) / name
            if path.is_symlink():
                raise ValueError('Go module cache must not contain symlinks')
    shutil.copytree(source, destination, symlinks=True)
    for root, directories, files in os.walk(destination, followlinks=False):
        if any((Path(root) / name).is_symlink() for name in directories + files):
            raise ValueError('Go module cache snapshot contains symlinks')


def assemble(source, environment, version):
    subprocess.run(['make', 'ansible-dist', 'build-client-release', 'build-linux-amd64',
                    'build-install-linux-amd64', 'build-bot-linux-amd64', 'build-linux-arm64',
                    'build-install-linux-arm64', 'build-bot-linux-arm64'], cwd=source, env=environment, check=True)
    dist = source / 'dist'
    for name in ASSETS[:8]:
        shutil.copy2(source / name, dist / name)
    for name, origin in [('mobile-bootstrap.sh', 'deploy/mobile-bootstrap.sh'),
                         ('ssh-direct-socket.py', 'scripts/ssh-direct-socket.py')]:
        shutil.copy2(source / origin, dist / name)
    recovery = source / 'deploy/recovery'
    names = sorted(path.name for path in recovery.iterdir() if path.is_file()
                   and (path.suffix in ('.py', '.service', '.timer') or path.name == 'ssh_policy.json')
                   and not path.name.startswith(('test_', 'vm_', 'test-')))
    subprocess.run(['tar', '-czf', str(dist / 'ultra-recovery.tar.gz'), '-C', str(recovery), *names], check=True)
    with (dist / 'checksums.txt').open('w') as checksums:
        subprocess.run(['sha256sum', *ASSETS], cwd=dist, stdout=checksums, check=True)
    subprocess.run(['bash', 'scripts/build-release-manifest.sh', 'dist', version], cwd=source, env=environment, check=True)


def sync_directory(directory):
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def publish(source_dist, destination, lock_path, *, ansible_only=False):
    assets = list(source_dist.iterdir())
    expected = set(ANSIBLE_ASSETS if ansible_only else ASSETS + [CHECKSUMS, MANIFEST])
    if {asset.name for asset in assets} != expected:
        raise ValueError('unexpected release inventory')
    for asset in assets:
        if not asset.is_file() or asset.is_symlink():
            raise ValueError('unexpected release asset')
    with lock_path.open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if destination.is_symlink():
            raise ValueError('release destination must not be a symlink')
        destination.mkdir(exist_ok=True)
        if ansible_only:
            protected = set(ASSETS) - set(ANSIBLE_ASSETS)
            protected.update((MANIFEST, CHECKSUMS, MANIFEST + '.minisig', CHECKSUMS + '.minisig'))
            if any(os.path.lexists(destination / name) for name in protected):
                raise ValueError('cannot publish ansible-only assets over a full or incomplete release; use a separate checkout or remove the release explicitly')
        for stale in destination.glob('.release-stage-*'):
            if stale.is_dir() and not stale.is_symlink():
                shutil.rmtree(stale)
        # Stage and flush the whole set before invalidating existing metadata.
        # Individual renames are atomic; the set is deliberately not.
        with tempfile.TemporaryDirectory(dir=destination, prefix='.release-stage-') as temporary:
            staged = Path(temporary)
            for asset in assets:
                with (staged / asset.name).open('wb') as output, asset.open('rb') as source_asset:
                    shutil.copyfileobj(source_asset, output)
                    output.flush()
                    shutil.copymode(asset, staged / asset.name)
                    os.fsync(output.fileno())
            sync_directory(staged)
            for name in (MANIFEST, MANIFEST + '.minisig', CHECKSUMS + '.minisig', CHECKSUMS):
                (destination / name).unlink(missing_ok=True)
            sync_directory(destination)
            for name in sorted(expected - {MANIFEST, CHECKSUMS}):
                os.replace(staged / name, destination / name)
            if not ansible_only:
                os.replace(staged / CHECKSUMS, destination / CHECKSUMS)
                sync_directory(destination)
                os.replace(staged / MANIFEST, destination / MANIFEST)
            sync_directory(destination)


def build_ansible(repo):
    with tempfile.TemporaryDirectory(prefix='ultra-ansible-') as temporary:
        source = Path(temporary)
        subprocess.run(['python3', 'scripts/build-ansible-bundle.py', '--output',
                        str(source / ANSIBLE_ASSETS[0])], cwd=repo, check=True)
        for arch, name in zip(('amd64', 'arm64'), ANSIBLE_ASSETS[1:]):
            subprocess.run(['python3', 'scripts/manual-deploy-runtime.py', '--architecture', arch,
                            '--output', str(source / name)], cwd=repo, check=True)
        publish(source, repo / 'dist', repo / LOCK_NAME, ansible_only=True)


def build(repo: Path, *, offline=False, age_dir=None, wheels_dir=None, go_cache=None, staging=None) -> None:
    if not __debug__:
        raise RuntimeError('release validation requires assertions enabled')
    if offline:
        age_dir, wheels_dir, go_cache, staging = offline_paths(repo, age_dir, wheels_dir, go_cache, staging)
    with tempfile.TemporaryDirectory(prefix='ultra-release-') as temporary:
        root = Path(temporary)
        git_env = offline_git_env(root) if offline else None
        if offline:
            # Older Git versions may silently ignore GIT_NO_LAZY_FETCH.
            subprocess.run(['git', '--no-lazy-fetch', '--version'], cwd=root, env=git_env,
                           check=True, stdout=subprocess.DEVNULL)
        commit = subprocess.check_output(['git', 'rev-parse', '--verify', 'HEAD^{commit}'], cwd=repo, env=git_env, text=True).strip()
        version = os.environ.get('ULTRA_RELEASE_VERSION') or subprocess.check_output(
            ['git', 'describe', '--tags', '--always', commit], cwd=repo, env=git_env, text=True).strip()
        source = root / 'source'
        clone = ['git', 'clone', '--quiet', '--no-hardlinks', '--no-checkout']
        if offline:
            clone.append('--local')
        subprocess.run(clone + [str(repo.resolve()), str(source)], cwd=root if offline else None, env=git_env, check=True)
        subprocess.run(['git', 'checkout', '--quiet', '--detach', commit], cwd=source, env=git_env, check=True)
        if Path(__file__).read_bytes() != (source / 'scripts/build-release.py').read_bytes():
            raise ValueError('release builder differs from selected commit; commit or restore scripts/build-release.py')
        environment = (offline_git_env(root) if offline else os.environ.copy())
        if offline:
            environment['PATH'] = os.environ.get('PATH', os.defpath)
        environment.update(GOENV='off', GOWORK='off')
        for name in ('GOFLAGS', 'GOOS', 'GOARCH', 'ULTRA_VERIFIED_RUNTIME_DIR'):
            environment.pop(name, None)
        if offline:
            cache_snapshot = root / 'gomodcache'
            snapshot_cache(go_cache, cache_snapshot)
            environment.update(ULTRA_BUILD_OFFLINE='1', ULTRA_AGE_ARCHIVE_DIR=str(age_dir.resolve()),
                               ULTRA_OFFLINE_WHEELS=str(wheels_dir.resolve()), GOMODCACHE=str(cache_snapshot),
                               GOPROXY='off', GOSUMDB='off', GOTOOLCHAIN='local', GOCACHE=str(root / 'gocache'))
        else:
            environment.pop('ULTRA_BUILD_OFFLINE', None)
        output = root / 'output' if offline else None
        if output:
            output.mkdir(mode=0o700)
        subprocess.run(['python3', '-c',
                        'import runpy, sys; from pathlib import Path; '
                        'runpy.run_path("scripts/build-release.py")["isolated_build"]('
                        'Path.cwd(), Path(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4])',
                        str(repo), commit, version, str(output) if offline else ''], cwd=source, env=environment, check=True)
        if offline:
            # Copy into a private sibling first; atomically publish only a complete inventory.
            with tempfile.TemporaryDirectory(prefix='.ultra-offline-', dir=staging.parent) as parent:
                candidate = Path(parent) / 'candidate'
                candidate.mkdir(mode=0o700)
                stage_offline(output, candidate)
                rename_noreplace(candidate, staging)


def isolated_build(source, repo, commit, version, staging=''):
    if not __debug__:
        raise RuntimeError('release validation requires assertions enabled')
    if staging:
        subprocess.run(['go', 'mod', 'verify'], cwd=source, env=os.environ, check=True)
    assemble(source, os.environ.copy(), version)
    subprocess.run(['python3', 'scripts/test-release-assets.py', '--dist', 'dist'], cwd=source, env=os.environ, check=True)
    if subprocess.check_output(['git', 'rev-parse', 'HEAD^{commit}'], cwd=source, text=True).strip() != commit:
        raise ValueError('source commit changed during release build')
    if subprocess.check_output(['git', 'status', '--porcelain', '--untracked-files=all'], cwd=source, text=True).strip():
        raise ValueError('source checkout changed during release build')
    manifest = json.loads((source / 'dist/release-manifest.json').read_text())
    if manifest.get('source_commit') != commit:
        raise ValueError('release manifest commit differs from build commit')
    if staging:
        stage_offline(source / 'dist', Path(staging))
    else:
        publish(source / 'dist', repo / 'dist', repo / LOCK_NAME)


def stage_offline(source_dist, staging):
    expected = set(ASSETS + [CHECKSUMS, MANIFEST])
    assets = list(source_dist.iterdir())
    if {asset.name for asset in assets} != expected or any(asset.is_symlink() or not asset.is_file() for asset in assets):
        raise ValueError('unexpected release inventory')
    try:
        for name in sorted(expected - {MANIFEST}):
            shutil.copy2(source_dist / name, staging / name)
        shutil.copy2(source_dist / MANIFEST, staging / (MANIFEST + '.partial'))
        os.replace(staging / (MANIFEST + '.partial'), staging / MANIFEST)
    except BaseException:
        (staging / MANIFEST).unlink(missing_ok=True)
        (staging / (MANIFEST + '.partial')).unlink(missing_ok=True)
        raise


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--ansible-only', action='store_true')
    parser.add_argument('--offline', action='store_true')
    parser.add_argument('--age-dir', type=Path)
    parser.add_argument('--wheels-dir', type=Path)
    parser.add_argument('--go-mod-cache', type=Path)
    parser.add_argument('--staging', type=Path)
    arguments = parser.parse_args()
    repo = Path(__file__).resolve().parents[1]
    if arguments.ansible_only:
        if arguments.offline or any((arguments.age_dir, arguments.wheels_dir, arguments.go_mod_cache, arguments.staging)):
            parser.error('offline options require a full release build')
        build_ansible(repo)
    else:
        if not arguments.offline and any((arguments.age_dir, arguments.wheels_dir, arguments.go_mod_cache, arguments.staging)):
            parser.error('offline inputs require --offline')
        build(repo, offline=arguments.offline, age_dir=arguments.age_dir, wheels_dir=arguments.wheels_dir,
              go_cache=arguments.go_mod_cache, staging=arguments.staging)
