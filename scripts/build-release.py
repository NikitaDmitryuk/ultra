#!/usr/bin/env python3
"""Build a release from an isolated checkout of the current commit."""
import argparse
import fcntl
import json
import os
from pathlib import Path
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


def build(repo: Path) -> None:
    if not __debug__:
        raise RuntimeError('release validation requires assertions enabled')
    commit = subprocess.check_output(['git', 'rev-parse', '--verify', 'HEAD^{commit}'], cwd=repo, text=True).strip()
    version = os.environ.get('ULTRA_RELEASE_VERSION') or subprocess.check_output(
        ['git', 'describe', '--tags', '--always', commit], cwd=repo, text=True).strip()
    with tempfile.TemporaryDirectory(prefix='ultra-release-') as temporary:
        source = Path(temporary) / 'source'
        subprocess.run(['git', 'clone', '--quiet', '--no-hardlinks', '--no-checkout', str(repo), str(source)], check=True)
        subprocess.run(['git', 'checkout', '--quiet', '--detach', commit], cwd=source, check=True)
        if Path(__file__).read_bytes() != (source / 'scripts/build-release.py').read_bytes():
            raise ValueError('release builder differs from selected commit; commit or restore scripts/build-release.py')
        environment = os.environ.copy()
        environment.update(GOENV='off', GOWORK='off')
        for name in ('GOFLAGS', 'GOOS', 'GOARCH', 'ULTRA_VERIFIED_RUNTIME_DIR'):
            environment.pop(name, None)
        subprocess.run(['python3', '-c',
                        'import runpy, sys; from pathlib import Path; '
                        'runpy.run_path("scripts/build-release.py")["isolated_build"]('
                        'Path.cwd(), Path(sys.argv[1]), sys.argv[2], sys.argv[3])',
                        str(repo), commit, version], cwd=source, env=environment, check=True)


def isolated_build(source, repo, commit, version):
    if not __debug__:
        raise RuntimeError('release validation requires assertions enabled')
    assemble(source, os.environ.copy(), version)
    subprocess.run(['python3', 'scripts/test-release-assets.py', '--dist', 'dist'], cwd=source, env=os.environ, check=True)
    if subprocess.check_output(['git', 'rev-parse', 'HEAD^{commit}'], cwd=source, text=True).strip() != commit:
        raise ValueError('source commit changed during release build')
    if subprocess.check_output(['git', 'status', '--porcelain', '--untracked-files=all'], cwd=source, text=True).strip():
        raise ValueError('source checkout changed during release build')
    manifest = json.loads((source / 'dist/release-manifest.json').read_text())
    if manifest.get('source_commit') != commit:
        raise ValueError('release manifest commit differs from build commit')
    publish(source / 'dist', repo / 'dist', repo / LOCK_NAME)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--ansible-only', action='store_true')
    arguments = parser.parse_args()
    repo = Path(__file__).resolve().parents[1]
    (build_ansible if arguments.ansible_only else build)(repo)
