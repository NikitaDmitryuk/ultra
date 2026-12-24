#!/usr/bin/env python3
"""Build Ansible sources plus checksum-pinned official age archives for offline targets."""
import argparse
import hashlib
import io
import os
from pathlib import Path
import tarfile
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
AGE_VERSION = 'v1.4.0'
AGE_SHA256 = {
    'amd64': '63d2f666efd5456eff86c956449ecb322f2b6eb6c5a5af4714ebb318650867cd',
    'arm64': '2d6f8a8c3eb30f365103993601a71fce71e57eeccf6a4c43c42192f899eab436',
}
SOURCE_ROOTS = ['ansible.cfg', 'requirements.txt', 'controller.py', 'playbooks', 'roles',
                'library', 'callback_plugins', 'module_utils', 'files']


def age_name(architecture):
    return f'age-{AGE_VERSION}-linux-{architecture}.tar.gz'


def bundled_age():
    return {'roles/age/files/' + age_name(arch): digest for arch, digest in AGE_SHA256.items()}


def download_age(architecture):
    cached_directory = os.environ.get('ULTRA_AGE_ARCHIVE_DIR')
    if cached_directory:
        cached = Path(cached_directory) / age_name(architecture)
        if cached.is_symlink() or not cached.is_file():
            raise ValueError('cached official age archive missing: ' + architecture)
        raw = cached.read_bytes()
    else:
        if os.environ.get('ULTRA_BUILD_OFFLINE') == '1':
            raise ValueError('offline build requires ULTRA_AGE_ARCHIVE_DIR')
        url = f'https://github.com/FiloSottile/age/releases/download/{AGE_VERSION}/{age_name(architecture)}'
        with urllib.request.urlopen(url, timeout=120) as response:
            raw = response.read(32 * 1024 * 1024 + 1)
    if len(raw) > 32 * 1024 * 1024 or hashlib.sha256(raw).hexdigest() != AGE_SHA256[architecture]:
        raise ValueError('official age archive checksum mismatch: ' + architecture)
    return raw


def build(output):
    # Verify both downloads before touching the output bundle.
    assets = {'roles/age/files/' + age_name(arch): download_age(arch) for arch in AGE_SHA256}
    source = ROOT / 'deploy/ansible'
    with tarfile.open(output, 'w:gz') as archive:
        for entry in SOURCE_ROOTS:
            path = source / entry
            paths = [path] if path.is_file() else sorted(path.rglob('*'))
            for path in paths:
                if path.is_file() and '__pycache__' not in path.parts and path.suffix != '.pyc':
                    name = path.relative_to(source).as_posix()
                    if name in assets:
                        raise ValueError('bundled age archive must not shadow a source file')
                    archive.add(path, arcname=name, recursive=False)
        for name, raw in assets.items():
            member = tarfile.TarInfo(name)
            member.size = len(raw)
            member.mode = 0o644
            archive.addfile(member, io.BytesIO(raw))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    build(args.output)


if __name__ == '__main__':
    main()
