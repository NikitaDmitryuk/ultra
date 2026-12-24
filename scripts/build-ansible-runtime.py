#!/usr/bin/env python3
"""Build an offline, hashed Ansible runtime for Linux amd64/arm64 and Python 3.12–3.14."""
import argparse
import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile

PINS = (Path(__file__).resolve().parents[1] / 'deploy/ansible/requirements.txt').read_text().splitlines()


def root_owned(member):
    """Runtime extraction must not inherit the release builder's identity."""
    member.uid = member.gid = 0
    member.uname = member.gname = 'root'
    return member


def build_archive(root, output):
    with tarfile.open(output, 'w:gz') as archive:
        for path in sorted(root.rglob('*')):
            if path.is_file():
                archive.add(path, arcname=str(path.relative_to(root)), recursive=False, filter=root_owned)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--architecture', choices=['amd64', 'arm64'], required=True)
    parser.add_argument('--output', required=True)
    arguments = parser.parse_args()
    offline = os.environ.get('ULTRA_BUILD_OFFLINE') == '1'
    wheel_dir = None
    if offline:
        directory = os.environ.get('ULTRA_OFFLINE_WHEELS')
        if not directory:
            raise ValueError('offline build requires ULTRA_OFFLINE_WHEELS')
        wheel_dir = Path(directory) / arguments.architecture
        lock = wheel_dir / 'SHA256SUMS'
        if wheel_dir.is_symlink() or not wheel_dir.is_dir() or lock.is_symlink() or not lock.is_file():
            raise ValueError('offline wheel directory or SHA256SUMS missing')
        expected = {}
        for line in lock.read_text().splitlines():
            match = re.fullmatch(r'([0-9a-f]{64})  ([A-Za-z0-9_.+!-]+\.whl)', line)
            if not match or match[2] in expected:
                raise ValueError('invalid offline wheel checksum list')
            expected[match[2]] = match[1]
        entries = list(wheel_dir.iterdir())
        if not expected or {p.name for p in entries} != set(expected) | {'SHA256SUMS'}:
            raise ValueError('offline wheel inventory mismatch')
        verified = {}
        for name, checksum in expected.items():
            path = wheel_dir / name
            if path.is_symlink() or not path.is_file():
                raise ValueError('offline wheel checksum mismatch: ' + name)
            raw = path.read_bytes()
            if hashlib.sha256(raw).hexdigest() != checksum:
                raise ValueError('offline wheel checksum mismatch: ' + name)
            verified[name] = raw
    architecture = {'amd64': 'x86_64', 'arm64': 'aarch64'}[arguments.architecture]
    output = Path(arguments.output).resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='ultra-ansible-runtime-') as temporary:
        root = Path(temporary)
        if offline:
            wheel_dir = root / 'input-wheels'
            wheel_dir.mkdir()
            for name, raw in verified.items():
                (wheel_dir / name).write_bytes(raw)
        wheels = root / 'wheels'
        wheels.mkdir()
        for version in ('3.12', '3.13', '3.14'):
            command = [sys.executable, '-m', 'pip', 'download', '--only-binary=:all:', '--no-deps',
                       '--python-version', version, '--abi', 'cp' + version.replace('.', ''), '--dest', str(wheels)]
            if offline:
                command.extend(['--no-index', '--find-links', str(wheel_dir.resolve())])
            for platform in ['manylinux_2_34_', 'manylinux_2_28_', 'manylinux2014_']:
                command.extend(['--platform', platform + architecture])
            env = os.environ.copy()
            if offline:
                env.update(PIP_CONFIG_FILE=os.devnull, PIP_NO_INDEX='1')
                for key in list(env):
                    if key.startswith('PIP_') and key not in ('PIP_CONFIG_FILE', 'PIP_NO_INDEX'):
                        del env[key]
            subprocess.run(command + PINS, check=True, stdout=subprocess.DEVNULL, env=env)
        lines = []
        for pin in PINS:
            package = pin.split('==')[0].lower().replace('-', '_')
            matches = [path for path in wheels.glob('*.whl') if path.name.lower().startswith(package + '-')]
            if not matches:
                raise ValueError('runtime wheel missing or ambiguous: ' + package)
            hashes = [' --hash=sha256:' + hashlib.sha256(path.read_bytes()).hexdigest() for path in sorted(matches)]
            lines.append(pin + ''.join(hashes))
        (root / 'requirements.lock').write_text('\n'.join(lines) + '\n')
        if offline:
            shutil.rmtree(wheel_dir)
        build_archive(root, output)


if __name__ == '__main__':
    main()
