#!/usr/bin/env python3
"""Verify the actual release publication against generated manifest/checksums."""
import argparse
import errno
import hashlib
import gzip
import importlib.util
import io
import json
import os
import fcntl
from pathlib import Path
import re
import select
import shlex
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]

_release_spec = importlib.util.spec_from_file_location('release_builder', ROOT / 'scripts/build-release.py')
release_builder = importlib.util.module_from_spec(_release_spec)
_release_spec.loader.exec_module(release_builder)

_bundle_spec = importlib.util.spec_from_file_location('ansible_bundle', ROOT / 'scripts/build-ansible-bundle.py')
ansible_bundle = importlib.util.module_from_spec(_bundle_spec)
_bundle_spec.loader.exec_module(ansible_bundle)

_snapshot_spec = importlib.util.spec_from_file_location('release_snapshot', ROOT / 'scripts/release-snapshot.py')
release_snapshot = importlib.util.module_from_spec(_snapshot_spec)
_snapshot_spec.loader.exec_module(release_snapshot)


def release_inventory(makefile):
    names = release_builder.ASSETS
    if not names or any(Path(name).name != name for name in names):
        raise AssertionError('expected literal release asset basenames')
    return names


def published_assets(workflow):
    if 'scripts/publish-release.py --repository "$GITHUB_REPOSITORY" --tag "$GITHUB_REF_NAME" --commit "$GITHUB_SHA" --directory release-upload' not in workflow:
        raise AssertionError('create-only release publication step not found')
    spec = importlib.util.spec_from_file_location('release_publisher', ROOT / 'scripts/publish-release.py')
    publisher = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(publisher)
    return {'release-upload/' + name for name in publisher.ASSETS}


def assert_publication(workflow, manifest, checksums):
    manifest_names = {row['name'] for row in manifest['assets']}
    checksum_names = {line.split('  ', 1)[1] for line in checksums.splitlines()}
    missing_manifest = checksum_names - manifest_names
    if missing_manifest:
        raise AssertionError('checksum assets absent from manifest: ' + ', '.join(sorted(missing_manifest)))
    required = manifest_names | checksum_names | {'checksums.txt', 'release-manifest.json', 'checksums.txt.minisig', 'release-manifest.json.minisig'}
    missing = {'release-upload/' + name for name in required} - published_assets(workflow)
    if missing:
        raise AssertionError('release assets not published: ' + ', '.join(sorted(missing)))


def inspect_archive(raw, *, max_unpacked=1024 * 1024 * 1024,
                    max_tar=2 * 1024 * 1024 * 1024, max_entries=100000):
    """Inspect an immutable gzip archive with limits on both payload and tar stream."""
    if not isinstance(raw, bytes):
        raise TypeError('archive input must be immutable bytes')
    result, seen = {}, set()
    total = 0

    class BoundedReader:
        def __init__(self, stream):
            self.stream = stream
            self.count = 0

        def read(self, size=-1):
            remaining = max_tar - self.count
            data = self.stream.read(min(size, remaining + 1) if size >= 0 else remaining + 1)
            self.count += len(data)
            if self.count > max_tar:
                raise ValueError('archive tar stream exceeds limit')
            return data

    with gzip.GzipFile(fileobj=io.BytesIO(raw), mode='rb') as compressed:
        stream = BoundedReader(compressed)
        with tarfile.open(fileobj=stream, mode='r|', bufsize=512) as archive:
            for member in archive:
                name = member.name.removeprefix('./').rstrip('/')
                canonical = Path(name).as_posix()
                if (not name or name.startswith('/') or '..' in Path(name).parts
                        or canonical in seen or not (member.isdir() or member.isfile())):
                    raise ValueError('unsafe or duplicate archive entry: ' + member.name)
                seen.add(canonical)
                if len(seen) > max_entries:
                    raise ValueError('archive entry count exceeds limit')
                if member.isdir():
                    continue
                total += member.size
                if total > max_unpacked:
                    raise ValueError('archive unpacked size exceeds limit')
                result[name] = archive.extractfile(member).read()
        while chunk := stream.read(1024 * 1024):
            if chunk.strip(b'\0'):
                raise ValueError('unexpected data after archive end')
    return result


def highest_migration_version():
    versions = [
        int(match[1])
        for path in (ROOT / 'internal/db/migrations').glob('*.sql')
        if (match := re.match(r'(\d+)_', path.name))
    ]
    assert versions, 'database migrations not found'
    return max(versions)


def validate_manifest_subset(bundle, workflow):
    """Validate manifest and checksums against captured immutable asset bytes only."""
    if not __debug__:
        raise RuntimeError('release validation requires assertions enabled')
    if type(bundle['release-manifest.json']) is not bytes or type(bundle['checksums.txt']) is not bytes:
        raise TypeError('manifest and checksums must be immutable bytes')
    manifest = json.loads(bundle['release-manifest.json'])
    checksums = bundle['checksums.txt'].decode()
    expected = set(release_inventory((ROOT / 'Makefile').read_text())) | {'checksums.txt'}
    rows = manifest['assets']
    assert len(expected) == 15 and len(rows) == 15 and {row['name'] for row in rows} == expected, 'complete 15-asset manifest required'
    assert manifest['schema_version'] == 1 and re.fullmatch('[0-9a-f]{40}', manifest['source_commit']), 'invalid manifest provenance'
    assert manifest['database_schema_min'] == 24 and manifest['database_schema_max'] == highest_migration_version(), 'unexpected database range'
    assert {'service-access-v1', 'provider-pool-quota-v1', 'lifecycle-gate-v1', 'ansible-deploy-v1'} <= set(manifest['capabilities']), 'missing required capabilities'
    assert_publication(workflow, manifest, checksums)
    checksum_rows = {}
    for line in checksums.splitlines():
        match = re.fullmatch(r'([0-9a-f]{64})  ([^/]+)', line)
        assert match and match[2] not in checksum_rows, 'invalid or duplicate checksum row'
        checksum_rows[match[2]] = match[1]
    assert set(checksum_rows) == expected - {'checksums.txt'}, 'incomplete checksum inventory'
    for row in rows:
        raw = bundle[row['name']]
        if type(raw) is not bytes:
            raise TypeError('asset input must be immutable bytes')
        digest = hashlib.sha256(raw).hexdigest()
        assert raw and row['size'] == len(raw) and row['sha256'] == digest, 'manifest mismatch: ' + row['name']
        if row['name'] != 'checksums.txt':
            assert checksum_rows[row['name']] == digest, 'checksum mismatch: ' + row['name']


def validate_bundle(directory, workflow):
    """Inspect actual build output without executing downloaded binaries or wheels."""
    if not __debug__:
        raise RuntimeError('release validation requires assertions enabled')
    names = set(release_inventory((ROOT / 'Makefile').read_text())) | {'checksums.txt', 'release-manifest.json'}
    bundle = release_snapshot.capture_bundle(directory, names=names,
        max_file_bytes=1024 * 1024 * 1024, max_total_bytes=2 * 1024 * 1024 * 1024,
        max_files=20)
    validate_captured_bundle(bundle, workflow)
    return bundle


def validate_captured_bundle(bundle, workflow):
    """Validate every release asset against the same captured bytes."""
    validate_manifest_subset(bundle, workflow)
    for architecture, machine in [('amd64', 62), ('arm64', 183)]:
        for application in ['install', 'relay', 'bot', 'client']:
            name = 'ultra-' + application + '-linux-' + architecture
            header = bundle[name][:20]
            assert header[:6] == b'\x7fELF\x02\x01' and int.from_bytes(header[18:20], 'little') == machine, 'wrong ELF architecture: ' + name
        runtime = inspect_archive(bundle['ultra-ansible-runtime-linux-' + architecture + '.tar.gz'])
        pins = (ROOT / 'deploy/ansible/requirements.txt').read_text().splitlines()
        locked = runtime.pop('requirements.lock').decode().splitlines()
        assert [line.split(' --hash=', 1)[0] for line in locked] == pins, 'runtime pins differ from source'
        assert runtime and all(re.fullmatch(r'wheels/[^/]+\.whl', name) for name in runtime), 'unexpected runtime archive contents'
        for name, raw in runtime.items():
            package, version = Path(name).name.split('-')[:2]
            pin = package.replace('_', '-').lower() + '==' + version
            matching = [line for line in locked if line.split(' --hash=', 1)[0].replace('_', '-').lower() == pin]
            assert len(matching) == 1 and ' --hash=sha256:' + hashlib.sha256(raw).hexdigest() in matching[0], 'unlocked runtime wheel: ' + name
            assert name.endswith('-none-any.whl') or 'manylinux' in name and ('x86_64' if architecture == 'amd64' else 'aarch64') in name, 'wrong wheel architecture: ' + name
        for line in locked:
            package, version = line.split(' --hash=', 1)[0].split('==')
            wheels = [name for name in runtime if Path(name).name.lower().startswith(package.replace('-', '_').lower() + '-' + version + '-')]
            assert set(re.findall(r' --hash=sha256:([0-9a-f]{64})', line)) == {hashlib.sha256(runtime[name]).hexdigest() for name in wheels}, 'runtime lock contains missing wheels'
            for python in [312, 313, 314]:
                assert any('-none-any.whl' in name or '-cp' + str(python) + '-' in name or re.search(r'-cp(\d+)-abi3-', name) and int(re.search(r'-cp(\d+)-abi3-', name)[1]) <= python for name in wheels), 'wheel missing for Python ' + str(python) + ': ' + package
    ansible = inspect_archive(bundle['ultra-ansible.tar.gz'])
    assert {'ansible.cfg', 'requirements.txt', 'controller.py', 'playbooks/bootstrap.yml', 'playbooks/bootstrap-automation.yml'} <= ansible.keys(), 'incomplete Ansible sources'
    expected_ansible = {path.relative_to(ROOT / 'deploy/ansible').as_posix() for path in (ROOT / 'deploy/ansible').rglob('*') if path.is_file() and '__pycache__' not in path.parts and path.suffix != '.pyc' and (path.relative_to(ROOT / 'deploy/ansible').parts[0] in ['playbooks', 'roles', 'library', 'callback_plugins', 'module_utils', 'files'] or path.name in ['ansible.cfg', 'requirements.txt', 'controller.py'])}
    age_assets = ansible_bundle.bundled_age()
    assert set(ansible) == expected_ansible | age_assets.keys(), 'incomplete Ansible source inventory'
    for name, raw in ansible.items():
        if name in age_assets:
            assert hashlib.sha256(raw).hexdigest() == age_assets[name], 'bundled age archive checksum mismatch: ' + name
            continue
        source = ROOT / 'deploy/ansible' / name
        assert source.is_file() and source.read_bytes() == raw, 'Ansible archive differs from source: ' + name
    recovery = inspect_archive(bundle['ultra-recovery.tar.gz'])
    recovery_sources = [path for path in (ROOT / 'deploy/recovery').iterdir()
                        if (path.suffix in ['.py', '.service', '.timer'] or path.name == 'ssh_policy.json')
                        and not path.name.startswith(('test_', 'vm_', 'test-'))]
    assert {path.name for path in recovery_sources if path.suffix == '.json'} == {'ssh_policy.json'}, 'unexpected recovery JSON source'
    required_recovery = {path.name for path in recovery_sources}
    assert set(recovery) == required_recovery, 'incomplete recovery tools'
    for name, raw in recovery.items():
        assert (ROOT / 'deploy/recovery' / name).read_bytes() == raw, 'recovery archive differs from source: ' + name
    assert bundle['mobile-bootstrap.sh'] == (ROOT / 'deploy/mobile-bootstrap.sh').read_bytes(), 'mobile bootstrap differs from source'
    assert bundle['ssh-direct-socket.py'] == (ROOT / 'scripts/ssh-direct-socket.py').read_bytes(), 'direct SSH helper differs from source'


class ArchiveInspector(unittest.TestCase):
    @staticmethod
    def make_archive(entries):
        output = io.BytesIO()
        with tarfile.open(fileobj=output, mode='w:gz') as archive:
            for name, data in entries:
                member = tarfile.TarInfo(name)
                member.size = len(data)
                archive.addfile(member, io.BytesIO(data))
        return output.getvalue()

    def test_immutable_input_and_valid_files(self):
        raw = self.make_archive([('./one', b'abc'), ('dir/two', b'd')])
        self.assertEqual(inspect_archive(raw), {'one': b'abc', 'dir/two': b'd'})
        with self.assertRaises(TypeError):
            inspect_archive(bytearray(raw))

    def test_unsafe_and_duplicate_paths(self):
        for names in [('../escape',), ('/absolute',), ('one', './one'), ('a/b', 'a/./b')]:
            with self.subTest(names=names), self.assertRaises(ValueError):
                inspect_archive(self.make_archive([(name, b'x') for name in names]))

    def test_bounded_payload_stream_and_entries(self):
        raw = self.make_archive([('one', b'abc'), ('two', b'def')])
        for options in [dict(max_unpacked=5), dict(max_tar=512), dict(max_entries=1)]:
            with self.subTest(options=options), self.assertRaises(ValueError):
                inspect_archive(raw, **options)

    def test_malformed_archive(self):
        raw = self.make_archive([('one', b'abc')])
        trailing = gzip.compress(gzip.decompress(raw) + gzip.decompress(raw))
        for bad in [b'not gzip', raw[:-4], gzip.compress(b'not a tar archive'), trailing]:
            with self.subTest(bad=bad[:12]), self.assertRaises((ValueError, OSError, EOFError, tarfile.TarError)):
                inspect_archive(bad)


class ReleaseBuilderProvenance(unittest.TestCase):
    def test_builder_must_match_selected_commit_before_assembly(self):
        with tempfile.TemporaryDirectory(prefix='ultra-builder-provenance-') as temporary:
            repo = Path(temporary) / 'repo'
            scripts = repo / 'scripts'
            scripts.mkdir(parents=True)
            builder = scripts / 'build-release.py'
            builder.write_bytes((ROOT / 'scripts/build-release.py').read_bytes())
            subprocess.run(['git', 'init', '-q', str(repo)], check=True)
            subprocess.run(['git', 'add', 'scripts/build-release.py'], cwd=repo, check=True)
            subprocess.run(['git', '-c', 'user.name=Test', '-c', 'user.email=test@example.com',
                            'commit', '-qm', 'fixture'], cwd=repo, check=True)
            bin_dir = Path(temporary) / 'bin'
            bin_dir.mkdir()
            make = bin_dir / 'make'
            make.write_text('#!/bin/sh\nexit 47\n')
            make.chmod(0o755)
            environment = os.environ.copy()
            environment['PATH'] = str(bin_dir) + os.pathsep + environment.get('PATH', '')
            environment.pop('PYTHONOPTIMIZE', None)
            command = [sys.executable, str(builder)]
            clean = subprocess.run(command, cwd=repo, env=environment, capture_output=True, text=True)
            self.assertNotEqual(clean.returncode, 0)
            self.assertIn('exit status 47', clean.stderr)
            builder.write_bytes(builder.read_bytes() + b'\n# changed builder\n')
            dirty = subprocess.run(command, cwd=repo, env=environment, capture_output=True, text=True)
            self.assertNotEqual(dirty.returncode, 0)
            self.assertIn('release builder differs from selected commit', dirty.stderr)
            self.assertNotIn('exit status 47', dirty.stderr)
            self.assertFalse((repo / 'dist').exists())

            original = builder.read_text().removesuffix('\n# changed builder\n')
            dirty_code = original.replace(
                "        if Path(__file__).read_bytes() !=",
                "        Path(__file__).write_bytes((source / 'scripts/build-release.py').read_bytes())\n"
                "        globals()['assemble'] = lambda *args: Path('dirty-assemble').write_text('ran')\n"
                "        if Path(__file__).read_bytes() !=", 1)
            self.assertNotEqual(dirty_code, original)
            builder.write_text(dirty_code)
            raced = subprocess.run(command, cwd=repo, env=environment, capture_output=True, text=True)
            self.assertNotEqual(raced.returncode, 0)
            self.assertIn('exit status 47', raced.stderr)
            self.assertFalse((repo / 'dirty-assemble').exists())
            self.assertFalse((repo / 'dist').exists())


class ReleaseAssets(unittest.TestCase):
    def setUp(self):
        self.workflow = (ROOT / '.github/workflows/release.yml').read_text()
        self.names = release_inventory((ROOT / 'Makefile').read_text())
        self.temporary = tempfile.TemporaryDirectory(prefix='ultra-release-contract-')
        self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name)
        entries = []
        for name in self.names:
            data = ('synthetic release asset: ' + name).encode()
            (self.directory / name).write_bytes(data)
            entries.append(hashlib.sha256(data).hexdigest() + '  ' + name + '\n')
        self.checksums = ''.join(entries)
        (self.directory / 'checksums.txt').write_text(self.checksums)
        subprocess.run(['bash', str(ROOT / 'scripts/build-release-manifest.sh'), str(self.directory), 'fixture-contract'], check=True)
        self.manifest = json.loads((self.directory / 'release-manifest.json').read_text())

    def test_actual_publication_covers_generated_manifest_and_checksums(self):
        assert_publication(self.workflow, self.manifest, self.checksums)
        self.assertIn('ansible-deploy-v1', self.manifest['capabilities'])
        for row in self.manifest['assets']:
            raw = (self.directory / row['name']).read_bytes()
            self.assertEqual(row['sha256'], hashlib.sha256(raw).hexdigest())
            self.assertEqual(row['size'], len(raw))

    def test_release_build_uses_commit_not_dirty_or_untracked_sources(self):
        repo = self.directory / 'repo'
        (repo / 'scripts').mkdir(parents=True)
        shutil.copy(ROOT / 'scripts/build-release.py', repo / 'scripts')
        (repo / 'scripts/test-release-assets.py').write_text('pass\n')
        (repo / 'scripts/build-release-manifest.sh').write_text('printf \'{"source_commit":"%s"}\\n\' "$(git rev-parse HEAD)" > dist/release-manifest.json\n')
        (repo / '.gitignore').write_text('dist/\nultra-*-linux-*\n*.lock\n')
        (repo / 'deploy/recovery').mkdir(parents=True)
        (repo / 'deploy/recovery/tool.py').write_text('pass\n')
        (repo / 'deploy/mobile-bootstrap.sh').write_text('fixture\n')
        (repo / 'scripts/ssh-direct-socket.py').write_text('fixture\n')
        (repo / 'source.txt').write_text('committed\n')
        subprocess.run(['git', 'init', '-q', str(repo)], check=True)
        subprocess.run(['git', 'add', '.'], cwd=repo, check=True)
        subprocess.run(['git', '-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.com',
                        'commit', '-qm', 'fixture'], cwd=repo, check=True)
        commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=repo, text=True).strip()
        (repo / 'source.txt').write_text('dirty\n')
        (repo / 'untracked.txt').write_text('untracked\n')
        bindir = self.directory / 'bin'
        bindir.mkdir()
        make = bindir / 'make'
        make.write_text('#!/bin/sh\nset -eu\nmkdir dist\ntest ! -e untracked.txt\n'
                        'for arch in amd64 arm64; do\n'
                        '  for app in relay install bot client; do cp source.txt ultra-$app-linux-$arch; done\n'
                        '  cp source.txt dist/ultra-ansible-runtime-linux-$arch.tar.gz\n'
                        'done\ncp source.txt dist/ultra-ansible.tar.gz\n')
        make.chmod(0o755)
        env = dict(os.environ, PATH=str(bindir) + os.pathsep + os.environ['PATH'])
        env.pop('PYTHONOPTIMIZE', None)
        subprocess.run(['python3', str(repo / 'scripts/build-release.py')], cwd=repo, env=env, check=True)
        self.assertEqual((repo / 'dist/ultra-relay-linux-amd64').read_text(), 'committed\n')
        self.assertEqual(json.loads((repo / 'dist/release-manifest.json').read_text())['source_commit'], commit)

    def test_optimized_python_rejects_validation(self):
        result = subprocess.run([sys.executable, '-O', str(ROOT / 'scripts/test-release-assets.py'), '--dist', str(self.directory)], capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('release validation requires assertions enabled', result.stderr)
        result = subprocess.run([sys.executable, str(ROOT / 'scripts/build-release.py')],
                                env=dict(os.environ, PYTHONOPTIMIZE='1'), capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('release validation requires assertions enabled', result.stderr)

    def test_forged_isolated_flag_does_not_enable_internal_release(self):
        env = dict(os.environ, ULTRA_RELEASE_ISOLATED='1')
        result = subprocess.run(['make', '-n', 'release-dist-internal'], cwd=ROOT, env=env, capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)

    def test_publish_removes_stale_signatures(self):
        source = self.directory / 'source-dist'
        target = self.directory / 'target-dist'
        source.mkdir()
        target.mkdir()
        for name in release_builder.ASSETS + ['release-manifest.json', 'checksums.txt']:
            (source / name).write_text('new')
        for name in ('release-manifest.json.minisig', 'checksums.txt.minisig'):
            (target / name).write_text('old')
        release_builder.publish(source, target, self.directory / 'lock')
        self.assertFalse((target / 'release-manifest.json.minisig').exists())
        self.assertFalse((target / 'checksums.txt.minisig').exists())
        self.assertEqual((target / 'release-manifest.json').read_text(), 'new')

    def test_concurrent_publishers_serialize(self):
        source = self.directory / 'source-dist'
        target = self.directory / 'target-dist'
        source.mkdir()
        target.mkdir()
        for name in release_builder.ASSETS + ['release-manifest.json', 'checksums.txt']:
            (source / name).write_text('new')
        (target / 'release-manifest.json').write_text('old')
        lock_path = self.directory / 'lock'
        code = ('import importlib.util, pathlib, sys; '
                's=importlib.util.spec_from_file_location("builder",sys.argv[1]); '
                'm=importlib.util.module_from_spec(s); s.loader.exec_module(m); '
                'print("ready",flush=True); '
                'm.publish(pathlib.Path(sys.argv[2]),pathlib.Path(sys.argv[3]),pathlib.Path(sys.argv[4])); '
                'print("done",flush=True)')
        with lock_path.open('w') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            process = subprocess.Popen([sys.executable, '-u', '-c', code, str(ROOT / 'scripts/build-release.py'),
                                        str(source), str(target), str(lock_path)], stdout=subprocess.PIPE, text=True)
            try:
                self.assertEqual(process.stdout.readline().strip(), 'ready')
                self.assertFalse(select.select([process.stdout], [], [], 0.2)[0])
                self.assertEqual((target / 'release-manifest.json').read_text(), 'old')
                fcntl.flock(lock, fcntl.LOCK_UN)
                self.assertEqual(process.stdout.readline().strip(), 'done')
                self.assertEqual(process.wait(timeout=10), 0)
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait()
                process.stdout.close()
        self.assertEqual((target / 'release-manifest.json').read_text(), 'new')

    def test_manifest_generator_waits_for_lock_and_invalidates_signatures(self):
        lock_path = ROOT / release_builder.LOCK_NAME
        manifest = self.directory / 'release-manifest.json'
        for name in ('release-manifest.json.minisig', 'checksums.txt.minisig'):
            (self.directory / name).write_text('old signature')
        before = manifest.read_bytes()
        with lock_path.open('a') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            process = subprocess.Popen(['bash', str(ROOT / 'scripts/build-release-manifest.sh'),
                                        str(self.directory), 'replacement'], cwd=ROOT)
            try:
                with self.assertRaises(subprocess.TimeoutExpired):
                    process.wait(timeout=0.3)
                self.assertEqual(manifest.read_bytes(), before)
                fcntl.flock(lock, fcntl.LOCK_UN)
                self.assertEqual(process.wait(timeout=60), 0)
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait()
        self.assertEqual(json.loads(manifest.read_text())['version'], 'replacement')
        self.assertFalse((self.directory / 'release-manifest.json.minisig').exists())
        self.assertFalse((self.directory / 'checksums.txt.minisig').exists())

    def test_workflow_snapshots_before_signing_and_publishes_snapshot(self):
        self.assertIn("flock .release-publish.lock sh -ec 'rm -rf release-upload; cp -a dist release-upload; rm -f release-upload/*.minisig; python3 scripts/test-release-assets.py --dist release-upload;", self.workflow)
        self.assertIn('m["version"] == os.environ["GITHUB_REF_NAME"]', self.workflow)
        self.assertIn('ULTRA_RELEASE_VERSION: ${{ github.ref_name }}', self.workflow)
        self.assertIn('-m release-upload/checksums.txt -x release-upload/checksums.txt.minisig', self.workflow)
        self.assertIn('-m release-upload/release-manifest.json -x release-upload/release-manifest.json.minisig', self.workflow)
        self.assertTrue(all(path.startswith('release-upload/') for path in published_assets(self.workflow)))

    def test_workflow_rejects_invalid_release_tags(self):
        match = re.search(r"^        run: '(\[\[.*Invalid stable release tag.*)'$", self.workflow, re.MULTILINE)
        self.assertIsNotNone(match)
        for tag, valid in [('v1.2.3', True), ('v-test', False), ('v1.2.3-rc1', False), ('v1.2.3\n', False)]:
            result = subprocess.run(['bash', '-c', match.group(1)], env=dict(os.environ, RELEASE_TAG=tag), capture_output=True)
            self.assertEqual(result.returncode == 0, valid, tag)

    def test_manifest_replacement_failure_invalidates_manifest(self):
        bindir = self.directory / 'failure-bin'
        bindir.mkdir()
        real_rm = shutil.which('rm')
        self.assertIsNotNone(real_rm)
        for command in ('mv', 'rm'):
            fake = bindir / command
            fake.write_text('#!/bin/sh\n' + ('exit 1\n' if command == 'mv' else
                'case "$*" in *minisig*) exit 1;; esac\nexec ' + shlex.quote(real_rm) + ' "$@"\n'))
            fake.chmod(0o755)
            (self.directory / 'release-manifest.json').write_text('old manifest')
            result = subprocess.run(['bash', str(ROOT / 'scripts/build-release-manifest.sh'), str(self.directory), 'new'],
                                    env=dict(os.environ, PATH=str(bindir) + os.pathsep + os.environ['PATH']), capture_output=True)
            self.assertNotEqual(result.returncode, 0, command)
            self.assertFalse((self.directory / 'release-manifest.json').exists(), command)
            fake.unlink()

    def test_manifest_rejects_hash_and_size_command_failures(self):
        bindir = self.directory / 'failure-bin'
        bindir.mkdir()
        manifest = self.directory / 'release-manifest.json'
        for command in ('sha256sum', 'wc'):
            with self.subTest(command=command):
                fake = bindir / command
                fake.write_text('#!/bin/sh\nexit 1\n')
                fake.chmod(0o755)
                manifest.write_text('old manifest')
                result = subprocess.run(['bash', str(ROOT / 'scripts/build-release-manifest.sh'), str(self.directory), 'new'],
                                        env=dict(os.environ, PATH=str(bindir) + os.pathsep + os.environ['PATH']), capture_output=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(manifest.read_text(), 'old manifest')
                self.assertEqual(list(self.directory.glob('release-manifest.json.tmp.*')), [])
                fake.unlink()

    def publication_fixture(self):
        source = self.directory / 'source-dist'
        target = self.directory / 'dist'
        source.mkdir()
        target.mkdir()
        names = release_builder.ASSETS + ['release-manifest.json', 'checksums.txt']
        for name in names:
            (source / name).write_text('new')
            (target / name).write_text('old')
        for name in ('release-manifest.json.minisig', 'checksums.txt.minisig', 'unrelated'):
            (target / name).write_text('old')
        return source, target

    def test_staging_failure_preserves_previous_release(self):
        source, target = self.publication_fixture()
        old = {path.name: path.read_bytes() for path in target.iterdir()}
        for operation in ('copyfileobj', 'fsync'):
            module = release_builder.shutil if operation == 'copyfileobj' else release_builder.os
            with self.subTest(operation=operation), patch.object(module, operation,
                    side_effect=OSError(errno.ENOSPC, 'injected full disk')):
                with self.assertRaises(OSError):
                    release_builder.publish(source, target, self.directory / release_builder.LOCK_NAME)
            self.assertEqual({path.name: path.read_bytes() for path in target.iterdir()}, old)

    def test_interrupted_publication_remains_without_manifest_and_retries(self):
        source, target = self.publication_fixture()
        lock = self.directory / release_builder.LOCK_NAME
        code = '''import importlib.util, os, pathlib, sys
s=importlib.util.spec_from_file_location('builder',sys.argv[1])
m=importlib.util.module_from_spec(s); s.loader.exec_module(m)
original=os.replace
def interrupted(source, destination):
    original(source, destination)
    os._exit(77)
m.os.replace=interrupted
m.publish(*map(pathlib.Path,sys.argv[2:]))
'''
        result = subprocess.run([sys.executable, '-c', code, str(ROOT / 'scripts/build-release.py'),
                                 str(source), str(target), str(lock)], check=False)
        self.assertEqual(result.returncode, 77)
        for name in ('release-manifest.json', 'checksums.txt', 'release-manifest.json.minisig', 'checksums.txt.minisig'):
            self.assertFalse((target / name).exists())
        self.assertEqual((target / 'unrelated').read_text(), 'old')
        release_builder.publish(source, target, lock)
        for path in source.iterdir():
            self.assertEqual((target / path.name).read_bytes(), path.read_bytes())
        self.assertFalse(list(target.glob('.release-stage-*')))

    def test_rename_failure_does_not_expose_new_manifest(self):
        source, target = self.publication_fixture()
        lock = self.directory / release_builder.LOCK_NAME
        replace = os.replace

        def fail_at_manifest(origin, destination):
            if destination.name == 'release-manifest.json':
                raise OSError(errno.ENOSPC, 'injected full disk')
            replace(origin, destination)

        with patch.object(release_builder.os, 'replace', side_effect=fail_at_manifest):
            with self.assertRaises(OSError):
                release_builder.publish(source, target, lock)
        self.assertFalse((target / 'release-manifest.json').exists())
        for name in ('release-manifest.json.minisig', 'checksums.txt.minisig'):
            self.assertFalse((target / name).exists())
        self.assertFalse(list(target.glob('.release-stage-*')))
        release_builder.publish(source, target, lock)
        self.assertEqual((target / 'release-manifest.json').read_text(), 'new')

    def test_make_ansible_dist_and_clean_share_publication_lock(self):
        source, target = self.publication_fixture()
        repo = self.directory
        scripts = repo / 'scripts'
        scripts.mkdir()
        shutil.copy(ROOT / 'Makefile', repo)
        shutil.copy(ROOT / 'scripts/build-release.py', scripts)
        for name in ('build-ansible-bundle.py', 'manual-deploy-runtime.py'):
            (scripts / name).write_text('import pathlib, sys\n'
                'pathlib.Path(sys.argv[-1]).write_text("ansible")\n'
                'print("staged", flush=True)\n')
        old = {path.name: path.read_bytes() for path in target.iterdir()}
        lock_path = repo / release_builder.LOCK_NAME
        with lock_path.open('w') as lock:
            inode = lock_path.stat().st_ino
            fcntl.flock(lock, fcntl.LOCK_EX)
            process = subprocess.Popen(['make', '--no-print-directory', 'ansible-dist'], cwd=repo,
                                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            try:
                self.assertIn('--ansible-only', process.stdout.readline())
                for _ in range(3):
                    self.assertEqual(process.stdout.readline().strip(), 'staged')
                with self.assertRaises(subprocess.TimeoutExpired):
                    process.wait(timeout=0.2)
                self.assertEqual((target / 'release-manifest.json').read_text(), 'old')
                fcntl.flock(lock, fcntl.LOCK_UN)
                self.assertNotEqual(process.wait(timeout=10), 0)
                self.assertIn('cannot publish ansible-only assets', process.stderr.read())
            finally:
                if process.poll() is None:
                    fcntl.flock(lock, fcntl.LOCK_UN)
                    process.wait(timeout=10)
                process.stdout.close()
                process.stderr.close()
            self.assertEqual({path.name: path.read_bytes() for path in target.iterdir()}, old)
            fcntl.flock(lock, fcntl.LOCK_EX)
            process = subprocess.Popen(['make', '--no-print-directory', 'clean'], cwd=repo,
                                       stdout=subprocess.PIPE, text=True)
            try:
                self.assertIn(release_builder.LOCK_NAME, process.stdout.readline())
                with self.assertRaises(subprocess.TimeoutExpired):
                    process.wait(timeout=0.2)
                self.assertEqual((target / 'release-manifest.json').read_text(), 'old')
                fcntl.flock(lock, fcntl.LOCK_UN)
                self.assertEqual(process.wait(timeout=10), 0)
            finally:
                if process.poll() is None:
                    fcntl.flock(lock, fcntl.LOCK_UN)
                    process.wait(timeout=10)
                process.stdout.close()
            self.assertFalse((target / 'release-manifest.json').exists())
            self.assertEqual((target / 'unrelated').read_text(), 'old')
            self.assertEqual(lock_path.stat().st_ino, inode)
            release_builder.publish(source, target, lock_path)
            self.assertEqual((target / 'release-manifest.json').read_text(), 'new')

    def test_missing_required_uploads_are_detected(self):
        altered = self.workflow.replace('scripts/publish-release.py', 'scripts/missing-publisher.py')
        with self.assertRaisesRegex(AssertionError, 'publication step not found'):
            assert_publication(altered, self.manifest, self.checksums)

    def test_manifest_generator_rejects_missing_and_empty_assets_atomically(self):
        original = (self.directory / 'release-manifest.json').read_bytes()
        for name in self.names + ['checksums.txt']:
            with self.subTest(asset=name):
                path = self.directory / name
                raw = path.read_bytes()
                for empty in [False, True]:
                    if empty:
                        path.write_bytes(b'')
                    else:
                        path.unlink()
                    result = subprocess.run(['bash', str(ROOT / 'scripts/build-release-manifest.sh'), str(self.directory), 'fixture'], capture_output=True, text=True)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn('missing or empty asset: ' + name, result.stderr)
                    self.assertEqual((self.directory / 'release-manifest.json').read_bytes(), original)
                    path.write_bytes(raw)

    def test_actual_bundle_validation_rejects_synthetic_binaries(self):
        error, message = ((AssertionError, 'wrong ELF architecture') if __debug__ else
                          (RuntimeError, 'release validation requires assertions enabled'))
        with self.assertRaisesRegex(error, message):
            validate_bundle(self.directory, self.workflow)

    def test_manifest_subset_uses_captured_bytes_after_replacement(self):
        spec = importlib.util.spec_from_file_location('release_snapshot', ROOT / 'scripts/release-snapshot.py')
        snapshot = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(snapshot)
        captured = snapshot.capture_bundle(self.directory, max_file_bytes=1024 * 1024,
                                           max_total_bytes=4 * 1024 * 1024, max_files=20)
        for name in (self.names[0], 'checksums.txt', 'release-manifest.json'):
            path = self.directory / name
            path.unlink()
            path.write_bytes(b'replacement')
        validate_manifest_subset(captured, self.workflow)
        altered = dict(captured)
        altered[self.names[0]] = b'replacement'
        with self.assertRaisesRegex(AssertionError, 'manifest mismatch'):
            validate_manifest_subset(altered, self.workflow)
        altered = dict(captured)
        altered['checksums.txt'] = bytearray(altered['checksums.txt'])
        with self.assertRaises(TypeError):
            validate_manifest_subset(altered, self.workflow)

    def test_bundle_validation_never_reopens_assets_after_capture(self):
        captured = release_snapshot.capture_bundle(self.directory, max_file_bytes=1024 * 1024,
                                                   max_total_bytes=4 * 1024 * 1024, max_files=20)
        original = validate_captured_bundle
        def replace_then_validate(bundle, workflow):
            for name in captured:
                (self.directory / name).unlink()
            self.assertIs(bundle, captured)
            with self.assertRaisesRegex(AssertionError, 'wrong ELF architecture'):
                original(bundle, workflow)
        with patch.object(release_snapshot, 'capture_bundle', return_value=captured), \
             patch(__name__ + '.validate_captured_bundle', side_effect=replace_then_validate):
            validate_bundle(self.directory, self.workflow)

    def test_migration_manifest_uses_validated_embedded_catalog(self):
        fixture = self.directory / 'source'
        (fixture / 'scripts').mkdir(parents=True)
        shutil.copy(ROOT / 'scripts/build-release-manifest.sh', fixture / 'scripts')
        shutil.copytree(ROOT / 'internal/db/migrations', fixture / 'internal/db/migrations')
        shutil.copytree(ROOT / 'cmd/ultra-schema-max', fixture / 'cmd/ultra-schema-max')
        go_directive = re.search(r'^go \S+$', (ROOT / 'go.mod').read_text(), re.MULTILINE)
        self.assertIsNotNone(go_directive)
        (fixture / 'go.mod').write_text('module github.com/NikitaDmitryuk/ultra\n\n' + go_directive.group() + '\n')
        subprocess.run(['git', 'init', '-q', str(fixture)], check=True)
        subprocess.run(['git', '-C', str(fixture), '-c', 'user.name=Test', '-c', 'user.email=test@example.com', 'commit', '--allow-empty', '-qm', 'fixture'], check=True)
        migrations = fixture / 'internal/db/migrations'
        maximum = highest_migration_version()
        new_file = migrations / f'{maximum + 1:03d}_fixture.sql'
        manifest = self.directory / 'release-manifest.json'
        old_manifest = manifest.read_bytes()

        def build():
            return subprocess.run(['bash', str(fixture / 'scripts/build-release-manifest.sh'), str(self.directory), 'fixture'], cwd=ROOT, capture_output=True, text=True)

        new_file.write_text('SELECT 1;\n')
        result = build()
        self.assertEqual(result.returncode, 0, result.stderr)
        expected_commit = subprocess.check_output(['git', '-C', str(fixture), 'rev-parse', 'HEAD'], text=True).strip()
        self.assertEqual(json.loads(manifest.read_text())['source_commit'], expected_commit)
        self.assertEqual(json.loads(manifest.read_text())['database_schema_max'], maximum + 1)
        valid_manifest = manifest.read_bytes()
        duplicate = migrations / f'{maximum + 1:03d}_duplicate.sql'
        duplicate.write_text('SELECT 1;\n')
        self.assertNotEqual(build().returncode, 0)
        self.assertEqual(manifest.read_bytes(), valid_manifest)
        duplicate.unlink()
        new_file.rename(migrations / f'{maximum + 2:03d}_gap.sql')
        self.assertNotEqual(build().returncode, 0)
        self.assertEqual(manifest.read_bytes(), valid_manifest)
        self.assertNotEqual(old_manifest, valid_manifest)

    def test_clean_preserves_operator_state_and_unknown_files(self):
        with tempfile.TemporaryDirectory() as temporary:
            repo = Path(temporary)
            shutil.copy(ROOT / 'Makefile', repo / 'Makefile')
            dist = repo / 'dist'
            for name in ['manual/last-deployed.config', 'manual/replacement-attempts/attempt',
                         'manual-update-candidate/release.json', 'other-file']:
                path = dist / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text('preserve')
            for name in release_builder.ASSETS + ['checksums.txt', 'checksums.txt.minisig',
                                                   'release-manifest.json', 'release-manifest.json.minisig']:
                (dist / name).write_text('remove')
            for name in ('ultra-client', 'ultra-bench'):
                (repo / name).write_text('remove')
            subprocess.run(['make', 'clean'], cwd=repo, check=True, capture_output=True)
            for name in ('ultra-client', 'ultra-bench'):
                self.assertFalse((repo / name).exists())
            self.assertEqual((dist / 'manual/last-deployed.config').read_text(), 'preserve')
            self.assertEqual((dist / 'manual/replacement-attempts/attempt').read_text(), 'preserve')
            self.assertEqual((dist / 'manual-update-candidate/release.json').read_text(), 'preserve')
            self.assertEqual((dist / 'other-file').read_text(), 'preserve')
            for name in release_builder.ASSETS + ['checksums.txt', 'checksums.txt.minisig',
                                                   'release-manifest.json', 'release-manifest.json.minisig']:
                self.assertFalse((dist / name).exists(), name)

    def test_clean_ignores_binary_name_overrides(self):
        for variable in ('BINARY', 'INSTALL_BINARY', 'BOT_BINARY'):
            with self.subTest(variable=variable), tempfile.TemporaryDirectory() as temporary:
                repo = Path(temporary)
                shutil.copy(ROOT / 'Makefile', repo / 'Makefile')
                operator_file = repo / 'dist/manual/last-deployed.config'
                operator_file.parent.mkdir(parents=True)
                operator_file.write_text('preserve')
                names = [base + suffix for base in ('ultra-relay', 'ultra-install', 'ultra-bot')
                         for suffix in ('', '-linux-amd64', '-linux-arm64')]
                for name in names:
                    (repo / name).write_text('remove')
                subprocess.run(['make', 'clean', f'{variable}=dist/manual/last-deployed.config'],
                               cwd=repo, check=True, capture_output=True)
                self.assertEqual(operator_file.read_text(), 'preserve')
                for name in names:
                    self.assertFalse((repo / name).exists(), name)

    def test_clean_rejects_external_working_directory(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            repo, other = base / 'repo', base / 'other'
            repo.mkdir()
            other.mkdir()
            shutil.copy(ROOT / 'Makefile', repo / 'Makefile')
            (other / 'ultra-client').write_text('keep')
            (other / 'dist').mkdir()
            (other / 'dist/release-manifest.json').write_text('keep')
            result = subprocess.run(['make', '-f', str(repo / 'Makefile'), 'clean'], cwd=other, capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual((other / 'ultra-client').read_text(), 'keep')
            self.assertEqual((other / 'dist/release-manifest.json').read_text(), 'keep')
            self.assertFalse((other / '.release-publish.lock').exists())
            self.assertFalse((repo / '.release-publish.lock').exists())

    def test_checksum_asset_missing_from_manifest_is_detected(self):
        manifest = dict(self.manifest, assets=[row for row in self.manifest['assets'] if row['name'] != 'ultra-recovery.tar.gz'])
        with self.assertRaisesRegex(AssertionError, 'checksum assets absent from manifest'):
            assert_publication(self.workflow, manifest, self.checksums)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--dist', type=Path, help='inspect a real unsigned release-dist before signing')
    arguments, remaining = parser.parse_known_args()
    if arguments.dist:
        validate_bundle(arguments.dist, (ROOT / '.github/workflows/release.yml').read_text())
        print('Actual release bundle validated: ' + str(arguments.dist))
    else:
        unittest.main(argv=[__file__] + remaining)
