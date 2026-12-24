#!/usr/bin/env python3
import importlib.util
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


def load(name, file):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'scripts' / file)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class OfflineTests(unittest.TestCase):
    def test_age_missing_never_downloads(self):
        bundle = load('bundle', 'build-ansible-bundle.py')
        with patch.dict(os.environ, {'ULTRA_BUILD_OFFLINE': '1'}, clear=True), \
                patch.object(bundle.urllib.request, 'urlopen', side_effect=AssertionError('network')):
            with self.assertRaisesRegex(ValueError, 'ULTRA_AGE_ARCHIVE_DIR'):
                bundle.download_age('amd64')

    def test_runtime_missing_or_bad_input_never_invokes_pip(self):
        runtime = load('runtime', 'build-ansible-runtime.py')
        with tempfile.TemporaryDirectory() as tmp:
            wheels = Path(tmp) / 'amd64'
            wheels.mkdir()
            (wheels / 'example-1-py3-none-any.whl').write_bytes(b'bad')
            (wheels / 'SHA256SUMS').write_text('0' * 64 + '  example-1-py3-none-any.whl\n')
            with patch.dict(os.environ, {'ULTRA_BUILD_OFFLINE': '1', 'ULTRA_OFFLINE_WHEELS': tmp}, clear=True), \
                    patch.object(sys, 'argv', ['runtime', '--architecture', 'amd64', '--output', tmp + '/out']), \
                    patch.object(runtime.subprocess, 'run', side_effect=AssertionError('pip')):
                with self.assertRaisesRegex(ValueError, 'checksum mismatch'):
                    runtime.main()

    def test_existing_staging_rejected(self):
        release = load('release', 'build-release.py')
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            with self.assertRaises(ValueError):
                release.build(path, offline=True, age_dir=path, wheels_dir=path, go_cache=path, staging=path)

    def test_dist_and_aliases_rejected(self):
        release = load('release_paths', 'build-release.py')
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / 'repo'
            repo.mkdir()
            inputs = root / 'inputs'
            inputs.mkdir()
            alias = root / 'alias'
            alias.symlink_to(repo, target_is_directory=True)
            for dest in (repo / 'dist', alias / 'dist', repo / 'other' / 'dist', root / 'candidate', inputs / 'candidate'):
                if dest == root / 'candidate':
                    continue
                if dest.parent.name == 'other':
                    dest.parent.mkdir()
                with self.subTest(dest=dest), self.assertRaises(ValueError):
                    release.offline_paths(repo, inputs, inputs, inputs, dest)

    def test_orchestration_is_local_and_fails_without_publication(self):
        release = load('release_orchestration', 'build-release.py')
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo, inputs = root / 'repo', root / 'inputs'
            repo.mkdir()
            inputs.mkdir()
            dist = repo / 'dist'
            dist.mkdir()
            (dist / 'sentinel').write_text('unchanged')
            staging = root / 'candidate'
            seen = []
            def run(command, **kwargs):
                seen.append((command, kwargs))
                if command[:2] == ['git', 'clone']:
                    source = Path(command[-1])
                    (source / 'scripts').mkdir(parents=True)
                    (source / 'scripts/build-release.py').write_bytes((ROOT / 'scripts/build-release.py').read_bytes())
                elif command[0] == 'python3':
                    self.assertEqual(kwargs['env']['GOPROXY'], 'off')
                    self.assertNotEqual(kwargs['env']['GOMODCACHE'], str(inputs))
                    self.assertEqual(kwargs['env']['PATH'], '/custom/tools')
                    raise subprocess.CalledProcessError(1, command)
            with patch.dict(os.environ, {'PATH': '/custom/tools', 'GIT_CONFIG_COUNT': '1', 'GIT_CONFIG_KEY_0': 'url.https://evil/.insteadOf', 'GIT_CONFIG_VALUE_0': '/'}, clear=True), \
                    patch.object(release.subprocess, 'check_output', return_value='abc'), \
                    patch.object(release.subprocess, 'run', side_effect=run):
                with self.assertRaises(subprocess.CalledProcessError):
                    release.build(repo, offline=True, age_dir=inputs, wheels_dir=inputs, go_cache=inputs, staging=staging)
            clone, kwargs = next(item for item in seen if item[0][:2] == ['git', 'clone'])
            self.assertIn('--local', clone)
            self.assertEqual(kwargs['env']['GIT_CONFIG_KEY_0'], 'core.hooksPath')
            self.assertFalse(staging.exists())
            self.assertEqual(list(dist.iterdir()), [dist / 'sentinel'])
            self.assertEqual((dist / 'sentinel').read_text(), 'unchanged')

    def test_orchestration_publishes_only_complete_candidate(self):
        release = load('release_success', 'build-release.py')
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo, inputs = root / 'repo', root / 'inputs'
            repo.mkdir()
            inputs.mkdir()
            staging = root / 'candidate'
            def run(command, **kwargs):
                if command[:2] == ['git', 'clone']:
                    source = Path(command[-1])
                    (source / 'scripts').mkdir(parents=True)
                    (source / 'scripts/build-release.py').write_bytes((ROOT / 'scripts/build-release.py').read_bytes())
                elif command[0] == 'python3':
                    output = Path(command[-1])
                    for name in release.ASSETS + [release.CHECKSUMS, release.MANIFEST]:
                        (output / name).write_text('fixture')
            with patch.object(release.subprocess, 'check_output', return_value='abc'), \
                    patch.object(release.subprocess, 'run', side_effect=run):
                release.build(repo, offline=True, age_dir=inputs, wheels_dir=inputs, go_cache=inputs, staging=staging)
            self.assertEqual({p.name for p in staging.iterdir()}, set(release.ASSETS + [release.CHECKSUMS, release.MANIFEST]))
            self.assertFalse((repo / 'dist').exists())

    def test_orchestration_copy_and_rename_failure_cleanup(self):
        for failure in ('copy', 'rename'):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as tmp:
                release = load('release_failure_' + failure, 'build-release.py')
                root = Path(tmp)
                repo, inputs = root / 'repo', root / 'inputs'
                repo.mkdir()
                inputs.mkdir()
                (repo / 'dist').mkdir()
                (repo / 'dist/sentinel').write_text('keep')
                staging = root / 'candidate'
                def run(command, **kwargs):
                    if command[:2] == ['git', 'clone']:
                        source = Path(command[-1])
                        (source / 'scripts').mkdir(parents=True)
                        (source / 'scripts/build-release.py').write_bytes((ROOT / 'scripts/build-release.py').read_bytes())
                    elif command[0] == 'python3':
                        for name in release.ASSETS + [release.CHECKSUMS, release.MANIFEST]:
                            (Path(command[-1]) / name).write_text('fixture')
                method = 'stage_offline' if failure == 'copy' else 'rename_noreplace'
                def fail(*args):
                    if failure == 'copy':
                        (args[1] / 'partial').write_text('partial')
                    raise OSError('injected')
                with patch.object(release.subprocess, 'check_output', return_value='abc'), \
                        patch.object(release.subprocess, 'run', side_effect=run), \
                        patch.object(release, method, side_effect=fail):
                    with self.assertRaises(OSError):
                        release.build(repo, offline=True, age_dir=inputs, wheels_dir=inputs, go_cache=inputs, staging=staging)
                self.assertFalse(staging.exists())
                self.assertFalse(list(root.glob('.ultra-offline-*')))
                self.assertEqual((repo / 'dist/sentinel').read_text(), 'keep')

    def test_interrupted_copy_leaves_no_manifest(self):
        release = load('release_copy', 'build-release.py')
        with tempfile.TemporaryDirectory() as tmp:
            source, dest = Path(tmp) / 'source', Path(tmp) / 'dest'
            source.mkdir()
            dest.mkdir()
            for name in release.ASSETS + [release.CHECKSUMS, release.MANIFEST]:
                (source / name).write_text('fixture')
            original = release.shutil.copy2
            def copy(src, dst):
                if src.name == release.MANIFEST:
                    dst.write_text('partial')
                    raise OSError('interrupted')
                return original(src, dst)
            with patch.object(release.shutil, 'copy2', side_effect=copy):
                with self.assertRaises(OSError):
                    release.stage_offline(source, dest)
            self.assertFalse((dest / release.MANIFEST).exists())

    def test_cache_snapshot_rejects_symlinks(self):
        release = load('release_cache', 'build-release.py')
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / 'cache'
            source.mkdir()
            (source / 'external').symlink_to(root, target_is_directory=True)
            with self.assertRaisesRegex(ValueError, 'symlinks'):
                release.snapshot_cache(source, root / 'snapshot')

    def test_noreplace_preserves_competing_destination(self):
        release = load('release_rename', 'build-release.py')
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source, target = root / 'source', root / 'target'
            source.mkdir()
            target.mkdir()
            (target / 'sentinel').write_text('keep')
            with self.assertRaises(OSError):
                release.rename_noreplace(source, target)
            self.assertEqual((target / 'sentinel').read_text(), 'keep')
            self.assertTrue(source.exists())

    def test_git_config_and_hooks_are_ignored(self):
        release = load('release_git', 'build-release.py')
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo, clone = root / 'repo', root / 'clone'
            subprocess.run(['git', 'init', '-q', str(repo)], check=True)
            (repo / 'fixture').write_text('fixture')
            subprocess.run(['git', '-C', str(repo), 'add', 'fixture'], check=True)
            subprocess.run(['git', '-C', str(repo), '-c', 'user.name=test', '-c', 'user.email=test@example.com',
                            'commit', '-qm', 'fixture'], check=True)
            hook = repo / '.git/hooks/post-checkout'
            hook.write_text('#!/bin/sh\ntouch ' + str(root / 'hook-ran') + '\n')
            hook.chmod(0o755)
            home = root / 'home'
            home.mkdir()
            (home / '.gitconfig').write_text('[url "https://invalid.example/"]\n insteadOf = /\n')
            env = release.offline_git_env(root)
            with patch.dict(os.environ, {'HOME': str(home)}, clear=True):
                subprocess.run(['git', 'clone', '-q', '--local', '--no-hardlinks', '--no-checkout', str(repo), str(clone)], env=env, check=True)
                subprocess.run(['git', 'checkout', '-q', '--detach'], cwd=clone, env=env, check=True)
            self.assertEqual((clone / 'fixture').read_text(), 'fixture')
            self.assertFalse((root / 'hook-ran').exists())

    def test_missing_promisor_object_never_runs_helper(self):
        release = load('release_promisor', 'build-release.py')
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / 'repo'
            subprocess.run(['git', 'init', '-q', str(repo)], check=True)
            helper = root / 'git-remote-trap'
            helper.write_text('#!/bin/sh\ntouch "' + str(root / 'helper-ran') + '"\nexit 1\n')
            helper.chmod(0o755)
            subprocess.run(['git', '-C', str(repo), 'config', 'extensions.partialClone', 'origin'], check=True)
            subprocess.run(['git', '-C', str(repo), 'config', 'remote.origin.url', 'trap::fixture'], check=True)
            subprocess.run(['git', '-C', str(repo), 'config', 'remote.origin.promisor', 'true'], check=True)
            (repo / '.git/refs/heads/master').write_text('1' * 40 + '\n')
            (repo / '.git/HEAD').write_text('ref: refs/heads/master\n')
            env = release.offline_git_env(root)
            env['PATH'] = str(root) + os.pathsep + os.defpath
            result = subprocess.run(['git', 'rev-parse', '--verify', 'HEAD^{commit}'], cwd=repo,
                                    env=env, capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse((root / 'helper-ran').exists())

    def test_filesystem_alias_rejected(self):
        release = load('release_alias', 'build-release.py')
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo, inputs, alias = root / 'repo', root / 'inputs', root / 'alias'
            for path in (repo, inputs, alias):
                path.mkdir()
            def location(path, mounts):
                return ('dev', Path('/checkout') if path in (repo, alias) else Path('/inputs'))
            with patch.object(release, 'filesystem_location', side_effect=location):
                with self.assertRaisesRegex(ValueError, 'filesystem'):
                    release.offline_paths(repo, inputs, inputs, inputs, alias / 'dist')

    def test_nested_mount_in_protected_tree_fails_closed(self):
        release = load('release_nested_mount', 'build-release.py')
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo, inputs, alias = root / 'repo', root / 'inputs', root / 'alias'
            for path in (repo, inputs, alias):
                path.mkdir()
            mounts = [('1:1', Path('/'), root), ('2:2', Path('/data'), repo / 'nested'),
                      ('2:2', Path('/data'), alias)]
            with patch.object(release, 'mount_table', return_value=mounts):
                with self.assertRaisesRegex(ValueError, 'nested mount'):
                    release.offline_paths(repo, inputs, inputs, inputs, alias / 'candidate')

    def test_stacked_mount_fails_closed(self):
        release = load('release_stacked_mount', 'build-release.py')
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            mounts = [('1:1', Path('/'), root), ('2:2', Path('/data'), root)]
            with self.assertRaisesRegex(ValueError, 'stacked mounts'):
                release.filesystem_location(root, mounts)

    def test_offline_runtime_cannot_fallback_to_existing_runtime(self):
        with tempfile.TemporaryDirectory() as tmp:
            env = {'PATH': os.defpath, 'ULTRA_BUILD_OFFLINE': '1', 'ULTRA_VERIFIED_RUNTIME_DIR': tmp}
            result = subprocess.run([sys.executable, str(ROOT / 'scripts/manual-deploy-runtime.py'),
                                     '--architecture', 'amd64', '--output', tmp + '/output'],
                                    env=env, capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('ULTRA_OFFLINE_WHEELS', result.stderr)
            self.assertFalse((Path(tmp) / 'output').exists())


if __name__ == '__main__':
    unittest.main()
