#!/usr/bin/env python3
"""Local wrapper contracts; candidate builds and deployment calls are mocked."""
import contextlib
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location('manual_deploy', Path(__file__).with_name('manual-deploy.py'))
D = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(D)


class FakeExecutor:
    def __init__(self, test, fail=False, dispatched=True):
        self.test = test
        self.fail = fail
        self.dispatched = dispatched

    def __call__(self, command, cwd, stage, **kwargs):
        test = self.test
        test.assertEqual(cwd, test.repo)
        test.calls.append((stage, command))
        if stage in ('source_commit', 'source_commit_recheck'):
            return test.commit
        if stage in ('tracked_tree_check', 'tracked_tree_recheck'):
            return ''
        if stage != 'replace_production':
            raise AssertionError('unexpected executor stage: ' + stage)
        test.assertEqual(command[0], str(test.bundle / 'ultra-install-linux-amd64'))
        test.previous_configs_seen = [Path(command[index + 1]).read_bytes()
                                      for index, value in enumerate(command[:-1])
                                      if value == '--previous-config']
        if test.before_child:
            test.before_child()
        with D.lock(D.canonical_config_lock(test.config)):
            applied = test.config.read_bytes()
        if self.fail:
            if self.dispatched:
                state = Path(command[command.index('--state-dir') + 1])
                test.assertEqual(state.parent, test.manual_root)
                state.mkdir(mode=0o700)
                if not test.omit_snapshot:
                    D.atomic_write(state / 'config.original', applied)
                (state / 'stage.json').write_text('{"stage":"fence-bridge"}')
            raise D.DeployError('replace_production_failed_exit_1')
        state = Path(command[command.index('--state-dir') + 1])
        state.mkdir(mode=0o700)
        D.atomic_write(state / 'config.original', applied)
        if test.after_deploy:
            test.after_deploy()


class ManualUpdateBuild(unittest.TestCase):
    def test_old_revision_without_catalog_helper_is_rejected(self):
        spec = importlib.util.spec_from_file_location('manual_update_old', Path(__file__).resolve().parents[1] / 'deploy/manual-update/build.py')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            def archive_source(revision, archive):
                subprocess.run(['tar', '-cf', str(archive), '--files-from', '/dev/null'], check=True)
                return {'commit': 'a' * 40}
            with patch.object(module, 'archive_source', side_effect=archive_source):
                with self.assertRaisesRegex(ValueError, 'revision lacks runtime schema catalog helper'):
                    module.build('old', root / 'bundle', ['amd64'])
            self.assertFalse((root / 'bundle').exists())

    def test_schema_max_comes_from_runtime_catalog_helper(self):
        spec = importlib.util.spec_from_file_location('manual_update_build', Path(__file__).resolve().parents[1] / 'deploy/manual-update/build.py')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            def archive_source(revision, archive):
                source = root / 'fixture'
                source.mkdir()
                (source / 'cmd/ultra-schema-max').mkdir(parents=True)
                (source / 'cmd/ultra-schema-max/main.go').write_text('fixture')
                subprocess.run(['tar', '-cf', str(archive), '-C', str(source), '.'], check=True)
                return {'commit': 'a' * 40}
            def build(command, **kwargs):
                if command[:2] == ['go', 'build']:
                    output = Path(command[command.index('-o') + 1])
                    for name in ('ultra-relay', 'ultra-bot', 'ultra-install'):
                        (output / name).write_bytes(name.encode())
                    return subprocess.CompletedProcess(command, 0)
                return original_run(command, **kwargs)
            original_run = subprocess.run
            with patch.object(module, 'archive_source', side_effect=archive_source), \
                    patch.object(module.subprocess, 'check_output', return_value='42\n') as schema, \
                    patch.object(module.subprocess, 'run', side_effect=build):
                module.build('HEAD', root / 'bundle', ['amd64'])
            self.assertEqual(json.loads((root / 'bundle/release.json').read_text())['database_schema_max'], 42)
            self.assertEqual(schema.call_args.args[0], ['go', 'run', './cmd/ultra-schema-max'])


class OptimizedPython(unittest.TestCase):
    def test_manual_deploy_refuses_optimized_python(self):
        result = subprocess.run([sys.executable, '-O', D.__file__, '--build-only'],
                                capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('python_optimization_disables_release_validation', result.stderr)


@unittest.skipUnless(__debug__, 'optimized Python intentionally rejects deployment before preflight')
class ManualReplacement(unittest.TestCase):
    def setUp(self):
        for target in ('subprocess.Popen', 'socket.socket.connect',
                       'socket.socket.connect_ex', 'socket.create_connection'):
            guard = patch(target, side_effect=AssertionError('external execution or network forbidden'))
            guard.start()
            self.addCleanup(guard.stop)
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.repo = Path(temporary.name)
        (self.repo / 'scripts').mkdir()
        self.config = self.repo / 'install.config'
        self.original = b'# keep operator configuration\nULTRA_AUTOMATION_VERSION="old"\nULTRA_UPGRADE_BASELINE_FILE="/obsolete"\nDATABASE_DUMP="/obsolete.dump"\n'
        self.config.write_bytes(self.original)
        self.config.chmod(0o600)
        self.manual_root = self.repo / 'dist' / 'manual'
        self.manual_root.mkdir(parents=True)
        self.manual_root.chmod(0o700)
        self.last_deployed = self.manual_root / 'last-deployed.config'
        self.attempts = self.manual_root / 'replacement-attempts'
        self.attempts.mkdir(mode=0o700)
        self.previous_deployed_config = self.original.replace(b'keep operator', b'last deployed')
        self.last_deployed.write_bytes(self.previous_deployed_config)
        self.last_deployed.chmod(0o600)
        self.bundle = self.repo / 'candidate'
        self.bundle.mkdir()
        (self.bundle / 'release-manifest.json').write_bytes(b'{"fixture":true}')
        self.commit = 'a' * 40
        self.calls = []
        self.previous_configs_seen = []
        self.after_deploy = None
        self.before_child = None
        self.omit_snapshot = False

    def run_main(self, arguments=(), fail=False, dispatched=True, output_error=False):
        run = FakeExecutor(self, fail=fail, dispatched=dispatched)
        output_patch = (patch.object(D, 'replacement_output_file',
                                     side_effect=OSError('simulated output failure'))
                        if output_error else contextlib.nullcontext())
        with patch.object(D, '__file__', str(self.repo / 'scripts/manual-deploy.py')), \
                patch.object(D.sys, 'argv', ['manual-deploy.py', *arguments]), \
                patch.object(D, 'run', side_effect=run), \
                patch.object(D, 'build_candidate', return_value=self.bundle), \
                patch.object(D.shutil, 'which', return_value='/fixture/tool'), \
                patch.object(D.platform, 'machine', return_value='x86_64'), \
                output_patch, \
                contextlib.redirect_stdout(io.StringIO()):
            D.main()

    def test_existing_candidate_is_not_reused(self):
        old = self.manual_root / ('v0.0.' + str(int(self.commit, 16)))
        old.mkdir()
        (old / 'candidate.json').write_text('{}')
        stages = []

        def fake_run(command, cwd, stage, **kwargs):
            stages.append(stage)
            if stage == 'release_build':
                raise D.DeployError('test_build_stopped')

        with patch.object(D, 'run', side_effect=fake_run), \
                patch.object(D, 'prepare_runtime_environment', return_value={}), \
                patch.object(D, 'verify_bundle', side_effect=AssertionError('old candidate trusted')):
            with self.assertRaisesRegex(D.DeployError, 'test_build_stopped'):
                D.build_candidate(self.repo, self.manual_root, self.commit, old.name)
        self.assertIn('release_build', stages)

    def test_untrusted_runtime_cache_is_not_used(self):
        source = self.repo / 'source'
        source.mkdir()
        (self.repo / 'dist/release-manifest.json').write_text('{}')
        with patch.object(D, 'run') as run, patch.dict(os.environ, {'ULTRA_VERIFIED_RUNTIME_DIR': '/untrusted'}):
            environment = D.prepare_runtime_environment(self.repo, source)
        self.assertNotIn('ULTRA_VERIFIED_RUNTIME_DIR', environment)
        self.assertEqual(run.call_args.args[2], 'pip_prerequisite')

    def test_vpn_recovery_disables_happ_ping_and_preserves_operator_config(self):
        original = self.original + b'HAPP_EXIT_PING_ENABLE=true\nEXIT_PING_ENABLE=true\n'
        self.config.write_bytes(original)
        self.run_main(['--recover-vpn-without-happ-ping'])
        candidate = self.config.read_bytes()
        self.assertIn(b'\nHAPP_EXIT_PING_ENABLE=false\n', candidate)
        self.assertIn(b'\nEXIT_PING_ENABLE=false\n', candidate)
        saved = self.manual_root / ('happ-ping-before-recovery-' + hashlib.sha256(original).hexdigest() + '.config')
        self.assertEqual(saved.read_bytes(), original)
        self.assertEqual(saved.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.last_deployed.read_bytes(), candidate)

    def test_replacement_output_is_private_and_preserves_exit_status(self):
        for returncode in (0, 17):
            with self.subTest(returncode=returncode):
                state = self.manual_root / ('replacement-test' + str(returncode))
                log_path, output = D.replacement_output_file(self.manual_root, state)
                self.assertEqual(log_path.name, state.name + '.log')
                self.assertEqual(log_path.parent.stat().st_mode & 0o777, 0o700)
                self.assertEqual(log_path.stat().st_mode & 0o777, 0o600)

                child = ['/fixture/child']
                def fake_subprocess(command, **kwargs):
                    self.assertEqual(command, child)
                    self.assertEqual(kwargs['cwd'], self.repo)
                    self.assertIs(kwargs['stdout'], output)
                    self.assertEqual(kwargs['stderr'], subprocess.STDOUT)
                    output.write(b'private stdout\nprivate stderr\n')
                    return subprocess.CompletedProcess(command, returncode)

                with output, patch.object(D.subprocess, 'run', side_effect=fake_subprocess):
                    if returncode:
                        with self.assertRaisesRegex(D.DeployError, 'replace_production_failed_exit_17'):
                            D.run(child, self.repo, 'replace_production', output=output)
                    else:
                        D.run(child, self.repo, 'replace_production', output=output)

                self.assertEqual(log_path.read_bytes(), b'private stdout\nprivate stderr\n')
                self.assertEqual(log_path.stat().st_mode & 0o777, 0o600)
                with self.assertRaises(FileExistsError):
                    D.replacement_output_file(self.manual_root, state)

    def test_external_execution_and_network_are_blocked(self):
        with self.assertRaisesRegex(AssertionError, 'external execution or network forbidden'):
            subprocess.Popen(['/fixture/forbidden'])
        with socket.socket() as sock:
            with self.assertRaisesRegex(AssertionError, 'external execution or network forbidden'):
                sock.connect(('192.0.2.1', 22))
        with self.assertRaisesRegex(AssertionError, 'unexpected executor stage'):
            FakeExecutor(self)(['/fixture/unexpected'], self.repo, 'unexpected')

    def test_output_creation_failure_only_removes_new_attempt_before_dispatch(self):
        with self.assertRaisesRegex(OSError, 'simulated output failure'):
            self.run_main(output_error=True)
        self.assertEqual(list(self.attempts.iterdir()), [])
        self.assertNotIn('replace_production', [stage for stage, _ in self.calls])

        candidate = D.config_candidate(
            self.config.read_bytes(), 'v0.0.' + str(int(self.commit, 16)), self.bundle)
        prior_attempt = self.attempts / (hashlib.sha256(candidate).hexdigest() + '.config')
        D.atomic_write(prior_attempt, candidate)
        with self.assertRaisesRegex(OSError, 'simulated output failure'):
            self.run_main(output_error=True)
        self.assertEqual(list(self.attempts.iterdir()), [prior_attempt])
        self.assertEqual(prior_attempt.read_bytes(), candidate)
        self.assertNotIn('replace_production', [stage for stage, _ in self.calls])

    def test_build_only_preserves_config_and_avoids_replacement(self):
        self.run_main(['--build-only'])
        self.assertEqual(self.config.read_bytes(), self.original)
        self.assertNotIn('replace_production', [stage for stage, _ in self.calls])

    def test_first_deploy_uses_current_config_as_only_known_inventory(self):
        self.last_deployed.unlink()
        self.run_main()
        self.assertEqual(len(self.previous_configs_seen), 1)
        self.assertIn(b'ULTRA_AUTOMATION_RELEASE_DIR=', self.previous_configs_seen[0])
        self.assertEqual(self.last_deployed.read_bytes(), self.config.read_bytes())

    def test_deploy_pins_canonical_config_and_invokes_only_replacement(self):
        self.run_main()
        raw = self.config.read_bytes()
        self.assertIn(str(self.bundle).encode(), raw)
        self.assertNotIn(b'ULTRA_UPGRADE_BASELINE_FILE', raw)
        self.assertNotIn(b'DATABASE_DUMP=', raw)
        self.assertIn(b'# keep operator configuration', raw)
        self.assertEqual(self.config.stat().st_mode & 0o777, 0o600)
        command = next(command for stage, command in self.calls if stage == 'replace_production')
        self.assertEqual(command[:2], [str(self.bundle / 'ultra-install-linux-amd64'), 'replace-production'])
        flags = dict(zip(command[2::2], command[3::2]))
        self.assertEqual(set(flags), {'--config', '--source-commit', '--manifest-sha256', '--previous-config', '--state-dir'})
        self.assertEqual(flags['--manifest-sha256'], hashlib.sha256(b'{"fixture":true}').hexdigest())
        self.assertEqual(len(self.previous_configs_seen), 2)
        self.assertIn(self.previous_deployed_config, self.previous_configs_seen)
        self.assertTrue(any(b'ULTRA_AUTOMATION_RELEASE_DIR=' in config for config in self.previous_configs_seen))
        self.assertEqual(list(self.attempts.iterdir()), [])
        self.assertEqual(self.last_deployed.read_bytes(), raw)
        state = Path(flags['--state-dir'])
        self.assertEqual(state.parent, self.repo / 'dist/manual')
        self.assertEqual((state / 'config.original').read_bytes(), raw)

    def test_config_changed_after_deploy_preserves_inventory(self):
        old_attempt = self.original + b'# earlier attempt\n'
        D.atomic_write(self.attempts / (hashlib.sha256(old_attempt).hexdigest() + '.config'), old_attempt)
        changed = self.original + b'# concurrent edit\n'
        self.after_deploy = lambda: D.atomic_write(self.config, changed)
        with self.assertRaisesRegex(D.DeployError, 'replacement_config_conflict_after_deploy'):
            self.run_main()
        self.assertEqual(self.config.read_bytes(), changed)
        self.assertEqual(self.last_deployed.read_bytes(), self.previous_deployed_config)
        self.assertEqual({p.read_bytes() for p in self.attempts.iterdir()},
                         {old_attempt, self.previous_configs_seen[-1]})

    def test_child_applied_different_config_preserves_both_attempts(self):
        applied = self.original + b'# changed before child\n'
        def change_snapshot():
            state = next(self.manual_root.glob('replacement-*/config.original'))
            D.atomic_write(state, applied)
            D.atomic_write(self.config, applied)
        self.after_deploy = change_snapshot
        with self.assertRaisesRegex(D.DeployError, 'replacement_config_conflict_after_deploy'):
            self.run_main()
        self.assertEqual(self.last_deployed.read_bytes(), self.previous_deployed_config)
        self.assertEqual({p.read_bytes() for p in self.attempts.iterdir()},
                         {applied, self.previous_configs_seen[-1]})

    def test_failed_replacement_preserves_candidate_config(self):
        with self.assertRaisesRegex(D.DeployError, 'replace_production_failed_exit_1'):
            self.run_main(fail=True)
        self.assertIn(str(self.bundle).encode(), self.config.read_bytes())
        self.assertEqual(self.last_deployed.read_bytes(), self.previous_deployed_config)
        self.assertEqual(len(list(self.attempts.glob('*.config'))), 1)

    def test_failed_child_records_actual_config_before_retry(self):
        applied = self.original + b'# changed before child\n'
        self.before_child = lambda: D.atomic_write(self.config, applied)
        with self.assertRaisesRegex(D.DeployError, 'replace_production_failed_exit_1'):
            self.run_main(fail=True)
        self.assertEqual({p.read_bytes() for p in self.attempts.iterdir()},
                         {applied, self.previous_configs_seen[-1]})
        self.before_child = None
        self.run_main()
        self.assertIn(applied, self.previous_configs_seen)

    def test_missing_snapshot_blocks_retry(self):
        self.omit_snapshot = True
        with self.assertRaisesRegex(D.DeployError, 'replace_production_failed_exit_1'):
            self.run_main(fail=True)
        self.assertTrue((self.manual_root / 'replacement-pending').exists())
        with self.assertRaisesRegex(D.DeployError, 'replacement_pending_manual_recovery_required'):
            self.run_main()

    def test_wrapper_crash_leaves_pending_and_blocks_retry(self):
        self.after_deploy = lambda: (_ for _ in ()).throw(KeyboardInterrupt())
        with self.assertRaises(KeyboardInterrupt):
            self.run_main()
        pending = self.manual_root / 'replacement-pending'
        state = self.manual_root / pending.read_text().strip()
        self.assertEqual((state / 'config.original').read_bytes(), self.config.read_bytes())
        self.after_deploy = None
        with self.assertRaisesRegex(D.DeployError, 'replacement_pending_manual_recovery_required'):
            self.run_main()

    def test_busy_lock_after_success_preserves_actual_snapshot(self):
        applied = self.original + b'# changed before child\n'
        self.before_child = lambda: D.atomic_write(self.config, applied)
        held = contextlib.ExitStack()
        self.addCleanup(held.close)
        self.after_deploy = lambda: held.enter_context(D.lock(D.canonical_config_lock(self.config)))
        with self.assertRaisesRegex(D.DeployError, 'operator_lock_busy'):
            self.run_main()
        self.assertEqual({p.read_bytes() for p in self.attempts.iterdir()},
                         {applied, self.previous_configs_seen[-1]})
        self.assertEqual(self.last_deployed.read_bytes(), self.previous_deployed_config)
        held.close()
        self.before_child = self.after_deploy = None
        self.run_main()
        self.assertIn(applied, self.previous_configs_seen)

    def test_missing_workspace_blocks_retry(self):
        diagnostic = io.StringIO()
        with contextlib.redirect_stderr(diagnostic):
            with self.assertRaisesRegex(D.DeployError, 'replace_production_failed_exit_1'):
                self.run_main(fail=True, dispatched=False)
        self.assertIn('replacement_pending_manual_recovery_required', diagnostic.getvalue())
        self.assertEqual(len(list(self.attempts.iterdir())), 1)
        with self.assertRaisesRegex(D.DeployError, 'replacement_pending_manual_recovery_required'):
            self.run_main()

    def test_pending_directory_sync_failure_blocks_retry_and_preserves_error(self):
        original_fsync = D.os.fsync
        fired = False
        def fail_after_unlink(fd):
            nonlocal fired
            pending = self.manual_root / 'replacement-pending'
            if not fired and not pending.exists() and list(self.manual_root.glob('replacement-*/config.original')):
                fired = True
                raise OSError('injected directory sync failure')
            return original_fsync(fd)
        with patch.object(D.os, 'fsync', side_effect=fail_after_unlink), contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaisesRegex(D.DeployError, 'replace_production_failed_exit_1'):
                self.run_main(fail=True)
        self.assertTrue(fired)
        self.assertTrue((self.manual_root / 'replacement-pending').exists())
        self.assertEqual(len(list(self.attempts.iterdir())), 1)
        with self.assertRaisesRegex(D.DeployError, 'replacement_pending_manual_recovery_required'):
            self.run_main()

    def test_failed_attempt_inventory_is_passed_on_following_replacement(self):
        failed = self.original.replace(b'keep operator', b'failed attempt')
        D.atomic_write(self.attempts / (hashlib.sha256(failed).hexdigest() + '.config'), failed)
        self.run_main()
        self.assertIn(failed, self.previous_configs_seen)
        self.assertIn(self.previous_deployed_config, self.previous_configs_seen)
        self.assertEqual(list(self.attempts.iterdir()), [])

    def test_failed_attempt_inventories_accumulate_until_success(self):
        with self.assertRaises(D.DeployError):
            self.run_main(fail=True)
        first_attempt = next(self.attempts.glob('*.config')).read_bytes()
        D.atomic_write(self.config, self.config.read_bytes() + b'ULTRA_EXIT_2_HOST="192.0.2.12"\n')
        with self.assertRaises(D.DeployError):
            self.run_main(fail=True)
        attempted = list(self.attempts.glob('*.config'))
        self.assertEqual(len(attempted), 2)
        second_attempt = next(path.read_bytes() for path in attempted if path.read_bytes() != first_attempt)
        self.run_main()
        self.assertIn(first_attempt, self.previous_configs_seen)
        self.assertIn(second_attempt, self.previous_configs_seen)
        self.assertEqual(list(self.attempts.iterdir()), [])

    def test_canonical_symlink_rejected_before_build_or_dispatch(self):
        other = self.repo / 'other.config'
        self.config.rename(other)
        self.config.symlink_to(other)
        with self.assertRaises(D.DeployError):
            self.run_main()
        self.assertEqual(self.calls, [])

    def test_duplicate_candidate_key_rejected(self):
        with self.assertRaises(D.DeployError):
            D.config_candidate(b'ULTRA_AUTOMATION_VERSION=a\nULTRA_AUTOMATION_VERSION=b\n', 'v1', self.bundle)

    def test_legacy_retry_flag_rejected(self):
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as raised:
                self.run_main(['--retry-failed'])
        self.assertEqual(raised.exception.code, 2)
        self.assertEqual(self.calls, [])


if __name__ == '__main__':
    unittest.main()
