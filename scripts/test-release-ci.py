#!/usr/bin/env python3
import importlib.util
from pathlib import Path

spec = importlib.util.spec_from_file_location('release_ci', Path(__file__).with_name('check-release-ci.py'))
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
commit = 'a' * 40
ok = {'id': 42, 'head_sha': commit, 'head_branch': 'main', 'event': 'push', 'run_number': 4, 'run_attempt': 1, 'status': 'completed', 'conclusion': 'success'}
assert module.approved([ok], commit)
assert not module.approved([{**ok, 'head_sha': 'b' * 40}], commit)
assert not module.approved([{**ok, 'event': 'pull_request'}], commit)
assert module.approved([{**ok, 'head_branch': 'develop'}], commit)
for branch in ('v1.0.0', 'feature', None):
    assert not module.approved([{**ok, 'head_branch': branch}], commit)
assert not module.approved([ok, {**ok, 'run_attempt': 2, 'conclusion': 'failure'}], commit)
assert not module.approved([ok, {**ok, 'run_number': 5, 'status': 'in_progress', 'conclusion': None}], commit)
assert not module.approved([], commit)
print('release CI identity and latest-attempt regressions passed')

from unittest.mock import patch
import json
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
identity = root / 'scripts/check-release-identity.py'
with tempfile.TemporaryDirectory() as directory:
    def git(*args):
        return subprocess.check_output(['git', '-C', directory, *args], text=True, stderr=subprocess.DEVNULL).strip()
    git('init', '-q')
    git('config', 'user.name', 'Fixture')
    git('config', 'user.email', 'fixture@example.com')
    git('commit', '--allow-empty', '-qm', 'first')
    first = git('rev-parse', 'HEAD')
    git('tag', '-a', 'v1.0.0', '-m', 'annotated')
    tag_object = git('rev-parse', 'v1.0.0')
    assert tag_object != first and git('rev-parse', 'v1.0.0^{commit}') == first
    git('commit', '--allow-empty', '-qm', 'second')
    second = git('rev-parse', 'HEAD')
    git('tag', '-fa', 'v1.0.0', '-m', 'moved')
    git('checkout', '-q', '--detach', first)
    manifest = Path(directory) / 'manifest.json'
    manifest.write_text(json.dumps({'source_commit': first}))
    def identity_result(event, with_manifest=True):
        args = ['python3', str(identity), '--commit', event]
        if with_manifest:
            args += ['--manifest', str(manifest)]
        return subprocess.run(args, cwd=directory, capture_output=True).returncode
    assert identity_result(first) == 0
    assert identity_result(first, False) == 0
    assert identity_result(second) != 0
    assert identity_result(tag_object) != 0
    assert identity_result('HEAD') != 0
    manifest.write_text(json.dumps({'source_commit': second}))
    assert identity_result(first) != 0
    manifest.write_text('{')
    assert identity_result(first) != 0
    manifest.unlink()
    assert identity_result(first) != 0

print('event, detached checkout, annotated tag and manifest identity regressions passed')
subprocess.run(['python3', str(root / 'scripts/test-publish-release.py')], check=True)

class FakeClock:
    now = 0
    def clock(self):
        return self.now
    def sleep(self, seconds):
        self.now += seconds

def exercise(sequence, expected, wait=10):
    timer = FakeClock()
    calls = []
    def fetch(endpoint, timeout):
        calls.append((endpoint, timeout))
        item = sequence[min(len(calls) - 1, len(sequence) - 1)]
        if isinstance(item, Exception):
            raise item
        return item
    try:
        module.wait_for_ci('endpoint', commit, wait, 2, timer.clock, timer.sleep, fetch)
        result = 'success'
    except SystemExit as exc:
        result = str(exc)
    assert result == expected, (result, expected)
    return calls, timer.now

pending = {**ok, 'run_number': 5, 'status': 'in_progress', 'conclusion': None}
calls, _ = exercise([[], [ok, pending], [ok, {**pending, 'status': 'completed', 'conclusion': 'success'}]], 'success')
assert len(calls) == 3
exercise([[ok, {**pending, 'status': 'completed', 'conclusion': 'failure'}]], 'release_ci_not_successful')
exercise([[ok, {**ok, 'run_attempt': 2, 'status': 'queued', 'conclusion': None}],
          [ok, {**ok, 'run_attempt': 2, 'conclusion': 'cancelled'}]], 'release_ci_not_successful')
calls, elapsed = exercise([[{**ok, 'head_sha': 'b' * 40}]], 'release_ci_timeout', wait=5)
assert len(calls) == 3 and elapsed == 5
calls, _ = exercise([OSError('offline'), [ok]], 'success')
assert len(calls) == 2
calls, _ = exercise([subprocess.TimeoutExpired('gh', 1)], 'release_ci_unavailable')
assert len(calls) == 3
calls, elapsed = exercise([OSError('offline')], 'release_ci_timeout', wait=3)
assert len(calls) == 2 and elapsed == 3
calls, _ = exercise([OSError('offline'), [], OSError('offline'), [ok]], 'success')
assert len(calls) == 4

def response(pages):
    return subprocess.CompletedProcess([], 0, stdout=json.dumps(pages).encode())
with patch.object(module.subprocess, 'run', return_value=response([
    {'total_count': 2, 'workflow_runs': [ok]},
    {'total_count': 2, 'workflow_runs': [pending]},
])) as gh:
    assert module.fetch_runs('endpoint', 3) == [ok, pending]
    assert '--paginate' in gh.call_args.args[0] and '--slurp' in gh.call_args.args[0]
for pages in ([], [{'total_count': 2, 'workflow_runs': [ok]}],
              [{'total_count': 1, 'workflow_runs': [{**ok, 'run_number': None}]}],
              [{'workflow_runs': []}]):
    with patch.object(module.subprocess, 'run', return_value=response(pages)):
        try:
            module.fetch_runs('endpoint', 3)
            assert False, pages
        except ValueError:
            pass
print('release CI bounded polling and paginated response regressions passed')

# The existing required check remains an aggregate over every independent group.
import json
import os
import subprocess
import yaml
release = yaml.safe_load((Path(__file__).resolve().parents[1] / '.github/workflows/release.yml').read_text())
release_steps = release['jobs']['build-release']['steps']
names = [step['name'] for step in release_steps]
assert names.index('Require successful CI for the exact source commit') < names.index('Sign immutable release metadata with minisign') < names.index('Publish GitHub Release')
assert release['concurrency'] == {'group': 'ultra-release-publication', 'cancel-in-progress': False, 'queue': 'max'}
assert release['permissions']['contents'] == 'write'
block = release_steps[names.index('Block unsafe release publication')]
assert names.index(block['name']) < names.index('Publish GitHub Release')
assert block['run'].splitlines()[-1] == 'exit 1'
assert 'scripts/check-release-ci.py' in release_steps[names.index('Require successful CI for the exact source commit')]['run']
assert release_steps[names.index('Check out code')]['with']['ref'] == '${{ github.sha }}'
assert names.index('Validate event commit checkout') < names.index('Build release dist')
for name in ('Validate event commit checkout', 'Validate complete release bundle', 'Sign immutable release metadata with minisign'):
    assert 'scripts/check-release-identity.py --commit "$GITHUB_SHA"' in release_steps[names.index(name)]['run']
assert '--commit "$GITHUB_SHA"' in release_steps[names.index('Require successful CI for the exact source commit')]['run']
assert 'scripts/publish-release.py' in release_steps[names.index('Publish GitHub Release')]['run']
workflow = yaml.safe_load((Path(__file__).resolve().parents[1] / '.github/workflows/ci.yml').read_text())
assert workflow.get('on', workflow.get(True))['push']['branches'] == ['main', 'develop']
jobs = workflow['jobs']
assert any('make test-ansible' in step.get('run', '') for job in jobs.values() for step in job.get('steps', []))
makefile_text = (root / 'Makefile').read_text()
ansible_target = makefile_text.split('test-ansible:\n', 1)[1].split('\n\n', 1)[0]
assert 'python3 scripts/test-release-ci.py' in ansible_target
assert not any('environment' in job for job in jobs.values())
assert not any('deploy' in str(step.get('uses', '')).lower() for job in jobs.values() for step in job.get('steps', []))
gate = jobs['lint-test-build']
assert gate['name'] == 'Lint, test, build'
assert gate['if'] == '${{ always() }}'
assert set(gate['needs']) == set(jobs) - {'lint-test-build'}
assert all('needs' not in jobs[name] for name in gate['needs'])
assert 'postgres' in jobs['go-tests']['services']
assert 'DATABASE_URL' in jobs['go-tests']['env']
test_commands = '\n'.join(step.get('run', '') for step in jobs['go-tests']['steps'])
assert 'make test\n' in test_commands
assert 'test-load-pg-recovery.py' in test_commands
assert 'postgres' in jobs['go-race']['services']
assert 'DATABASE_URL' in jobs['go-race']['env']
race_commands = '\n'.join(step.get('run', '') for step in jobs['go-race']['steps'])
assert 'make test-race' in race_commands
operator_commands = '\n'.join(step.get('run', '') for step in jobs['ansible-validation']['steps'])
assert 'make test-operator' in operator_commands
makefile = (Path(__file__).resolve().parents[1] / 'Makefile').read_text()
assert 'test-operator: test-manual-deploy' in makefile
operator_target = makefile.split('test-operator: test-manual-deploy\n', 1)[1].split('\n\n', 1)[0]
for suite in ('test-forward-broker-guard.py', 'test-operator-db-dump.py', 'test-recover-bootstrap-dns.py'):
    assert 'python3 scripts/' + suite in operator_target, suite
integration_commands = '\n'.join(step.get('run', '') for step in jobs['ansible-integration']['steps'])
assert 'test-ansible-postgres-credential.py' in integration_commands
assert 'test-import-protocol-pg.py' in integration_commands
command = gate['steps'][0]['run']
for state in ('success', 'failure', 'cancelled', 'skipped'):
    needs = {name: {'result': 'success'} for name in gate['needs']}
    needs[gate['needs'][0]]['result'] = state
    result = subprocess.run(['bash', '-c', command], env={**os.environ, 'CI_RESULTS': json.dumps(needs)}, capture_output=True)
    assert (result.returncode == 0) == (state == 'success'), (state, result.stderr)
print('parallel CI preserves PostgreSQL and rejects failed, cancelled or skipped groups')
