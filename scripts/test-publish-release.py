#!/usr/bin/env python3
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import types
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

spec = importlib.util.spec_from_file_location('publisher', Path(__file__).with_name('publish-release.py'))
p = importlib.util.module_from_spec(spec)
spec.loader.exec_module(p)
COMMIT = 'a' * 40
TAG_SHA = 'b' * 40


class Fake:
    def __init__(self):
        self.calls = []
        self.assets = []
        self.existing = []
        self.tagged = True
        self.moved = False
        self.fail = None
        self.bad_inventory = False
        self.ref_count = 0
        self.created = False
        self.published = False
        self.fail_after = None

    def request(self, method, url, data=None, content_type=None):
        path = urlsplit(url).path
        self.calls.append((method, path))
        if self.fail and self.fail(method, path):
            raise p.Failure('injected')
        if '/git/ref/' in path:
            self.ref_count += 1
            return {'ref': 'refs/tags/v1.2.3', 'object': {'type': 'tag' if self.tagged else 'commit', 'sha': TAG_SHA if self.tagged else COMMIT}}
        if '/git/tags/' in path:
            return {'sha': TAG_SHA, 'object': {'type': 'commit', 'sha': 'c' * 40 if self.moved and self.ref_count > 1 else COMMIT}}
        if path.endswith('/releases'):
            if method == 'GET':
                rows = self.existing + ([{'tag_name': 'v1.2.3', 'draft': not self.published}] if self.created else [])
                page = int(parse_qs(urlsplit(url).query)['page'][0])
                return rows[(page - 1) * 100:page * 100]
            assert json.loads(data)['draft'] is True
            self.created = True
            if self.fail_after == 'create':
                raise p.Failure('lost response after create')
            return {'id': 9, 'tag_name': 'v1.2.3', 'draft': True, 'upload_url': 'https://uploads.github.com/repos/o/r/releases/9/assets{?name,label}'}
        if path.endswith('/assets'):
            if method == 'GET':
                rows = self.assets[:-1] if self.bad_inventory else self.assets
                page = int(parse_qs(urlsplit(url).query)['page'][0])
                return rows[(page - 1) * 100:page * 100]
            name = parse_qs(urlsplit(url).query)['name'][0]
            asset = {'name': name, 'state': 'uploaded', 'size': len(data), 'digest': 'sha256:' + hashlib.sha256(data).hexdigest()}
            self.assets.append(asset)
            if self.fail_after == 'upload':
                raise p.Failure('lost response after upload')
            return asset
        if path.endswith('/releases/9'):
            if method == 'PATCH':
                self.published = True
                if self.fail_after == 'publish':
                    raise p.Failure('lost response after publication')
            return {'id': 9, 'tag_name': 'v1.2.3', 'draft': method != 'PATCH'}
        raise AssertionError((method, url))


class TestPublication(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)
        for name in p.ASSETS:
            (self.directory / name).write_bytes(name.encode())
        self.api = Fake()

    def publish(self):
        p.publish(self.api, 'o/r', 'v1.2.3', COMMIT,
                  {name: (self.directory / name).read_bytes() for name in p.ASSETS if (self.directory / name).exists()})

    def assert_not_published(self):
        self.assertFalse(any(method == 'PATCH' for method, _ in self.api.calls))

    def test_annotated_and_lightweight(self):
        for tagged in (True, False):
            self.api = Fake()
            self.api.tagged = tagged
            self.publish()
            self.assertEqual(len(self.api.assets), len(p.ASSETS))
            self.assertEqual(self.api.calls[-1][0], 'PATCH')
            self.assertEqual(self.api.ref_count, 2)

    def test_existing_published_or_draft_refused(self):
        for draft in (True, False):
            self.api = Fake()
            self.api.existing = [{'tag_name': 'v1.2.3', 'draft': draft}]
            with self.assertRaises(p.Failure): self.publish()
            self.assertTrue(all(method == 'GET' for method, _ in self.api.calls))

    def test_failures_leave_unpublished(self):
        scenarios = [lambda m, path: '/git/ref/' in path,
                     lambda m, path: '/git/tags/' in path,
                     lambda m, path: m == 'GET' and path.endswith('/releases'),
                     lambda m, path: m == 'POST' and path.endswith('/releases'),
                     lambda m, path: m == 'POST' and path.endswith('/assets'),
                     lambda m, path: m == 'GET' and path.endswith('/assets'),
                     lambda m, path: m == 'GET' and path.endswith('/releases/9')]
        for failure in scenarios:
            self.api = Fake()
            self.api.fail = failure
            with self.assertRaises(p.Failure): self.publish()
            self.assert_not_published()

    def test_inventory_and_moved_tag_rejected(self):
        for attr in ('bad_inventory', 'moved'):
            self.api = Fake()
            setattr(self.api, attr, True)
            with self.assertRaises(p.Failure): self.publish()
            self.assert_not_published()

    def test_wrong_ref_object_state_and_digest_rejected(self):
        for mode in ('ref', 'object', 'state', 'digest', 'upload_url'):
            self.api = Fake()
            original = self.api.request
            def alter(method, url, data=None, content_type=None):
                result = original(method, url, data, content_type)
                if mode == 'ref' and '/git/ref/' in url:
                    result['ref'] = 'refs/tags/v9.9.9'
                if mode == 'object' and '/git/tags/' in url:
                    result['object']['type'] = 'blob'
                if mode == 'upload_url' and method == 'POST' and url.endswith('/releases'):
                    result['upload_url'] = 'https://attacker.invalid/assets{?name,label}'
                if mode in ('state', 'digest') and method == 'GET' and '/assets?' in url:
                    result[0]['state' if mode == 'state' else 'digest'] = 'wrong'
                return result
            self.api.request = alter
            with self.assertRaises(p.Failure): self.publish()
            self.assert_not_published()

    def test_missing_asset_prevents_api_calls(self):
        (self.directory / p.ASSETS[0]).unlink()
        with self.assertRaises(p.Failure): self.publish()
        self.assertEqual(self.api.calls, [])

    def test_snapshot_used_after_sources_and_mapping_change(self):
        bundle = {name: (self.directory / name).read_bytes() for name in p.ASSETS}
        original = self.api.request
        def mutate(method, url, data=None, content_type=None):
            if '/git/ref/' in url:
                for name in p.ASSETS:
                    (self.directory / name).write_bytes(b'changed')
                    bundle[name] = b'changed'
            return original(method, url, data, content_type)
        self.api.request = mutate
        p.publish(self.api, 'o/r', 'v1.2.3', COMMIT, bundle)
        self.assertEqual({row['name']: row['digest'] for row in self.api.assets},
                         {name: 'sha256:' + hashlib.sha256(name.encode()).hexdigest() for name in p.ASSETS})

    def test_verified_snapshot_is_signed_and_published_after_path_replacement(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location('snapshot_test', Path(__file__).with_name('release-snapshot.py'))
        snapshot = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(snapshot)
        names = set(p.ASSETS) - {'checksums.txt.minisig', 'release-manifest.json.minisig'}
        (self.directory / 'release-manifest.json').write_text(json.dumps({'source_commit': COMMIT, 'version': 'v1.2.3'}))
        captured = snapshot.capture_bundle(self.directory, names=names, max_file_bytes=1000, max_total_bytes=10000, max_files=20)
        signed_inputs = []
        def validate(directory, workflow):
            for name in names:
                (directory / name).write_bytes(b'replaced')
            return captured
        validator = types.SimpleNamespace(validate_bundle=validate, release_snapshot=snapshot)
        fake_spec = types.SimpleNamespace(loader=types.SimpleNamespace(exec_module=lambda module: None))
        def sign(command, **kwargs):
            source, output = kwargs['pass_fds']
            raw = os.read(source, 10000)
            signed_inputs.append(raw)
            os.write(output, b'signature:' + raw)
        with patch.object(p.importlib.util, 'spec_from_file_location', return_value=fake_spec), \
             patch.object(p.importlib.util, 'module_from_spec', return_value=validator), \
             patch.object(p.subprocess, 'run', side_effect=sign), \
             patch.object(p, 'API', return_value=self.api), \
             patch.dict('os.environ', {'GH_TOKEN': 'fake'}), \
             patch('sys.argv', ['publish-release.py', '--repository', 'o/r', '--tag', 'v1.2.3', '--commit', COMMIT, '--directory', str(self.directory), '--workflow', str(Path(__file__)), '--secret-key', '/key']):
            p.main()
        self.assertEqual(signed_inputs, [captured['checksums.txt'], captured['release-manifest.json']])
        expected = dict(captured)
        expected.update({name + '.minisig': b'signature:' + captured[name] for name in ('checksums.txt', 'release-manifest.json')})
        self.assertEqual({row['name']: row['digest'] for row in self.api.assets},
                         {name: 'sha256:' + hashlib.sha256(raw).hexdigest() for name, raw in expected.items()})

    def test_validation_and_identity_fail_before_signing_or_api(self):
        for outcome in (AssertionError('invalid bundle'), {'source_commit': 'b' * 40, 'version': 'v1.2.3'}):
            validator = types.SimpleNamespace(validate_bundle=lambda *args: None)
            if isinstance(outcome, Exception):
                def validate(*args):
                    raise outcome
                validator.validate_bundle = validate
            else:
                validator.validate_bundle = lambda *args: {'release-manifest.json': json.dumps(outcome).encode()}
            fake_spec = types.SimpleNamespace(loader=types.SimpleNamespace(exec_module=lambda module: None))
            with patch.object(p.importlib.util, 'spec_from_file_location', return_value=fake_spec), \
                 patch.object(p.importlib.util, 'module_from_spec', return_value=validator), \
                 patch.object(p.subprocess, 'run') as sign:
                with self.assertRaises((AssertionError, p.Failure)):
                    p.sign_and_publish(self.api, 'o/r', 'v1.2.3', COMMIT, self.directory, 'workflow', '/key')
                sign.assert_not_called()
            self.assertEqual(self.api.calls, [])

    @unittest.skipUnless(shutil.which('minisign'), 'minisign not installed')
    def test_real_minisign_signs_captured_metadata(self):
        spec = importlib.util.spec_from_file_location('snapshot_real', Path(__file__).with_name('release-snapshot.py'))
        snapshot = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(snapshot)
        names = set(p.ASSETS) - {'checksums.txt.minisig', 'release-manifest.json.minisig'}
        (self.directory / 'release-manifest.json').write_text(json.dumps({'source_commit': COMMIT, 'version': 'v1.2.3'}))
        captured = snapshot.capture_bundle(self.directory, names=names, max_file_bytes=1000, max_total_bytes=10000, max_files=20)
        public, secret = self.directory / 'test.pub', self.directory / 'test.key'
        subprocess.run(['minisign', '-G', '-W', '-p', str(public), '-s', str(secret)], check=True, capture_output=True)
        validator = types.SimpleNamespace(validate_bundle=lambda *_: captured, release_snapshot=snapshot)
        fake_spec = types.SimpleNamespace(loader=types.SimpleNamespace(exec_module=lambda module: None))
        published = {}
        with patch.object(p.importlib.util, 'spec_from_file_location', return_value=fake_spec), \
             patch.object(p.importlib.util, 'module_from_spec', return_value=validator), \
             patch.object(p, 'publish', side_effect=lambda api, repo, tag, commit, bundle: published.update(bundle)):
            p.sign_and_publish(self.api, 'o/r', 'v1.2.3', COMMIT, self.directory, 'workflow', secret)
        for name in ('checksums.txt', 'release-manifest.json'):
            self.assertEqual(published[name], captured[name])
            message, signature = self.directory / ('verify-' + name), self.directory / ('verify-' + name + '.minisig')
            message.write_bytes(published[name])
            signature.write_bytes(published[name + '.minisig'])
            subprocess.run(['minisign', '-Vm', str(message), '-x', str(signature), '-p', str(public)], check=True, capture_output=True)

    def test_lost_mutation_response_requires_manual_reconciliation(self):
        for stage in ('create', 'upload', 'publish'):
            with self.subTest(stage=stage):
                self.api = Fake()
                self.api.fail_after = stage
                with self.assertRaises(p.Failure): self.publish()
                self.assertTrue(self.api.created)
                self.assertEqual(bool(self.api.assets), stage != 'create')
                self.assertEqual(self.api.published, stage == 'publish')
                before = len(self.api.calls)
                self.api.fail_after = None
                with self.assertRaises(p.Failure): self.publish()
                self.assertTrue(all(method == 'GET' for method, _ in self.api.calls[before:]))
                self.assertFalse(any(method == 'DELETE' for method, _ in self.api.calls))

    def test_null_digest_fails_closed(self):
        original = self.api.request
        def null_digest(method, url, data=None, content_type=None):
            result = original(method, url, data, content_type)
            if method == 'GET' and '/assets?' in url:
                result[0]['digest'] = None
            return result
        self.api.request = null_digest
        with self.assertRaises(p.Failure): self.publish()
        self.assert_not_published()

    def test_paginated_releases_and_asset_list(self):
        self.api.existing = [{'tag_name': f'v9.0.{i}'} for i in range(100)]
        self.api.existing.append({'tag_name': 'v1.2.3', 'draft': True})
        with self.assertRaises(p.Failure): self.publish()
        self.assertTrue(all(method == 'GET' for method, _ in self.api.calls))
        self.api = Fake()
        self.api.existing = [{'tag_name': f'v9.0.{i}'} for i in range(100)]
        self.publish()
        self.assertTrue(self.api.published)
        self.api = Fake()
        original = self.api.request
        def too_many_assets(method, url, data=None, content_type=None):
            result = original(method, url, data, content_type)
            if method == 'GET' and '/assets?' in url:
                page = int(parse_qs(urlsplit(url).query)['page'][0])
                return result + ([{'name': 'unexpected'}] * (100 - len(result)) if page == 1 else [])
            return result
        self.api.request = too_many_assets
        with self.assertRaises(p.Failure): self.publish()
        self.assert_not_published()

    def test_cli_reports_reconciliation_requirement(self):
        with patch.object(p, 'sign_and_publish', side_effect=p.Failure('lost response')), \
             patch.object(p, 'API'), patch.dict('os.environ', {'GH_TOKEN': 'fake'}), \
             patch('sys.argv', ['publish-release.py', '--repository', 'o/r', '--tag', 'v1.2.3', '--commit', COMMIT, '--directory', str(self.directory), '--workflow', str(Path(__file__)), '--secret-key', '/key']):
            with self.assertRaisesRegex(SystemExit, 'reconcile.*read-only.*do not automatically delete or overwrite'):
                p.main()


if __name__ == '__main__':
    unittest.main()
