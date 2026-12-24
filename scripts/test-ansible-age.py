#!/usr/bin/env python3
"""Offline regression for the pinned recovery encryption tool installation contract."""
from pathlib import Path
import unittest
import importlib.util
import tempfile
from unittest import mock
import tarfile

from jinja2 import Environment, StrictUndefined
import yaml

ROOT = Path(__file__).resolve().parents[1]
ROLES = ROOT / 'deploy/ansible/roles'
ENV = Environment(undefined=StrictUndefined)
SPEC = importlib.util.spec_from_file_location('ansible_bundle', ROOT / 'scripts/build-ansible-bundle.py')
BUNDLE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(BUNDLE)


def load(path):
    return yaml.safe_load(path.read_text())


def flatten(tasks):
    for task in tasks:
        yield task
        yield from flatten(task.get('block', []))


class AgeRoleTest(unittest.TestCase):
    def setUp(self):
        self.variables = load(ROLES / 'age/vars/main.yml')
        self.tasks = load(ROLES / 'age/tasks/main.yml')

    def module(self, name):
        return next(task for task in self.tasks if 'ansible.builtin.' + name in task)

    def render(self, value, **variables):
        return ENV.from_string(value).render(**self.variables, **variables)

    def test_supported_release_archives(self):
        expected = {
            'x86_64': ('amd64', '63d2f666efd5456eff86c956449ecb322f2b6eb6c5a5af4714ebb318650867cd'),
            'aarch64': ('arm64', '2d6f8a8c3eb30f365103993601a71fce71e57eeccf6a4c43c42192f899eab436'),
        }
        download = self.module('copy')['ansible.builtin.copy']
        selection = self.module('set_fact')['ansible.builtin.set_fact']['age_archive_architecture']
        for host_arch, (archive_arch, digest) in expected.items():
            with self.subTest(architecture=host_arch):
                architecture = self.render(selection, ansible_facts={'architecture': host_arch})
                self.assertEqual(architecture, archive_arch)
                variables = {'age_archive_architecture': architecture}
                self.assertEqual(self.render(download['src'], **variables),
                                 f'age-v1.4.0-linux-{archive_arch}.tar.gz')
                self.assertEqual(self.variables['age_archive_sha256'][archive_arch], digest)
                self.assertEqual(BUNDLE.AGE_SHA256[archive_arch], digest)
                self.assertEqual(BUNDLE.AGE_VERSION, self.variables['age_version'])
                extract = self.module('unarchive')['ansible.builtin.unarchive']
                self.assertEqual(self.render(download['dest'], **variables), self.render(extract['src'], **variables))
                self.assertTrue(extract['remote_src'])
                self.assertNotIn('creates', extract)  # Never trust a stale extracted binary.

    def test_platform_guard_precedes_download(self):
        guard = self.module('assert')
        self.assertLess(self.tasks.index(guard), self.tasks.index(self.module('copy')))
        facts = self.module('setup')['ansible.builtin.setup']['gather_subset']
        self.assertIn('platform', facts)
        conditions = guard['ansible.builtin.assert']['that']
        for system, arch, supported in [('Linux', 'x86_64', True), ('Linux', 'aarch64', True),
                                         ('Linux', 'riscv64', False), ('Darwin', 'aarch64', False)]:
            accepted = all(ENV.compile_expression(condition)(**self.variables,
                           ansible_facts={'system': system, 'architecture': arch}) for condition in conditions)
            self.assertEqual(accepted, supported)

    def test_both_tools_installed_and_verified_on_controlled_path(self):
        install = next(task for task in self.tasks if task.get('loop') == ['age', 'age-keygen'] and 'ansible.builtin.copy' in task)
        self.assertEqual(install['loop'], ['age', 'age-keygen'])
        self.assertEqual(install['ansible.builtin.copy']['dest'], '/usr/local/bin/{{ item }}')
        self.assertTrue(install['ansible.builtin.copy']['remote_src'])
        verify = self.module('command')
        self.assertEqual(verify['loop'], install['loop'])
        self.assertEqual(verify['ansible.builtin.command']['argv'], ['{{ item }}', '--version'])
        self.assertEqual(verify['environment']['PATH'], '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin')
        self.assertEqual(verify['failed_when'], 'age_tool_version.stdout | trim != age_version')
        self.assertFalse(verify['changed_when'])

    def test_archive_verified_before_extract_and_no_target_network(self):
        extract = self.module('unarchive')
        checksum_guard = next(task for task in self.tasks if task.get('ansible.builtin.assert', {}).get('that', []) == [
            'age_archive.stat.isreg | default(false)',
            'not (age_archive.stat.islnk | default(false))',
            'age_archive.stat.checksum == age_archive_sha256[age_archive_architecture]'])
        self.assertLess(self.tasks.index(checksum_guard), self.tasks.index(extract))
        self.assertEqual(self.module('stat')['ansible.builtin.stat']['checksum_algorithm'], 'sha256')
        self.assertFalse(any('ansible.builtin.get_url' in task or 'ansible.builtin.uri' in task for task in self.tasks))

    def test_build_verifies_download_and_bundles_both_architectures(self):
        with mock.patch.object(BUNDLE.urllib.request, 'urlopen') as request:
            request.return_value.__enter__.return_value.read.return_value = b'corrupt'
            with self.assertRaisesRegex(ValueError, 'checksum mismatch'):
                BUNDLE.download_age('amd64')
            self.assertEqual(request.call_args.args[0],
                             'https://github.com/FiloSottile/age/releases/download/v1.4.0/age-v1.4.0-linux-amd64.tar.gz')
        with tempfile.TemporaryDirectory() as temporary, mock.patch.object(BUNDLE, 'download_age', side_effect=lambda arch: arch.encode()):
            output = Path(temporary) / 'bundle.tar.gz'
            BUNDLE.build(output)
            with tarfile.open(output) as archive:
                for architecture in ['amd64', 'arm64']:
                    name = 'roles/age/files/' + BUNDLE.age_name(architecture)
                    self.assertEqual(archive.extractfile(name).read(), architecture.encode())
                self.assertIn('roles/age/tasks/main.yml', archive.getnames())
        self.assertIn('python3 scripts/build-release.py --ansible-only', (ROOT / 'Makefile').read_text())
        self.assertIn("'scripts/build-ansible-bundle.py', '--output'", (ROOT / 'scripts/build-release.py').read_text())

    def test_all_callers_use_shared_role_without_apt_age(self):
        for caller in ['host/tasks/main.yml', 'recovery/tasks/receiver.yml', 'restore/tasks/main.yml']:
            with self.subTest(caller=caller):
                tasks = list(flatten(load(ROLES / caller)))
                includes = [task for task in tasks if task.get('ansible.builtin.include_role', {}).get('name') == 'age']
                self.assertEqual(len(includes), 1)
                if caller.startswith('restore/'):
                    self.assertEqual(includes[0]['when'], "ultra_restore_phase == 'prepare'")
                for task in tasks:
                    packages = task.get('ansible.builtin.apt', {}).get('name', [])
                    if isinstance(packages, str):
                        packages = [packages]
                    self.assertNotIn('age', packages)


if __name__ == '__main__':
    unittest.main()
