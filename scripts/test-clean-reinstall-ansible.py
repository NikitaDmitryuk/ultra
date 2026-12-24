#!/usr/bin/env python3
"""Source regressions only; no Ansible execution or host access."""
from pathlib import Path
import importlib.util
import os
import subprocess
import unittest

import yaml


ROOT = Path(__file__).resolve().parents[1]
PLAYBOOKS = ROOT / 'deploy/ansible/playbooks'
PRESERVE = 'ultra_preserve_primary | default(false) | bool'


def play(plays, name):
    matches = [item for item in plays if item.get('name') == name]
    if len(matches) != 1:
        raise AssertionError(f'expected one play named {name!r}, got {len(matches)}')
    return matches[0]


def task(tasks, name):
    return play(tasks, name)


class LegacyPreservePrimary(unittest.TestCase):
    def test_preserve_guards_selected_primary_provisioning(self):
        for name in ('bootstrap.yml', 'bootstrap-postgres.yml'):
            with self.subTest(playbook=name):
                plays = yaml.safe_load((PLAYBOOKS / name).read_text())
                primary = play(plays, 'Configure primary database')
                for role in primary['roles']:
                    if role['role'] in ('postgres', 'database_import'):
                        self.assertIn('not (' + PRESERVE + ')', role['when'])
                self.assertEqual({r['role'] for r in primary['roles']},
                                 {'postgres', 'database_import'})
                slot = task(play(plays, 'Prepare primary replication slot and identity')['tasks'],
                            'Ensure bounded persistent bridge replication slot')
                self.assertEqual(slot['when'], 'not (' + PRESERVE + ')')
                self.assertIn('pg_create_physical_replication_slot',
                              slot['ansible.builtin.command']['stdin'])

    def test_preserve_is_not_a_clean_path(self):
        plays = yaml.safe_load((PLAYBOOKS / 'bootstrap.yml').read_text())
        monitor = task(play(plays, 'Verify preserved primary before application mutation')['tasks'],
                       'Restore replica-state observation on the preserved primary')
        self.assertEqual(monitor['when'], PRESERVE)
        self.assertEqual(monitor['ansible.builtin.include_role'],
                         {'name': 'postgres', 'tasks_from': 'monitor'})
        authorization = play(plays, 'Authorize application database tunnel')
        self.assertEqual(authorization['hosts'], 'databases')
        self.assertIn({'role': 'db_tunnel', 'db_tunnel_ultra_stage': 'authorize'},
                      authorization['roles'])
        self.assertNotIn('when', authorization)
        dns = play(plays, 'Reconcile dedicated exit DNS before HTTP-01 issuance')
        self.assertEqual(dns['roles'][0]['role'], 'dns')
        self.assertNotIn('ultra_preserve_primary', dns['roles'][0]['when'])
        bridge = play(plays, 'Configure bridge after verified exit activation')
        routes = task(bridge['tasks'], 'Install pinned bootstrap routes')
        self.assertEqual(routes['ansible.builtin.copy']['dest'],
                         '/etc/ultra-relay/exit_nodes.bootstrap.json')
        self.assertNotIn('when', routes)
        self.assertEqual(task(bridge['tasks'], 'Install configured subscription keyring')
                         ['ansible.builtin.include_role']['name'], 'upgrade_subscription')


class CleanPathContracts(unittest.TestCase):
    def test_staging_is_local_and_has_only_bounded_operations(self):
        plays = yaml.safe_load((PLAYBOOKS / 'clean-reinstall-stage.yml').read_text())
        self.assertEqual(len(plays), 1)
        stage = plays[0]
        self.assertEqual(stage['hosts'], 'localhost')
        self.assertEqual(stage['connection'], 'local')
        self.assertIs(stage['become'], False)
        self.assertIs(stage['gather_facts'], False)
        self.assertNotIn('roles', stage)

        def inspect(tasks):
            for item in tasks:
                modules = [key for key in item if key.startswith('ansible.builtin.')]
                self.assertLessEqual(len(modules), 1)
                self.assertFalse(set(item) - set(modules) - {
                    'name', 'loop', 'register', 'no_log', 'diff', 'block', 'rescue', 'always',
                }, item)
                self.assertTrue(modules or any(key in item for key in ('block', 'rescue', 'always')), item)
                for module in modules:
                    self.assertIn(module, {'ansible.builtin.assert', 'ansible.builtin.stat',
                                          'ansible.builtin.tempfile', 'ansible.builtin.copy',
                                          'ansible.builtin.file', 'ansible.builtin.fail',
                                          'ansible.builtin.debug'})
                    args = item[module]
                    if module == 'ansible.builtin.copy':
                        self.assertEqual(args['dest'], '{{ clean_stage.path }}/{{ item.name }}')
                        self.assertEqual({entry['name'] for entry in item['loop']}, {'relay', 'spec.json'})
                    if module == 'ansible.builtin.file':
                        self.assertEqual(args, {'path': '{{ clean_stage.path }}', 'state': 'absent'})
                for block in ('block', 'rescue', 'always'):
                    inspect(item.get(block, []))
        inspect(stage['tasks'])
        for unsafe in ({'shell': 'true'}, {'action': 'command true'},
                       {'ansible.builtin.debug': {'msg': 'x'}, 'become': True},
                       {'block': [], 'connection': 'ssh'}, {'include_tasks': 'other.yml'}):
            with self.subTest(unsafe=unsafe), self.assertRaises(AssertionError):
                inspect([unsafe])

    def test_staging_syntax(self):
        env = dict(os.environ, ANSIBLE_CONFIG=str(ROOT / 'deploy/ansible/ansible.cfg'))
        result = subprocess.run(['ansible-playbook', '-i', 'localhost,', '--syntax-check',
                                 str(PLAYBOOKS / 'clean-reinstall-stage.yml')],
                                env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_controller_rejects_clean_activation_and_staging_dispatch(self):
        spec = importlib.util.spec_from_file_location('clean_test_controller', ROOT / 'deploy/ansible/controller.py')
        controller = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(controller)
        for operation in ('clean-reinstall', 'clean-reinstall-stage', 'clean-reinstall-activate'):
            with self.subTest(operation=operation), self.assertRaisesRegex(ValueError, 'unsupported_operation'):
                controller.operation_playbook(operation)

    # No install/activation path exists yet: these are not evidence of its safety.
    @unittest.skip('BLOCKED: dedicated clean playbook and dispatch do not exist yet')
    def test_no_primary_ddl_import_provision_or_authorization_changes(self):
        pass

    @unittest.skip('BLOCKED: dedicated clean playbook and dispatch do not exist yet')
    def test_no_dns_provider_fleet_or_publication_changes(self):
        pass

    @unittest.skip('BLOCKED: dedicated clean playbook and verified unit handoff do not exist yet')
    def test_activation_requires_verified_handoff(self):
        pass

    @unittest.skip('BLOCKED: dedicated clean playbook does not exist yet')
    def test_preserves_routes_keyring_and_tls(self):
        pass

    @unittest.skip('BLOCKED: dedicated clean playbook and Xray validation contract do not exist yet')
    def test_xray_config_validation(self):
        pass


if __name__ == '__main__':
    unittest.main(verbosity=2)
