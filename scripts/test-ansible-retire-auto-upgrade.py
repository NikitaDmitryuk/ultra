#!/usr/bin/env python3
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]
TASKS = ROOT / 'deploy/ansible/roles/controller/tasks/retire-auto-upgrade.yml'


class RetireAutoUpgradeTest(unittest.TestCase):
    def test_preflight_first_in_controller_role(self):
        main = yaml.safe_load((TASKS.parent / 'main.yml').read_text())
        self.assertEqual(main[0].get('ansible.builtin.import_tasks'), TASKS.name)
        self.assertEqual(sum(task.get('ansible.builtin.import_tasks') == TASKS.name for task in main), 1)

    def test_preflight_at_operation_entry_points(self):
        playbooks = ROOT / 'deploy/ansible/playbooks'
        for name in ('prepare-controller.yml', 'bootstrap-automation.yml', 'preflight-legacy-controller.yml'):
            with self.subTest(playbook=name):
                play = yaml.safe_load((playbooks / name).read_text())[0]
                self.assertEqual(play['hosts'], 'bridge')
                self.assertFalse(play['gather_facts'])
                self.assertTrue(play['any_errors_fatal'])
                self.assertNotIn('pre_tasks', play)
                self.assertNotIn('roles', play)
                self.assertEqual(play['tasks'][0]['ansible.builtin.include_role'],
                                 {'name': 'controller', 'tasks_from': 'retire-auto-upgrade'})
        uses = []
        for path in playbooks.glob('*.yml'):
            for play in yaml.safe_load(path.read_text()) or []:
                for role in play.get('roles', []):
                    if role == 'controller' or isinstance(role, dict) and role.get('role') == 'controller':
                        uses.append(path.name)
                for task in play.get('tasks', []):
                    role = task.get('ansible.builtin.include_role', {})
                    if role.get('name') == 'controller' and not role.get('tasks_from'):
                        uses.append(path.name)
        self.assertCountEqual(uses, ['bootstrap-automation.yml', 'prepare-controller.yml'])

    def test_bootstrap_preflight_precedes_reservation(self):
        source = (ROOT / 'cmd/ultra-install/plan_apply.go').read_text()
        inspect = source.index('inspectBootstrapWithTopology(')
        preflight = source.index('"preflight-legacy-controller"')
        reserve = source.index('prepareReservedBootstrap(')
        apply = source.index('applyReservedBootstrap(')
        self.assertLess(inspect, preflight)
        self.assertLess(preflight, reserve)
        self.assertLess(reserve, apply)
        block = source[source.rfind('if p.FullAutomation()', inspect, preflight):reserve]
        self.assertIn('exitOnErr("legacy controller preflight", err)', block)
        self.assertIn('receipt.Result.Values["verified"] != true', block)
        self.assertIn('os.MkdirTemp(', block)
        self.assertIn('os.Remove(stage)', block)

    def test_local_fixtures(self):
        try:
            temporary = tempfile.TemporaryDirectory(dir='/tmp/opencode')
        except OSError:
            temporary = tempfile.TemporaryDirectory()
        with temporary as tmp:
            root = Path(tmp)
            units = root / 'units'
            units.mkdir()
            manager = root / 'systemctl'
            manager.write_text('''#!/usr/bin/env python3
import json, os, sys
from pathlib import Path
root = Path(os.environ['FIXTURE_ROOT'])
args = sys.argv[1:]
with (root / 'calls').open('a') as log:
    log.write(json.dumps(args) + '\\n')
state = json.loads((root / 'state.json').read_text())[args[1].split('.')[-1]]
if state.get('error'):
    sys.exit(1)
for key in args[2].removeprefix('--property=').split(','):
    print(key + '=' + state[key])
''')
            manager.chmod(0o755)
            tasks = yaml.safe_load(TASKS.read_text())
            self.assertFalse(any('ansible.builtin.systemd_service' in task or 'ansible.builtin.file' in task for task in tasks))
            tasks[0]['ansible.builtin.stat']['path'] = str(units / '{{ item }}')
            for task in tasks:
                if 'ansible.builtin.command' in task:
                    task['ansible.builtin.command']['argv'][0] = str(manager)
            play = root / 'play.yml'
            play.write_text(yaml.safe_dump([{'hosts': 'localhost', 'gather_facts': False, 'tasks': tasks}]))
            env = dict(os.environ, ANSIBLE_LOCAL_TEMP=str(root / 'ansible'), ANSIBLE_NOCOLOR='1', FIXTURE_ROOT=str(root))
            service = units / 'ultra-auto-upgrade.service'
            timer = units / 'ultra-auto-upgrade.timer'
            absent = {'LoadState': 'not-found', 'ActiveState': 'inactive', 'FragmentPath': '',
                      'DropInPaths': '', 'NeedDaemonReload': 'no'}
            loaded = dict(absent, LoadState='loaded', FragmentPath='/etc/systemd/system/ultra-auto-upgrade.timer')
            cases = [
                ('absent', {}, absent, absent, True),
                ('verified-looking-preserved-mtime', {timer: b'verified bytes'}, absent, loaded, False),
                ('modified', {service: b'foreign'}, absent, absent, False),
                ('symlink', {timer: None}, absent, absent, False),
                ('loaded-without-file', {}, absent, loaded, False),
                ('loaded-service-no-file', {}, dict(absent, LoadState='loaded',
                  FragmentPath='/etc/systemd/system/ultra-auto-upgrade.service'), absent, False),
                ('failed-reload-left-loaded-units', {}, dict(absent, LoadState='loaded',
                  FragmentPath='/etc/systemd/system/ultra-auto-upgrade.service'), loaded, False),
                ('transitional', {}, dict(absent, ActiveState='activating'), absent, False),
                ('reload-required', {}, absent, dict(absent, NeedDaemonReload='yes'), False),
                ('manager-error', {}, absent, dict(absent, error=True), False),
                ('check-absent', {}, absent, absent, True),
                ('check-loaded', {}, absent, loaded, False),
                ('check-manager-error', {}, absent, dict(absent, error=True), False),
            ]
            for name, files, svc, tmr, success in cases:
                with self.subTest(name=name):
                    for path in (service, timer):
                        path.unlink(missing_ok=True)
                    for path, content in files.items():
                        if content is None:
                            path.symlink_to(root / 'missing')
                        else:
                            path.write_bytes(content)
                            os.utime(path, (1, 1))
                    before = {p: ('link' if p.is_symlink() else (p.read_bytes(), p.stat().st_mtime_ns)) for p in files}
                    (root / 'state.json').write_text(json.dumps({'service': svc, 'timer': tmr}))
                    (root / 'calls').write_text('')
                    command = ['ansible-playbook', '-i', 'localhost,', '-c', 'local', str(play)]
                    if name.startswith('check-'):
                        command.append('--check')
                    result = subprocess.run(command,
                                            env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
                    self.assertEqual(result.returncode == 0, success, result.stdout)
                    actual = [json.loads(line) for line in (root / 'calls').read_text().splitlines()]
                    prop = '--property=LoadState,ActiveState,FragmentPath,DropInPaths,NeedDaemonReload'
                    expected = [] if files else [['show', 'ultra-auto-upgrade.service', prop],
                                                 ['show', 'ultra-auto-upgrade.timer', prop]]
                    self.assertEqual(actual, expected)
                    self.assertEqual(before, {p: ('link' if p.is_symlink() else (p.read_bytes(), p.stat().st_mtime_ns)) for p in files})


if __name__ == '__main__':
    unittest.main()
