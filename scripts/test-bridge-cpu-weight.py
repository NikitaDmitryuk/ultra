#!/usr/bin/env python3
import pathlib
import hashlib
import json
import os
import subprocess
import tempfile
import unittest

from jinja2 import Environment
import yaml

ROOT = pathlib.Path(__file__).resolve().parents[1]
TEMPLATES = ROOT / 'deploy/ansible/roles'


class BridgeCPUWeightTest(unittest.TestCase):
    def test_units_and_hierarchy(self):
        env = Environment(trim_blocks=True, keep_trailing_newline=True)
        def render(role, unit, **values):
            path = TEMPLATES / role / 'templates' / unit
            return env.from_string(path.read_text()).render(**values)

        relay = lambda role: render('relay', 'ultra-relay.service.j2', ultra_spec={'role': role})
        bridge, exit_unit = relay('bridge'), relay('exit')
        self.assertEqual(bridge.replace('CPUWeight=200\n', ''), exit_unit)
        self.assertEqual(bridge.count('CPUWeight=200\n'), 1)
        units = [bridge, exit_unit]
        for role, unit in [('bot', 'ultra-bot.service.j2'),
                           ('db_tunnel', 'ultra-db-tunnel.service.j2'),
                           ('postgres_replica', 'ultra-postgres-replica.service.j2')]:
            units.append(render(role, unit))
        for unit in units:
            self.assertNotIn('\nSlice=', unit)
            self.assertNotIn('\nCPUQuota=', unit)
        for unit in units[1:]:
            self.assertNotIn('\nCPUWeight=', unit)

    def test_ansible_managed_and_adoption_guards(self):
        ansible = ROOT / 'deploy/ansible'
        role_tasks = yaml.safe_load((ansible / 'roles/relay/tasks/main.yml').read_text())
        guard = next(t for t in role_tasks if t['name'] ==
                     'Reject foreign or modified relay service definition before activation')
        adopt = yaml.safe_load((ansible / 'playbooks/adopt.yml').read_text())
        probe = next(t for t in adopt[0]['tasks'] if t['name'] ==
                     'Verify existing owned configuration and pinned installed artifact')
        # Keep the actual expressions and module; redirect only its fixed host
        # paths to fixtures so no installed service or secret is inspected.
        try:
            temporary = tempfile.TemporaryDirectory(prefix='cpu-weight-', dir='/tmp/opencode')
        except OSError:
            temporary = tempfile.TemporaryDirectory(prefix='cpu-weight-')
        with temporary as tmp:
            root = pathlib.Path(tmp)
            playbooks = root / 'playbooks'
            playbooks.mkdir()
            (root / 'roles').symlink_to(ansible / 'roles', target_is_directory=True)
            (playbooks / 'templates').symlink_to(ansible / 'roles/relay/templates', target_is_directory=True)
            library = root / 'library'
            library.mkdir()
            module = (ansible / 'library/ultra_adopt_probe.py').read_text()
            for path in ('/etc/ultra-relay/spec.json', '/etc/ultra-relay/environment',
                         '/etc/systemd/system/ultra-relay.service', '/usr/local/bin/ultra-relay'):
                module = module.replace("'" + path + "'", repr(str(root / path.lstrip('/'))))
            (library / 'ultra_adopt_probe.py').write_text(module)
            def write(path, value):
                dest = root / path.lstrip('/')
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(value)
                return dest
            write('/etc/ultra-relay/spec.json', b'{"role":"bridge"}')
            write('/etc/ultra-relay/environment', b'TOKEN=fixture\n')
            binary = b'fixture binary'
            write('/usr/local/bin/ultra-relay', binary)
            unit = write('/etc/systemd/system/ultra-relay.service', b'')
            # Render with Ansible's template lookup, not an approximation of its
            # Jinja environment. Record the resulting bytes as our new unit.
            render_play = [{'hosts': 'localhost', 'gather_facts': False, 'tasks': [
                {'ansible.builtin.copy': {'content': "{{ lookup('template', 'ultra-relay.service.j2', rstrip=False) }}", 'dest': str(unit)}}]}]
            config = root / 'ansible.cfg'
            config.write_text('[defaults]\nnocows = True\n')
            environment = dict(os.environ, ANSIBLE_CONFIG=str(config), ANSIBLE_LIBRARY=str(library),
                               ANSIBLE_LOCAL_TEMP=str(root / 'local'), ANSIBLE_NOCOLOR='1')
            variables = {'ultra_spec': {'role': 'bridge'}, 'ultra_relay_environment': 'TOKEN=fixture\n',
                         'ultra_relay_sha256': hashlib.sha256(binary).hexdigest()}
            def run(play, **extra):
                file = playbooks / 'test.yml'
                file.write_text(yaml.safe_dump(play, sort_keys=False))
                return subprocess.run(['ansible-playbook', '-i', 'localhost,', '-c', 'local', str(file),
                                       '-e', json.dumps(dict(variables, **extra))],
                                      env=environment, text=True, stdout=subprocess.PIPE,
                                      stderr=subprocess.STDOUT)
            result = run(render_play, ultra_spec={'role': 'exit'}, relay_memory_max='768M')
            self.assertEqual(result.returncode, 0, result.stdout)
            previous = unit.read_bytes()
            result = run(render_play, relay_memory_max='768M')
            self.assertEqual(result.returncode, 0, result.stdout)
            current = unit.read_bytes()
            self.assertEqual(current.count(b'CPUWeight=200\n'), 1)
            self.assertEqual(previous, current.replace(b'CPUWeight=200\n', b''))
            stat = {'ansible.builtin.stat': {'path': str(unit), 'checksum_algorithm': 'sha256'},
                    'register': 'relay_unit_current'}
            managed_play = [{'hosts': 'localhost', 'gather_facts': False, 'tasks': [stat, guard]}]
            adopt_play = [{'hosts': 'localhost', 'gather_facts': False, 'tasks': [probe]}]
            for label, content, accepted in [('current', current, True), ('previous', previous, True),
                                             ('foreign', previous + b'# foreign\n', False)]:
                unit.write_bytes(content)
                for name, play in [('managed', managed_play), ('adopt', adopt_play)]:
                    with self.subTest(unit=label, guard=name):
                        result = run(play, relay_memory_max='768M')
                        self.assertEqual(result.returncode == 0, accepted, result.stdout)


if __name__ == '__main__':
    unittest.main()
