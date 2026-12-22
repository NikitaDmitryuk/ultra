#!/usr/bin/env python3
"""Exercise the actual ingress certificate gates against isolated Certbot fixtures."""
import os
import importlib.util
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

import yaml

ROOT = Path(__file__).resolve().parents[1]
TASKS = ROOT / 'deploy/ansible/roles/ingress/tasks/main.yml'
domains = ['edge.example.com', 'sync.example.com', 'bot.example.com']
tasks = yaml.safe_load(TASKS.read_text())
names = ['Inspect existing certificates before installing ingress dependencies',
         'Select domains requiring initial issuance',
         'Inspect potentially incomplete Certbot lineage directories',
         'Refuse issuance over an incomplete Certbot lineage',
         'Block unverified initial standalone issuance and renewal',
         'Inspect Certbot renewal configuration',
         'Refuse unverified standalone renewal migration']

with tempfile.TemporaryDirectory(prefix='ingress-lineages-') as tmp:
    root = Path(tmp)
    letsencrypt = root / 'letsencrypt'
    for domain in domains:
        live = letsencrypt / 'live' / domain
        archive = letsencrypt / 'archive' / domain
        live.mkdir(parents=True)
        archive.mkdir(parents=True)
        (archive / 'fullchain1.pem').write_text('synthetic fixture, not a certificate\n')
        (live / 'fullchain.pem').symlink_to(archive / 'fullchain1.pem')
    renewal = letsencrypt / 'renewal'
    renewal.mkdir()
    for domain in domains:
        (renewal / (domain + '.conf')).write_text('[renewalparams]\nauthenticator = webroot\n')

    selected = [task for task in tasks if task.get('name') in names]
    assert [task['name'] for task in selected] == names
    # Only the filesystem root is rewritten; all gate expressions and modules
    # are the production tasks, interpreted by Ansible itself.
    selected = yaml.safe_load(yaml.safe_dump(selected).replace('/etc/letsencrypt', str(letsencrypt)))
    selected.append({'name': 'Fixture reached publication boundary',
                     'ansible.builtin.debug': {'msg': 'existing-lineages-passed'}})
    playbook = root / 'fixture.yml'
    playbook.write_text(yaml.safe_dump([{'hosts': 'localhost', 'connection': 'local',
                                        'gather_facts': False,
                                        'vars': {'ultra_ingress_domains': domains},
                                        'tasks': selected}], sort_keys=False))
    config = root / 'ansible.cfg'
    config.write_text('[defaults]\n')
    env = dict(os.environ, ANSIBLE_NOCOLOR='1', ANSIBLE_LOCAL_TEMP=str(root / 'ansible-local'),
               ANSIBLE_CONFIG=str(config))

    def run(success, marker):
        result = subprocess.run(['ansible-playbook', '-i', 'localhost,', str(playbook)],
                                env=env, text=True, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, timeout=120)
        assert (result.returncode == 0) == success, result.stdout
        assert marker in result.stdout, result.stdout
        if not success:
            assert 'existing-lineages-passed' not in result.stdout, result.stdout

    run(True, 'existing-lineages-passed')
    (letsencrypt / 'live' / domains[1] / 'fullchain.pem').unlink()
    run(False, 'Incomplete Certbot lineage exists')
    (letsencrypt / 'live' / domains[1] / 'fullchain.pem').symlink_to(
        letsencrypt / 'archive' / domains[1] / 'fullchain1.pem')
    (letsencrypt / 'live' / domains[1] / 'fullchain.pem').rename(root / 'saved-link')
    (letsencrypt / 'live' / domains[1]).rename(root / 'saved-live')
    (letsencrypt / 'archive' / domains[1]).rename(root / 'saved-archive')
    (renewal / (domains[1] + '.conf')).rename(root / 'saved-renewal')
    run(False, 'Initial issuance is blocked')
    (root / 'saved-live').rename(letsencrypt / 'live' / domains[1])
    (root / 'saved-archive').rename(letsencrypt / 'archive' / domains[1])
    (root / 'saved-renewal').rename(renewal / (domains[1] + '.conf'))
    (root / 'saved-link').rename(letsencrypt / 'live' / domains[1] / 'fullchain.pem')
    (renewal / (domains[2] + '.conf')).write_text('[renewalparams]\nauthenticator = standalone\n')
    # no_log deliberately suppresses the assertion message.
    run(False, 'Refuse unverified standalone renewal migration')

    sys.path.insert(0, str(ROOT / 'deploy/recovery'))
    spec = importlib.util.spec_from_file_location('vm_topology_fixture', ROOT / 'deploy/recovery/vm_topology_fixture.py')
    fixture = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(fixture)
    for fixture_domains in (fixture.FIXTURE_INGRESS_NAMES[:1], fixture.FIXTURE_INGRESS_NAMES):
        shutil.rmtree(letsencrypt)
        payload = {'ingress_names': fixture_domains, 'cert': 'synthetic', 'key': 'synthetic'}
        program = fixture.FIXTURE_LINEAGES_PROGRAM.replace('/etc/letsencrypt', str(letsencrypt))
        exec(program, {'pathlib': __import__('pathlib'), 'v': payload})
        exec(program, {'pathlib': __import__('pathlib'), 'v': payload})
        play = yaml.safe_load(playbook.read_text())
        play[0]['vars']['ultra_ingress_domains'] = list(fixture_domains)
        playbook.write_text(yaml.safe_dump(play, sort_keys=False))
        run(True, 'existing-lineages-passed')
        foreign = letsencrypt / 'renewal' / (fixture_domains[-1] + '.conf')
        foreign.write_text('[renewalparams]\nauthenticator = standalone\n')
        try:
            exec(program, {'pathlib': __import__('pathlib'), 'v': payload})
            raise AssertionError('foreign renewal configuration was accepted')
        except ValueError as error:
            assert str(error) == 'foreign_fixture_renewal_configuration'
        assert 'standalone' in foreign.read_text()
        run(False, 'Refuse unverified standalone renewal migration')
