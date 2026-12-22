#!/usr/bin/env python3
"""Generated fixtures exercise publication/backup/cache/ownership retirement gates."""
import base64
import importlib.util
import json
from pathlib import Path
import tempfile
import time
from datetime import datetime, timezone
from unittest.mock import patch

from jinja2 import Environment

source = Path(__file__).resolve().parents[1] / 'deploy/ansible/library/ultra_retire_experiment.py'
spec = importlib.util.spec_from_file_location('retire', source)
retire = importlib.util.module_from_spec(spec)
spec.loader.exec_module(retire)
owned_spec = importlib.util.spec_from_file_location('owned', source.with_name('ultra_owned_file.py'))
owned = importlib.util.module_from_spec(owned_spec)
owned_spec.loader.exec_module(owned)

with tempfile.TemporaryDirectory() as temporary:
    root = Path(temporary)
    def write(name, value):
        path = root / name.lstrip('/')
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(value) if not isinstance(value, str) else value)
        path.chmod(0o600)
        return path
    def rejected(phase, reason=None):
        try:
            retire.inspect(phase, root)
        except ValueError as error:
            if reason:
                assert str(error) == reason
            return
        raise AssertionError('unsafe retirement accepted')
    assert retire.discover(root) is False
    descriptor = write(retire.DESCRIPTOR, {'host': 'bridge.example.com', 'endpoint': {'port': 5543}, 'status_port': 18082})
    files = {retire.DESCRIPTOR: retire.sha(descriptor.read_bytes())}
    for name in retire.OWNED:
        files[name] = retire.sha(write(name, 'owned').read_bytes())
    receipt = write('/var/lib/ultra-ingress/managed.json', files)
    write('/etc/ultra-recovery/backup.json', {'state_paths': [retire.DESCRIPTOR], 'artifact_paths': []})
    write('/etc/ultra-recovery/deployment.json', {'ingress': {'experimental_port': 5543, 'status_port': 18082}})
    rejected('prepare')
    write('/etc/ultra-recovery/backup.json', {'state_paths': ['/etc/ultra-relay/spec.json'], 'artifact_paths': []})
    write('/etc/ultra-recovery/deployment.json', {'ingress': {}})
    rejected('prepare')
    write('/etc/ultra-recovery/deployment.json', {'ingress': {'experimental_port': 5543, 'status_port': 18082}})
    assert retire.discover(root) is True
    state = retire.inspect('prepare', root)
    stale = root / retire.JOURNAL.lstrip('/').replace('retired-experiment.json', 'retired-experiment.next')
    stale.parent.mkdir(parents=True, exist_ok=True)
    stale.write_text('interrupted write')
    stale.chmod(0o600)
    assert retire.persist(state, root / retire.JOURNAL.lstrip('/'))
    assert not stale.exists()
    assert json.loads((root / retire.JOURNAL.lstrip('/')).read_text()) == state
    state['prepared_at'] = time.time() - 60  # version-1 journal from the old implementation
    write(retire.JOURNAL, state)
    rejected('verify', 'retirement_descriptor_still_published')
    pre_unpublish = datetime.now(timezone.utc).isoformat()
    descriptor.unlink()
    files.pop(retire.DESCRIPTOR)
    write('/var/lib/ultra-ingress/managed.json', files)
    cache_path = '/var/lib/ultra-bot/subscriptions.json'
    def cache(confirmed, body='normal'):
        return write(cache_path, {'version': 1, 'entries': {'digest?format=happ': {
            'confirmed_at': confirmed, 'body': base64.b64encode(body.encode()).decode()}}})
    proof_unavailable = 'experimental_retirement_full_refresh_proof_unavailable'
    write(cache_path, {'version': 1, 'revision': 5, 'entries': {}})  # invalidation matches an empty export
    rejected('verify', proof_unavailable)
    cache(pre_unpublish)  # rendered after prepare, before descriptor removal, written after it
    rejected('verify', proof_unavailable)
    cache(datetime.now(timezone.utc).isoformat())  # timestamps and body cannot attest completeness
    rejected('verify', proof_unavailable)
    write(retire.OWNED[0], 'drift')
    rejected('verify')
    write(retire.OWNED[0], 'owned')
    for name in retire.OWNED:
        (root / name.lstrip('/')).unlink()
        files.pop(name)
    write('/var/lib/ultra-ingress/managed.json', files)
    rejected('verify', proof_unavailable)  # old journals cannot bypass the new gate
    assert retire.discover(root) is True  # durable journal always rechecks partial/completed retirement
print('Experimental retirement rejects unproven full refresh even after unpublication')

import yaml
playbook = yaml.safe_load((source.parents[1] / 'playbooks/ingress.yml').read_text())
tasks = playbook[1]['tasks']
names = [task['name'] for task in tasks]
ordered = ['Validate legacy experimental ownership and recovery metadata',
           'Unpublish only receipt-owned experimental descriptor',
           'Require proof of a full subscription cache refresh after unpublication',
           'Stop retired experimental service only after publication proof',
           'Remove only verified receipt-owned experimental runtime files']
assert [names.index(name) for name in ordered] == sorted(names.index(name) for name in ordered)
for name in ordered:
    assert any("retire-experiment" in condition for condition in
               ([tasks[names.index(name)]['when']] if isinstance(tasks[names.index(name)]['when'], str)
                else tasks[names.index(name)]['when']))
print('Experimental retirement playbook gates runtime cleanup on full refresh proof')
assert (names.index('Inspect pending ownership transaction for a renewal hook')
        < names.index('Reconcile pending renewal-hook ownership before retirement discovery')
        < names.index('Discover existing experimental state before optional retirement'))

with tempfile.TemporaryDirectory() as temporary:
    root = Path(temporary)
    hook_name = '/etc/letsencrypt/renewal-hooks/deploy/ultra-ansible'
    hook = root / hook_name.lstrip('/')
    hook.parent.mkdir(parents=True)
    prefix = '#!/bin/sh\nset -eu\nnginx -t\nsystemctl reload nginx\nif [ "${RENEWED_LINEAGE:-}" = "/etc/letsencrypt/live/bot.example.com" ]; then\n    systemctl try-restart ultra-bot.service\nfi\n'
    legacy = prefix + 'if [ "${RENEWED_LINEAGE:-}" = "/etc/letsencrypt/live/edge.example.com" ] && systemctl is-active --quiet ultra-experimental.service; then\n    install -o ultra-experimental -g ultra-experimental -m 600 "$RENEWED_LINEAGE/fullchain.pem" /etc/ultra-experimental/fullchain.pem\n    install -o ultra-experimental -g ultra-experimental -m 600 "$RENEWED_LINEAGE/privkey.pem" /etc/ultra-experimental/privkey.pem\n    /opt/ultra-experimental/ultra-relay -transport-spec /etc/ultra-experimental/spec.json -check\n    systemctl restart ultra-experimental.service\nfi\n'
    hook.write_text(legacy)
    hook.chmod(0o755)
    receipt = root / 'var/lib/ultra-ingress/managed.json'
    receipt.parent.mkdir(parents=True)
    receipt.write_text(json.dumps({hook_name: retire.sha(hook.read_bytes())}))
    receipt.chmod(0o600)
    assert retire.discover(root) is False  # an old shared hook alone never means an experiment ran
    replacement = retire.retired_hooks(root)[0]
    assert replacement['path'] == hook_name and replacement['content'] == prefix
    assert hook.read_text() == legacy  # inspection is read only
    hook.write_text(legacy.replace('restart ultra-experimental', 'restart foreign'))
    try:
        retire.retired_hooks(root)
    except ValueError:
        pass
    else:
        raise AssertionError('unowned renewal drift accepted')
    receipt.write_text(json.dumps({hook_name: retire.sha(hook.read_bytes())}))
    try:
        retire.retired_hooks(root)
    except ValueError:
        pass
    else:
        raise AssertionError('unknown owned renewal block accepted')
    hook.write_text(prefix)
    assert retire.retired_hooks(root) == []  # repeated retirement leaves bot/Nginx renewal intact
    old_name = '/etc/letsencrypt/renewal-hooks/deploy/ultra-vpn'
    old_hook = root / old_name.lstrip('/')
    hook.write_text(legacy)
    old_hook.write_text(legacy)
    old_hook.chmod(0o755)
    receipt.write_text(json.dumps({hook_name: retire.sha(hook.read_bytes()), old_name: retire.sha(old_hook.read_bytes())}))
    assert retire.retired_hooks(root) == [{'path': hook_name, 'content': prefix}, {'path': old_name, 'content': prefix}]
    old_hook.write_text(legacy + '# foreign change\n')
    try:
        retire.retired_hooks(root)
    except ValueError as error:
        assert str(error) == 'retirement_renewal_hook_unowned'
    else:
        raise AssertionError('unowned legacy hook accepted')
    assert hook.read_text() == legacy and old_hook.read_text() == legacy + '# foreign change\n'
    old_hook.write_text(legacy.replace('restart ultra-experimental', 'restart foreign'))
    receipt.write_text(json.dumps({hook_name: retire.sha(hook.read_bytes()), old_name: retire.sha(old_hook.read_bytes())}))
    try:
        retire.retired_hooks(root)
    except ValueError as error:
        assert str(error) == 'retirement_renewal_hook_unknown'
    else:
        raise AssertionError('unknown owned legacy hook accepted')
    old_hook.write_text(prefix)
    hook.unlink()
    assert retire.retired_hooks(root) == []
    legacy_template = (source.parents[1] / 'roles/ingress/templates/legacy-renewal-hook.j2').read_text()
    old_content = Environment(trim_blocks=True, keep_trailing_newline=True).from_string(legacy_template).render(
        ultra_ingress={'domain': 'edge.example.com'})
    old_hook.write_text(old_content)
    receipt.write_text(json.dumps({old_name: retire.sha(old_hook.read_bytes())}))
    result = retire.retired_hooks(root)
    assert len(result) == 1 and result[0]['path'] == old_name
    assert result[0]['content'] == old_content[:old_content.index('if systemctl is-active')]
    assert 'nginx -t\nsystemctl reload nginx\n' in result[0]['content']
    old_hook.unlink()
    receipt.write_text(json.dumps({retire.DESCRIPTOR: 'stale'}))
    assert retire.discover(root) is True  # missing descriptor with stale receipt cannot be ignored
new_hook = (source.parents[1] / 'roles/ingress/templates/renewal-hook.j2').read_text()
assert 'ultra-experimental' not in new_hook and 'systemctl try-restart ultra-bot.service' in new_hook
assert names.index('Remove experimental restart from the exact owned renewal hook') < names.index('Stop retired experimental service only after publication proof')
for task_name, result_name in [
        ('Retire obsolete owned renewal branch when no experiment was installed', 'ingress_experiment_discovery'),
        ('Remove experimental restart from the exact owned renewal hook', 'ingress_experiment_retirement')]:
    task = tasks[names.index(task_name)]
    assert result_name + '.hooks' in task['loop']
    assert task['ultra_owned_file']['path'] == '{{ item.path }}'
    assert task['ultra_owned_file']['content'] == '{{ item.content }}'
print('Experimental discovery and owned renewal migration are fail-closed and idempotent')

for failure_point in ('before_hook', 'before_receipt', 'after_receipt'):
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        hook_name = retire.HOOKS[-1]  # the final (or only) hook in the playbook loop
        hook = root / hook_name.lstrip('/')
        receipt = root / retire.RECEIPT.lstrip('/')
        pending = receipt.with_suffix('.json.pending')
        hook.parent.mkdir(parents=True)
        receipt.parent.mkdir(parents=True)
        owned.apply(hook, receipt, old_content.encode(), 0o755)

        # Run the real transaction on a temporary filesystem; its persisted path
        # must use the remote spelling inside receipt and pending JSON.
        live_atomic = owned.atomic
        def fault(path, data, mode=0o600):
            if (path, failure_point) in ((hook, 'before_hook'), (receipt, 'before_receipt')):
                raise InterruptedError
            live_atomic(path, data, mode)
            if (path, failure_point) == (receipt, 'after_receipt'):
                raise InterruptedError
        retired = old_content[:old_content.index('if systemctl is-active')].encode()
        with patch.object(owned, 'atomic', fault):
            try:
                owned.apply(hook, receipt, retired, 0o755)
            except InterruptedError:
                pass
            else:
                raise AssertionError('failed to inject interruption')
        assert pending.is_file()
        try:
            owned.apply(hook.with_name('unrelated'), receipt, None, 0, reconcile=True)
        except ValueError as error:
            assert str(error) == 'owned_transaction_target_mismatch'
        else:
            raise AssertionError('unrelated ownership transaction reconciled')
        translated = {str(hook): hook_name}
        trusted = retire.trusted
        def remote_json(path):
            raw = trusted(path)
            if path == receipt:
                return json.dumps({translated[name]: value for name, value in json.loads(raw).items()}).encode()
            if path == pending:
                entry = json.loads(raw)
                entry['path'] = translated[entry['path']]
                return json.dumps(entry).encode()
            return raw
        with patch.object(retire, 'trusted', remote_json):
            assert retire.pending_hook(root) == hook_name
            assert not retire.discover(root)
            assert len(retire.retired_hooks(root)) == (1 if failure_point == 'before_hook' else 0)
            before_recovery = hook.read_bytes()
            assert owned.apply(hook, receipt, None, 0, check=True, reconcile=True)
            assert pending.is_file()
            assert owned.apply(hook, receipt, None, 0, reconcile=True)
            assert not pending.exists() and hook.read_bytes() == before_recovery
            assert retire.pending_hook(root) is None
            for item in retire.retired_hooks(root):
                assert owned.apply(root / item['path'].lstrip('/'), receipt, item['content'].encode(), 0o755)
            assert retire.retired_hooks(root) == []
            assert hook.read_bytes() == retired
            assert json.loads(receipt.read_text())[str(hook)] == retire.sha(retired)
print('Interrupted final hook update reconciles the receipt without deleting or rewriting the live hook')
