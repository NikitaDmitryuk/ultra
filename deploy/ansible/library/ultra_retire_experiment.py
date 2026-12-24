#!/usr/bin/python
"""Validate the separate, fail-closed retirement of the legacy experimental ingress."""
import hashlib
import json
import os
import re
from pathlib import Path
import stat
from ansible.module_utils.basic import AnsibleModule

DESCRIPTOR = '/etc/ultra-relay/experimental-profile.json'
OWNED = ('/etc/ultra-experimental/spec.json', '/etc/systemd/system/ultra-experimental.service')
JOURNAL = '/var/lib/ultra-ingress/retired-experiment.json'
RECEIPT = '/var/lib/ultra-ingress/managed.json'
HOOKS = ('/etc/letsencrypt/renewal-hooks/deploy/ultra-ansible',
         '/etc/letsencrypt/renewal-hooks/deploy/ultra-vpn')
FULL_REFRESH_UNAVAILABLE = 'experimental_retirement_full_refresh_proof_unavailable'


class RefreshProofUnavailable(ValueError):
    pass


def trusted(path):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022:
        raise ValueError('retirement_untrusted_file')
    return path.read_bytes()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def discover(root=Path('/')):
    names = (DESCRIPTOR, JOURNAL) + OWNED
    if any((root / name.lstrip('/')).exists() or (root / name.lstrip('/')).is_symlink() for name in names):
        return True
    receipt = root / RECEIPT.lstrip('/')
    if receipt.exists() or receipt.is_symlink():
        return any(name in json.loads(trusted(receipt)) for name in (DESCRIPTOR,) + OWNED)
    return False


def retired_hook(name, root=Path('/')):
    path = root / name.lstrip('/')
    if not path.exists() and not path.is_symlink():
        return {}
    raw = trusted(path)
    if b'ultra-experimental' not in raw:
        return {}
    receipt = json.loads(trusted(root / RECEIPT.lstrip('/')))
    if receipt.get(name) != sha(raw):
        raise ValueError('retirement_renewal_hook_unowned')
    lines = raw.decode().splitlines(keepends=True)
    start = next((index for index, line in enumerate(lines)
                  if re.fullmatch(r'if \[ "\$\{RENEWED_LINEAGE:-\}" = "/etc/letsencrypt/live/[a-z0-9.-]+" \] && systemctl is-active --quiet ultra-experimental\.service; then\n', line)), None)
    expected = [
        '    install -o ultra-experimental -g ultra-experimental -m 600 "$RENEWED_LINEAGE/fullchain.pem" /etc/ultra-experimental/fullchain.pem\n',
        '    install -o ultra-experimental -g ultra-experimental -m 600 "$RENEWED_LINEAGE/privkey.pem" /etc/ultra-experimental/privkey.pem\n',
        '    /opt/ultra-experimental/ultra-relay -transport-spec /etc/ultra-experimental/spec.json -check\n',
        '    systemctl restart ultra-experimental.service\n', 'fi\n']
    if start is not None and lines[start + 1:start + 6] == expected:
        end = start + 6
    else:
        legacy = [
            'if systemctl is-active --quiet ultra-experimental; then\n',
            ' install -o ultra-experimental -g ultra-experimental -m 600 "$RENEWED_LINEAGE/fullchain.pem" /etc/ultra-experimental/fullchain.pem\n',
            ' install -o ultra-experimental -g ultra-experimental -m 600 "$RENEWED_LINEAGE/privkey.pem" /etc/ultra-experimental/privkey.pem\n',
            ' /opt/ultra-experimental/ultra-relay -transport-spec /etc/ultra-experimental/spec.json -check\n',
            ' systemctl restart ultra-experimental\n', 'fi\n']
        start = next((i for i in range(len(lines)) if lines[i:i + len(legacy)] == legacy), None)
        if start is None or name != '/etc/letsencrypt/renewal-hooks/deploy/ultra-vpn':
            raise ValueError('retirement_renewal_hook_unknown')
        end = start + len(legacy)
    content = ''.join(lines[:start] + lines[end:])
    if 'ultra-experimental' in content:
        raise ValueError('retirement_renewal_hook_unknown')
    return {'path': name, 'content': content}


def retired_hooks(root=Path('/')):
    hooks = [retired_hook(name, root) for name in HOOKS]
    return [hook for hook in hooks if hook]


def pending_hook(root=Path('/')):
    receipt = root / RECEIPT.lstrip('/')
    pending = receipt.with_name(receipt.name + '.pending')
    if not pending.exists() and not pending.is_symlink():
        return None
    transaction = json.loads(trusted(pending))
    name = transaction['path']
    if name not in HOOKS:
        if name in (DESCRIPTOR,) + OWNED:
            return None
        raise ValueError('retirement_unrelated_transaction_pending')
    before, after = transaction['before'], transaction['after']
    if (transaction.get('version') != 1 or any(not isinstance(digest, str)
            or not re.fullmatch(r'[a-f0-9]{64}', digest) for digest in (before, after))):
        raise ValueError('retirement_renewal_transaction_invalid')
    raw = trusted(root / name.lstrip('/'))
    current = sha(raw)
    if (current not in (before, after) or json.loads(trusted(receipt)).get(name) not in (before, after)):
        raise ValueError('retirement_renewal_transaction_drift')
    return name


def inspect(phase, root=Path('/')):
    def path(name):
        return root / name.lstrip('/')
    receipt = json.loads(trusted(path(RECEIPT)))
    journal = path(JOURNAL)
    if journal.exists() or journal.is_symlink():
        state = json.loads(trusted(journal))
    else:
        if phase != 'prepare':
            raise ValueError('retirement_prepare_required')
        descriptor = trusted(path(DESCRIPTOR))
        if receipt.get(DESCRIPTOR) != sha(descriptor):
            raise ValueError('retirement_descriptor_unowned')
        profile = json.loads(descriptor)
        ports = {'experimental_port': profile['endpoint']['port'], 'status_port': profile['status_port']}
        deployment = json.loads(trusted(path('/etc/ultra-recovery/deployment.json')))
        recorded = deployment['ingress']
        if any(type(value) is not int or recorded.get(key) != value for key, value in ports.items()):
            raise ValueError('retirement_backup_port_metadata_required')
        state = {'version': 1, 'descriptor_sha256': sha(descriptor), 'profile': profile, 'files': {}}
        for name in OWNED:
            live = path(name)
            if live.exists() or live.is_symlink():
                digest = sha(trusted(live))
                if receipt.get(name) != digest:
                    raise ValueError('retirement_file_unowned')
                state['files'][name] = digest
    if state.get('version') != 1 or set(state.get('files', {})) - set(OWNED):
        raise ValueError('retirement_journal_invalid')
    # Required backup inventory must be corrected before unlinking anything.
    backup = json.loads(trusted(path('/etc/ultra-recovery/backup.json')))
    removed = set(state['files']) | {DESCRIPTOR}
    for key in ('state_paths', 'artifact_paths'):
        items = backup.get(key, [])
        if not isinstance(items, list) or any(not isinstance(item, str) for item in items):
            raise ValueError('retirement_backup_inventory_required')
        if any(item == name or item.startswith(name + '/') for item in items for name in removed):
            raise ValueError('retirement_required_backup_path')
    if path(DESCRIPTOR).exists() or path(DESCRIPTOR).is_symlink():
        if sha(trusted(path(DESCRIPTOR))) != state['descriptor_sha256'] or receipt.get(DESCRIPTOR) != state['descriptor_sha256']:
            raise ValueError('retirement_descriptor_drift')
    for name in set(OWNED) - set(state['files']):
        if path(name).exists() or path(name).is_symlink():
            raise ValueError('retirement_new_runtime_file')
    for name, expected in state['files'].items():
        live = path(name)
        if live.exists() or live.is_symlink():
            if sha(trusted(live)) != expected or receipt.get(name) != expected:
                raise ValueError('retirement_owned_file_drift')
        elif name in receipt:
            pending = json.loads(trusted(path(RECEIPT + '.pending')))
            if (pending.get('version') != 1 or pending.get('path') != name
                    or pending.get('before') != expected or pending.get('after') is not None):
                raise ValueError('retirement_owned_receipt_drift')
    if phase == 'verify':
        if path(DESCRIPTOR).exists() or path(DESCRIPTOR).is_symlink() or DESCRIPTOR in receipt:
            raise ValueError('retirement_descriptor_still_published')
        raise RefreshProofUnavailable(FULL_REFRESH_UNAVAILABLE)
    return state


def persist(state, journal, check_mode=False):
    if journal.exists() or journal.is_symlink():
        return False
    if check_mode:
        return True
    temporary = journal.with_suffix('.next')
    if temporary.exists() or temporary.is_symlink():
        trusted(temporary)
        temporary.unlink()
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, 'w') as stream:
            json.dump(state, stream, sort_keys=True)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, journal)
        directory_fd = os.open(journal.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass
    return True


def main():
    module = AnsibleModule(argument_spec={'phase': {'type': 'str', 'choices': ['pending-hook', 'discover', 'prepare', 'verify'], 'required': True}},
                           supports_check_mode=True)
    try:
        if module.params['phase'] == 'pending-hook':
            module.exit_json(changed=False, path=pending_hook())
        if module.params['phase'] == 'discover':
            module.exit_json(changed=False, needed=discover(), hooks=retired_hooks())
        state = inspect(module.params['phase'])
        hooks = retired_hooks()
        journal = Path(JOURNAL)
        changed = persist(state, journal, module.check_mode)
        module.exit_json(changed=changed, files=list(state['files']), hooks=hooks)
    except RefreshProofUnavailable as error:
        module.fail_json(msg=str(error), ultra_safe_failure_code=FULL_REFRESH_UNAVAILABLE)
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        module.fail_json(msg='experimental_retirement_proof_failed: check ownership, recovery metadata and both renewal hooks')


if __name__ == '__main__':
    main()
