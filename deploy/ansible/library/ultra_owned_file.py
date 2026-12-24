#!/usr/bin/python
"""Write an owned file with the existing crash-safe ownership receipt contract."""
import hashlib
import json
import os
import stat
import tempfile
from pathlib import Path
from ansible.module_utils.basic import AnsibleModule


def digest(data):
    return hashlib.sha256(data).hexdigest()


def sync(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def atomic(path, data, mode=0o600, exclusive=False):
    if exclusive:
        fd, name = tempfile.mkstemp(prefix='.ultra-next-', dir=path.parent)
        try:
            with os.fdopen(fd, 'wb') as stream:
                stream.write(data)
                stream.flush()
                os.fchown(stream.fileno(), os.geteuid(), os.getegid())
                os.fchmod(stream.fileno(), mode)
                os.fsync(stream.fileno())
            os.link(name, path, follow_symlinks=False)
            sync(path.parent)
        finally:
            os.unlink(name)
        return
    temporary = path.with_name(path.name + '.ultra-next')
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, mode)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(data)
        stream.flush()
        os.fchmod(stream.fileno(), mode)
        if path.exists():
            prior = path.stat()
            os.fchown(stream.fileno(), prior.st_uid, prior.st_gid)
        os.fsync(stream.fileno())
    os.replace(temporary, path)
    sync(path.parent)


def apply(target, receipt, content, mode, check=False, reconcile=False):
    if not target.is_absolute() or not receipt.is_absolute() or target == receipt:
        raise ValueError('invalid_owned_path')
    for path in (target, receipt, receipt.with_name(receipt.name + '.pending')):
        if path.is_symlink():
            raise ValueError('owned_path_symlink')
    pending = receipt.with_name(receipt.name + '.pending')
    state = json.loads(receipt.read_text()) if receipt.exists() else {}
    if pending.exists():
        transaction = json.loads(pending.read_text())
        path = Path(transaction['path'])
        if transaction.get('version') != 1 or not path.is_absolute() or path.is_symlink():
            raise ValueError('invalid_owned_transaction')
        if reconcile and path != target:
            raise ValueError('owned_transaction_target_mismatch')
        current = digest(path.read_bytes()) if path.exists() else None
        choices = (transaction['before'], transaction['after'])
        if current not in choices or state.get(str(path)) not in choices:
            raise ValueError('owned_transaction_drift')
        if current is None:
            state.pop(str(path), None)
        else:
            state[str(path)] = current
        if not check:
            atomic(receipt, json.dumps(state, sort_keys=True).encode())
            pending.unlink()
            sync(receipt.parent)
        if reconcile:
            return True
    if reconcile:
        return False
    before = target.read_bytes() if target.exists() else None
    if before is not None and state.get(str(target)) != digest(before):
        raise ValueError('foreign_or_modified_file')
    changed = before != content or (content is not None and target.exists() and target.stat().st_mode & 0o777 != mode)
    if not changed or check:
        return changed
    transaction = {'version': 1, 'path': str(target), 'before': digest(before) if before is not None else None, 'after': digest(content) if content is not None else None}
    atomic(pending, json.dumps(transaction, sort_keys=True).encode())
    if content is None:
        target.unlink()
        sync(target.parent)
        state.pop(str(target), None)
    else:
        atomic(target, content, mode)
        state[str(target)] = digest(content)
    atomic(receipt, json.dumps(state, sort_keys=True).encode())
    pending.unlink()
    sync(receipt.parent)
    return True


def temporary(target, receipt, journal, phase, content=None, mode=0o644, check=False):
    # A temporary listener has no legitimate baseline other than absence.
    # In particular, an old managed receipt alone cannot prove that the file
    # isn't an interrupted challenge from an earlier version of the role.
    pending = receipt.with_name(receipt.name + '.pending')
    paths = (target, receipt, pending, journal)
    if len(set(paths)) != len(paths) or any(not p.is_absolute() for p in paths):
        raise ValueError('invalid_temporary_path')
    for path in paths:
        if path.is_symlink() or (path.exists() and not path.is_file()):
            raise ValueError('invalid_temporary_file')
    if receipt.exists() and str(target) in json.loads(receipt.read_text()):
        raise ValueError('temporary_legacy_receipt')
    if pending.exists() and json.loads(pending.read_text())['path'] == str(target):
        raise ValueError('temporary_legacy_pending')

    current = None
    if target.exists():
        info = target.stat()
        current = {'sha256': digest(target.read_bytes()), 'mode': stat.S_IMODE(info.st_mode),
                   'uid': info.st_uid, 'gid': info.st_gid}
    if not journal.exists():
        if current is not None:
            raise ValueError('temporary_before_image_missing')
        if phase != 'temporary-prepare':
            return False, False
        if content is None:
            raise ValueError('temporary_content_required')
        after = {'sha256': digest(content), 'mode': mode,
                 'uid': os.geteuid(), 'gid': os.getegid()}
        if not check:
            # The fsynced receipt must precede any modification to Nginx.
            atomic(journal, json.dumps({'version': 1, 'path': str(target),
                                        'before': None, 'after': after}, sort_keys=True).encode(), exclusive=True)
            atomic(target, content, mode, exclusive=True)
        return True, True

    transaction = json.loads(journal.read_text())
    after = transaction['after']
    if (transaction.get('version') != 1 or transaction.get('path') != str(target)
            or 'before' not in transaction or transaction['before'] is not None
            or not isinstance(after, dict) or set(after) != {'sha256', 'mode', 'uid', 'gid'}
            or not isinstance(after['sha256'], str) or len(after['sha256']) != 64
            or any(not isinstance(after[key], int) for key in ('mode', 'uid', 'gid'))):
        raise ValueError('invalid_temporary_transaction')
    if current is not None and current != after:
        raise ValueError('temporary_file_drift')
    if phase == 'temporary-prepare':
        raise ValueError('temporary_recovery_required')
    if phase == 'temporary-restore':
        if current is not None and not check:
            target.unlink()
        if not check:
            sync(target.parent)
        # Keep receipt until successful nginx validation and reload, even if
        # the file was already removed by an interrupted restoration.
        return current is not None, True
    if current is not None:
        raise ValueError('temporary_restore_required')
    if not check:
        journal.unlink()
        sync(journal.parent)
    return True, False


def main():
    module = AnsibleModule(argument_spec={
        'path': {'type': 'path', 'required': True},
        'receipt': {'type': 'path', 'required': True},
        'content': {'type': 'str', 'no_log': True},
        'state': {'type': 'str', 'choices': ['present', 'absent', 'reconcile', 'temporary-prepare', 'temporary-restore', 'temporary-finish'], 'default': 'present'},
        'journal': {'type': 'path'},
        'mode': {'type': 'str', 'default': '0644'},
    }, supports_check_mode=True)
    try:
        mode = int(module.params['mode'], 8)
        if mode < 0 or mode > 0o777:
            raise ValueError('invalid_owned_mode')
        content = module.params['content']
        if module.params['state'].startswith('temporary-'):
            if not module.params['journal']:
                raise ValueError('temporary_journal_required')
            changed, pending = temporary(Path(module.params['path']), Path(module.params['receipt']),
                                         Path(module.params['journal']), module.params['state'],
                                         content.encode() if content is not None else None, mode, module.check_mode)
            module.exit_json(changed=changed, pending=pending)
        if module.params['state'] == 'present' and content is None:
            raise ValueError('owned_content_required')
        changed = apply(Path(module.params['path']), Path(module.params['receipt']),
                        content.encode() if module.params['state'] == 'present' else None,
                        mode, module.check_mode, reconcile=module.params['state'] == 'reconcile')
    except (OSError, ValueError, KeyError, TypeError):
        module.fail_json(msg='owned_file_verification_failed')
    module.exit_json(changed=changed)


if __name__ == '__main__':
    main()
