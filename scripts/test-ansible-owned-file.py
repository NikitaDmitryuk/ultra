#!/usr/bin/env python3
"""Ownership journal regression; uses generated temporary files only."""
import importlib.util
import json
from pathlib import Path
import tempfile
from unittest import mock

source = Path(__file__).resolve().parents[1] / 'deploy/ansible/library/ultra_owned_file.py'
spec = importlib.util.spec_from_file_location('owned', source)
owned = importlib.util.module_from_spec(spec)
spec.loader.exec_module(owned)
with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    target, receipt = root / 'site', root / 'managed.json'
    assert owned.apply(target, receipt, b'one', 0o644)
    assert not owned.apply(target, receipt, b'one', 0o644)
    target.write_bytes(b'foreign')
    try:
        owned.apply(target, receipt, b'two', 0o644)
        raise AssertionError('foreign file accepted')
    except ValueError:
        pass
    target.write_bytes(b'one')
    # Power loss after file activation but before ownership receipt commit.
    pending = receipt.with_name(receipt.name + '.pending')
    pending.write_text(json.dumps({'version': 1, 'path': str(target), 'before': owned.digest(b'one'), 'after': owned.digest(b'two')}))
    target.write_bytes(b'two')
    assert not owned.apply(target, receipt, b'two', 0o644)
    assert not pending.exists()
    assert json.loads(receipt.read_text())[str(target)] == owned.digest(b'two')
    target.write_bytes(b'foreign')
    pending.write_text(json.dumps({'version': 1, 'path': str(target), 'before': owned.digest(b'two'), 'after': owned.digest(b'three')}))
    try:
        owned.apply(target, receipt, b'three', 0o644)
        raise AssertionError('transaction drift accepted')
    except ValueError:
        pass
print('owned file transaction regressions passed')

with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    target, receipt, journal = (root / name for name in ('site', 'managed.json', 'acme.json'))
    shared = root / 'shared-nginx.conf'
    shared.write_bytes(b'shared configuration')
    receipt.write_text(json.dumps({str(shared): owned.digest(shared.read_bytes())}))
    previous_receipt = receipt.read_bytes()
    def acme(phase, content=None, check=False):
        return owned.temporary(target, receipt, journal, 'temporary-' + phase, content, check=check)
    def reject(phase):
        try:
            acme(phase, b'challenge')
        except ValueError:
            return
        raise AssertionError('unsafe ACME ' + phase + ' accepted')
    assert acme('restore') == (False, False)
    assert acme('prepare', b'challenge', check=True) == (True, True)
    assert not target.exists() and not journal.exists()
    atomic = owned.atomic
    def interrupt_install(path, *args, **kwargs):
        if path == target:
            raise OSError('simulated interruption before listener installation')
        return atomic(path, *args, **kwargs)
    owned.atomic = interrupt_install
    try:
        try:
            acme('prepare', b'challenge')
            raise AssertionError('interruption not propagated')
        except OSError:
            pass
    finally:
        owned.atomic = atomic
    assert journal.exists() and not target.exists()
    assert acme('restore') == (False, True)
    assert acme('finish') == (True, False)
    assert acme('prepare', b'challenge') == (True, True)
    # Crash after successful issuance, before always: recovery doesn't need
    # certificates, domains or the old template. Preserve receipt over reload.
    assert acme('restore') == (True, True)
    assert journal.exists() and not target.exists()
    with mock.patch.object(owned, 'sync', wraps=owned.sync) as sync:
        assert acme('restore') == (False, True)
        sync.assert_called_once_with(target.parent)
    assert acme('finish') == (True, False)
    assert acme('restore') == (False, False)
    assert acme('prepare', b'new challenge') == (True, True)
    reject('finish')
    reject('prepare')
    target.write_bytes(b'foreign')
    reject('restore')
    assert target.read_bytes() == b'foreign' and journal.exists()
    target.write_bytes(b'new challenge')
    target.chmod(0o600)
    reject('restore')
    target.chmod(0o644)
    assert acme('restore', check=True) == (True, True)
    assert target.exists() and journal.exists()
    # Crash after recording absence but before installing listener is safe.
    target.unlink()
    assert acme('restore') == (False, True)
    assert acme('finish') == (True, False)
    # No before-image: refuse both unowned and legacy-owned existing listeners.
    target.write_bytes(b'foreign')
    reject('prepare')
    reject('restore')
    receipt.write_text(json.dumps({str(target): owned.digest(target.read_bytes())}))
    reject('restore')
    assert target.read_bytes() == b'foreign' and not journal.exists()
    receipt.write_bytes(previous_receipt)
    target.unlink()
    pending = receipt.with_name(receipt.name + '.pending')
    pending.write_text(json.dumps({'version': 1, 'path': str(target), 'before': None,
                                   'after': owned.digest(b'challenge')}))
    reject('prepare')
    reject('restore')
    assert pending.exists() and not journal.exists()
    pending.unlink()
    target.symlink_to(shared)
    reject('restore')
    assert shared.read_bytes() == b'shared configuration'
    assert receipt.read_bytes() == previous_receipt
print('temporary ACME listener recovery regressions passed')
