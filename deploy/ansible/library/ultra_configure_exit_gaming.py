#!/usr/bin/python3
"""Patch only the Gaming capability of the relay installed on a pinned exit."""
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import stat
import subprocess
import tempfile
import time


SPEC = Path('/etc/ultra-relay/spec.json')
CERT = Path('/etc/ultra-relay/fullchain.pem')
KEY = Path('/etc/ultra-relay/privkey.pem')
RELAY = '/usr/local/bin/ultra-relay'
UNIT = 'ultra-relay.service'
UFW = '/usr/sbin/ufw'


def command(*args, timeout=15):
    return subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          check=True, timeout=timeout).stdout


def certificate_digest():
    if not stat.S_ISREG(CERT.lstat().st_mode):
        raise ValueError('exit_certificate_unavailable')
    der = command('openssl', 'x509', '-in', str(CERT), '-outform', 'DER')
    return hashlib.sha256(der).hexdigest()


def read_spec():
    descriptor = os.open(SPEC, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(descriptor, 'rb') as current:
        metadata = os.fstat(current.fileno())
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_mode & 0o077:
            raise ValueError('exit_spec_unavailable')
        original = current.read((1 << 20) + 1)
    if len(original) > 1 << 20:
        raise ValueError('exit_spec_unavailable')
    return original, metadata


def patched_spec(original, enabled, port, tunnel_uuid_sha256):
    def unique_keys(pairs):
        value = {}
        for key, entry in pairs:
            if key in value:
                raise ValueError('invalid_exit_spec')
            value[key] = entry
        return value

    spec = json.loads(original, object_pairs_hook=unique_keys)
    if (spec.get('role') != 'exit' or spec.get('vless_port') != port
            or spec.get('exit_cert', {}).get('cert_file') != str(CERT)
            or spec.get('exit_cert', {}).get('key_file') != str(KEY)
            or hashlib.sha256(spec['exit']['tunnel_uuid'].encode()).hexdigest() != tunnel_uuid_sha256):
        raise ValueError('exit_spec_identity_mismatch')
    current = spec.get('gaming_enabled', False)
    if type(current) is not bool:
        raise ValueError('invalid_exit_spec')
    if current == enabled:
        return original, current
    spec['gaming_enabled'] = enabled
    return (json.dumps(spec, indent=2, allow_nan=False) + '\n').encode(), current


def install_spec(data, metadata, expected, validate=True):
    directory = SPEC.parent
    descriptor, temporary = tempfile.mkstemp(prefix='.gaming-', dir=directory)
    try:
        with os.fdopen(descriptor, 'wb') as candidate:
            os.fchown(candidate.fileno(), metadata.st_uid, metadata.st_gid)
            os.fchmod(candidate.fileno(), stat.S_IMODE(metadata.st_mode))
            candidate.write(data)
            candidate.flush()
            os.fsync(candidate.fileno())
        if validate:
            command(RELAY, '-check', '-spec', temporary)
        if read_spec()[0] != expected:
            raise ValueError('exit_spec_changed')
        os.replace(temporary, SPEC)
        parent = os.open(directory, os.O_DIRECTORY)
        try:
            os.fsync(parent)
        finally:
            os.close(parent)
    finally:
        Path(temporary).unlink(missing_ok=True)


def ready(enabled, port):
    try:
        command('systemctl', 'is-active', '--quiet', UNIT)
        udp = command('ss', '-H', '-l', '-u', '-n', 'sport', '=', ':' + str(port))
        if bool(udp.strip()) != enabled:
            return False
        for ordinary in (port + 1, port + 2, port + 3):
            with socket.create_connection(('127.0.0.1', ordinary), timeout=1):
                pass
        return True
    except (OSError, subprocess.SubprocessError):
        return False


def activate(enabled, port):
    command('systemctl', 'restart', UNIT, timeout=45)
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        if ready(enabled, port):
            return
        time.sleep(1)
    raise ValueError('exit_listener_unavailable')


def reconcile_guest_firewall(enabled, bridge, port):
    if not Path(UFW).is_file():
        return False
    status = command(UFW, 'status').decode('ascii', errors='replace')
    if 'Status: active' not in status:
        return False
    exact_rule = re.compile(r'^\s*' + str(port) + r'/udp\s+ALLOW IN\s+' + re.escape(bridge) + r'(?:/32)?\s*$', re.M)
    exists = exact_rule.search(status) is not None
    if enabled == exists:
        return False
    args = ['allow', 'from', bridge, 'to', 'any', 'port', str(port), 'proto', 'udp']
    if not enabled:
        args = ['--force', 'delete', *args]
    command(UFW, *args)
    if bool(exact_rule.search(command(UFW, 'status').decode('ascii', errors='replace'))) != enabled:
        raise ValueError('exit_guest_firewall_unavailable')
    return True


def apply(enabled, port, bridge_ipv4, tunnel_uuid_sha256, cert_pin):
    bridge = str(ipaddress.IPv4Address(bridge_ipv4))
    if not 1 <= port <= 65532 or not re.fullmatch(r'[0-9a-f]{64}', tunnel_uuid_sha256):
        raise ValueError('invalid_exit_gaming_request')
    if certificate_digest() != cert_pin:
        raise ValueError('exit_certificate_identity_mismatch')
    original, metadata = read_spec()
    candidate, previous = patched_spec(original, enabled, port, tunnel_uuid_sha256)
    changed = original != candidate
    if changed:
        install_spec(candidate, metadata, original)
    try:
        if changed or not ready(enabled, port):
            activate(enabled, port)
            changed = True
    except (OSError, ValueError, subprocess.SubprocessError):
        if original != candidate:
            install_spec(original, metadata, candidate, validate=False)
            activate(previous, port)
        raise
    changed = reconcile_guest_firewall(enabled, bridge, port) or changed
    if certificate_digest() != cert_pin:
        raise ValueError('exit_certificate_identity_mismatch')
    return changed


def main():
    from ansible.module_utils.basic import AnsibleModule
    module = AnsibleModule(argument_spec={
        'enabled': {'type': 'bool', 'required': True},
        'port': {'type': 'int', 'required': True},
        'bridge_ipv4': {'type': 'str', 'required': True},
        'tunnel_uuid_sha256': {'type': 'str', 'required': True, 'no_log': True},
        'cert_pin': {'type': 'str', 'required': True},
    })
    try:
        changed = apply(**module.params)
    except (OSError, ValueError, AttributeError, KeyError, TypeError, subprocess.SubprocessError):
        module.fail_json(msg='exit_gaming_apply_failed')
    module.exit_json(changed=changed, cert_pin=module.params['cert_pin'])


if __name__ == '__main__':
    main()
