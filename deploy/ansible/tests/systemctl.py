#!/usr/bin/python3
"""Container fixture for service-manager calls; does not test a real systemd boot."""
import json
import os
from pathlib import Path
import resource
import signal
import subprocess
import sys
import time

path = Path('/var/lib/fixture-systemctl.json')
services = json.loads(path.read_text()) if path.exists() else {}
arguments = [value for value in sys.argv[1:] if not value.startswith('--')]
command = arguments[0]
if command in ('daemon-reload', 'reset-failed'):
    raise SystemExit(0)
unit = arguments[1]
if unit not in ('ultra-relay.service', 'nginx.service'):
    raise SystemExit('unsupported fixture unit')
state = services.setdefault(unit, {'active': False, 'enabled': False, 'restarts': 0, 'activations': 0})


def stop():
    if not state['active']:
        return
    if unit == 'nginx.service':
        subprocess.run(['/usr/sbin/nginx', '-s', 'quit'], check=True)
    else:
        os.kill(state['pid'], signal.SIGTERM)
        # The relay fixture closes its listeners before acknowledging shutdown.
        stopped = Path('/run/fixture-relay-stopped')
        deadline = time.monotonic() + 5
        while not stopped.exists() and time.monotonic() < deadline:
            time.sleep(0.02)
        if not stopped.exists():
            raise SystemExit('fixture relay did not stop')
    state['active'] = False


if command == 'show':
    properties = {
        'LoadState': 'loaded',
        'ActiveState': 'active' if state['active'] else 'inactive',
        'UnitFileState': 'enabled' if state['enabled'] else 'disabled',
        'CanReload': 'yes' if unit == 'nginx.service' else 'no',
        'NeedDaemonReload': 'no',
    }
    nofile = resource.getrlimit(resource.RLIMIT_NOFILE)[0]
    properties['LimitNOFILE'] = 'infinity' if nofile == resource.RLIM_INFINITY else str(nofile)
    selected = [value.split('=', 1)[1] for value in sys.argv[1:] if value.startswith('--property=')]
    for name in selected or properties:
        if name not in properties:
            raise SystemExit('unsupported fixture property')
        print(properties[name] if '--value' in sys.argv[1:] else name + '=' + properties[name])
elif command == 'is-enabled':
    print('enabled' if state['enabled'] else 'disabled')
    raise SystemExit(0 if state['enabled'] else 1)
elif command == 'enable':
    state['enabled'] = True
elif command in ('start', 'restart'):
    if command == 'restart':
        stop()
        state['restarts'] += 1
    if not state['active']:
        if unit == 'nginx.service':
            subprocess.run(['/usr/sbin/nginx'], check=True)
        else:
            Path('/run/fixture-relay-stopped').unlink(missing_ok=True)
            worker = subprocess.Popen(['/usr/local/bin/ultra-relay'], start_new_session=True,
                                      stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                      stderr=subprocess.DEVNULL)
            state['pid'] = worker.pid
        state['activations'] += 1
    state['active'] = True
elif command == 'reload' and unit == 'nginx.service':
    subprocess.run(['/usr/sbin/nginx', '-s', 'reload'], check=True)
    state['reloads'] = state.get('reloads', 0) + 1
elif command == 'stop':
    stop()
else:
    raise SystemExit('unsupported fixture command')
path.write_text(json.dumps(services))
