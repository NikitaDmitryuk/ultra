#!/usr/bin/env python3
"""Disposable fixture firewall; records arguments without changing networking."""
import json
from pathlib import Path
import sys
state = Path('/var/lib/fixture-ufw-inactive')
log = Path('/var/lib/fixture-ufw.json')
if sys.argv[1:] == ['status']:
    print('Status: inactive' if state.exists() else 'Status: active')
    if not state.exists():
        calls = json.loads(log.read_text()) if log.exists() else []
        for call in calls:
            if len(call) == 9 and call[0] == 'allow' and call[1] == 'from' and call[3] == 'to' and call[5] == 'port' and call[7] == 'proto':
                print(f'{call[6]}/{call[8]} ALLOW IN {call[2]}')
else:
    calls = json.loads(log.read_text()) if log.exists() else []
    call = sys.argv[1:]
    if call[:2] == ['--force', 'delete']:
        rule = call[2:]
        if rule in calls:
            calls.remove(rule)
            log.write_text(json.dumps(calls))
            print('Rule deleted')
        else:
            print('Rule not found')
            sys.exit(1)
    elif call in calls:
        print('Skipping adding existing rule')
    else:
        calls.append(call)
        log.write_text(json.dumps(calls))
        print('Rule added')
