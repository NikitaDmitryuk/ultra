#!/usr/bin/env python3
"""Nginx capacity parsing, preservation and rollback regressions."""
import importlib.util
from pathlib import Path
import subprocess
import tempfile
from unittest.mock import patch

source = Path(__file__).resolve().parents[1] / 'deploy/ansible/library/ultra_nginx_capacity.py'
specification = importlib.util.spec_from_file_location('nginx_capacity', source)
nginx_capacity = importlib.util.module_from_spec(specification)
specification.loader.exec_module(nginx_capacity)

baseline = '''user www-data;
worker_processes auto;
error_log /var/log/nginx/error.log;
events {
    worker_connections 768;
}
http {
    server { listen 80; }
}
'''
updated = nginx_capacity.candidate(baseline)
assert 'worker_rlimit_nofile 8192;' in updated
assert 'worker_connections 4096;' in updated
assert updated.count('worker_rlimit_nofile') == 1
assert updated.count('worker_connections') == 1
assert nginx_capacity.candidate(updated) == updated

without_worker_processes = '''user www-data;
events {
    worker_connections 768;
}
http {}
'''
updated = nginx_capacity.candidate(without_worker_processes)
assert updated.index('worker_rlimit_nofile') < updated.index('events {')
assert 'events worker_rlimit_nofile' not in updated
assert 'worker_connections 4096;' in updated

inline = 'worker_processes 1; events { worker_connections 768; } http {}\n'
updated = nginx_capacity.candidate(inline)
assert 'events { worker_connections 4096; }' in updated
assert updated.count('worker_connections') == 1
assert 'worker_rlimit_nofile 8192;' in updated

large_connections = '''worker_processes auto;
events { worker_connections 20000; }
http {}
'''
updated = nginx_capacity.candidate(large_connections)
assert 'worker_connections 20000;' in updated
assert 'worker_rlimit_nofile 21024;' in updated

higher = baseline.replace('worker_processes auto;', 'worker_processes auto;\nworker_rlimit_nofile 131072;').replace(
    'worker_connections 768;', 'worker_connections 65536;',
)
assert nginx_capacity.candidate(higher) == higher

explicit_lower = baseline.replace('worker_connections 768;', 'worker_connections 1024;').replace(
    'error_log /var/log/nginx/error.log;', 'worker_rlimit_nofile 2048;\nerror_log /var/log/nginx/error.log;',
)
raised = nginx_capacity.candidate(explicit_lower)
assert 'worker_rlimit_nofile 8192;' in raised
assert 'worker_connections 4096;' in raised
assert 'worker_rlimit_nofile 16384;' in nginx_capacity.candidate(baseline, inherited_nofile=16384)
assert 'worker_rlimit_nofile' not in nginx_capacity.candidate(baseline, inherited_nofile='unlimited')
bounded_config = baseline.replace('worker_processes auto;', 'worker_processes auto;\nworker_rlimit_nofile 2048;')
assert 'worker_rlimit_nofile 8192;' in nginx_capacity.candidate(bounded_config, inherited_nofile='unlimited')

commented = '''# events { worker_connections 2; }
worker_processes auto;
events {
    # worker_connections 128;
    worker_connections 1024; # active
}
http { server { listen 80; } }
'''
raised = nginx_capacity.candidate(commented)
assert 'worker_connections 4096; # active' in raised
assert '# worker_connections 128;' in raised
assert '# events { worker_connections 2; }' in raised

for invalid in (
    baseline.replace('events {', 'events {\n    worker_connections 128;'),
    baseline.replace('events {', 'events {\n    worker_connections 128;\n    worker_connections 256;'),
    baseline.replace('events {', 'events {\n    http { worker_connections 128; }'),
):
    try:
        nginx_capacity.candidate(invalid)
        raise AssertionError('ambiguous or nested Nginx capacity directive accepted')
    except ValueError:
        pass

with tempfile.TemporaryDirectory() as directory:
    path = Path(directory) / 'nginx.conf'
    path.write_text(baseline)
    candidate = nginx_capacity.candidate(baseline)
    validate_calls = []
    reload_calls = []

    def validate():
        validate_calls.append(path.read_text())
        return True

    def reload():
        reload_calls.append(path.read_text())
        return len(reload_calls) > 1

    try:
        nginx_capacity.transactional_apply(path, candidate, validate, reload)
        raise AssertionError('failed Nginx reload was accepted')
    except ValueError as error:
        assert str(error) == 'nginx_capacity_update_failed_previous_configuration_restored'
    assert path.read_text() == baseline
    assert validate_calls == [candidate, baseline]
    assert reload_calls == [candidate, baseline]

for service_state, expected in (
    ('LoadState=loaded\nActiveState=inactive\n', True),
    ('LoadState=loaded\nActiveState=active\n', True),
    ('LoadState=not-found\nActiveState=inactive\n', False),
    ('LoadState=loaded\nActiveState=failed\n', False),
):
    service = subprocess.CompletedProcess(args=[], returncode=0, stdout=service_state)
    with patch.object(nginx_capacity.subprocess, 'run', return_value=service):
        with patch.object(nginx_capacity, '_command', return_value=True) as command:
            assert nginx_capacity.activate_nginx_capacity() is expected
            if service_state == 'LoadState=loaded\nActiveState=active\n':
                command.assert_called_once_with(['systemctl', 'reload', 'nginx.service'])
            else:
                command.assert_not_called()

print('Nginx capacity floors, inactive installation, active reload and transactional rollback passed')
