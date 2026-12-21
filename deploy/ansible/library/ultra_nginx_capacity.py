#!/usr/bin/python
"""Raise Nginx connection capacity transactionally without lowering limits."""
import os
from pathlib import Path
import re
import subprocess

from ansible.module_utils.basic import AnsibleModule


def _mask_comments_and_strings(text):
    result = list(text)
    quote = None
    escaped = False
    comment = False
    for index, char in enumerate(text):
        if comment:
            if char == '\n':
                comment = False
            else:
                result[index] = ' '
            continue
        if quote:
            if char not in '\r\n':
                result[index] = ' '
            if escaped:
                escaped = False
            elif char == '\\':
                escaped = True
            elif char == quote:
                quote = None
            continue
        if char in ('"', "'"):
            quote = char
            result[index] = ' '
        elif char == '#':
            comment = True
            result[index] = ' '
    return ''.join(result)


def _matching_brace(masked, opening):
    depth = 1
    for index in range(opening + 1, len(masked)):
        if masked[index] == '{':
            depth += 1
        elif masked[index] == '}':
            depth -= 1
            if depth == 0:
                return index
    raise ValueError('nginx_unclosed_context')


def _find_events(text):
    masked = _mask_comments_and_strings(text)
    contexts = []
    depth = 0
    matches = {match.start(): match for match in re.finditer(r'\bevents\s*\{', masked)}
    for index, char in enumerate(masked):
        match = matches.get(index)
        if match and depth == 0:
            opening = masked.find('{', match.start(), match.end())
            contexts.append((opening, _matching_brace(masked, opening)))
        if char == '{':
            depth += 1
        elif char == '}':
            depth -= 1
            if depth < 0:
                raise ValueError('nginx_unbalanced_context')
    if len(contexts) != 1:
        raise ValueError('nginx_events_context_ambiguous')
    return contexts[0]


def _directives(text, start, end, directive):
    """Return direct-child numeric directives, including inline statements."""
    masked = _mask_comments_and_strings(text)
    matches = []
    depth = 0
    statement_start = start
    for index in range(start, end):
        char = masked[index]
        if char == '{':
            depth += 1
            if depth == 1:
                statement_start = index + 1
        elif char == '}':
            depth -= 1
            if depth < 0:
                raise ValueError('nginx_unbalanced_context')
            if depth == 0:
                statement_start = index + 1
        elif char == ';' and depth == 0:
            statement = masked[statement_start:index]
            match = re.fullmatch(r'\s*' + re.escape(directive) + r'\s+([0-9]+)\s*', statement)
            if match:
                matches.append((statement_start, statement_start + match.start(1), match.group(1), index + 1))
            statement_start = index + 1
    return matches


def candidate(text, connection_floor=4096, nofile_floor=8192, inherited_nofile=None):
    if not isinstance(text, str) or not text.endswith('\n'):
        raise ValueError('nginx_configuration_invalid')
    if connection_floor < 1 or nofile_floor < connection_floor:
        raise ValueError('nginx_capacity_floor_invalid')

    masked = _mask_comments_and_strings(text)
    events_open, events_close = _find_events(text)
    if '{' in masked[events_open + 1:events_close]:
        raise ValueError('nginx_events_nested_context')
    connection_matches = _directives(text, events_open + 1, events_close, 'worker_connections')
    if len(connection_matches) > 1:
        raise ValueError('nginx_worker_connections_ambiguous')
    rlimit_matches = _directives(text, 0, len(text), 'worker_rlimit_nofile')
    if len(rlimit_matches) > 1:
        raise ValueError('nginx_worker_rlimit_ambiguous')

    current_connections = int(connection_matches[0][2]) if connection_matches else connection_floor
    target_connections = max(connection_floor, current_connections)
    # Keep enough descriptors for every Nginx connection plus listeners, logs,
    # and transient sockets. This scales with custom values instead of lowering
    # an existing high worker_connections setting to the fixed 8192 floor.
    required_nofile = max(nofile_floor, target_connections + 1024)
    if isinstance(inherited_nofile, int):
        required_nofile = max(required_nofile, inherited_nofile)

    replacements = []
    insertions = []
    if connection_matches:
        _, value_start, value, _ = connection_matches[0]
        if int(value) < target_connections:
            replacements.append((value_start, value_start + len(value), str(target_connections)))
    else:
        newline = '\r\n' if '\r\n' in text else '\n'
        insertions.append((events_open + 1, f'{newline}    worker_connections {target_connections};'))

    if rlimit_matches:
        _, value_start, value, _ = rlimit_matches[0]
        target_nofile = int(value)
        target_nofile = max(target_nofile, required_nofile)
        if target_nofile > int(value):
            replacements.append((value_start, value_start + len(value), str(target_nofile)))
    elif inherited_nofile != 'unlimited':
        newline = '\r\n' if '\r\n' in text else '\n'
        line_start = text.rfind('\n', 0, events_open) + 1
        insertions.append((line_start, f'worker_rlimit_nofile {required_nofile};{newline}'))

    result = text
    for start, end, value in sorted(replacements, reverse=True):
        result = result[:start] + value + result[end:]
    for position, addition in sorted(insertions, reverse=True):
        result = result[:position] + addition + result[position:]
    return result


def _parse_limit(value):
    value = value.strip().lower()
    if value in ('unlimited', 'infinity', 'max'):
        return 'unlimited'
    try:
        return int(value)
    except ValueError:
        return None


def current_nginx_nofile():
    """Return the highest live Nginx soft RLIMIT_NOFILE, if available."""
    limits = []
    try:
        for entry in Path('/proc').iterdir():
            if not entry.name.isdigit():
                continue
            try:
                if (entry / 'comm').read_text().strip() != 'nginx':
                    continue
                for line in (entry / 'limits').read_text().splitlines():
                    if line.startswith('Max open files'):
                        fields = line.split()
                        if len(fields) >= 4:
                            limit = _parse_limit(fields[3])
                            if limit is not None:
                                limits.append(limit)
                        break
            except (OSError, PermissionError):
                continue
    except OSError:
        pass
    if 'unlimited' in limits:
        return 'unlimited'
    numeric = [limit for limit in limits if isinstance(limit, int)]
    if numeric:
        return max(numeric)

    try:
        result = subprocess.run(
            ['systemctl', 'show', '--property=LimitNOFILE', '--value', 'nginx.service'],
            check=False, capture_output=True, text=True, timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if result.returncode != 0:
        return None
    value = result.stdout.strip().split(':', 1)[0]
    return _parse_limit(value)


def _atomic_write(path, content, info):
    temporary = path.with_name(path.name + '.ultra-next')
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, info.st_mode & 0o7777)
    with os.fdopen(descriptor, 'wb') as stream:
        os.fchown(stream.fileno(), info.st_uid, info.st_gid)
        os.fchmod(stream.fileno(), info.st_mode & 0o7777)
        stream.write(content)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, path)


def transactional_apply(path, after, validate, activate):
    """Validate one owned file and activate it if running; restore on error."""
    before = path.read_bytes()
    target = after.encode()
    if before == target:
        return False
    info = path.stat()
    _atomic_write(path, target, info)
    try:
        if not validate() or not activate():
            raise ValueError('nginx_capacity_activation_failed')
    except Exception:
        _atomic_write(path, before, info)
        try:
            rollback_valid = validate()
            rollback_activated = rollback_valid and activate()
        except Exception:
            rollback_valid = False
            rollback_activated = False
        if not rollback_valid or not rollback_activated:
            raise ValueError('nginx_capacity_rollback_unconfirmed')
        raise ValueError('nginx_capacity_update_failed_previous_configuration_restored')
    return True


def _command(argv):
    try:
        result = subprocess.run(argv, check=False, capture_output=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return result.returncode == 0


def activate_nginx_capacity():
    try:
        result = subprocess.run(
            ['systemctl', 'show', '--property=LoadState', '--property=ActiveState', 'nginx.service'],
            check=False, capture_output=True, text=True, timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    state = set(result.stdout.splitlines())
    if result.returncode != 0 or 'LoadState=loaded' not in state:
        return False
    if 'ActiveState=inactive' in state:
        # Fresh installations start Nginx after installing their ingress.
        return True
    return 'ActiveState=active' in state and _command(['systemctl', 'reload', 'nginx.service'])


def main():
    module = AnsibleModule(argument_spec={
        'path': {'type': 'path', 'default': '/etc/nginx/nginx.conf'},
        'connection_floor': {'type': 'int', 'default': 4096},
        'nofile_floor': {'type': 'int', 'default': 8192},
    }, supports_check_mode=True)
    path = Path(module.params['path'])
    try:
        if path.is_symlink() or not path.is_file():
            raise ValueError('nginx_configuration_not_regular')
        before = path.read_text()
        inherited_nofile = current_nginx_nofile()
        if inherited_nofile is None and not _directives(before, 0, len(before), 'worker_rlimit_nofile'):
            raise ValueError('nginx_current_nofile_unavailable')
        after = candidate(
            before,
            module.params['connection_floor'],
            module.params['nofile_floor'],
            inherited_nofile,
        )
        if before == after or module.check_mode:
            module.exit_json(changed=before != after)
        changed = transactional_apply(
            path,
            after,
            lambda: _command(['nginx', '-t']),
            activate_nginx_capacity,
        )
        module.exit_json(changed=changed)
    except (OSError, ValueError) as error:
        message = str(error) if isinstance(error, ValueError) else 'nginx_capacity_update_failed'
        module.fail_json(msg=message)


if __name__ == '__main__':
    main()
