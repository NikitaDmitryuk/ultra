#!/usr/bin/env python3
"""Require CI success for the exact immutable release commit, without token output."""
import argparse
import json
import re
import subprocess
import time


def approved(runs, commit):
    return latest_state(runs, commit) == 'success'


def latest_state(runs, commit):
    latest = latest_run(runs, commit)
    if latest is None:
        return 'pending'
    if latest['status'] in ('queued', 'in_progress', 'requested', 'waiting', 'pending'):
        return 'pending'
    if latest['status'] == 'completed' and latest['conclusion'] == 'success':
        return 'success'
    return 'failure'


def latest_run(runs, commit):
    candidates = [run for run in runs if run['head_sha'] == commit and run['event'] == 'push'
                  and run.get('head_branch') in ('main', 'develop')]
    return max(candidates, key=lambda run: (run['run_number'], run['run_attempt']), default=None)


def fetch_runs(endpoint, timeout):
    result = subprocess.run(['gh', 'api', '--paginate', '--slurp', endpoint], capture_output=True, check=True, timeout=timeout)
    pages = json.loads(result.stdout)
    if not isinstance(pages, list) or not pages:
        raise ValueError('invalid response')
    runs = []
    for page in pages:
        if not isinstance(page, dict) or not isinstance(page.get('workflow_runs'), list) or type(page.get('total_count')) is not int:
            raise ValueError('invalid response')
        runs.extend(page['workflow_runs'])
    if any(page['total_count'] != len(runs) for page in pages):
        raise ValueError('incomplete response')
    for run in runs:
        if (not isinstance(run, dict) or not all(isinstance(run.get(k), str) for k in ('head_sha', 'event', 'status'))
                or (run.get('head_branch') is not None and not isinstance(run['head_branch'], str))
                or not all(type(run.get(k)) is int and run[k] > 0 for k in ('id', 'run_number', 'run_attempt'))
                or (run.get('conclusion') is not None and not isinstance(run['conclusion'], str))):
            raise ValueError('invalid run')
    return runs


def wait_for_ci(endpoint, commit, wait_seconds=3600, interval=30, clock=time.monotonic, sleep=time.sleep, fetch=fetch_runs):
    deadline = clock() + wait_seconds
    errors = 0
    while True:
        remaining = deadline - clock()
        if remaining <= 0:
            raise SystemExit('release_ci_timeout')
        try:
            runs = fetch(endpoint, min(30, remaining))
        except (OSError, ValueError, subprocess.SubprocessError):
            errors += 1
            if errors >= 3:
                raise SystemExit('release_ci_unavailable') from None
            sleep(min(interval, max(0, deadline - clock())))
            continue
        errors = 0
        if clock() >= deadline:
            raise SystemExit('release_ci_timeout')
        state = latest_state(runs, commit)
        if state == 'success':
            run = latest_run(runs, commit)
            print(f"CI run {run['id']} attempt {run['run_attempt']} completed successfully")
            return
        if state == 'failure':
            raise SystemExit('release_ci_not_successful')
        sleep(min(interval, max(0, deadline - clock())))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--repository', required=True)
    parser.add_argument('--commit', required=True)
    args = parser.parse_args()
    if not re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+', args.repository) or not re.fullmatch(r'[a-f0-9]{40}', args.commit):
        raise SystemExit('invalid_release_identity')
    # Exact workflow name, not another unrelated successful check.
    endpoint = f'repos/{args.repository}/actions/workflows/ci.yml/runs?head_sha={args.commit}&per_page=100'
    wait_for_ci(endpoint, args.commit)
    print('Exact source commit CI passed')


if __name__ == '__main__':
    main()
