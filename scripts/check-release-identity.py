#!/usr/bin/env python3
"""Bind the release checkout and optional manifest to the event commit."""
import argparse
import json
import re
import subprocess


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--commit', required=True)
    parser.add_argument('--manifest')
    args = parser.parse_args()
    try:
        if not re.fullmatch(r'[a-f0-9]{40}', args.commit):
            raise ValueError('invalid commit')
        head = subprocess.check_output(['git', 'rev-parse', '--verify', 'HEAD^{commit}'], text=True).strip()
        if head != args.commit:
            raise ValueError('checkout mismatch')
        if args.manifest:
            with open(args.manifest, encoding='utf-8') as stream:
                manifest = json.load(stream)
            if not isinstance(manifest, dict) or manifest.get('source_commit') != args.commit:
                raise ValueError('manifest mismatch')
    except (OSError, ValueError, subprocess.SubprocessError):
        raise SystemExit('release_identity_mismatch') from None


if __name__ == '__main__':
    main()
