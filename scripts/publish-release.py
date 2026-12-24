#!/usr/bin/env python3
"""Create-only release publication; requires immutable tags and exclusive writers."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import urllib.error
import urllib.parse
import urllib.request

spec = importlib.util.spec_from_file_location('release_builder', Path(__file__).with_name('build-release.py'))
builder = importlib.util.module_from_spec(spec)
spec.loader.exec_module(builder)
ASSETS = tuple(builder.ASSETS) + ('checksums.txt', 'checksums.txt.minisig', 'release-manifest.json', 'release-manifest.json.minisig')


class Failure(Exception):
    pass


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise Failure('unexpected redirect')


class API:
    def __init__(self, token):
        self.token = token

    def request(self, method, url, data=None, content_type='application/json'):
        headers = {'Authorization': 'Bearer ' + self.token, 'Accept': 'application/vnd.github+json',
                   'X-GitHub-Api-Version': '2022-11-28', 'Content-Type': content_type}
        request = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.build_opener(NoRedirect).open(request, timeout=60) as response:
                return json.load(response)
        except (OSError, ValueError) as exc:
            raise Failure('API request failed') from exc


def publish(api, repository, tag, commit, bundle):
    if not re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+', repository) or not re.fullmatch(r'v[0-9]+\.[0-9]+\.[0-9]+', tag) or not re.fullmatch(r'[a-f0-9]{40}', commit):
        raise Failure('invalid identity')
    base = 'https://api.github.com/repos/' + repository
    bundle = dict(bundle)
    expected = {}
    if set(bundle) != set(ASSETS):
        raise Failure('invalid asset inventory')
    for name in ASSETS:
        raw = bundle[name]
        if type(raw) is not bytes or not raw:
            raise Failure('empty asset')
        expected[name] = (len(raw), 'sha256:' + hashlib.sha256(raw).hexdigest())

    def remote_tag():
        ref = api.request('GET', base + '/git/ref/tags/' + tag)
        if not isinstance(ref, dict) or ref.get('ref') != 'refs/tags/' + tag:
            raise Failure('invalid ref')
        obj = ref.get('object')
        seen = set()
        for _ in range(16):
            if not isinstance(obj, dict) or obj.get('type') not in ('tag', 'commit') or not isinstance(obj.get('sha'), str) or not re.fullmatch(r'[a-f0-9]{40}', obj['sha']):
                raise Failure('invalid tag object')
            sha = obj['sha']
            if obj['type'] == 'commit':
                if sha != commit:
                    raise Failure('tag commit mismatch')
                return
            if sha in seen:
                raise Failure('tag cycle')
            seen.add(sha)
            result = api.request('GET', base + '/git/tags/' + sha)
            if not isinstance(result, dict) or result.get('sha') != sha:
                raise Failure('invalid tag response')
            obj = result.get('object')
        raise Failure('tag depth exceeded')

    def all_pages(url):
        result = []
        for page in range(1, 1001):
            rows = api.request('GET', url + f'?per_page=100&page={page}')
            if not isinstance(rows, list) or len(rows) > 100:
                raise Failure('invalid listing')
            result.extend(rows)
            if len(rows) < 100:
                return result
        raise Failure('listing too large')

    remote_tag()
    releases = all_pages(base + '/releases')
    if any(not isinstance(row, dict) or not isinstance(row.get('tag_name'), str) for row in releases):
        raise Failure('invalid releases')
    if any(row['tag_name'] == tag for row in releases):
        raise Failure('release already exists')
    body = json.dumps({'tag_name': tag, 'target_commitish': commit, 'name': tag, 'draft': True, 'prerelease': False}).encode()
    draft = api.request('POST', base + '/releases', body)
    if not isinstance(draft, dict) or type(draft.get('id')) is not int or draft['id'] <= 0 or draft.get('tag_name') != tag or draft.get('draft') is not True:
        raise Failure('invalid created draft')
    release_url = base + '/releases/' + str(draft['id'])
    # Restrict the hypermedia target before sending the token or asset bytes.
    upload = draft.get('upload_url')
    expected_upload = 'https://uploads.github.com/repos/' + repository + '/releases/' + str(draft['id']) + '/assets{?name,label}'
    if upload != expected_upload:
        raise Failure('invalid upload URL')
    for name in ASSETS:
        raw = bundle[name]
        asset = api.request('POST', upload.split('{', 1)[0] + '?' + urllib.parse.urlencode({'name': name}), raw, 'application/octet-stream')
        if not isinstance(asset, dict) or asset.get('name') != name or asset.get('state') != 'uploaded' or asset.get('size') != len(raw):
            raise Failure('invalid upload response')
    assets = all_pages(release_url + '/assets')
    if len(assets) != len(expected):
        raise Failure('asset inventory mismatch')
    found = {}
    for asset in assets:
        if not isinstance(asset, dict) or asset.get('name') not in expected or asset['name'] in found or asset.get('state') != 'uploaded':
            raise Failure('invalid asset inventory')
        found[asset['name']] = (asset.get('size'), asset.get('digest'))
    if found != expected:
        raise Failure('asset content mismatch')
    current = api.request('GET', release_url)
    if not isinstance(current, dict) or current.get('id') != draft['id'] or current.get('tag_name') != tag or current.get('draft') is not True:
        raise Failure('draft changed')
    remote_tag()
    result = api.request('PATCH', release_url, b'{"draft":false}')
    if not isinstance(result, dict) or result.get('id') != draft['id'] or result.get('tag_name') != tag or result.get('draft') is not False:
        raise Failure('invalid publish response')


def sign_and_publish(api, repository, tag, commit, directory, workflow, secret_key):
    """Validate, sign and publish one in-process snapshot; caller enforces gates."""
    spec = importlib.util.spec_from_file_location('release_validator', Path(__file__).with_name('test-release-assets.py'))
    validator = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(validator)
    captured = validator.validate_bundle(directory, workflow)
    manifest = json.loads(captured['release-manifest.json'])
    if manifest.get('source_commit') != commit or manifest.get('version') != tag:
        raise Failure('manifest identity mismatch')
    signed = dict(captured)
    for name in ('checksums.txt', 'release-manifest.json'):
        source = validator.release_snapshot.sealed_memfd(captured[name])
        try:
            output = os.memfd_create('release-signature', os.MFD_CLOEXEC)
            try:
                subprocess.run(['minisign', '-S', '-s', str(secret_key), '-m', f'/proc/self/fd/{source}',
                                '-x', f'/proc/self/fd/{output}', '-W'], check=True, pass_fds=(source, output))
                os.lseek(output, 0, os.SEEK_SET)
                signature = os.read(output, 65537)
                if not signature or len(signature) > 65536:
                    raise Failure('invalid signature size')
                signed[name + '.minisig'] = signature
            finally:
                os.close(output)
        finally:
            os.close(source)
    publish(api, repository, tag, commit, signed)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--repository', required=True)
    parser.add_argument('--tag', required=True)
    parser.add_argument('--commit', required=True)
    parser.add_argument('--directory', type=Path, required=True)
    parser.add_argument('--workflow', type=Path, required=True)
    parser.add_argument('--secret-key', type=Path, required=True)
    args = parser.parse_args()
    token = os.environ.get('GH_TOKEN')
    if not token:
        raise SystemExit('release_publication_failed')
    try:
        sign_and_publish(API(token), args.repository, args.tag, args.commit, args.directory,
                         args.workflow.read_text(), args.secret_key)
    except (Failure, OSError, ValueError, AssertionError, subprocess.SubprocessError):
        raise SystemExit('release_publication_failed: reconcile release, assets and tag read-only before any retry; do not automatically delete or overwrite') from None


if __name__ == '__main__':
    main()
