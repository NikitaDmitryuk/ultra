# Mobile SSH Install Flow

This document describes the repository-side protocol for an Android/Kotlin app that installs Ultra directly from a phone.

## Status

Installation from GitHub Releases, including the former mobile SSH bootstrap, is no
longer supported. `mobile-bootstrap.sh` remains in release bundles for compatibility
but exits without downloading or changing operator inputs. For installation from a
specific local commit, use the local deployment flow described in [README](../README.md).
Existing release publication and tags are unchanged.

## Release Assets

GitHub releases must contain:

- `ultra-install-linux-amd64`
- `ultra-install-linux-arm64`
- `ultra-relay-linux-amd64`
- `ultra-relay-linux-arm64`
- `ultra-bot-linux-amd64`
- `ultra-bot-linux-arm64`
- `ultra-client-linux-amd64` and `ultra-client-linux-arm64`
- `ultra-recovery.tar.gz`
- `ultra-ansible.tar.gz`
- `ultra-ansible-runtime-linux-amd64.tar.gz` and `ultra-ansible-runtime-linux-arm64.tar.gz`
- `mobile-bootstrap.sh`
- `checksums.txt`
- `checksums.txt.minisig` (required by default)
- `release-manifest.json` and `release-manifest.json.minisig`

Build them locally with:

```bash
make release-dist
```

Tag pushes matching `v*` trigger `.github/workflows/release.yml`, but publication is
currently blocked by an unconditional fail-closed gate. The workflow accepts stable
tags of the form `vX.Y.Z` and checks the event commit, bundle and CI before the gate.
Do not remove the gate until repository controls have been verified: release tags
must be protected against modification and deletion, including bypass permissions,
and release and asset writes must be exclusive to the intended publisher. Audit
all effective write permissions, including administrators, GitHub Apps, tokens and
other workflows; workflow concurrency alone does not exclude external writers.

The release workflow requires `MINISIGN_SECRET_KEY` and signs both exact manifest
bytes and checksums. Keep the private signing key in the publishing environment;
only the trusted public key is distributed to verifiers.
An incomplete or modified bundle is rejected. The publisher is create-only: it
refuses an existing release for the tag rather than replacing its assets. Its checks
and publication are not atomic; they depend on the repository controls above.

After an ambiguous API response or publication failure, stop and manually reconcile
read-only: inspect the tag and resolved commit, release identity and draft/published
state, and the complete asset inventory, sizes and digests against the intended
signed bundle. A draft or published release by itself does not establish that a
retry is safe. Do not automatically delete or overwrite releases or assets; decide
any recovery separately after examining the evidence and permissions.
