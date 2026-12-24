#!/usr/bin/env bash
set -euo pipefail

DIST_DIR="${1:-dist}"
VERSION="${2:-}"
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
exec 9>"$SCRIPT_DIR/../.release-publish.lock"
flock -x 9
SOURCE_COMMIT="$(git -C "$SCRIPT_DIR/.." rev-parse --verify 'HEAD^{commit}')"
[[ "$SOURCE_COMMIT" =~ ^[0-9a-f]{40}$ ]] || { echo "invalid source commit" >&2; exit 1; }

if [[ ! -d "$DIST_DIR" ]]; then
  echo "release manifest: dist dir not found: $DIST_DIR" >&2
  exit 1
fi

SCHEMA_MAX="$(cd "$SCRIPT_DIR/.." && go run ./cmd/ultra-schema-max)"

json_escape() {
  local s="$1"
  s=${s//\\/\\\\}
  s=${s//\"/\\\"}
  printf '%s' "$s"
}

sha_for() {
  local file="$1"
  sha256sum "$file" | awk '{print $1}'
}

size_for() {
  wc -c <"$1" | tr -d ' '
}

manifest="${DIST_DIR}/release-manifest.json"
tmp="$(mktemp "${manifest}.tmp.XXXXXXXX")"
trap 'rm -f "$tmp"' EXIT

{
  printf '{\n'
  printf '  "schema_version": 1,\n'
  printf '  "version": "%s",\n' "$(json_escape "$VERSION")"
  printf '  "source_commit": "%s",\n' "$SOURCE_COMMIT"
  printf '  "capabilities": ["service-access-v1", "provider-pool-quota-v1", "lifecycle-gate-v1", "ansible-deploy-v1", "supervised-deploy-v1", "bridge-preflight-closure-v1", "recovery-preparation-v1"],\n'
  printf '  "database_schema_min": 24,\n'
  printf '  "database_schema_max": %s,\n' "$SCHEMA_MAX"
  printf '  "assets": [\n'
  first=1
  for file in \
    ultra-install-linux-amd64 \
    ultra-install-linux-arm64 \
    ultra-relay-linux-amd64 \
    ultra-relay-linux-arm64 \
    ultra-bot-linux-amd64 \
    ultra-bot-linux-arm64 \
    ultra-client-linux-amd64 \
    ultra-client-linux-arm64 \
    ultra-recovery.tar.gz \
    ultra-ansible.tar.gz \
    ultra-ansible-runtime-linux-amd64.tar.gz \
    ultra-ansible-runtime-linux-arm64.tar.gz \
    mobile-bootstrap.sh \
    ssh-direct-socket.py \
    checksums.txt; do
    path="${DIST_DIR}/${file}"
    [[ -f "$path" && -s "$path" ]] || { echo "release manifest: missing or empty asset: $file" >&2; rm -f "$tmp"; exit 1; }
    sha="$(sha_for "$path")"
    size="$(size_for "$path")"
    if [[ "$first" -eq 0 ]]; then
      printf ',\n'
    fi
    first=0
    printf '    {"name":"%s","sha256":"%s","size":%s}' \
      "$(json_escape "$file")" "$sha" "$size"
  done
  printf '\n  ]\n'
  printf '}\n'
} >"$tmp"
rm -f "$manifest"
rm -f "${manifest}.minisig" "${DIST_DIR}/checksums.txt.minisig"
mv "$tmp" "$manifest"
