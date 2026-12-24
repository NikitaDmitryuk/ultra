#!/usr/bin/env bash
# Read-only speed diagnostics for bridge→exit:
# - local client → bridge → exit → WARP download/upload via exported profile
# - Admin API /v1/health latency snapshot
# - bridge → each exit TCP connect timing
# - each exit direct vs WARP download timing
#
# Does not install packages or change relay configuration.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=install-config.sh
source "$SCRIPT_DIR/install-config.sh"

SOCKS_PORT="${BENCH_SOCKS_PORT:-10808}"
HTTP_PORT="${BENCH_HTTP_PORT:-10809}"
DOWNLOAD_URL="${BENCH_DOWNLOAD_URL:-https://speed.cloudflare.com/__down?bytes=25000000}"
DOWNLOAD_URLS="${BENCH_DOWNLOAD_URLS:-$DOWNLOAD_URL,https://httpbingo.org/bytes/65536,https://gemini.google.com/}"
UPLOAD_URL="${BENCH_UPLOAD_URL:-https://speed.cloudflare.com/__up}"
UPLOAD_BYTES="${BENCH_UPLOAD_BYTES:-5000000}"
IP_URL="${BENCH_IP_URL:-https://api.ipify.org}"
REMOTE_SPEC="${BENCH_SPEC_PATH:-/etc/ultra-relay/spec.json}"
WARP_PORT="${WARP_PORT:-40000}"
WARN_WARP_MBPS="${BENCH_WARN_WARP_MBPS:-25}"
C1_URL="${BENCH_C1_URL:-https://httpbingo.org/bytes/1048576}"
C1_REPEATS="${BENCH_C1_REPEATS:-3}"
C1_DNS_SERVER="${BENCH_C1_DNS_SERVER:-}"

usage() {
	echo "Использование:" >&2
	echo "  $0 [-c install.config] [-i identity] [-u ssh_user] [-p socks_port]" >&2
	echo "Переменные:" >&2
	echo "  BENCH_DOWNLOAD_URL     HTTPS URL для download (default speed.cloudflare.com 25MB)" >&2
	echo "  BENCH_DOWNLOAD_URLS    comma-separated HTTPS URLs для нескольких download-зондов" >&2
	echo "  BENCH_UPLOAD_URL       HTTPS URL для upload POST (default speed.cloudflare.com/__up)" >&2
	echo "  BENCH_UPLOAD_BYTES     upload payload bytes (default 5000000)" >&2
	echo "  BENCH_IP_URL           URL, возвращающий внешний IP (default https://api.ipify.org)" >&2
	echo "  BENCH_USER_UUID        UUID пользователя; иначе первый из /v1/users" >&2
	echo "  BENCH_SOCKS_PORT       локальный SOCKS порт (default 10808)" >&2
	echo "  BENCH_HTTP_PORT        локальный HTTP proxy порт (default 10809)" >&2
	echo "  BENCH_C1_URL           HTTPS fixture for repeated 1/4-stream measurements" >&2
	echo "  BENCH_C1_REPEATS       repetitions per stream count (default 3)" >&2
	echo "  BENCH_C1_DNS_SERVER    optional bound DNS resolver IP:port for C1" >&2
	exit 2
}

have_cmd() {
	command -v "$1" >/dev/null 2>&1
}

# Resolve exactly one physical interface/source pair without changing routes.
# Route lookup uses the real source address and candidate physical interface.
# The selected interface is then bound on the actual probes so a higher
# priority transparent VPN route cannot silently carry the traffic.
# BENCH_SYS_CLASS_NET is an internal test seam; production uses /sys/class/net.
resolve_direct_interface() {
	local host=$1 sys_class_net=${BENCH_SYS_CLASS_NET:-/sys/class/net}
	local device_path iface address source route field previous route_dev route_src
	local candidates=() route_fields=()
	if ! have_cmd ip; then
		echo "benchmark-relay: iproute2 is required to select a direct SSH interface" >&2
		return 1
	fi
	for device_path in "$sys_class_net"/*/device; do
		[[ -e "$device_path" ]] || continue
		iface=${device_path%/device}
		iface=${iface##*/}
		while read -r address; do
			source=${address%%/*}
			[[ -n "$source" ]] || continue
			# The host may install a higher-priority transparent VPN route (for
			# example Happ's TUN). Ask the kernel whether this physical NIC can
			# carry the target, then bind every local probe to that NIC below.
			if ! route=$(ip -4 route get "$host" from "$source" oif "$iface" 2>/dev/null); then
				continue
			fi
			read -r -a route_fields <<<"$route"
			route_dev="" route_src="" previous=""
			for field in "${route_fields[@]}"; do
				if [[ "$previous" == dev ]]; then route_dev=$field; fi
				# With an explicit `from SOURCE`, iproute2 usually echoes the
				# selected source as `from SOURCE` and omits `src`.
				if [[ "$previous" == from || "$previous" == src ]]; then route_src=$field; fi
				previous=$field
			done
			if [[ "$route_dev" == "$iface" && "$route_src" == "$source" ]]; then
				candidates+=("$iface|$source")
			fi
		done < <(ip -o -4 addr show dev "$iface" scope global 2>/dev/null | awk '{print $4}')
	done
	if ((${#candidates[@]} != 1)); then
		echo "benchmark-relay: expected one physical interface/source route; found ${#candidates[@]}" >&2
		return 1
	fi
	printf '%s\n' "${candidates[0]}"
}

json_users_first_uuid() {
	if have_cmd jq; then
		jq -r '.[0].uuid // empty' "$1"
	else
		python3 - "$1" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
print(d[0].get("uuid", "") if isinstance(d, list) and d else "")
PY
	fi
}

port_open() {
	local host=$1
	local port=$2
	if have_cmd nc; then
		nc -z "$host" "$port" 2>/dev/null
		return $?
	fi
	if echo 2>/dev/null >/dev/tcp/"$host"/"$port"; then
		return 0
	fi
	return 1
}

mbps_from_curl() {
	awk -v bps="${1:-0}" 'BEGIN { printf "%.2f", (bps * 8) / 1000000 }'
}

split_csv() {
	local s=$1
	local old_ifs=$IFS
	IFS=,
	read -r -a _split_csv_out <<<"$s"
	IFS=$old_ifs
}

warp_enabled_value() {
	case "${1:-false}" in
		1 | true | TRUE | yes | YES | y | Y | on | ON) printf 'true\n' ;;
		*) printf 'false\n' ;;
	esac
}

curl_download_line() {
	local label=$1
	shift
	local url=$1
	shift
	local line rc=0
	line=$(curl "$@" -o /dev/null -sS -w 'time_total=%{time_total} speed_download=%{speed_download} http_code=%{http_code} bytes=%{size_download} dns=%{time_namelookup} connect=%{time_connect} tls=%{time_appconnect} first=%{time_starttransfer}' --connect-timeout 3 --max-time 60 "$url") || rc=$?
	local bps
	bps=$(printf '%s\n' "$line" | sed -n 's/.*speed_download=\([0-9.]*\).*/\1/p')
	echo "${label}: curl_exit=${rc} ${line} mbps=$(mbps_from_curl "${bps:-0}")"
}

CONFIG_FILE=""
SSH_EXTRA=()
SSH_USER=root

while getopts "c:i:u:p:h" opt; do
	case "$opt" in
	c) CONFIG_FILE=$OPTARG ;;
	i) SSH_EXTRA=(-i "$OPTARG") ;;
	u) SSH_USER="$OPTARG" ;;
	p) SOCKS_PORT="$OPTARG" ;;
	h) usage ;;
	*) usage ;;
	esac
done
shift $((OPTIND - 1))

if [[ -n "$CONFIG_FILE" ]]; then
	if [[ ! -f "$CONFIG_FILE" ]]; then
		echo "benchmark-relay: config not found: $CONFIG_FILE" >&2
		exit 1
	fi
	load_install_config "$CONFIG_FILE"
else
	def="$(install_config_default_path)"
	if [[ -f "$def" ]]; then
		load_install_config "$def"
	fi
fi

BRIDGE="${BRIDGE:-}"
EXIT="${EXIT:-}"
if [[ -z "${BRIDGE// }" || -z "${EXIT// }" ]]; then
	echo "benchmark-relay: BRIDGE and EXIT are required (install.config or env)." >&2
	exit 1
fi

WARP_ENABLED="$(warp_enabled_value "${WARP_ENABLE:-false}")"

SSH_EXPLICIT_IDENTITY=${SSH_EXTRA[1]:-}
if [[ -n "${BRIDGE_SSH_IDENTITY:-}" && ${#SSH_EXTRA[@]} -eq 0 ]]; then
	id="$BRIDGE_SSH_IDENTITY"
	if [[ "$id" == ~/* ]]; then
		id="$HOME/${id#~/}"
	fi
	SSH_EXTRA=(-i "$id")
fi

for x in ssh curl ip python3; do
	if ! have_cmd "$x"; then
		echo "benchmark-relay: required command missing: $x" >&2
		exit 1
	fi
done
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
ULTRA_CLIENT_BIN="$REPO_ROOT/ultra-client"
if [[ ! -x "$ULTRA_CLIENT_BIN" ]]; then
	echo "benchmark-relay: ultra-client binary not found at $ULTRA_CLIENT_BIN; run 'make build-client' first." >&2
	exit 1
fi
ULTRA_BENCH_BIN="${BENCH_ULTRA_BENCH_BIN:-$REPO_ROOT/ultra-bench}"
if [[ ! -x "$ULTRA_BENCH_BIN" ]]; then
	echo "benchmark-relay: ultra-bench binary not found at $ULTRA_BENCH_BIN; run 'make build-bench' first." >&2
	exit 1
fi

# Bind the actual SSH TCP socket to the selected physical interface. OpenSSH's
# BindInterface/-B only selects a source address; it does not bypass a TUN route.
# The explicit ProxyCommand below is our SO_BINDTODEVICE helper, not Happ.
SSH_KNOWN_HOSTS_OPTIONS=()
if [[ -n "${ULTRA_AUTOMATION_KNOWN_HOSTS_FILE:-}" ]]; then
	known_hosts_file=$ULTRA_AUTOMATION_KNOWN_HOSTS_FILE
	if [[ "$known_hosts_file" == ~/* ]]; then
		known_hosts_file="$HOME/${known_hosts_file#~/}"
	fi
	SSH_KNOWN_HOSTS_OPTIONS=(-o "UserKnownHostsFile=$known_hosts_file")
fi
SSH_DIRECT_OPTIONS=(-F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes
	-o ProxyJump=none -o ControlMaster=no -o ControlPath=none
	"${SSH_KNOWN_HOSTS_OPTIONS[@]}")
BRIDGE_ROUTE=$(resolve_direct_interface "$BRIDGE")
BRIDGE_INTERFACE=${BRIDGE_ROUTE%%|*}
BRIDGE_SOURCE=${BRIDGE_ROUTE#*|}

direct_socket_proxy_command() {
	local interface=$1 source=$2
	printf 'python3 %q --interface %q --source %q --host %%h --port %%p' \
		"$SCRIPT_DIR/ssh-direct-socket.py" "$interface" "$source"
}

# shellcheck disable=SC2206
bridge_proxy_command=$(direct_socket_proxy_command "$BRIDGE_INTERFACE" "$BRIDGE_SOURCE")
ssh_base=(ssh "${SSH_DIRECT_OPTIONS[@]}" -o "ProxyCommand=$bridge_proxy_command" "${SSH_EXTRA[@]}" "${SSH_USER}@${BRIDGE}")

remote_curl_api() {
	local api_path=$1
	"${ssh_base[@]}" bash -s "$api_path" <<'EOS'
set -euo pipefail
path=${1:?}
ENV=/etc/ultra-relay/environment
tok=$(sed -n 's/^ULTRA_RELAY_ADMIN_TOKEN=//p' "$ENV" | head -1)
test -n "$tok"
exec curl -sS -g -H "Authorization: Bearer ${tok}" "http://127.0.0.1:8443${path}"
EOS
}

TMPDIR_BENCH=""
CLIENT_PID=""
cleanup() {
	local status=$?
	trap - EXIT INT TERM
	if [[ -n "${CLIENT_PID:-}" ]] && kill -0 "$CLIENT_PID" 2>/dev/null; then
		kill "$CLIENT_PID" 2>/dev/null || true
		wait "$CLIENT_PID" 2>/dev/null || true
	fi
	if [[ -n "${TMPDIR_BENCH:-}" && -d "$TMPDIR_BENCH" ]]; then
		rm -rf "$TMPDIR_BENCH"
	fi
	return "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

echo "=== benchmark-relay: configured bridge/exits (addresses redacted) ==="

TMPDIR_BENCH=$(mktemp -d)
USERS_JSON="${TMPDIR_BENCH}/users.json"
CLIENT_JSON="${TMPDIR_BENCH}/client.json.raw"
PAYLOAD="${TMPDIR_BENCH}/upload.bin"
SCORES="${TMPDIR_BENCH}/scores.tsv"

echo "--- bridge health ---"
if remote_curl_api "/v1/health" >"${TMPDIR_BENCH}/health.json"; then
	python3 - "${TMPDIR_BENCH}/health.json" <<'PY'
import json, sys
health = json.load(open(sys.argv[1]))
print('health_json_valid=yes',
      'active_exit_present=' + str(bool(health.get('active_exit_id'))).lower(),
      'exit_count=' + str(len(health.get('exits') or [])))
PY
else
	echo "health: failed" >&2
fi

echo "--- bridge spec transport ---"
if "${ssh_base[@]}" "test -r $(printf '%q' "$REMOTE_SPEC") && jq -r '{fixed_tunnel_profile: \"xhttp_tls_h2\", transport_selector_present:has(\"tunnel_transport\"), vless_port_present:has(\"vless_port\"), tunnel_host_present:has(\"splithttp_host\"), tunnel_path_present:has(\"splithttp_path\"), routing_mode_present:has(\"routing_mode\"), anti_censor_present:has(\"anti_censor\")}' $(printf '%q' "$REMOTE_SPEC")" 2>/dev/null; then
	:
else
	echo "bridge spec: unavailable or jq missing remotely"
fi

echo "--- local client via bridge→exit ---"
remote_curl_api "/v1/users" >"$USERS_JSON"
UUID="${BENCH_USER_UUID:-}"
if [[ -z "$UUID" ]]; then
	UUID="$(json_users_first_uuid "$USERS_JSON")"
fi
if [[ -z "$UUID" ]]; then
	echo "benchmark-relay: no user UUID found; create a user or set BENCH_USER_UUID." >&2
	exit 1
fi
echo "selected_client=available"

remote_curl_api "/v1/users/${UUID}/client" >"$CLIENT_JSON"
if [[ "$SOCKS_PORT" == "$HTTP_PORT" ]]; then
	echo "benchmark-relay: SOCKS and HTTP proxy ports must be different." >&2
	exit 1
fi
for port in "$SOCKS_PORT" "$HTTP_PORT"; do
	if port_open 127.0.0.1 "$port"; then
		echo "benchmark-relay: local proxy port ${port} is already in use." >&2
		exit 1
	fi
done
client_args=( -config "$CLIENT_JSON" -profile primary_xhttp_tls -interface "$BRIDGE_INTERFACE"
	-socks "127.0.0.1:${SOCKS_PORT}" -http "127.0.0.1:${HTTP_PORT}" )
[[ -z "$C1_DNS_SERVER" ]] || client_args+=( -dns-server "$C1_DNS_SERVER" )
"$ULTRA_CLIENT_BIN" "${client_args[@]}" \
	>/dev/null 2>"${TMPDIR_BENCH}/ultra-client.log" &
CLIENT_PID=$!
ready=0
for _ in $(seq 1 50); do
	if port_open 127.0.0.1 "$SOCKS_PORT" && port_open 127.0.0.1 "$HTTP_PORT"; then
		ready=1
		break
	fi
	if ! kill -0 "$CLIENT_PID" 2>/dev/null; then
		echo "benchmark-relay: local ultra-client exited early:" >&2
		tail -50 "${TMPDIR_BENCH}/ultra-client.log" >&2 || true
		exit 1
	fi
	sleep 0.2
done
if [[ "$ready" -ne 1 ]]; then
	echo "benchmark-relay: timeout waiting for SOCKS/HTTP proxies on ${SOCKS_PORT}/${HTTP_PORT}." >&2
	exit 1
fi

echo "--- local route identity ---"
system_ip="$(curl --interface "$BRIDGE_INTERFACE" -fsS --max-time 20 "$IP_URL" 2>/dev/null | tr -d '\r\n\t ' | head -c 128 || true)"
socks_ip="$(curl --socks5-hostname "127.0.0.1:${SOCKS_PORT}" -fsS --max-time 30 "$IP_URL" 2>/dev/null | tr -d '\r\n\t ' | head -c 128 || true)"
echo "local_system_egress_check=$([[ -n "$system_ip" ]] && echo success || echo failed)"
echo "local_socks_ultra_client_egress_check=$([[ -n "$socks_ip" ]] && echo success || echo failed)"
if [[ -n "${system_ip:-}" && -n "${socks_ip:-}" && "$system_ip" == "$socks_ip" ]]; then
	echo "note: local system path and exported Xray SOCKS show the same IP; system VPN may already be active."
fi

echo "--- local download matrix ---"
run_c1() {
	local label=$1 streams=$2 output="$TMPDIR_BENCH/c1-$1-$2.jsonl"
	local args=( -urls "$C1_URL" -repeat "$C1_REPEATS" -streams "$streams" -interface "$BRIDGE_INTERFACE" )
	[[ -z "$C1_DNS_SERVER" ]] || args+=( -dns-server "$C1_DNS_SERVER" )
	[[ "$label" != "local_vpn_client" ]] || args+=( -proxy "socks5h://127.0.0.1:${SOCKS_PORT}" )
	if ! "$ULTRA_BENCH_BIN" "${args[@]}" >"$output"; then
		echo "benchmark-relay: C1 sample failed for ${label} (${streams} streams)." >&2
		return 1
	fi
	python3 - "$output" "$label" "$streams" <<'PY'
import json, sys
path, label, streams = sys.argv[1:]
rows = [json.loads(line) for line in open(path) if line.strip()]
summary = next((row for row in rows if 'summary' in row), None)
if summary is None:
    raise SystemExit('benchmark-relay: ultra-bench summary missing')
fields = ('requests', 'error_fraction', 'ttfb_median_ms', 'ttfb_p95_ms',
          'connect_median_ms', 'connect_p95_ms', 'throughput_p50_mbps', 'throughput_p95_mbps')
print('C1', label, 'streams=' + streams, ' '.join(f'{key}={summary.get(key)}' for key in fields))
PY
}
for streams in 1 4; do
	run_c1 local_system "$streams"
	run_c1 local_vpn_client "$streams"
done
split_csv "$DOWNLOAD_URLS"
for raw_url in "${_split_csv_out[@]}"; do
	url="$(printf '%s' "$raw_url" | xargs)"
	[[ -z "$url" ]] && continue
	curl_download_line "local_system_download" "$url" --interface "$BRIDGE_INTERFACE"
	curl_download_line "local_socks_ultra_client_download" "$url" --socks5-hostname "127.0.0.1:${SOCKS_PORT}"
done

dd if=/dev/zero of="$PAYLOAD" bs="$UPLOAD_BYTES" count=1 >/dev/null 2>&1
up_rc=0
up_line=$(curl --socks5-hostname "127.0.0.1:${SOCKS_PORT}" -o /dev/null -sS -X POST --data-binary @"$PAYLOAD" -w 'http_code=%{http_code} time_total=%{time_total} speed_upload=%{speed_upload}' --connect-timeout 3 --max-time 60 "$UPLOAD_URL") || up_rc=$?
up_bps=$(printf '%s\n' "$up_line" | sed -n 's/.*speed_upload=\([0-9.]*\).*/\1/p')
echo "local_socks_ultra_client_upload: curl_rc=${up_rc} ${up_line} mbps=$(mbps_from_curl "${up_bps:-0}") bytes=${UPLOAD_BYTES}"

remote_exit_bench() {
	local host=$1
	local label=$2
	local host_route
	host_route=$(resolve_direct_interface "$host") || return
	local host_interface=${host_route%%|*}
	local host_source=${host_route#*|}
	local host_identity=${SSH_EXPLICIT_IDENTITY:-$(install_identity_for_host "$host")}
	local host_ssh_extra=()
	[[ -z "$host_identity" ]] || host_ssh_extra=(-i "$host_identity")
	local host_proxy_command
	host_proxy_command=$(direct_socket_proxy_command "$host_interface" "$host_source")
	local host_ssh_options=("${SSH_DIRECT_OPTIONS[@]}" -o "ProxyCommand=$host_proxy_command")
	if [[ "$WARP_ENABLED" == true ]]; then
		echo "--- exit ${label} direct-vs-WARP (address redacted) ---"
	else
		echo "--- exit ${label} direct (WARP disabled by config; address redacted) ---"
	fi
	ssh "${host_ssh_options[@]}" "${host_ssh_extra[@]}" "${SSH_USER}@${host}" bash -s "$DOWNLOAD_URL" "$WARP_PORT" "$WARP_ENABLED" <<'EOS'
set -euo pipefail
url=${1:?}
warp_port=${2:?}
warp_enabled=${3:-false}
printf 'service='
systemctl is-active ultra-relay 2>/dev/null || true
printf 'iperf3='
if command -v iperf3 >/dev/null 2>&1; then echo available; else echo missing; fi
if [[ "$warp_enabled" == true ]]; then
	printf 'warp_status='
	if command -v warp-cli >/dev/null 2>&1; then
		warp_status=$(warp-cli status 2>&1 || true)
		printf '%s' "${warp_status:-empty}" | tr '\n' ';'
	else
		printf 'warp-cli-missing'
	fi
else
	printf 'warp_status=disabled_by_config'
fi
echo
measure() {
	local name=$1
	shift
	local line rc=0
	line=$(curl "$@" -o /dev/null -sS -w 'http_code=%{http_code} bytes=%{size_download} dns=%{time_namelookup} connect=%{time_connect} tls=%{time_appconnect} first=%{time_starttransfer} time_total=%{time_total} speed_download=%{speed_download}' --connect-timeout 3 --max-time 45 "$url") || rc=$?
	local bps
	bps=$(printf '%s\n' "$line" | sed -n 's/.*speed_download=\([0-9.]*\).*/\1/p')
	local total
	total=$(printf '%s\n' "$line" | sed -n 's/.*time_total=\([0-9.]*\).*/\1/p')
	local mbps
	mbps=$(awk -v bps="${bps:-0}" 'BEGIN { printf "%.2f", (bps * 8) / 1000000 }')
	echo "${name}: curl_rc=${rc} ${line} mbps=${mbps}"
	if [[ "$name" == "warp" ]]; then
		printf 'SCORE_DOWNLOAD_BPS=%s\n' "${bps:-0}"
		printf 'SCORE_WARP_TIME=%s\n' "${total:-0}"
	fi
}
measure direct
if [[ "$warp_enabled" == true ]]; then
	measure warp -x "socks5h://127.0.0.1:${warp_port}"
else
	echo 'warp_probe=skipped reason=disabled_by_config'
fi
EOS
}

bridge_tcp_probe() {
	local host=$1
	local port=$2
	local label=$3
	echo "--- bridge→${label} TCP (address redacted) ---"
	"${ssh_base[@]}" bash -s "$host" "$port" <<'EOS'
set -euo pipefail
host=${1:?}
port=${2:?}
if command -v python3 >/dev/null 2>&1; then
	python3 - "$host" "$port" <<'PY'
import socket, sys, time
host, port = sys.argv[1], int(sys.argv[2])
t0 = time.time()
try:
    s = socket.create_connection((host, port), timeout=5)
    s.close()
    ms = (time.time() - t0) * 1000
    print("tcp_connect_ms=%.1f" % ms)
    print("SCORE_TCP_MS=%.1f" % ms)
except Exception as e:
    print("tcp_connect_error=%s" % type(e).__name__)
PY
elif command -v nc >/dev/null 2>&1; then
	if nc -z -w 5 "$host" "$port" >/dev/null 2>&1; then echo "tcp_connect=ok"; else echo "tcp_connect=failed"; fi
else
	echo "tcp_connect=skipped_no_python3_or_nc"
fi
EOS
}

bridge_direct_bench() {
	local url=$1
	echo "--- bridge direct download ---"
	"${ssh_base[@]}" bash -s "$url" <<'EOS'
set -euo pipefail
url=${1:?}
rc=0
line=$(curl -o /dev/null -sS -w 'http_code=%{http_code} bytes=%{size_download} dns=%{time_namelookup} connect=%{time_connect} tls=%{time_appconnect} first=%{time_starttransfer} time_total=%{time_total} speed_download=%{speed_download}' --connect-timeout 3 --max-time 45 "$url" 2>/dev/null) || rc=$?
bps=$(printf '%s\n' "$line" | sed -n 's/.*speed_download=\([0-9.]*\).*/\1/p')
mbps=$(awk -v bps="${bps:-0}" 'BEGIN { printf "%.2f", (bps * 8) / 1000000 }')
echo "bridge_direct: curl_rc=${rc} ${line} mbps=${mbps}"
EOS
}

score_exit() {
	local host=$1
	local label=$2
	local tcp_ms=$3
	local out
	out="$(remote_exit_bench "$host" "$label")"
	printf '%s\n' "$out" | grep -v '^SCORE_' || true
	local score
	score="$(printf '%s\n' "$out" | sed -n 's/^SCORE_DOWNLOAD_BPS=//p' | tail -1)"
	local warp_time
	warp_time="$(printf '%s\n' "$out" | sed -n 's/^SCORE_WARP_TIME=//p' | tail -1)"
	printf '%s\t%s\t%s\t%s\n' "$label" "${score:-0}" "${tcp_ms:-0}" "${warp_time:-0}" >>"$SCORES"
}

TUNNEL_PORT_REMOTE="${TUNNEL_PORT:-51001}"
bridge_direct_bench "$DOWNLOAD_URL"
primary_tcp_out="$(bridge_tcp_probe "${EXIT_DIAL:-$EXIT}" "$TUNNEL_PORT_REMOTE" "primary")"
printf '%s\n' "$primary_tcp_out" | grep -v '^SCORE_' || true
primary_tcp_ms="$(printf '%s\n' "$primary_tcp_out" | sed -n 's/^SCORE_TCP_MS=//p' | tail -1)"
if [[ "$WARP_ENABLED" == true ]]; then
	score_exit "$EXIT" "primary" "$primary_tcp_ms"
else
	remote_exit_bench "$EXIT" "primary"
fi

if [[ -n "${EXIT2:-}" ]]; then
	backup_tcp_out="$(bridge_tcp_probe "${EXIT2_DIAL:-$EXIT2}" "$TUNNEL_PORT_REMOTE" "backup")"
	printf '%s\n' "$backup_tcp_out" | grep -v '^SCORE_' || true
	backup_tcp_ms="$(printf '%s\n' "$backup_tcp_out" | sed -n 's/^SCORE_TCP_MS=//p' | tail -1)"
	if [[ "$WARP_ENABLED" == true ]]; then
		score_exit "$EXIT2" "backup" "$backup_tcp_ms"
	else
		remote_exit_bench "$EXIT2" "backup"
	fi
fi

echo "--- diagnostic recommendation ---"
if [[ "$WARP_ENABLED" != true ]]; then
	echo "exit recommendation=skipped reason=WARP_ENABLE=false"
elif [[ -s "$SCORES" ]]; then
	awk -F '\t' -v warn_warp_mbps="$WARN_WARP_MBPS" '
		{
			mbps=($2*8)/1000000
			tcp_ms=$3+0
			warp_ms=($4+0)*1000
			latency_penalty=1 + ((tcp_ms + warp_ms) / 100)
			diag_score=mbps / latency_penalty
			printf "%s: warp_download_mbps=%.2f tunnel_tcp_ms=%.1f warp_time_ms=%.1f diagnostic_score=%.2f\n", $1, mbps, tcp_ms, warp_ms, diag_score
			if (mbps > 0 && mbps < warn_warp_mbps) {
				printf "WARNING: %s WARP throughput below %.2f Mbps; keep it out of active failover until fixed.\n", $1, warn_warp_mbps
			}
		}
		diag_score > best { best=diag_score; best_label=$1; best_mbps=mbps }
		END {
			if (best_label != "") {
				printf "recommended_exit_by_score=%s, warp_download_mbps=%.2f, score=%.2f\n", best_label, best_mbps, best
			}
		}
	' "$SCORES"
else
	echo "no remote WARP scores collected"
fi

echo "=== benchmark-relay: done ==="
