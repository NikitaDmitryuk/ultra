#!/usr/bin/env bash
set -euo pipefail

data_dir="${TMPDIR:-/tmp}/ultra-pgdata"
log_file="${TMPDIR:-/tmp}/ultra-pg.log"
port=55432
database=ultra_test
marker="$data_dir/.ultra-dev-postgres"

usage() {
	cat <<'EOF'
Usage: scripts/dev-postgres.sh start|status|stop

Creates a disposable PostgreSQL cluster in /tmp, bound to loopback, with a
dedicated ultra_test database. The cluster is not used by production services.
EOF
}

command -v pg_ctl >/dev/null
command -v initdb >/dev/null
command -v pg_isready >/dev/null
command -v psql >/dev/null
command -v createdb >/dev/null

case "${1:-}" in
start)
	if [[ -f "$data_dir/PG_VERSION" ]]; then
		if [[ ! -f "$marker" ]]; then
			echo "Refusing to use unmarked PostgreSQL data directory: $data_dir" >&2
			exit 1
		fi
	else
		if [[ -e "$data_dir" ]]; then
			echo "Refusing to initialize existing path: $data_dir" >&2
			exit 1
		fi
		initdb -D "$data_dir" --auth=trust --no-locale -E UTF8
		touch "$marker"
	fi
	if ! pg_ctl -D "$data_dir" status >/dev/null 2>&1; then
		pg_ctl -D "$data_dir" -l "$log_file" -o "-h 127.0.0.1 -p $port -c unix_socket_directories='${TMPDIR:-/tmp}' -c shared_buffers=64MB -c max_connections=30" start
	fi
	if ! psql -h 127.0.0.1 -p "$port" -d postgres -tAc "SELECT 1 FROM pg_database WHERE datname='$database'" | rg -q 1; then
		createdb -h 127.0.0.1 -p "$port" "$database"
	fi
	printf 'Disposable DB ready: postgres://%s@127.0.0.1:%s/%s?sslmode=disable\n' "$(id -un)" "$port" "$database"
	;;
status)
	pg_isready -h 127.0.0.1 -p "$port"
	;;
stop)
	if [[ ! -f "$marker" ]]; then
		echo "Refusing to stop an unmarked PostgreSQL cluster: $data_dir" >&2
		exit 1
	fi
	pg_ctl -D "$data_dir" stop -m fast
	;;
*)
	usage >&2
	exit 2
	;;
esac
