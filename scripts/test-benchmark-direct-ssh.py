#!/usr/bin/env python3
"""Exercise the benchmark's direct-interface selector without network access."""
from pathlib import Path
import os
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "benchmark-relay.sh"


class BenchmarkDirectSSHTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="ultra-benchmark-route-")
        self.root = Path(self.temp.name)
        self.sys_class_net = self.root / "sys" / "class" / "net"
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.ip = self.bin / "ip"
        self.ip.write_text(
            "#!/bin/sh\n"
            "if [ \"$1\" = '-o' ] && [ \"$2 $3 $4\" = '-4 addr show' ]; then\n"
            "  case \"$6\" in enp-test0) echo '2: enp-test0 inet 192.0.2.10/24 scope global' ;; wlan-test0) echo '3: wlan-test0 inet 198.51.100.10/24 scope global' ;; *) exit 2 ;; esac\n"
            "  exit 0\n"
            "fi\n"
            "[ \"$1 $2 $3 $5\" = '-4 route get from' ] || exit 2\n"
            "[ \"$7\" = oif ] || exit 2\n"
            "iface=enp-test0; [ \"$6\" = '198.51.100.10' ] && iface=wlan-test0\n"
            "[ -z \"${ROUTE_DEVICE:-}\" ] || iface=$ROUTE_DEVICE\n"
            "route_source=${ROUTE_SOURCE:-$6}\n"
            "case \",${ROUTE_INTERFACES:-},\" in *\",$iface,\"*) printf '%s from %s via 192.0.2.254 dev %s uid 1000\\n' \"$4\" \"$route_source\" \"$iface\" ;; *) exit 1 ;; esac\n"
        )
        self.ip.chmod(0o755)
        for iface in ("enp-test0", "wlan-test0"):
            (self.sys_class_net / iface / "device").mkdir(parents=True)

    def tearDown(self):
        self.temp.cleanup()

    def run_selector(self, interfaces, route_device="", route_source=""):
        source = SCRIPT.read_text()
        start = source.index("have_cmd() {")
        end = source.index("json_users_first_uuid() {")
        functions = source[start:end]
        return subprocess.run(
            ["bash", "-c", functions + '\nresolve_direct_interface "$TARGET"'],
            env={
                **os.environ,
                "PATH": f"{self.bin}:{os.environ['PATH']}",
                "BENCH_SYS_CLASS_NET": str(self.sys_class_net),
                "ROUTE_INTERFACES": interfaces,
                "ROUTE_DEVICE": route_device,
                "ROUTE_SOURCE": route_source,
                "TARGET": "203.0.113.7",
            },
            text=True,
            capture_output=True,
            check=False,
        )

    def test_requires_exactly_one_physical_route(self):
        result = self.run_selector("enp-test0")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "enp-test0|192.0.2.10")

        for interfaces in ("", "enp-test0,wlan-test0"):
            with self.subTest(interfaces=interfaces):
                result = self.run_selector(interfaces)
                self.assertNotEqual(result.returncode, 0)

    def test_rejects_route_device_or_source_mismatch(self):
        wrong_device = self.run_selector("enp-test0", route_device="wlan-test0")
        self.assertNotEqual(wrong_device.returncode, 0)

        wrong_source = self.run_selector("enp-test0", route_source="192.0.2.99")
        self.assertNotEqual(wrong_source.returncode, 0)

    def test_ssh_binds_each_target_and_disables_proxy_reuse(self):
        source = SCRIPT.read_text()
        self.assertIn("-o ProxyJump=none", source)
        self.assertIn("-o ControlMaster=no -o ControlPath=none", source)
        self.assertIn('"$SCRIPT_DIR/ssh-direct-socket.py" "$interface" "$source"', source)
        self.assertIn("--host %%h --port %%p", source)
        self.assertIn('ssh_base=(ssh "${SSH_DIRECT_OPTIONS[@]}" -o "ProxyCommand=$bridge_proxy_command"', source)
        self.assertIn('host_ssh_options=("${SSH_DIRECT_OPTIONS[@]}" -o "ProxyCommand=$host_proxy_command")', source)
        self.assertIn('from "$source" oif "$iface"', source)
        self.assertNotIn('-B "$BRIDGE_INTERFACE"', source)
        self.assertNotIn('-B "$host_interface"', source)
        self.assertIn("-o StrictHostKeyChecking=yes", source)
        self.assertIn('"${ULTRA_AUTOMATION_KNOWN_HOSTS_FILE:-}"', source)
        self.assertIn('SSH_KNOWN_HOSTS_OPTIONS=(-o "UserKnownHostsFile=$known_hosts_file")', source)
        self.assertNotIn("StrictHostKeyChecking=accept-new", source)

    def test_benchmark_uses_existing_ultra_client_on_both_loopback_ports(self):
        source = SCRIPT.read_text()
        self.assertIn("run 'make build-client' first", source)
        self.assertIn('client_args=( -config "$CLIENT_JSON" -profile primary_xhttp_tls -interface "$BRIDGE_INTERFACE"', source)
        self.assertIn('"$ULTRA_CLIENT_BIN" "${client_args[@]}"', source)
        self.assertIn('-interface "$BRIDGE_INTERFACE"', source)
        self.assertIn('-repeat "$C1_REPEATS" -streams "$streams" -interface "$BRIDGE_INTERFACE"', source)
        self.assertIn('-socks "127.0.0.1:${SOCKS_PORT}" -http "127.0.0.1:${HTTP_PORT}"', source)
        self.assertIn('for port in "$SOCKS_PORT" "$HTTP_PORT"; do', source)
        port_checks = source.index('for port in "$SOCKS_PORT" "$HTTP_PORT"; do')
        launch = source.index('"$ULTRA_CLIENT_BIN" "${client_args[@]}"')
        self.assertLess(port_checks, launch)
        self.assertIn('kill "$CLIENT_PID"', source)
        self.assertIn('"${TMPDIR_BENCH}/ultra-client.log"', source)
        self.assertNotIn('xray run', source)
        self.assertNotIn('warp-cli --accept-tos', source)
        self.assertIn("for streams in 1 4; do", source)
        self.assertIn("BENCH_C1_REPEATS:-3", source)
        self.assertIn('C1_DNS_SERVER="${BENCH_C1_DNS_SERVER:-}"', source)
        self.assertIn('args+=( -dns-server "$C1_DNS_SERVER" )', source)
        self.assertIn('client_args+=( -dns-server "$C1_DNS_SERVER" )', source)
        self.assertIn("throughput_p50_mbps", source)
        self.assertIn("ttfb_p95_ms", source)

    def test_benchmark_output_redacts_server_and_profile_identifiers(self):
        source = SCRIPT.read_text()
        self.assertIn("configured bridge/exits (addresses redacted)", source)
        self.assertIn("active_exit_present=", source)
        self.assertNotIn("jq '{active_exit_id, bridge, exit, exits}'", source)
        self.assertNotIn('url=${url}', source)
        self.assertNotIn('TCP (${host}:${port})', source)
        self.assertNotIn('best_label, best_host', source)

    def test_warp_enabled_value_matches_install_config_boolean_values(self):
        source = SCRIPT.read_text()
        start = source.index("warp_enabled_value() {")
        end = source.index("\n}", start) + 2
        function = source[start:end]

        for value in ("1", "true", "TRUE", "yes", "Y", "on"):
            with self.subTest(value=value):
                result = subprocess.run(
                    ["bash", "-c", function + '\nwarp_enabled_value "$1"', "--", value],
                    text=True,
                    capture_output=True,
                    check=False,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.strip(), "true")

        for value in ("", "0", "false", "no", "n", "off", "unknown"):
            with self.subTest(value=value):
                result = subprocess.run(
                    ["bash", "-c", function + '\nwarp_enabled_value "$1"', "--", value],
                    text=True,
                    capture_output=True,
                    check=False,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.strip(), "false")

    def test_warp_probe_and_recommendation_are_gated_by_config(self):
        source = SCRIPT.read_text()
        self.assertIn('if [[ "$warp_enabled" == true ]]; then', source)
        self.assertIn("warp_probe=skipped reason=disabled_by_config", source)
        self.assertIn('if [[ "$WARP_ENABLED" == true ]]; then\n\tscore_exit', source)
        self.assertIn('exit recommendation=skipped reason=WARP_ENABLE=false', source)
        self.assertIn('measure warp -x "socks5h://127.0.0.1:${warp_port}"', source)


if __name__ == "__main__":
    unittest.main()
