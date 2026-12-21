import contextlib
import copy
import io
import json
import os
import shutil
import stat
import sys
import tempfile
from types import SimpleNamespace
import unittest
from pathlib import Path
from unittest.mock import patch

import activate


class ActivationTests(unittest.TestCase):
    @staticmethod
    def legacy_spec(role):
        spec = {
            "role": role, "schema_version": 1, "vless_port": 443,
            "listen_address": "0.0.0.0", "tunnel_transport": "splithttp",
            "splithttp_host": "tunnel.example.net", "splithttp_path": "/tunnel",
            "splithttp_tls": {"server_name": "tunnel.example.net", "alpn": ["h2"], "fingerprint": "chrome"},
            "exit": {"tunnel_uuid": "wanted"},
            "exit_cert": {"cert_file": "/cert.pem", "key_file": "/key.pem"},
            "mimic_preset": "standard", "reality": {"private_key": "fixture-private-key"},
            "anti_censor": {"warp_proxy": True}, "domain_direct": ["domain:example.org"],
        }
        if role == "bridge":
            spec.update({
                "public_host": "bridge.example.net", "legacy_public_enabled": True, "vless_flow": "xtls-rprx-vision",
                "primary_xhttp": {"host": "bridge.example.net", "server_name": "bridge.example.net",
                                  "path": "/public", "port": 443, "backend_port": 18080, "published": True,
                                  "fingerprint": "firefox", "mode": "stream-up", "xmux": {"maxConnections": 2}},
                "happ_provider_id": "fixture-provider", "database": {"dsn": "fixture-dsn"},
            })
            spec["exit"].update({"address": "192.0.2.2", "port": 443, "pinned_peer_cert_sha256": "a" * 64})
        return spec

    def test_explicit_conversion_preserves_endpoint_identity_and_unrelated_fields(self):
        for role in ("bridge", "exit"):
            with self.subTest(role=role):
                original = self.legacy_spec(role)
                before = copy.deepcopy(original)
                result = activate.current_schema_candidate(original)
                self.assertEqual(before, original)
                for key in ("exit", "exit_cert", "splithttp_host", "splithttp_path", "listen_address",
                            "vless_port", "anti_censor", "domain_direct", "database", "public_host"):
                    if key in before:
                        self.assertEqual(before[key], result[key])
                self.assertEqual({"server_name": before["splithttp_tls"]["server_name"]}, result["splithttp_tls"])
                for key in ("mimic_preset", "reality", "legacy_public_enabled", "vless_flow", "tunnel_transport"):
                    self.assertNotIn(key, result)
                if role == "bridge":
                    for key in ("host", "server_name", "path", "port", "backend_port", "published"):
                        self.assertEqual(before["primary_xhttp"][key], result["primary_xhttp"][key])
                    for key in ("fingerprint", "mode", "xmux"):
                        self.assertNotIn(key, result["primary_xhttp"])

    def test_conversion_rejects_ambiguous_identity_transport_and_reality_routes(self):
        for case in ("grpc", "unknown", "missing-transport", "host", "path", "sni", "omit-sni", "no-h2",
                     "wire", "missing-uuid", "unpublished", "no-primary", "public-route", "subscription", "legacy-xhttp"):
            with self.subTest(case=case):
                spec = self.legacy_spec("bridge")
                if case in ("grpc", "unknown"):
                    spec["tunnel_transport"] = case
                elif case == "missing-transport":
                    del spec["tunnel_transport"]
                elif case in ("host", "path"):
                    spec["splithttp_" + case] = ""
                elif case == "sni":
                    spec["splithttp_tls"]["server_name"] = ""
                elif case == "omit-sni":
                    spec["splithttp_tls"]["omit_sni"] = True
                elif case == "no-h2":
                    spec["splithttp_tls"]["alpn"] = ["h3"]
                elif case == "wire":
                    spec["xray_wire"] = {"outbound_exit_tag": "custom"}
                elif case == "missing-uuid":
                    spec["exit"]["tunnel_uuid"] = ""
                elif case == "unpublished":
                    spec["primary_xhttp"]["published"] = False
                elif case == "no-primary":
                    del spec["primary_xhttp"]
                elif case == "public-route":
                    spec["public_entries"] = [{"xhttp_reality_port": 8443}]
                elif case == "subscription":
                    spec["subscription_bridges"] = [{"public_key": "retired-identity"}]
                elif case == "legacy-xhttp":
                    spec["anti_censor"]["public_xhttp_port"] = 8443
                with self.assertRaises(activate.UpdateError):
                    activate.current_schema_candidate(spec)

    def test_prepare_conversion_is_opt_in_checked_before_backup_and_exactly_reversible(self):
        for role in ("bridge", "exit"):
            with self.subTest(role=role), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                stage, binary = root / "stage", root / "bin"
                stage.mkdir()
                binary.mkdir()
                names = ["ultra-relay", "ultra-bot"] if role == "bridge" else ["ultra-relay"]
                for name in names:
                    (binary / name).write_bytes(("old-" + name).encode())
                    (stage / name).write_bytes(("candidate-" + name).encode())
                spec = root / "spec"
                original = (json.dumps(self.legacy_spec(role), indent=3) + "\n\n").encode()
                spec.write_bytes(original)
                spec.chmod(0o640)
                journal = root / "journal"
                journal.write_bytes(b"existing-journal")
                journal.chmod(0o600)
                manifest = {"role": role, "sha256": {name: activate.digest(stage / name) for name in names}}
                identity = {"role": role, "uuid": "wanted", "port": 443}
                tx = activate.Transaction(stage, manifest)

                def check_candidate(args, timeout=90):
                    if args[0] == str(stage / "ultra-relay"):
                        self.assertFalse((stage / "previous").exists())
                        candidate = json.loads((stage / "candidate-spec.json").read_bytes())
                        self.assertEqual(original, spec.read_bytes())
                        if "reality" in candidate:
                            raise activate.UpdateError("candidate spec rejected")
                    return b""

                with (
                    patch.object(activate, "SPEC", str(spec)), patch.object(activate, "BIN", binary),
                    patch.object(activate, "JOURNAL", str(journal)), patch.object(activate, "regular"),
                    patch.object(activate.pwd, "getpwnam", return_value=SimpleNamespace(pw_uid=os.getuid())),
                    patch.object(tx, "validate_running"), patch.object(tx, "relay_command"),
                    patch.object(tx, "validate_ingress", return_value="fixture-ingress"),
                    patch.object(tx, "stop") as stop, patch.object(tx, "start"),
                    patch.object(activate, "command", side_effect=check_candidate),
                    patch.object(activate, "copy_binary", side_effect=shutil.copy2),
                ):
                    with self.assertRaisesRegex(activate.UpdateError, "candidate spec rejected"):
                        tx.prepare(identity)
                    self.assertFalse((stage / "previous").exists())
                    self.assertIsNone(tx.state)
                    tx.prepare({**identity, "migrate_retired_spec": True})
                    stop.assert_not_called()
                    self.assertEqual(original, spec.read_bytes())
                    self.assertEqual(original, (stage / "previous/spec.json").read_bytes())
                    self.assertTrue(tx.state["migrate_retired_spec"])
                    self.assertEqual("fixture-ingress", tx.state["ingress_fingerprint"])
                    with self.assertRaisesRegex(activate.UpdateError, "acknowledgement differs"):
                        tx.prepare(identity)
                    tx.install_candidate_spec()
                    for name in names:
                        shutil.copy2(stage / name, binary / name)
                    tx.restore()
                    self.assertEqual(original, spec.read_bytes())
                    self.assertEqual(0o640, spec.stat().st_mode & 0o777)
                    self.assertEqual(b"existing-journal", journal.read_bytes())
                    for name in names:
                        self.assertEqual(("old-" + name).encode(), (binary / name).read_bytes())

    def test_opt_in_grpc_conversion_stops_before_checks_or_backup(self):
        with tempfile.TemporaryDirectory() as directory:
            stage = Path(directory)
            spec = stage / "spec"
            source = self.legacy_spec("exit")
            source["tunnel_transport"] = "grpc"
            spec.write_text(json.dumps(source))
            tx = activate.Transaction(stage, {"role": "exit", "sha256": {"ultra-relay": ""}})
            with patch.object(activate, "SPEC", str(spec)), patch.object(tx, "validate_running") as check:
                with self.assertRaisesRegex(activate.UpdateError, "existing XHTTP"):
                    tx.prepare({"role": "exit", "uuid": "wanted", "port": 443, "migrate_retired_spec": True})
            check.assert_not_called()
            self.assertFalse((stage / "previous").exists())

    def test_switch_and_restore_spec_preserve_installed_permissions(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            installed, candidate, previous = (root / name for name in ("spec", "candidate", "previous"))
            installed.write_text('{"exit_ping":false,"role":"exit"}')
            installed.chmod(0o640)
            previous.write_bytes(installed.read_bytes())
            candidate.write_text('{"exit_ping":true,"role":"exit"}')
            owner = installed.stat().st_uid
            with patch.object(activate, "SPEC", str(installed)), patch.object(activate, "regular"):
                activate.install_spec(candidate, activate.digest(candidate))
                self.assertEqual(candidate.read_bytes(), installed.read_bytes())
                self.assertEqual(0o640, installed.stat().st_mode & 0o777)
                self.assertEqual(owner, installed.stat().st_uid)
                activate.install_spec(previous, activate.digest(previous))
            self.assertEqual(previous.read_bytes(), installed.read_bytes())

    def test_prepare_rejects_wrong_exit_before_running_a_service_check(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            spec = root / "spec"
            spec.write_text('{"role":"exit","vless_port":443,"exit":{"tunnel_uuid":"other"}}')
            tx = activate.Transaction(root, {"role": "exit", "sha256": {"ultra-relay": ""}})
            with patch.object(activate, "SPEC", str(spec)), patch.object(tx, "validate_running") as check:
                with self.assertRaisesRegex(activate.UpdateError, "live route identity"):
                    tx.prepare({"role": "exit", "port": 443, "uuid": "wanted"})
            check.assert_not_called()

    def test_prepare_rejects_grpc_installed_spec_at_candidate_check_before_mutation(self):
        with tempfile.TemporaryDirectory() as directory:
            stage = Path(directory)
            spec = stage / "spec"
            spec.write_text(
                '{"role":"exit","vless_port":443,"tunnel_transport":"grpc",'
                '"exit":{"tunnel_uuid":"wanted"}}'
            )
            tx = activate.Transaction(stage, {"role": "exit", "sha256": {"ultra-relay": ""}})

            def reject_grpc_candidate(args, timeout=90):
                if args[0] == str(stage / "ultra-relay"):
                    self.assertEqual(["-spec", str(stage / "candidate-spec.json"), "-check"], args[1:])
                    raise activate.UpdateError("command failed: ultra-relay")
                return b""

            with (
                patch.object(activate, "SPEC", str(spec)),
                patch.object(tx, "validate_running"),
                patch.object(tx, "validate_ingress", return_value="fixture-ingress"),
                patch.object(tx, "relay_command"),
                patch.object(activate, "command", side_effect=reject_grpc_candidate) as command,
                patch.object(activate, "copy_binary") as copy_binary,
                patch.object(tx, "stop") as stop,
                patch.object(tx, "install_candidate_spec") as install_spec,
            ):
                with self.assertRaisesRegex(activate.UpdateError, "command failed: ultra-relay"):
                    tx.prepare({"role": "exit", "port": 443, "uuid": "wanted"})

            self.assertEqual(1, command.call_count)
            copy_binary.assert_not_called()
            stop.assert_not_called()
            install_spec.assert_not_called()
            self.assertFalse((stage / "previous").exists())

    def test_bridge_probe_binary_is_not_a_service_or_switch_target(self):
        manifest = {"sha256": {"ultra-relay": "", "ultra-bot": "", "ultra-install": ""}}
        tx = activate.Transaction(Path("/unused"), manifest)
        self.assertEqual(["ultra-bot", "ultra-relay"], tx.names)
        self.assertNotIn("ultra-install.service", tx.units)

    def test_submit_returns_without_executing_transaction(self):
        manifest = {"id": "test-version"}
        with (
            patch.object(sys, "argv", ["activate.py", "--stage", "/unused", "activate"]),
            patch.object(activate.os, "geteuid", return_value=0),
            patch.object(activate, "load_manifest", return_value=manifest),
            patch.object(activate, "command", return_value=b"") as command,
            patch.object(activate, "Transaction") as transaction,
            contextlib.redirect_stdout(io.StringIO()),
        ):
            self.assertEqual(0, activate.main())
        argv, timeout = command.call_args.args
        self.assertIn("--no-block", argv)
        self.assertIn("--unit=ultra-update-test-version-activate.service", argv)
        self.assertIn("--worker", argv)
        self.assertEqual(15, timeout)
        transaction.assert_not_called()

    def test_worker_outside_named_unit_cannot_mutate(self):
        manifest = {"id": "test-version"}
        with (
            patch.object(sys, "argv", ["activate.py", "--stage", "/unused", "--worker", "activate"]),
            patch.object(activate.os, "geteuid", return_value=0),
            patch.object(activate, "load_manifest", return_value=manifest),
            patch.object(activate, "command", return_value=b"0\n"),
            patch.object(activate, "Transaction") as transaction,
            contextlib.redirect_stderr(io.StringIO()),
        ):
            self.assertEqual(1, activate.main())
        transaction.assert_not_called()

    def test_interrupted_transaction_does_not_repeat_switch(self):
        tx = activate.Transaction(Path("/unused"), {"sha256": {"ultra-relay": ""}})
        tx.state = {"phase": "switching"}
        with patch.object(tx, "stop") as stop:
            with self.assertRaisesRegex(activate.UpdateError, "inspect status"):
                tx.activate()
        stop.assert_not_called()

    def test_failed_bridge_start_drains_candidate_before_restoring(self):
        with tempfile.TemporaryDirectory() as directory:
            stage = Path(directory)
            tx = activate.Transaction(stage, {"role": "bridge", "sha256": {"ultra-relay": ""}})
            tx.state = {"phase": "prepared", "previous": {"ultra-relay": ""}}
            with (
                patch.object(tx, "validate_originals"),
                patch.object(tx, "validate_running"),
                patch.object(tx, "validate_prepared_ingress"),
                patch.object(tx, "stop"),
                patch.object(tx, "relay_command"),
                patch.object(tx, "start", side_effect=activate.UpdateError("bot failed")),
                patch.object(tx, "restore") as restore,
                patch.object(tx, "install_candidate_spec"),
                patch.object(activate, "copy_binary"),
            ):
                with self.assertRaisesRegex(activate.UpdateError, "activation failed"):
                    tx.activate()
            restore.assert_called_once_with(drain=True)

    def test_failed_initial_drain_does_not_attempt_candidate_drain(self):
        with tempfile.TemporaryDirectory() as directory:
            tx = activate.Transaction(Path(directory), {"role": "bridge", "sha256": {"ultra-relay": ""}})
            tx.state = {"phase": "prepared", "previous": {"ultra-relay": ""}}
            with (
                patch.object(tx, "validate_originals"),
                patch.object(tx, "validate_running"),
                patch.object(tx, "validate_prepared_ingress"),
                patch.object(tx, "stop"),
                patch.object(tx, "relay_command", side_effect=activate.UpdateError("drain failed")),
                patch.object(tx, "restore") as restore,
            ):
                with self.assertRaisesRegex(activate.UpdateError, "activation failed"):
                    tx.activate()
            restore.assert_called_once_with(drain=False)

    @contextlib.contextmanager
    def ingress_fixture(self, role):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config = root / "ingress.conf"
            marker = root / "ingress-contract.json"
            installed = self.legacy_spec(role)
            base = 18080 if role == "bridge" else 443
            path = "/public" if role == "bridge" else "/tunnel"
            admission = base + (1 if role == "bridge" else 3)
            listen_port = installed["primary_xhttp"]["port"] if role == "bridge" else base
            server_name = installed["primary_xhttp"]["server_name"] if role == "bridge" else "_"
            cert = ("/etc/letsencrypt/live/" + server_name if role == "bridge" else "/etc/ultra-relay")
            config.write_text(
                "server {\nlisten " + str(listen_port) + " ssl http2;\nserver_name " + server_name + ";\n"
                "location ^~ " + path + "/ { proxy_pass http://127.0.0.1:" + str(admission) + "; "
                "proxy_http_version 1.1; proxy_buffering off; proxy_request_buffering off; }\n"
                "location = " + path + " { proxy_pass http://127.0.0.1:" + str(admission) + "; "
                "proxy_http_version 1.1; proxy_buffering off; proxy_request_buffering off; }\n"
                "location / { proxy_pass http://127.0.0.1:" + str(base + 2) + "; }\n"
                "proxy_set_header X-Ultra-Proxy 1;\nproxy_set_header X-Forwarded-For $remote_addr;\n"
                "ssl_certificate " + cert + "/fullchain.pem;\n"
                "ssl_certificate_key " + cert + "/privkey.pem;\n}\n")
            marker.write_text(json.dumps({"version": 1, "role": role, "config_path": str(config),
                                          "config_sha256": activate.digest(config)}))
            spec = root / "spec.json"
            spec.write_text(json.dumps(installed))
            tx = activate.Transaction(root, {"role": role, "sha256": {"ultra-relay": ""}})
            connections = []

            def connection(host, port, timeout):
                self.assertEqual("127.0.0.1", host)
                self.assertEqual(3, timeout)
                response = SimpleNamespace(status=200, read=lambda _: b"<html>Workbench</html>",
                                           getheader=lambda name: {"Content-Type": "text/html; charset=utf-8", "Server": "nginx"}[name])
                return SimpleNamespace(request=lambda method, target: connections.append((port, method, target)),
                                       getresponse=lambda: response, close=lambda: None)

            def command(args, timeout=90):
                if args == ["/usr/sbin/nginx", "-T"]:
                    return ("# configuration file " + str(config) + ":\n" + config.read_text()).encode()
                return b""

            def regular(path, executable=False):
                info = path.lstat()
                if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o022:
                    raise activate.UpdateError("unsafe fixture file")
                return info

            with (patch.object(activate, "INGRESS_CONTRACT", marker),
                  patch.object(activate, "INGRESS_CONFIG", {role: str(config)}),
                  patch.object(activate, "SPEC", str(spec)),
                  patch.object(activate, "regular", side_effect=regular),
                  patch.object(activate, "command", side_effect=command) as commands,
                  patch.object(activate.http.client, "HTTPConnection", side_effect=connection)):
                yield tx, marker, config, connections, commands

    def test_migrated_ingress_checks_receipt_effective_nginx_and_live_admission(self):
        for role in ("bridge", "exit"):
            with self.subTest(role=role), self.ingress_fixture(role) as (tx, marker, config, connections, commands):
                self.assertEqual(64, len(tx.validate_ingress()))
                base = 18080 if role == "bridge" else 443
                self.assertEqual([base + 2, base + (1 if role == "bridge" else 3)], [x[0] for x in connections])
                self.assertEqual(["systemctl", "is-active", "--quiet", "nginx.service"], commands.call_args_list[0].args[0])
                self.assertIn(unittest.mock.call(["/usr/sbin/nginx", "-t"], 15), commands.call_args_list)

    def test_legacy_ingress_and_conversion_flag_cannot_prepare_or_stop(self):
        for convert in (False, True):
            with self.subTest(convert=convert), self.ingress_fixture("exit") as (tx, marker, config, connections, commands):
                marker.unlink()
                with patch.object(tx, "stop") as stop, patch.object(tx, "validate_running") as running:
                    with self.assertRaisesRegex(activate.UpdateError, "ingress migration required"):
                        tx.prepare({"role": "exit", "uuid": "wanted", "port": 443, "migrate_retired_spec": convert})
                stop.assert_not_called()
                running.assert_not_called()
                commands.assert_not_called()
                self.assertIsNone(tx.state)
                self.assertFalse((tx.stage / "previous").exists())

    def test_ingress_marker_or_config_drift_after_prepare_prevents_stop(self):
        for changed in ("marker", "config"):
            with self.subTest(changed=changed), self.ingress_fixture("exit") as (tx, marker, config, connections, commands):
                tx.state = {"phase": "prepared", "ingress_fingerprint": tx.validate_ingress()}
                target = marker if changed == "marker" else config
                target.write_text(target.read_text() + "\n")
                with (patch.object(tx, "validate_originals"), patch.object(tx, "validate_running"),
                      patch.object(tx, "stop") as stop):
                    with self.assertRaisesRegex(activate.UpdateError, "ingress migration required"):
                        tx.activate()
                stop.assert_not_called()
                self.assertEqual("prepared", tx.state["phase"])

    def test_receipt_cannot_authorize_legacy_direct_xray_config(self):
        with self.ingress_fixture("exit") as (tx, marker, config, connections, commands):
            config.write_text(config.read_text().replace("127.0.0.1:446", "127.0.0.1:444"))
            receipt = json.loads(marker.read_text())
            receipt["config_sha256"] = activate.digest(config)
            marker.write_text(json.dumps(receipt))
            with self.assertRaisesRegex(activate.UpdateError, "ingress migration required"):
                tx.validate_ingress()
            self.assertEqual([], connections)


if __name__ == "__main__":
    unittest.main()
