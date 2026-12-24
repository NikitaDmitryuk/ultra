import contextlib
import copy
import fcntl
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
    def test_tunnel_recovery_checks_unit_files_without_systemctl_pattern(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'proc').mkdir()
            for listing in (b'nginx.service enabled\n', b'ultra-tunnel-tls-reconcile.timer disabled\n'):
                with patch.object(activate, 'command', side_effect=[b'', listing]) as command:
                    if listing.startswith(b'nginx'):
                        activate.reject_unaccepted_tunnel_recovery(root)
                    else:
                        with self.assertRaisesRegex(activate.UpdateError, 'unaccepted tunnel TLS recovery'):
                            activate.reject_unaccepted_tunnel_recovery(root)
                    self.assertEqual(command.call_args.args[0], [
                        'systemctl', 'list-unit-files', '--no-legend', '--no-pager', '--plain',
                    ])

    def test_unaccepted_tunnel_recovery_is_read_only_and_rejects_unknown_hook(self):
        template = Path(__file__).resolve().parents[1] / 'ansible/roles/tunnel_certificate/templates/deploy-certificate.sh.j2'
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'proc').mkdir()
            state = root / 'var/lib/ultra-tunnel-tls'
            state.mkdir(parents=True, mode=0o700)
            hook = root / 'etc/letsencrypt/renewal-hooks/deploy/ultra-tunnel'
            hook.parent.mkdir(parents=True)
            raw = template.read_bytes().replace(b'{{ ultra_tunnel_domain }}', b'tunnel.example.com')
            hook.write_bytes(raw)
            with patch.object(activate, 'command', return_value=b''), patch.object(activate, 'trusted_directory'), patch.object(activate, 'regular'):
                activate.reject_unaccepted_tunnel_recovery(root)
                for name in ('pending', 'blocked', '.candidate-fixture', '.retired-fixture'):
                    artifact = state / name
                    artifact.symlink_to('/missing')
                    with self.assertRaises(activate.UpdateError):
                        activate.reject_unaccepted_tunnel_recovery(root)
                    self.assertTrue(artifact.is_symlink())
                    artifact.unlink()
                hook.write_bytes(raw + b'unknown\n')
                with self.assertRaises(activate.UpdateError):
                    activate.reject_unaccepted_tunnel_recovery(root)
                self.assertEqual(hook.read_bytes(), raw + b'unknown\n')

    def setUp(self):
        for name in ("validate_inhibit_available", "inhibit_start", "require_inhibited", "release_inhibit"):
            patcher = patch.object(activate.Transaction, name, autospec=True)
            self.addCleanup(patcher.stop)
            patcher.start()
        patcher = patch.object(activate.Transaction, "require_journal_binding")
        self.addCleanup(patcher.stop)
        patcher.start()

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
                    patch.object(tx, "validate_running"), patch.object(tx, "relay_command"),
                    patch.object(tx, "validate_checkpoint_support"), patch.object(tx, "bridge_invocation"),
                    patch.object(tx, "require_stopped_checkpoint"),
                    patch.object(tx, "validate_ingress", return_value="fixture-ingress"),
                    patch.object(tx, "stop") as stop, patch.object(tx, "start_relay"), patch.object(tx, "finish_start"),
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
                    tx.restore_files(None)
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
        self.assertIn("--property=After=ultra-relay.service", argv)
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
            tx.state = {"phase": "prepared", "previous": {"ultra-relay": ""}, "candidate_spec_sha256": ""}
            with (
                patch.object(tx, "validate_originals"),
                patch.object(tx, "validate_running"),
                patch.object(tx, "validate_prepared_ingress"),
                patch.object(tx, "validate_checkpoint_support"), patch.object(tx, "bridge_invocation"),
                patch.object(tx, "require_stopped_checkpoint"),
                patch.object(tx, "stop"),
                patch.object(tx, "relay_command"),
                patch.object(tx, "start_relay", return_value="candidate invocation"),
                patch.object(tx, "finish_start", side_effect=activate.UpdateError("bot failed")),
                patch.object(tx, "restore") as restore,
                patch.object(tx, "install_candidate_spec"),
                patch.object(activate, "copy_binary"),
            ):
                with self.assertRaisesRegex(activate.UpdateError, "activation failed"):
                    tx.activate()
            restore.assert_called_once_with(expected_invocation="candidate invocation")

    def test_readiness_timeout_attempts_rollback_without_false_success(self):
        for rollback_fails in (False, True):
            with self.subTest(rollback_fails=rollback_fails), tempfile.TemporaryDirectory() as directory:
                tx = activate.Transaction(Path(directory), {"role": "bridge", "sha256": {"ultra-relay": ""}})
                tx.state = {"phase": "prepared", "previous": {}, "candidate_spec_sha256": ""}
                with (patch.object(tx, "validate_originals"), patch.object(tx, "validate_running"),
                      patch.object(tx, "validate_prepared_ingress"), patch.object(tx, "validate_checkpoint_support"),
                      patch.object(tx, "bridge_invocation"), patch.object(tx, "require_stopped_checkpoint"),
                      patch.object(tx, "stop"), patch.object(tx, "relay_command"),
                      patch.object(tx, "start_relay", return_value="candidate"),
                      patch.object(tx, "finish_start", side_effect=activate.UpdateError("bridge readiness probe timed out")),
                      patch.object(tx, "restore", side_effect=activate.UpdateError("rollback failed") if rollback_fails else None) as restore,
                      patch.object(tx, "install_candidate_spec"), patch.object(activate, "copy_binary")):
                    with self.assertRaises(activate.UpdateError):
                        tx.activate()
                    restore.assert_called_once_with(expected_invocation="candidate")
                    self.assertNotEqual("activated", tx.state["phase"])

    def test_uncertain_stop_or_drain_never_switches_or_restores(self):
        for failure in ("stop", "drain"):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as directory:
                tx = activate.Transaction(Path(directory), {"role": "bridge", "sha256": {"ultra-relay": ""}})
                tx.state = {"phase": "prepared", "previous": {"ultra-relay": ""}}
                with (
                    patch.object(tx, "validate_originals"), patch.object(tx, "validate_running"),
                    patch.object(tx, "validate_prepared_ingress"), patch.object(tx, "validate_checkpoint_support"),
                    patch.object(tx, "bridge_invocation"),
                    patch.object(tx, "require_stopped_checkpoint"),
                    patch.object(tx, "stop", side_effect=activate.CommandTimeout("stop") if failure == "stop" else None),
                    patch.object(tx, "relay_command", side_effect=activate.UpdateError("drain")) as drain,
                    patch.object(tx, "restore") as restore, patch.object(tx, "start_relay") as start,
                    patch.object(activate, "copy_binary") as copy_binary,
                ):
                    expected = "bridge journal drain failed after final checkpoint" if failure == "drain" else "stop"
                    with self.assertRaisesRegex(activate.UpdateError, expected):
                        tx.activate()
                    self.assertEqual("stopping" if failure == "stop" else "draining", tx.state["phase"])
                    self.assertEqual(int(failure == "drain"), drain.call_count)
                    for mock in (restore, start, copy_binary):
                        mock.assert_not_called()

    def test_start_timeout_does_not_enqueue_speculative_rollback(self):
        with tempfile.TemporaryDirectory() as directory:
            tx = activate.Transaction(Path(directory), {"role": "exit", "sha256": {"ultra-relay": ""}})
            tx.state = {"phase": "prepared", "previous": {"ultra-relay": ""}, "candidate_spec_sha256": ""}
            with (
                patch.object(tx, "validate_originals"),
                patch.object(tx, "validate_running"),
                patch.object(tx, "validate_prepared_ingress"),
                patch.object(tx, "stop"),
                patch.object(tx, "require_stopped_checkpoint"),
                patch.object(tx, "start_relay", side_effect=activate.CommandTimeout("start timeout")),
                patch.object(tx, "restore") as restore,
                patch.object(tx, "install_candidate_spec"),
                patch.object(activate, "copy_binary"),
            ):
                with self.assertRaisesRegex(activate.CommandTimeout, "start timeout"):
                    tx.activate()
            restore.assert_not_called()
            self.assertEqual("starting", tx.state["phase"])

    def test_bridge_capability_required_from_running_version_and_candidate_before_stop(self):
        for legacy in ("installed", "candidate"):
            with self.subTest(legacy=legacy):
                tx = activate.Transaction(Path("/unused"), {"role": "bridge", "sha256": {"ultra-relay": ""}})
                tx.state = {"phase": "prepared", "candidate_spec_sha256": ""}
                caps = json.dumps([activate.CHECKPOINT_CAPABILITY]).encode()
                with (
                    patch.object(tx, "validate_originals"), patch.object(tx, "validate_running"),
                    patch.object(tx, "validate_prepared_ingress"),
                    patch.object(tx, "relay_command", return_value=b'[]' if legacy == "installed" else caps),
                    patch.object(activate, "command", return_value=b'[]' if legacy == "candidate" else caps),
                    patch.object(tx, "stop") as stop,
                ):
                    with self.assertRaisesRegex(activate.UpdateError, legacy + " bridge relay does not prove"):
                        tx.activate()
                    stop.assert_not_called()
                    self.assertEqual("prepared", tx.state["phase"])

    def test_bridge_requires_staged_readiness_verifier_before_stop(self):
        tx = activate.Transaction(Path("/unused"), {"role": "bridge", "sha256": {"ultra-relay": ""}})
        tx.state = {"phase": "prepared"}
        caps = json.dumps([activate.CHECKPOINT_CAPABILITY]).encode()
        with (patch.object(tx, "validate_originals"), patch.object(tx, "validate_running"),
              patch.object(tx, "validate_prepared_ingress"), patch.object(tx, "relay_command", return_value=caps),
              patch.object(activate, "command", return_value=caps), patch.object(tx, "stop") as stop):
            with self.assertRaisesRegex(activate.UpdateError, "readiness verifier missing"):
                tx.activate()
            stop.assert_not_called()
            self.assertEqual("prepared", tx.state["phase"])

    def test_stop_success_requires_clean_same_invocation_and_a_fresh_journal_receipt(self):
        tx = activate.Transaction(Path("/unused"), {"role": "bridge", "sha256": {"ultra-relay": ""}})
        invocation = dict(zip(activate.INVOCATION_FIELDS, ("a" * 32, "123", "20", "2")))
        clean = {**invocation, "ActiveState": "inactive", "SubState": "dead", "MainPID": "0", "ControlPID": "0",
                 "Job": "", "Result": "success", "ExecMainCode": "1", "ExecMainStatus": "0",
                 "ExecMainExitTimestampMonotonic": "120"}
        receipt = json.dumps({"MESSAGE": activate.CHECKPOINT_MESSAGE, "__MONOTONIC_TIMESTAMP": "110"}).encode()
        cases = [("success", {}, receipt), ("no receipt", {}, b""), ("duplicate", {}, receipt + b"\n" + receipt),
                 ("stale", {}, receipt.replace(b"110", b"99")), ("stale exit", {"ExecMainExitTimestampMonotonic": "99"}, receipt),
                 ("timeout", {"Result": "timeout"}, receipt), ("signal accepted by systemd", {"ExecMainCode": "2"}, receipt),
                 ("nonzero exit", {"ExecMainStatus": "1"}, receipt), ("restart", {"NRestarts": "3"}, receipt),
                 ("replacement", {"InvocationID": "b" * 32}, receipt), ("job", {"Job": "37"}, receipt),
                 ("garbage collected", {"ExecMainPID": "0"}, receipt)]
        for case, changes, entries in cases:
            with self.subTest(case=case):
                with (
                    patch.object(tx, "properties", return_value={**clean, **changes}),
                    patch.object(tx, "require_stopped"),
                    patch.object(activate.time, "monotonic", side_effect=[1, 5]),
                    patch.object(activate.time, "monotonic_ns", side_effect=[100000, 130000]),
                    patch.object(activate, "command", side_effect=[b"", entries]) as command,
                ):
                    if case == "success":
                        self.assertEqual(clean, tx.stop(invocation))
                        args = command.call_args.args[0]
                        self.assertIn("_SYSTEMD_UNIT=ultra-relay.service", args)
                        self.assertIn("_SYSTEMD_INVOCATION_ID=" + "a" * 32, args)
                        self.assertIn("_PID=123", args)
                    else:
                        with self.assertRaises(activate.UpdateError):
                            tx.stop(invocation)
                    self.assertEqual(["systemctl", "--job-mode=fail", "stop", activate.RELAY], command.call_args_list[0].args[0])

    def test_systemd_omits_empty_stop_commands_but_other_properties_are_required(self):
        tx = activate.Transaction(Path("/unused"), {"role": "bridge", "sha256": {"ultra-relay": ""}})
        names = ("ExecStop", "ExecStopPost", "Job", "MainPID")
        with patch.object(activate, "command", side_effect=[b"Job=\nMainPID=123\n", b"MainPID=123\n"]):
            self.assertEqual({"ExecStop": "", "ExecStopPost": "", "Job": "", "MainPID": "123"},
                             tx.properties(activate.RELAY, names))
            with self.assertRaisesRegex(activate.UpdateError, "incomplete systemd"):
                tx.properties(activate.RELAY, names)

    def test_rollback_does_not_drain_or_overwrite_without_candidate_checkpoint(self):
        with tempfile.TemporaryDirectory() as directory:
            tx = activate.Transaction(Path(directory), {"role": "bridge", "sha256": {"ultra-relay": ""}})
            invocation = dict(zip(activate.INVOCATION_FIELDS, ("a" * 32, "123", "20", "0")))
            tx.state = {"phase": "activated", "candidate_spec_sha256": "", "checkpoint_protocol": activate.CHECKPOINT_CAPABILITY,
                        "candidate_invocation": invocation}
            with (patch.object(activate, "digest", return_value=""), patch.object(tx, "validate_checkpoint_support"),
                  patch.object(tx, "bridge_invocation", return_value=invocation),
                  patch.object(tx, "stop", side_effect=activate.UpdateError("unverified checkpoint")) as stop,
                  patch.object(tx, "drain") as drain, patch.object(tx, "restore_files") as restore_files):
                with self.assertRaisesRegex(activate.UpdateError, "unverified checkpoint"):
                    tx.rollback()
                stop.assert_called_once_with(invocation)
                self.assertEqual("rollback_stopping", tx.state["phase"])
                drain.assert_not_called()
                restore_files.assert_not_called()

    def test_startup_failure_or_restarted_candidate_leaves_uncertain_bridge_untouched(self):
        for failure in ("start failed", "no active candidate", "candidate replaced"):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as directory:
                tx = activate.Transaction(Path(directory), {"role": "bridge", "sha256": {"ultra-relay": ""}})
                tx.state = {"phase": "prepared", "candidate_spec_sha256": ""}

                def invocation():
                    if failure == "no active candidate" and tx.state["phase"] == "starting":
                        raise activate.UpdateError(failure)
                    return "original" if tx.state["phase"] == "prepared" else "restarted"

                with (patch.object(tx, "validate_originals"), patch.object(tx, "validate_running"),
                      patch.object(tx, "validate_prepared_ingress"), patch.object(tx, "validate_checkpoint_support"),
                      patch.object(tx, "bridge_invocation", side_effect=invocation), patch.object(tx, "stop") as stop,
                      patch.object(tx, "drain") as drain, patch.object(tx, "require_stopped_checkpoint"),
                      patch.object(tx, "install_candidate_spec"), patch.object(activate, "copy_binary"),
                      patch.object(tx, "start_relay", return_value="first candidate",
                                   side_effect=activate.UpdateError(failure) if failure == "start failed" else None),
                      patch.object(tx, "finish_start", side_effect=activate.UpdateError("bot failed")),
                      patch.object(tx, "restore_files") as restore):
                    with self.assertRaises(activate.UpdateError):
                        tx.activate()
                    self.assertEqual("starting", tx.state["phase"])
                    stop.assert_called_once_with("original")
                    drain.assert_called_once_with("draining")
                    restore.assert_not_called()

    def test_start_requires_a_new_bridge_invocation_without_restarts(self):
        tx = activate.Transaction(Path("/unused"), {"role": "bridge", "sha256": {"ultra-relay": ""}})
        for start, restarts, accepted in (("11", "0", True), ("9", "0", False), ("11", "1", False)):
            with self.subTest(start=start, restarts=restarts):
                invocation = {"NRestarts": restarts, "ExecMainStartTimestampMonotonic": start}
                with (patch.object(activate.time, "monotonic_ns", return_value=10000), patch.object(activate, "command"),
                      patch.object(tx, "bridge_invocation", return_value=invocation)):
                    if accepted:
                        self.assertEqual(invocation, tx.start_relay())
                    else:
                        with self.assertRaisesRegex(activate.UpdateError, "not a fresh start"):
                            tx.start_relay()

    def test_legacy_bridge_activation_receipt_cannot_authorize_rollback(self):
        tx = activate.Transaction(Path("/unused"), {"role": "bridge", "sha256": {"ultra-relay": ""}})
        tx.state = {"phase": "activated"}
        with patch.object(tx, "stop") as stop:
            with self.assertRaisesRegex(activate.UpdateError, "no verified checkpoint protocol"):
                tx.rollback()
            stop.assert_not_called()

    def test_rollback_requires_drain_after_proof_and_rechecks_before_replacing_files(self):
        for change_after_drain in (False, True):
            with self.subTest(change_after_drain=change_after_drain), tempfile.TemporaryDirectory() as directory:
                tx = activate.Transaction(Path(directory), {"role": "bridge", "sha256": {"ultra-relay": ""}})
                tx.state = {"phase": "activated", "previous": {"ultra-relay": ""}, "spec_sha256": ""}
                order = []
                with (patch.object(tx, "validate_checkpoint_support"),
                      patch.object(tx, "bridge_invocation", return_value="candidate"),
                      patch.object(tx, "stop", side_effect=lambda _: order.append("stop") or {"InvocationID": "candidate"}),
                      patch.object(tx, "relay_command", side_effect=lambda *_: order.append("drain")),
                      patch.object(tx, "require_stopped"),
                      patch.object(tx, "properties", side_effect=[{"InvocationID": "candidate"},
                                                                   {"InvocationID": "changed" if change_after_drain else "candidate"}]),
                      patch.object(activate, "regular"), patch.object(activate, "digest", return_value=""),
                      patch.object(activate, "copy_binary", side_effect=lambda *_: order.append("copy")),
                      patch.object(tx, "install_previous_spec", side_effect=lambda: order.append("spec")),
                      patch.object(tx, "start_relay"), patch.object(tx, "finish_start", side_effect=lambda _: order.append("start"))):
                    if change_after_drain:
                        with self.assertRaisesRegex(activate.UpdateError, "changed after its final checkpoint"):
                            tx.restore(expected_invocation="candidate")
                        self.assertEqual(["stop", "drain"], order)
                        self.assertEqual("rollback_draining", tx.state["phase"])
                    else:
                        tx.restore(expected_invocation="candidate")
                        self.assertEqual(["stop", "drain", "copy", "spec", "start"], order)
                        self.assertEqual("rolled_back", tx.state["phase"])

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
                landing = 18082 if role == "bridge" else 445
                self.assertEqual(3 if port == landing else 15, timeout)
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

    def test_bridge_ingress_publication_matches_relay_default(self):
        with self.ingress_fixture("bridge") as (tx, _, _, connections, _):
            spec = self.legacy_spec("bridge")
            endpoint = spec["primary_xhttp"]
            endpoint.pop("published", None)
            self.assertEqual(64, len(tx.validate_ingress(spec)))
            endpoint["published"] = None
            self.assertEqual(64, len(tx.validate_ingress(spec)))
            connections.clear()
            for value in (False, 1, "true"):
                with self.subTest(published=value):
                    endpoint["published"] = value
                    with self.assertRaisesRegex(activate.UpdateError, "ingress migration required") as error:
                        tx.validate_ingress(spec)
                    self.assertEqual("primary XHTTP ingress is not published", str(error.exception.__cause__))
            self.assertEqual([], connections)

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


class InhibitAndLockTests(unittest.TestCase):
    def test_path_metadata_cannot_prove_relay_and_drain_identity(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            journal = root / "runtime.db"
            original = root / "original"
            replacement = root / "replacement"
            journal.write_bytes(b"relay journal")
            replacement.write_bytes(b"different journal")
            with journal.open("rb") as relay:
                journal.rename(original)
                replacement.rename(journal)
                before = journal.lstat()
                with journal.open("rb") as drain:
                    self.assertFalse(os.path.samestat(os.fstat(relay.fileno()), os.fstat(drain.fileno())))
                self.assertTrue(os.path.samestat(before, journal.lstat()))
                journal.rename(replacement)
                original.rename(journal)
                before = journal.lstat()
                journal.rename(original)
                replacement.rename(journal)
                self.assertEqual(b"different journal", journal.read_bytes())
                journal.rename(replacement)
                original.rename(journal)
                self.assertTrue(os.path.samestat(before, journal.lstat()))
            alias = root / "alias"
            os.link(journal, alias)
            self.assertGreater(journal.lstat().st_nlink, 1)
            parent = root / "parent-link"
            parent.symlink_to(root, target_is_directory=True)
            self.assertTrue(stat.S_ISREG((parent / journal.name).lstat().st_mode))

    def test_journal_binding_tracks_open_relay_file_and_rejects_replacement(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            journal = root / "runtime.db"
            journal.write_bytes(b"journal")
            tx = activate.Transaction(root, {"role": "bridge", "sha256": {"ultra-relay": ""}})
            with (journal.open("rb"), patch.object(activate, "JOURNAL", str(journal)),
                  patch.object(tx, "property", return_value=str(os.getpid()))):
                tx.require_journal_binding()
                self.addCleanup(os.close, tx.journal_fd)
                journal.rename(root / "original")
                journal.write_bytes(b"replacement")
                with self.assertRaisesRegex(activate.UpdateError, "journal changed"):
                    tx.require_journal_binding()

    def test_journal_binding_rejects_missing_relay_fd_and_hardlinks(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            journal = root / "runtime.db"
            journal.write_bytes(b"journal")
            tx = activate.Transaction(root, {"role": "bridge", "sha256": {"ultra-relay": ""}})
            with patch.object(activate, "JOURNAL", str(journal)), patch.object(tx, "property", return_value=str(os.getpid())):
                with patch.object(Path, "iterdir", return_value=iter(())):
                    with self.assertRaisesRegex(activate.UpdateError, "does not hold"):
                        tx.require_journal_binding()
                os.link(journal, root / "alias")
                with self.assertRaisesRegex(activate.UpdateError, "hard links"):
                    tx.require_journal_binding()

    def test_drain_rechecks_bound_file_before_returning(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            journal = root / "runtime.db"
            journal.write_bytes(b"journal")
            tx = activate.Transaction(root, {"role": "bridge", "sha256": {"ultra-relay": ""}})
            tx.state = {"phase": "inhibiting"}
            def replace(*_):
                journal.rename(root / "original")
                journal.write_bytes(b"replacement")
            with (journal.open("rb"), patch.object(activate, "JOURNAL", str(journal)),
                  patch.object(tx, "property", return_value=str(os.getpid())),
                  patch.object(tx, "relay_command", side_effect=replace)):
                with self.assertRaisesRegex(activate.UpdateError, "journal changed"):
                    tx.drain("draining")
                self.addCleanup(os.close, tx.journal_fd)
                self.assertEqual("draining", tx.state["phase"])

    def test_start_after_checkpoint_accepts_fresh_pid_for_activation_and_restore(self):
        for phase in ("starting", "rollback_starting"):
            with self.subTest(phase=phase), tempfile.TemporaryDirectory() as directory:
                tx = activate.Transaction(Path(directory), {"role": "bridge", "sha256": {"ultra-relay": ""}})
                tx.state = {"phase": phase}
                tx.journal_pid = "100"
                fresh = {"NRestarts": "0", "ExecMainStartTimestampMonotonic": "99999999999999999"}
                def running():
                    self.assertIsNone(tx.journal_pid)
                    return fresh
                with patch.object(activate, "command"), patch.object(tx, "bridge_invocation", side_effect=running):
                    self.assertEqual(fresh, tx.start_relay())

    def test_finish_start_requires_readiness_and_fresh_journal_for_both_paths(self):
        for phase in ("starting", "rollback_starting"):
            for failure in (None, "diagnostic", "journal"):
                with self.subTest(phase=phase, failure=failure), tempfile.TemporaryDirectory() as directory:
                    tx = activate.Transaction(Path(directory), {"role": "bridge", "sha256": {"ultra-relay": ""}})
                    tx.state = {"phase": phase}
                    invocation = {"ExecMainPID": "123"}
                    calls = []
                    def run(args, *unused):
                        if args[0].endswith("ultra-install"):
                            calls.append("readiness")
                            if failure == "diagnostic":
                                raise activate.UpdateError("not ready")
                    def journal(pid):
                        calls.append("journal")
                        self.assertEqual("123", pid)
                        if failure == "journal":
                            raise activate.UpdateError("journal missing")
                    with (patch.object(activate, "command", side_effect=run),
                          patch.object(tx, "properties", return_value={"ActiveState": "active", "MainPID": "123", "Job": ""}),
                          patch.object(tx, "bridge_invocation", return_value=invocation),
                          patch.object(tx, "require_journal_binding"),
                          patch.object(tx, "require_process_journal", side_effect=journal)):
                        if failure:
                            with self.assertRaises(activate.UpdateError):
                                tx.finish_start(invocation)
                            self.assertEqual(phase, tx.state["phase"])
                        else:
                            tx.finish_start(invocation)
                        self.assertEqual(["readiness"] + ([] if failure == "diagnostic" else ["journal"]), calls)

    def test_restore_files_does_not_mark_rolled_back_when_readiness_fails(self):
        with tempfile.TemporaryDirectory() as directory:
            tx = activate.Transaction(Path(directory), {"role": "bridge", "sha256": {"ultra-relay": ""}})
            tx.state = {"phase": "rollback_draining", "previous": {}, "spec_sha256": "fixture"}
            with (patch.object(tx, "require_inhibited_checkpoint"), patch.object(tx, "install_previous_spec"),
                  patch.object(tx, "release_inhibit"), patch.object(tx, "start_relay", return_value={"ExecMainPID": "123"}),
                  patch.object(tx, "finish_start", side_effect=activate.UpdateError("not ready"))):
                with self.assertRaisesRegex(activate.UpdateError, "not ready"):
                    tx.restore_files({})
                self.assertEqual("rollback_starting", tx.state["phase"])

    def test_bot_exit_during_probe_prevents_success_for_activation_and_rollback(self):
        for phase in ("starting", "rollback_starting"):
            with self.subTest(phase=phase), tempfile.TemporaryDirectory() as directory:
                tx = activate.Transaction(Path(directory), {"role": "bridge", "sha256": {"ultra-relay": ""}})
                tx.state = {"phase": phase}
                invocation = {"ExecMainPID": "123"}
                statuses = iter([{"ActiveState": "active", "MainPID": "123", "Job": ""},
                                 {"ActiveState": "failed", "MainPID": "0", "Job": ""}])
                with (patch.object(activate, "command"), patch.object(tx, "properties", side_effect=lambda *_: next(statuses)),
                      patch.object(tx, "bridge_invocation", return_value=invocation),
                      patch.object(tx, "require_journal_binding"), patch.object(tx, "require_process_journal")):
                    with self.assertRaisesRegex(activate.UpdateError, "bot did not remain active"):
                        tx.finish_start(invocation)
                    self.assertEqual(phase, tx.state["phase"])

    def test_probe_timeout_is_not_an_uncertain_systemd_timeout(self):
        tx = activate.Transaction(Path("/unused"), {"role": "bridge", "sha256": {"ultra-relay": ""}})
        invocation = {"ExecMainPID": "123"}
        def run(args, *unused):
            if args[0].endswith("ultra-install"):
                raise activate.CommandTimeout("probe")
        with (patch.object(activate, "command", side_effect=run),
              patch.object(tx, "properties", return_value={"ActiveState": "active", "MainPID": "123", "Job": ""}),
              patch.object(tx, "bridge_invocation", return_value=invocation)):
            with self.assertRaisesRegex(activate.UpdateError, "readiness probe timed out") as raised:
                tx.finish_start(invocation)
            self.assertNotIsInstance(raised.exception, activate.CommandTimeout)

    def test_concurrent_worker_cannot_enter_transaction(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manifest = {"id": "fixture"}
            with (root / "update.lock").open("w+") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                with (patch.object(activate, "ROOT", root),
                      patch.object(sys, "argv", ["activate.py", "--stage", str(root / "fixture"), "--worker", "activate"]),
                      patch.object(activate.os, "geteuid", return_value=0),
                      patch.object(activate, "load_manifest", return_value=manifest),
                      patch.object(activate, "command", return_value=str(os.getpid()).encode()),
                      patch.object(activate, "Transaction") as transaction,
                      contextlib.redirect_stderr(io.StringIO())):
                    self.assertEqual(1, activate.main())
                    transaction.assert_not_called()

    def test_interrupted_mask_install_remains_receipted_and_cannot_retry(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            control = root / "system.control"
            control.mkdir()
            stage = root / "stage"
            stage.mkdir()
            tx = activate.Transaction(stage, {"role": "bridge", "sha256": {"ultra-relay": "", "ultra-bot": ""}})
            tx.state = {"phase": "inhibiting"}
            real_link = os.link
            calls = []

            def interrupted_link(*args, **kwargs):
                calls.append(args)
                if len(calls) == 2:
                    raise OSError("simulated interruption")
                return real_link(*args, **kwargs)

            with (patch.object(activate, "START_INHIBIT_DIR", control),
                  patch.object(tx, "validate_inhibit_layout"),
                  patch.object(tx, "properties", side_effect=lambda unit, _: {
                      "Id": unit, "Names": unit, "LoadState": "loaded",
                      "FragmentPath": "/etc/systemd/system/" + unit, "NeedDaemonReload": "no"}),
                  patch.object(activate.os, "link", side_effect=interrupted_link)):
                with self.assertRaisesRegex(OSError, "simulated interruption"):
                    tx.inhibit_start()
                persisted = json.loads((stage / "state.json").read_text())
                self.assertEqual("inhibiting", persisted["phase"])
                self.assertEqual(tx.state["start_inhibit_token"], persisted["start_inhibit_token"])
                self.assertTrue((control / tx.units[0]).exists())
                self.assertFalse((control / tx.units[1]).exists())
                with self.assertRaisesRegex(activate.UpdateError, "existing start inhibit receipt"):
                    tx.inhibit_start()


if __name__ == "__main__":
    unittest.main()
