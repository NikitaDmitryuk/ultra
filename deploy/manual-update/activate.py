#!/usr/bin/env python3
"""Worker for a single prepared Ultra node, invoked by the deployment task."""

import argparse
import copy
import fcntl
import hashlib
import http.client
import json
import os
from pathlib import Path
import pwd
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time


ROOT = Path("/var/lib/ultra-update")
BIN = Path("/usr/local/bin")
SPEC = "/etc/ultra-relay/spec.json"
JOURNAL = "/var/lib/ultra-relay/runtime.db"
ENVIRONMENT = "/etc/ultra-relay/environment"
INGRESS_CONTRACT = Path("/etc/ultra-relay/ingress-contract.json")
INGRESS_CONFIG = {"bridge": "/etc/nginx/conf.d/ultra-vpn.conf",
                  "exit": "/etc/nginx/conf.d/ultra-exit-front-door.conf"}


class UpdateError(Exception):
    pass


def command(args, timeout=90):
    if args[0] in {"systemctl", "systemd-run"}:
        args = ["/usr/bin/" + args[0], *args[1:]]
    try:
        return subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True,
                              timeout=timeout, check=True).stdout
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
        # Service output may include private spec values. Keep it in the unit journal.
        raise UpdateError("command failed: " + Path(args[0]).name) from error


def regular(path, executable=False):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        raise UpdateError("expected root-owned regular file without group/other writes")
    if executable and not info.st_mode & 0o100:
        raise UpdateError("binary is not executable")
    return info


def digest(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def write_json(path, value):
    fd, temporary = tempfile.mkstemp(prefix=".state-", dir=path.parent)
    try:
        with os.fdopen(fd, "w") as output:
            json.dump(value, output, sort_keys=True)
            output.write("\n")
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, path)
        sync_directory(path.parent)
    finally:
        Path(temporary).unlink(missing_ok=True)


def copy_binary(source, destination):
    regular(source, executable=True)
    fd, temporary = tempfile.mkstemp(prefix=".ultra-update-", dir=destination.parent)
    try:
        with os.fdopen(fd, "wb") as output, source.open("rb") as original:
            shutil.copyfileobj(original, output)
            os.fchmod(output.fileno(), 0o755)
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, destination)
        sync_directory(destination.parent)
    finally:
        Path(temporary).unlink(missing_ok=True)


def install_spec(source, expected):
    regular(source)
    if digest(source) != expected:
        raise UpdateError("prepared spec checksum mismatch")
    destination = Path(SPEC)
    info = destination.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o022:
        raise UpdateError("unsafe installed relay spec")
    if digest(destination) == expected:
        return
    fd, temporary = tempfile.mkstemp(prefix=".ultra-update-spec-", dir=destination.parent)
    try:
        with os.fdopen(fd, "wb") as target, source.open("rb") as original:
            shutil.copyfileobj(original, target)
            os.fchown(target.fileno(), info.st_uid, info.st_gid)
            os.fchmod(target.fileno(), stat.S_IMODE(info.st_mode))
            target.flush()
            os.fsync(target.fileno())
        os.replace(temporary, destination)
        sync_directory(destination.parent)
    finally:
        Path(temporary).unlink(missing_ok=True)


def load_manifest(stage):
    if stage.parent != ROOT or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}", stage.name):
        raise UpdateError("stage must be a named direct child of /var/lib/ultra-update")
    for path in [Path("/var"), Path("/var/lib"), ROOT, stage]:
        info = path.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise UpdateError("stage ancestors must be root-owned directories without group/other writes")
    if stage.stat().st_mode & 0o077:
        raise UpdateError("stage must have mode 0700")
    regular(stage / "manifest.json")
    manifest = json.loads((stage / "manifest.json").read_text())
    if set(manifest) != {"schema", "id", "role", "sha256"}:
        raise UpdateError("invalid manifest fields")
    if type(manifest["schema"]) is not int or manifest["schema"] != 1 or manifest["id"] != stage.name:
        raise UpdateError("invalid manifest identity")
    if not isinstance(manifest["role"], str) or manifest["role"] not in {"bridge", "exit"}:
        raise UpdateError("invalid manifest role")
    names = {"ultra-relay", "ultra-bot"} if manifest["role"] == "bridge" else {"ultra-relay"}
    allowed_sets = [names, names | {"ultra-install"}] if manifest["role"] == "bridge" else [names]
    if not isinstance(manifest["sha256"], dict) or set(manifest["sha256"]) not in allowed_sets:
        raise UpdateError("invalid manifest binaries")
    for name, expected in manifest["sha256"].items():
        if not isinstance(expected, str) or not re.fullmatch(r"[a-f0-9]{64}", expected):
            raise UpdateError("invalid binary SHA-256")
        regular(stage / name, executable=True)
        if digest(stage / name) != expected:
            raise UpdateError("staged binary checksum mismatch")
    return manifest


def current_schema_candidate(installed):
    """Explicitly retire old fields only for an unambiguous existing XHTTP fleet.

    The installed document is left untouched; exact original bytes are saved by
    prepare and restored together with the old binaries by the transaction.
    """
    if (not isinstance(installed, dict) or type(installed.get("schema_version")) is not int
            or installed["schema_version"] != 1 or installed.get("role") not in ("bridge", "exit")):
        raise UpdateError("spec conversion requires the known source schema")
    if installed.get("tunnel_transport") not in ("splithttp", "xhttp"):
        raise UpdateError("spec conversion requires an explicit existing XHTTP tunnel")
    for key in ("splithttp_host", "splithttp_path"):
        if not isinstance(installed.get(key), str) or not installed[key].strip():
            raise UpdateError("spec conversion requires explicit tunnel endpoint identity")
    tls = installed.get("splithttp_tls")
    if not isinstance(tls, dict) or not isinstance(tls.get("server_name"), str) or not tls["server_name"].strip():
        raise UpdateError("spec conversion requires explicit tunnel TLS identity")
    if tls.get("omit_sni") or tls.get("sni_mode") not in (None, "", "send"):
        raise UpdateError("spec conversion requires separately verified tunnel SNI policy")
    if "alpn" in tls and (not isinstance(tls["alpn"], list) or "h2" not in tls["alpn"]):
        raise UpdateError("spec conversion requires compatible tunnel ALPN")
    if installed.get("xray_wire") or installed.get("tunnel_xmux"):
        raise UpdateError("spec conversion requires separately verified wire overrides")
    tunnel = installed.get("exit")
    if not isinstance(tunnel, dict) or not tunnel.get("tunnel_uuid"):
        raise UpdateError("spec conversion requires explicit tunnel identity")
    if installed["role"] == "bridge":
        primary = installed.get("primary_xhttp")
        if (not isinstance(primary, dict) or primary.get("published", True) is not True
                or not all(primary.get(key) for key in ("host", "path", "server_name", "port", "backend_port"))
                or not all(tunnel.get(key) for key in ("address", "port"))):
            raise UpdateError("spec conversion requires published XHTTP ingress")
    else:
        cert = installed.get("exit_cert")
        if not isinstance(cert, dict) or not all(cert.get(key) for key in ("cert_file", "key_file")):
            raise UpdateError("spec conversion requires explicit exit certificate identity")
    spec = copy.deepcopy(installed)
    anti = spec.get("anti_censor")
    if isinstance(anti, dict):
        if anti.get("public_xhttp_port"):
            raise UpdateError("spec conversion cannot retire an active Reality public route")
        for key in ("public_xhttp_port", "reality_fingerprints", "grpc_initial_window_size", "profile", "fragment",
                    "splithttp_padding", "splithttp_max_chunk_kb"):
            anti.pop(key, None)
    entries = spec.get("public_entries") or []
    if not isinstance(entries, list) or not all(isinstance(entry, dict) for entry in entries):
        raise UpdateError("invalid public routes in spec conversion")
    for entry in entries:
        if entry.get("xhttp_reality_port"):
            raise UpdateError("spec conversion cannot retire an active Reality public route")
        entry.pop("xhttp_reality_port", None)
    for key in ("subscription_bridges", "subscription_preview_bridges"):
        entries = spec.get(key) or []
        if not isinstance(entries, list) or not all(isinstance(entry, dict) for entry in entries):
            raise UpdateError("invalid subscriptions in spec conversion")
        for entry in entries:
            if entry.get("public_key") or entry.get("short_id"):
                raise UpdateError("spec conversion cannot retire Reality subscription identity")
            entry.pop("public_key", None)
            entry.pop("short_id", None)
    for key in ("reality", "mimic_preset", "legacy_public_enabled", "vless_flow", "tunnel_transport", "xray_wire", "tunnel_xmux"):
        spec.pop(key, None)
    for key in ("primary_xhttp", "public_xhttp_tls", "splithttp_tls"):
        endpoint = spec.get(key)
        if isinstance(endpoint, dict):
            for field in ("mode", "alpn", "fingerprint", "xmux", "download", "sni_mode", "omit_sni"):
                endpoint.pop(field, None)
    return spec


class Transaction:
    def __init__(self, stage, manifest):
        self.stage = stage
        self.manifest = manifest
        self.names = sorted(set(manifest["sha256"]) - {"ultra-install"})
        self.units = [name + ".service" for name in self.names]
        self.state_path = stage / "state.json"
        self.state = None
        if self.state_path.exists():
            regular(self.state_path)
            self.state = json.loads(self.state_path.read_text())
            if self.state.get("manifest") != manifest:
                raise UpdateError("manifest changed after prepare")

    def phase(self, phase):
        self.state["phase"] = phase
        self.state["updated_at"] = int(time.time())
        write_json(self.state_path, self.state)

    def property(self, unit, name):
        return command(["systemctl", "show", "--value", "--property=" + name, unit], 15).decode().strip()

    def validate_running(self):
        # Only the existing fixed service layout is supported. Unit overrides
        # with custom paths must be resolved before admission, while VPN runs.
        for name in self.names:
            regular(BIN / name, executable=True)
            unit = name + ".service"
            if self.property(unit, "ActiveState") != "active":
                raise UpdateError("required service is not active: " + unit)
            pid = self.property(unit, "MainPID")
            if not pid.isdecimal() or int(pid) <= 1:
                raise UpdateError("required service has no main process")
            raw = (Path("/proc") / pid / "cmdline").read_bytes().split(b"\0")
            args = [os.fsdecode(value) for value in raw if value]
            if not args or args[0] != str(BIN / name):
                raise UpdateError("service executable differs from canonical layout")
            executable = Path("/proc") / pid / "exe"
            if digest(executable) != digest(BIN / name):
                raise UpdateError("running executable differs from installed binary")
            if name == "ultra-relay":
                expected = ["-spec", SPEC]
                if args[1:] not in [expected, ["-require-provider-pool-quota"] + expected]:
                    raise UpdateError("relay uses an unsupported command line")
                if self.property(unit, "User") != "ultra-relay" or self.property(unit, "Group") != "ultra-relay":
                    raise UpdateError("relay requires the canonical service identity")
                files = self.property(unit, "EnvironmentFiles")
                if files not in {"", ENVIRONMENT + " (ignore_errors=yes)", ENVIRONMENT + " (ignore_errors=no)"}:
                    raise UpdateError("relay uses unsupported environment files")
        info = Path(SPEC).lstat()
        if not stat.S_ISREG(info.st_mode):
            raise UpdateError("canonical spec must be a regular file")
        spec = json.loads(Path(SPEC).read_text())
        if spec.get("role") != self.manifest["role"]:
            raise UpdateError("manifest role differs from installed spec")

    def relay_command(self, binary, action):
        # systemd parses its own EnvironmentFile syntax. Do not source the file
        # or extract process environments into a deployment receipt.
        return command([
            "systemd-run", "--quiet", "--wait", "--collect", "--pipe",
            "--property=User=ultra-relay", "--property=Group=ultra-relay",
            "--property=EnvironmentFile=-" + ENVIRONMENT,
            str(binary), "-spec", SPEC, *action,
        ], timeout=120)

    def validate_ingress(self, spec=None):
        """Require the deployed Admission layout before a binary-only change."""
        try:
            if spec is None:
                spec = json.loads(Path(SPEC).read_text())
            role = self.manifest["role"]
            if spec.get("role") != role:
                raise UpdateError("ingress role differs from installed spec")
            regular(INGRESS_CONTRACT)
            raw = INGRESS_CONTRACT.read_bytes()
            receipt = json.loads(raw)
            config = Path(INGRESS_CONFIG[role])
            if (not isinstance(receipt, dict) or set(receipt) != {"version", "role", "config_path", "config_sha256"}
                    or type(receipt["version"]) is not int or receipt["version"] != 1
                    or receipt["role"] != role or receipt["config_path"] != str(config)):
                raise UpdateError("invalid ingress receipt")
            regular(config)
            config_hash = digest(config)
            if receipt["config_sha256"] != config_hash:
                raise UpdateError("ingress configuration differs from receipt")
            command(["systemctl", "is-active", "--quiet", "nginx.service"], 15)
            command(["/usr/sbin/nginx", "-t"], 15)
            effective = command(["/usr/sbin/nginx", "-T"], 15).decode()
            marker = "# configuration file " + str(config) + ":\n"
            if effective.count(marker) != 1:
                raise UpdateError("ingress configuration is not loaded")
            loaded = effective.split(marker, 1)[1].split("\n# configuration file ", 1)[0].strip()
            if loaded != config.read_text().strip():
                raise UpdateError("loaded ingress configuration differs")
            if role == "bridge":
                endpoint = spec["primary_xhttp"]
                if endpoint.get("published") is not True:
                    raise UpdateError("primary XHTTP ingress is not published")
                base, path = endpoint["backend_port"], endpoint["path"]
                listen_port = endpoint["port"]
                admission, landing = base + 1, base + 2
                server_name = endpoint["server_name"]
            else:
                base, path = spec["vless_port"], spec.get("splithttp_path") or "/xhttp"
                listen_port = base
                admission, landing = base + 3, base + 2
                server_name = ""
            if (type(base) is not int or base < 1 or type(listen_port) is not int or not 1 <= listen_port <= 65535
                    or max(admission, landing) > 65535
                    or not isinstance(path, str) or not path.startswith("/")
                    or any(char in path for char in "{};\r\n")):
                raise UpdateError("unsupported ingress endpoint")
            active = re.sub(r"#[^\n]*", "", loaded)
            required = [r"listen\s+" + str(listen_port) + r"\s+ssl\s+http2\s*;",
                        r"location\s+\^~\s+" + re.escape(path.rstrip("/") + "/") + r"\s*\{",
                        r"location\s+=\s+" + re.escape(path) + r"\s*\{",
                        r"proxy_pass\s+http://127\.0\.0\.1:" + str(landing) + r"\s*;",
                        r"proxy_set_header\s+X-Ultra-Proxy\s+1\s*;",
                        r"proxy_set_header\s+X-Forwarded-For\s+\$remote_addr\s*;"]
            if role == "bridge":
                required.extend([r"server_name\s+" + re.escape(server_name) + r"\s*;",
                                 r"ssl_certificate\s+/etc/letsencrypt/live/" + re.escape(server_name) + r"/fullchain\.pem\s*;",
                                 r"ssl_certificate_key\s+/etc/letsencrypt/live/" + re.escape(server_name) + r"/privkey\.pem\s*;"])
            else:
                required.extend([r"ssl_certificate\s+/etc/ultra-relay/fullchain\.pem\s*;",
                                 r"ssl_certificate_key\s+/etc/ultra-relay/privkey\.pem\s*;"])
            if (not all(re.search(pattern, active) for pattern in required)
                    or re.findall(r"proxy_pass\s+http://127\.0\.0\.1:([^;\s]+)\s*;", active)
                    .count(str(admission)) != 2
                    or active.count("proxy_http_version 1.1;") < 2
                    or active.count("proxy_buffering off;") < 2
                    or active.count("proxy_request_buffering off;") < 2):
                raise UpdateError("ingress does not route through Admission")
            responses = []
            for port, target in [(landing, "/"), (admission, path.rstrip("/") + "/" + "0" * 32)]:
                connection = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
                try:
                    connection.request("GET", target)
                    response = connection.getresponse()
                    body = response.read(65537)
                    if len(body) > 65536:
                        raise UpdateError("oversized ingress fallback")
                    responses.append((response.status, response.getheader("Content-Type"),
                                      response.getheader("Server"), body))
                finally:
                    connection.close()
            expected = responses[0]
            if (expected[0] != 200 or expected[1] != "text/html; charset=utf-8" or expected[2] != "nginx"
                    or b"Workbench" not in expected[3] or responses[1] != expected):
                raise UpdateError("Admission fallback differs from the website")
            regular(INGRESS_CONTRACT)
            regular(config)
            if INGRESS_CONTRACT.read_bytes() != raw or digest(config) != config_hash:
                raise UpdateError("ingress changed during validation")
            return hashlib.sha256(raw + b"\0" + config_hash.encode()).hexdigest()
        except (OSError, ValueError, KeyError, TypeError, UnicodeError, http.client.HTTPException, UpdateError) as error:
            raise UpdateError("ingress migration required: run the full deployment before a binary-only update") from error

    def validate_prepared_ingress(self):
        fingerprint = self.validate_ingress()
        if self.state.get("ingress_fingerprint") != fingerprint:
            raise UpdateError("ingress migration required: ingress changed after prepare")

    def prepare(self, identity):
        if not isinstance(identity, dict) or identity.get("role") != self.manifest["role"]:
            raise UpdateError("unverified node identity")
        migrate = identity.get("migrate_retired_spec", False)
        if type(migrate) is not bool:
            raise UpdateError("invalid spec conversion acknowledgement")
        original = Path(SPEC).read_bytes()
        installed = json.loads(original)
        if identity["role"] == "exit":
            if (not identity.get("uuid") or installed.get("exit", {}).get("tunnel_uuid") != identity["uuid"]
                    or not identity.get("port") or installed.get("vless_port") != identity["port"]):
                raise UpdateError("exit spec does not match the live route identity")
        if self.state is not None:
            if self.state.get("migrate_retired_spec", False) != migrate:
                raise UpdateError("spec conversion acknowledgement differs from prepared transaction")
            if self.state["phase"] == "activated":
                self.validate_prepared_ingress()
                self.validate_running()
                if digest(Path(SPEC)) != self.state["candidate_spec_sha256"]:
                    raise UpdateError("relay spec differs from completed transaction")
                for name in self.names:
                    if digest(BIN / name) != self.manifest["sha256"][name]:
                        raise UpdateError("active binary differs from completed transaction")
                return
            if self.state["phase"] != "prepared":
                raise UpdateError("transaction already started; inspect status")
            self.validate_originals()
            self.validate_prepared_ingress()
            self.validate_running()
            return
        spec = current_schema_candidate(installed) if migrate else copy.deepcopy(installed)
        ingress_fingerprint = self.validate_ingress(installed)
        self.validate_running()
        # Stage is root-private. systemd-run's service user must be able to
        # execute a check without weakening its directory permissions.
        self.relay_command(BIN / "ultra-relay", ["-check"])
        spec["exit_ping"] = True
        if self.manifest["role"] == "bridge":
            if not spec.get("happ_provider_id"):
                raise UpdateError("bridge Happ provider ID is required for ping publication")
            spec["happ_exit_ping"] = True
        next_spec = self.stage / "candidate-spec.json"
        write_json(next_spec, spec)
        candidate = self.stage / "ultra-relay"
        command([str(candidate), "-spec", str(next_spec), "-check"], 30)
        if self.manifest["role"] == "bridge":
            journal = Path(JOURNAL).lstat()
            if (not stat.S_ISREG(journal.st_mode) or journal.st_size == 0
                    or journal.st_uid != pwd.getpwnam("ultra-relay").pw_uid
                    or journal.st_mode & 0o077):
                raise UpdateError("bridge journal must be an existing private service-owned file")
            command([str(self.stage / "ultra-bot"), "-h"], 15)
        old = self.stage / "previous"
        if old.exists():
            raise UpdateError("unreceipted previous binaries exist; inspect stage")
        old.mkdir(mode=0o700)
        previous_spec = old / "spec.json"
        fd = os.open(previous_spec, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as saved:
            saved.write(original)
            saved.flush()
            os.fsync(saved.fileno())
        sync_directory(old)
        hashes = {}
        for name in self.names:
            hashes[name] = digest(BIN / name)
            copy_binary(BIN / name, old / name)
            if digest(old / name) != hashes[name]:
                raise UpdateError("installed binary changed while saving previous version")
        self.state = {"manifest": self.manifest, "previous": hashes,
                      "spec_sha256": hashlib.sha256(original).hexdigest(),
                      "candidate_spec_sha256": digest(next_spec), "phase": "prepared",
                      "migrate_retired_spec": migrate, "ingress_fingerprint": ingress_fingerprint}
        self.phase("prepared")

    def validate_originals(self):
        if digest(Path(SPEC)) != self.state["spec_sha256"]:
            raise UpdateError("relay spec changed after prepare")
        if (digest(self.stage / "previous" / "spec.json") != self.state["spec_sha256"]
                or digest(self.stage / "candidate-spec.json") != self.state["candidate_spec_sha256"]):
            raise UpdateError("prepared spec changed after prepare")
        for name, expected in self.state["previous"].items():
            if digest(BIN / name) != expected or digest(self.stage / "previous" / name) != expected:
                raise UpdateError("installed or previous binary changed after prepare")

    def stop(self):
        command(["systemctl", "stop", *self.units], 90)
        for unit in self.units:
            if self.property(unit, "ActiveState") not in {"inactive", "failed"} or self.property(unit, "MainPID") != "0":
                raise UpdateError("service did not stop completely")

    def start(self):
        command(["systemctl", "start", "ultra-relay.service"], 45)
        if self.manifest["role"] == "bridge":
            command(["systemctl", "start", "ultra-bot.service"], 45)
        for unit in self.units:
            if self.property(unit, "ActiveState") != "active":
                raise UpdateError("service did not become active")

    def restore(self, drain=False):
        self.phase("rolling_back")
        self.stop()
        if drain and self.manifest["role"] == "bridge":
            self.phase("rollback_draining")
            self.relay_command(BIN / "ultra-relay", ["-runtime-state", JOURNAL, "-drain-journal"])
            self.phase("rolling_back")
        for name, expected in self.state["previous"].items():
            previous = self.stage / "previous" / name
            regular(previous, executable=True)
            if digest(previous) != expected:
                raise UpdateError("previous binary checksum mismatch")
            copy_binary(previous, BIN / name)
        self.install_previous_spec()
        self.start()
        self.phase("rolled_back")

    def activate(self):
        if self.state is None or self.state["phase"] != "prepared":
            raise UpdateError("only a prepared transaction can activate; inspect status")
        self.validate_originals()
        self.validate_running()
        self.validate_prepared_ingress()
        self.phase("stopping")
        try:
            self.stop()
            if self.manifest["role"] == "bridge":
                self.phase("draining")
                self.relay_command(BIN / "ultra-relay", ["-runtime-state", JOURNAL, "-drain-journal"])
            self.phase("switching")
            for name in self.names:
                copy_binary(self.stage / name, BIN / name)
            self.install_candidate_spec()
            self.phase("starting")
            self.start()
            self.phase("activated")
        except Exception:
            # The relay may already have accepted traffic when starting the bot
            # fails. Drain with the version that could have written that traffic.
            self.restore(drain=self.state["phase"] in {"starting", "activated"})
            raise UpdateError("activation failed; previous binaries restored")

    def rollback(self):
        if self.state is None or self.state["phase"] != "activated":
            raise UpdateError("explicit rollback requires an activated transaction; inspect status")
        for name in self.names:
            expected = self.manifest["sha256"][name]
            if digest(BIN / name) != expected:
                raise UpdateError("active binary differs from this transaction")
        if digest(Path(SPEC)) != self.state["candidate_spec_sha256"]:
            raise UpdateError("active spec differs from this transaction")
        self.restore(drain=True)

    def install_candidate_spec(self):
        install_spec(self.stage / "candidate-spec.json", self.state["candidate_spec_sha256"])

    def install_previous_spec(self):
        if digest(Path(SPEC)) not in (self.state["spec_sha256"], self.state["candidate_spec_sha256"]):
            raise UpdateError("installed spec changed during transaction")
        install_spec(self.stage / "previous" / "spec.json", self.state["spec_sha256"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage", type=Path, required=True)
    parser.add_argument("action", choices=("prepare", "activate", "rollback", "status"))
    parser.add_argument("--worker", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if os.geteuid() != 0:
        parser.error("must run as root on the selected node")
    try:
        stage = args.stage.absolute()
        manifest = load_manifest(stage)
        if args.action in {"activate", "rollback"}:
            unit = "ultra-update-" + manifest["id"] + "-" + args.action + ".service"
            if not args.worker:
                # The unit name is stable across reconnections. The local
                # receipt remains authoritative after systemd unloads the unit.
                command([
                    "systemd-run", "--quiet", "--no-block", "--unit=" + unit,
                    "--property=Type=exec", sys.executable, str(Path(__file__).resolve()),
                    "--stage", str(stage), "--worker", args.action,
                ], 15)
                print(json.dumps({"unit": unit, "submitted": True}))
                return 0
            pid = command([
                "systemctl", "show", "--value", "--property=MainPID", unit,
            ], 15).decode().strip()
            if pid != str(os.getpid()):
                raise UpdateError("activation worker must run as the named systemd unit")
        elif args.worker:
            raise UpdateError("invalid worker operation")
        lock_path = ROOT / "update.lock"
        fd = os.open(lock_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "r+") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            transaction = Transaction(stage, manifest)
            if args.action == "status":
                print(json.dumps(transaction.state or {"phase": "unprepared"}, sort_keys=True))
            elif args.action == "prepare":
                raw = sys.stdin.buffer.read(4097)
                if len(raw) > 4096:
                    raise UpdateError("node identity input too large")
                transaction.prepare(json.loads(raw))
                print(json.dumps(transaction.state, sort_keys=True))
            else:
                getattr(transaction, args.action)()
                print(json.dumps(transaction.state, sort_keys=True))
    except (OSError, ValueError, KeyError, UpdateError) as error:
        print("ultra-update: " + str(error), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
