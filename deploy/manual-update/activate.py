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
import re
import secrets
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
RELAY = "ultra-relay.service"
START_INHIBIT_DIR = Path("/etc/systemd/system.control")
CHECKPOINT_CAPABILITY = "manual-update-checkpoint-v1"
CHECKPOINT_MESSAGE = "ultra-relay: final bridge checkpoint complete (manual-update-v1)"
INVOCATION_FIELDS = ("InvocationID", "ExecMainPID", "ExecMainStartTimestampMonotonic", "NRestarts")
EXIT_FIELDS = (*INVOCATION_FIELDS, "ActiveState", "SubState", "MainPID", "ControlPID", "Job", "Result",
               "ExecMainCode", "ExecMainStatus", "ExecMainExitTimestampMonotonic")
STOP_FIELDS = (*EXIT_FIELDS, "KillMode", "KillSignal", "ExecStop", "ExecStopPost", "StandardError",
               "StandardOutput", "LogNamespace")


class UpdateError(Exception):
    pass


class CommandTimeout(UpdateError):
    pass


def command(args, timeout=90):
    if args[0] in {"systemctl", "systemd-run"}:
        args = ["/usr/bin/" + args[0], *args[1:]]
    try:
        return subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True,
                              timeout=timeout, check=True).stdout
    except subprocess.TimeoutExpired as error:
        raise CommandTimeout("command timed out: " + Path(args[0]).name) from error
    except subprocess.CalledProcessError as error:
        # Service output may include private spec values. Keep it in the unit journal.
        raise UpdateError("command failed: " + Path(args[0]).name) from error


def regular(path, executable=False):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        raise UpdateError("expected root-owned regular file without group/other writes")
    if executable and not info.st_mode & 0o100:
        raise UpdateError("binary is not executable")
    return info


def reject_unaccepted_tunnel_recovery(root=Path('/')):
    """Read-only exclusion; never adopt or clean up an experimental deployment."""
    state = root / 'var/lib/ultra-tunnel-tls'
    hook = root / 'etc/letsencrypt/renewal-hooks/deploy/ultra-tunnel'
    units = ('ultra-tunnel-tls-reconcile.service', 'ultra-tunnel-tls-reconcile.timer')
    error = UpdateError('unaccepted tunnel TLS recovery state; inspect host before update')
    if os.path.lexists(state):
        trusted_directory(state)
        if any(p.name in ('pending', 'blocked') or p.name.startswith(('.candidate-', '.retired-')) for p in state.iterdir()):
            raise error
    for directory in ('etc/systemd/system', 'run/systemd/system', 'usr/lib/systemd/system', 'lib/systemd/system'):
        for unit in units:
            if any(os.path.lexists(root / directory / (unit + suffix)) for suffix in ('', '.d')):
                raise error
    if command(['systemctl', 'list-units', '--no-legend', '--no-pager', '--plain', '--all', '--', *units], 15).strip():
        raise error
    # Some systemd versions exit 1 for a filtered list with no matching files.
    unit_files = command(['systemctl', 'list-unit-files', '--no-legend', '--no-pager', '--plain'], 15)
    if any(fields[0] in units for line in unit_files.splitlines() if (fields := line.decode().split())):
        raise error
    if os.path.lexists(hook):
        regular(hook)
        raw = hook.read_bytes()
        domain = re.search(rb'^lineage=/etc/letsencrypt/live/([a-z0-9.-]+)$', raw, re.M)
        if not domain or b'.' not in domain[1] or len(domain[1]) > 253 or any(
                not re.fullmatch(rb'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', label)
                for label in domain[1].split(b'.')):
            raise error
        normalized = raw.replace(domain[1], b'{{ ultra_tunnel_domain }}')
        # Exact shipped pre-recovery hook and its pre-fence predecessor.
        if hashlib.sha256(normalized).hexdigest() not in (
            '777158f030cda759418e593e39e52ec5403a4d611a8971a20e88a23ee60a81c1',
            '3ed4c2d612d54c889577424acff3e647d18e6c7016658cd3f8c1a92e0ff234c6',
        ):
            raise error
    for process in (root / 'proc').iterdir():
        if not process.name.isdigit():
            continue
        try:
            group = (process / 'cgroup').read_bytes()
            argv = (process / 'cmdline').read_bytes().split(b'\0')
            if (b'/ultra-tunnel-tls-reconcile.service' in group
                    or b'/etc/letsencrypt/renewal-hooks/deploy/ultra-tunnel' in argv
                    or any(arg.rsplit(b'/', 1)[-1] == b'certbot' for arg in argv)):
                raise error
        except FileNotFoundError:
            continue


def trusted_directory(path):
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        raise UpdateError("unsafe systemd start inhibit directory")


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
        self.journal_fd = None
        self.journal_pid = None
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

    def properties(self, unit, names):
        raw = command(["systemctl", "show", "--all", "--property=" + ",".join(names), unit], 15)
        result = dict(line.split("=", 1) for line in raw.decode().splitlines())
        # systemctl omits empty arrays even with --all.
        for name in {"ExecStop", "ExecStopPost"}.intersection(names):
            result.setdefault(name, "")
        if result.keys() != set(names):
            raise UpdateError("incomplete systemd service status")
        return result

    def validate_process(self, name, pid):
        if not pid.isdecimal() or int(pid) <= 1:
            raise UpdateError("required service has no main process")
        proc = Path("/proc") / pid
        args = [os.fsdecode(value) for value in (proc / "cmdline").read_bytes().split(b"\0") if value]
        if not args or args[0] != str(BIN / name):
            raise UpdateError("service executable differs from canonical layout")
        if digest(proc / "exe") != digest(BIN / name):
            raise UpdateError("running executable differs from installed binary")
        return args[1:]

    def validate_running(self):
        # Only the existing fixed service layout is supported. Unit overrides
        # with custom paths must be resolved before admission, while VPN runs.
        for name in self.names:
            regular(BIN / name, executable=True)
            unit = name + ".service"
            if self.property(unit, "ActiveState") != "active":
                raise UpdateError("required service is not active: " + unit)
            args = self.validate_process(name, self.property(unit, "MainPID"))
            if name == "ultra-relay":
                expected = ["-spec", SPEC]
                if args not in [expected, ["-require-provider-pool-quota"] + expected]:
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
            "--property=RuntimeMaxSec=100s", "--property=TimeoutStopSec=10s",
            str(binary), "-spec", SPEC, *action,
        ], timeout=120)

    def validate_checkpoint_support(self):
        for binary, installed in ((BIN / "ultra-relay", True), (self.stage / "ultra-relay", False)):
            try:
                raw = (self.relay_command(binary, ["-capabilities"]) if installed
                       else command([str(binary), "-capabilities"], 15))
                caps = json.loads(raw)
                if not isinstance(caps, list) or CHECKPOINT_CAPABILITY not in caps:
                    raise UpdateError("missing capability")
            except (ValueError, OSError, UpdateError) as error:
                version = "installed" if installed else "candidate"
                raise UpdateError(f"{version} bridge relay does not prove final checkpoint and journal drain support") from error
        if "ultra-install" not in self.manifest["sha256"]:
            raise UpdateError("bridge readiness verifier missing from staged manifest")

    def bridge_invocation(self):
        status = self.properties(RELAY, STOP_FIELDS)
        if (status["ActiveState"] != "active" or status["SubState"] != "running" or status["Job"]
                or status["ControlPID"] != "0" or status["Result"] != "success"
                or status["ExecMainPID"] != status["MainPID"]
                or not re.fullmatch(r"[0-9a-f]{32}", status["InvocationID"]) or status["InvocationID"] == "0" * 32
                or not re.fullmatch(r"[1-9][0-9]*", status["ExecMainStartTimestampMonotonic"])
                or not re.fullmatch(r"[0-9]+", status["NRestarts"])):
            raise UpdateError("cannot identify a stable running bridge invocation")
        if (status["KillMode"] != "control-group" or status["KillSignal"] not in {"15", "SIGTERM"}
                or status["ExecStop"] or status["ExecStopPost"] or status["LogNamespace"]
                or not (status["StandardError"] == "journal" or
                        (status["StandardError"] == "inherit" and status["StandardOutput"] == "journal"))):
            raise UpdateError("bridge unit does not support verifiable checkpoint shutdown")
        args = self.validate_process("ultra-relay", status["MainPID"])
        if args not in (["-spec", SPEC], ["-require-provider-pool-quota", "-spec", SPEC]):
            raise UpdateError("relay uses an unsupported command line")
        if self.properties(RELAY, STOP_FIELDS) != status:
            raise UpdateError("bridge invocation changed during validation")
        if self.journal_pid is not None and status["MainPID"] != self.journal_pid:
            raise UpdateError("bridge invocation changed after journal binding")
        return {name: status[name] for name in INVOCATION_FIELDS}

    def inhibit_target(self):
        token = self.state.get("start_inhibit_token", "")
        if not re.fullmatch(r"[0-9a-f]{32}", token):
            raise UpdateError("missing owned start inhibit receipt")
        return START_INHIBIT_DIR / (".ultra-update-" + token)

    def validate_inhibit_layout(self):
        for path in reversed(START_INHIBIT_DIR.parents):
            trusted_directory(path)
        if os.path.lexists(START_INHIBIT_DIR):
            trusted_directory(START_INHIBIT_DIR)
        paths = command(["systemctl", "show", "--property=UnitPath", "--value"], 15).decode().split()
        if not paths or paths[0] != str(START_INHIBIT_DIR):
            raise UpdateError("systemd lacks a highest-priority persistent start inhibit directory")

    def validate_inhibit_available(self):
        self.validate_inhibit_layout()
        if self.state is not None and "start_inhibit_token" in self.state:
            raise UpdateError("existing start inhibit receipt; inspect status")
        for unit in self.units:
            if os.path.lexists(START_INHIBIT_DIR / unit):
                raise UpdateError("existing systemd control entry; inspect status")
            status = self.properties(unit, ("Id", "Names", "LoadState", "FragmentPath", "NeedDaemonReload"))
            fragment = Path(status["FragmentPath"])
            if (status["Id"] != unit or status["Names"].split() != [unit] or status["LoadState"] != "loaded"
                    or status["NeedDaemonReload"] != "no" or fragment.name != unit
                    or fragment.parent not in {Path("/etc/systemd/system"), Path("/usr/lib/systemd/system"), Path("/lib/systemd/system")}):
                raise UpdateError("unit layout does not support persistent start inhibition")

    def inhibit_start(self):
        self.validate_inhibit_available()
        if not START_INHIBIT_DIR.exists():
            START_INHIBIT_DIR.mkdir(mode=0o755)
        # Persist the empty inode before linking it into systemd's highest
        # priority directory. A regular empty unit is masked, not unmaskable
        # via systemctl unmask/revert. Never replace an existing entry.
        sync_directory(START_INHIBIT_DIR.parent)
        self.state["start_inhibit_token"] = secrets.token_hex(16)
        self.phase(self.state["phase"])
        fd = os.open(self.inhibit_target(), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as target:
            os.fsync(target.fileno())
        sync_directory(START_INHIBIT_DIR)
        for unit in self.units:
            os.link(self.inhibit_target(), START_INHIBIT_DIR / unit, follow_symlinks=False)
        sync_directory(START_INHIBIT_DIR)
        command(["systemctl", "daemon-reload"], 30)
        self.require_inhibited()

    def require_inhibited(self):
        self.validate_inhibit_layout()
        target = regular(self.inhibit_target())
        if target.st_size != 0:
            raise UpdateError("invalid start inhibit receipt")
        for unit in self.units:
            mask = START_INHIBIT_DIR / unit
            if not os.path.samestat(target, regular(mask)):
                raise UpdateError("start inhibit mask is not owned by this update")
            status = self.properties(unit, ("LoadState", "FragmentPath"))
            if status != {"LoadState": "masked", "FragmentPath": str(mask)}:
                raise UpdateError("systemd did not load the persistent start inhibit")

    def release_inhibit(self, hashes, spec_hash):
        self.require_inhibited()
        for name in self.names:
            regular(BIN / name, executable=True)
            if digest(BIN / name) != hashes[name]:
                raise UpdateError("cannot lift start inhibit: installed binary does not match the complete target")
        if digest(Path(SPEC)) != spec_hash:
            raise UpdateError("cannot lift start inhibit: installed spec does not match the complete target")
        for unit in self.units:
            (START_INHIBIT_DIR / unit).unlink()
        sync_directory(START_INHIBIT_DIR)
        command(["systemctl", "daemon-reload"], 30)
        self.inhibit_target().unlink()
        sync_directory(START_INHIBIT_DIR)
        del self.state["start_inhibit_token"]
        self.phase(self.state["phase"])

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
                published = endpoint.get("published")
                if published is not None and published is not True:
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
                # An unmatched GET waits for Admission's 10-second session timeout.
                timeout = 15 if port == admission else 3
                connection = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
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
        if self.manifest["role"] == "bridge":
            self.require_journal_binding()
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
                self.require_activation_protocol()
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
            self.validate_inhibit_available()
            if self.manifest["role"] == "bridge":
                self.validate_checkpoint_support()
                self.bridge_invocation()
            return
        spec = current_schema_candidate(installed) if migrate else copy.deepcopy(installed)
        ingress_fingerprint = self.validate_ingress(installed)
        self.validate_running()
        self.validate_inhibit_available()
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
            self.validate_checkpoint_support()
            self.bridge_invocation()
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

    def require_stopped(self):
        for unit in self.units:
            status = self.properties(unit, ("ActiveState", "MainPID", "ControlPID", "Job"))
            if (status["ActiveState"] not in {"inactive", "failed"} or status["MainPID"] != "0"
                    or status["ControlPID"] != "0" or status["Job"]):
                raise UpdateError("service did not stop completely")

    def require_checkpoint(self, invocation, stopped_after):
        status = self.properties(RELAY, EXIT_FIELDS)
        if (any(status[key] != value for key, value in invocation.items())
                or status["ActiveState"] != "inactive" or status["SubState"] != "dead"
                or status["MainPID"] != "0" or status["ControlPID"] != "0" or status["Job"]
                or status["Result"] != "success" or status["ExecMainCode"] != "1"  # CLD_EXITED
                or status["ExecMainStatus"] != "0"
                or int(status["ExecMainExitTimestampMonotonic"]) < stopped_after):
            raise UpdateError("bridge invocation did not exit cleanly; final checkpoint unverified")
        # The manager may report the exit before journald receives the line.
        deadline = time.monotonic() + 3
        while True:
            entries = command(["/usr/bin/journalctl", "--boot", "--no-pager", "--quiet", "--output=json",
                               "--output-fields=MESSAGE", "--lines=2", "_SYSTEMD_UNIT=" + RELAY,
                               "_SYSTEMD_INVOCATION_ID=" + invocation["InvocationID"],
                               "_PID=" + invocation["ExecMainPID"], "MESSAGE=" + CHECKPOINT_MESSAGE], 5).splitlines()
            if entries or time.monotonic() >= deadline:
                break
            time.sleep(0.1)
        if len(entries) != 1:
            raise UpdateError("final bridge checkpoint receipt missing or ambiguous")
        entry = json.loads(entries[0])
        if (entry["MESSAGE"] != CHECKPOINT_MESSAGE or
                not stopped_after <= int(entry["__MONOTONIC_TIMESTAMP"]) <= time.monotonic_ns() // 1000):
            raise UpdateError("final bridge checkpoint receipt is not from this stop")
        self.require_stopped_checkpoint(status)
        return status

    def require_stopped_checkpoint(self, checkpoint):
        if self.manifest["role"] == "bridge" and checkpoint is None:
            raise UpdateError("verified bridge checkpoint required before replacing files")
        self.require_stopped()
        if checkpoint is not None and self.properties(RELAY, EXIT_FIELDS) != checkpoint:
            raise UpdateError("bridge invocation changed after its final checkpoint")

    def stop(self, invocation=None):
        if self.manifest["role"] == "bridge" and invocation is None:
            raise UpdateError("cannot stop bridge without an identified checkpoint-capable invocation")
        stopped_after = time.monotonic_ns() // 1000
        # Explicit stop suppresses Restart=. Do not replace a conflicting queued
        # job, and do not infer success from systemctl's return code alone.
        command(["systemctl", "--job-mode=fail", "stop", *self.units], 90)
        if invocation is not None:
            return self.require_checkpoint(invocation, stopped_after)
        self.require_stopped()
        return None

    def start_relay(self):
        # The bound stopped invocation has already been checkpointed and drained.
        # Keep its descriptor for path checks, but allow the fresh process PID.
        self.journal_pid = None
        starting_after = time.monotonic_ns() // 1000
        command(["systemctl", "--job-mode=fail", "start", RELAY], 45)
        if self.manifest["role"] == "bridge":
            # Type=simple may report a successful start before execve.
            deadline = time.monotonic() + 2
            while True:
                try:
                    invocation = self.bridge_invocation()
                    break
                except (UpdateError, OSError):
                    if time.monotonic() >= deadline:
                        raise
                    time.sleep(0.1)
            if invocation["NRestarts"] != "0" or int(invocation["ExecMainStartTimestampMonotonic"]) < starting_after:
                raise UpdateError("bridge invocation is not a fresh start; inspect status")
            return invocation
        return None

    def finish_start(self, invocation):
        if self.manifest["role"] == "bridge":
            command(["systemctl", "--job-mode=fail", "start", "ultra-bot.service"], 45)
        for unit in self.units:
            status = self.properties(unit, ("ActiveState", "MainPID", "Job"))
            if status["ActiveState"] != "active" or status["Job"] or int(status["MainPID"]) <= 1:
                raise UpdateError("service did not become active")
        if invocation is not None and self.bridge_invocation() != invocation:
            raise UpdateError("bridge invocation changed during startup")
        if invocation is not None:
            # release-probe implements the same authenticated readiness contract
            # used by the calling manual-update path, without exposing credentials.
            try:
                command([str(self.stage / "ultra-install"), "release-probe"], 100)
            except CommandTimeout as error:
                raise UpdateError("bridge readiness probe timed out") from error
            self.require_journal_binding()
            if self.bridge_invocation() != invocation:
                raise UpdateError("bridge invocation changed during readiness probe")
            self.require_process_journal(invocation["ExecMainPID"])
            if self.bridge_invocation() != invocation:
                raise UpdateError("bridge invocation changed during journal verification")
            self.require_journal_binding()
            status = self.properties("ultra-bot.service", ("ActiveState", "MainPID", "Job"))
            if status["ActiveState"] != "active" or status["Job"] or int(status["MainPID"]) <= 1:
                raise UpdateError("bot did not remain active during readiness probe")

    def require_process_journal(self, pid):
        if self.journal_fd is None or not pid.isdecimal() or int(pid) <= 1:
            raise UpdateError("cannot verify bridge journal binding")
        info = os.fstat(self.journal_fd)
        for entry in (Path('/proc') / pid / 'fd').iterdir():
            try:
                if os.path.samestat(info, entry.stat()):
                    return
            except FileNotFoundError:
                continue
        raise UpdateError("running relay does not hold the canonical journal")

    def require_journal_binding(self):
        if self.journal_fd is None:
            fd = os.open(JOURNAL, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
            try:
                info = os.fstat(fd)
                if not stat.S_ISREG(info.st_mode) or info.st_size == 0 or info.st_nlink != 1:
                    raise UpdateError("journal must be a nonempty regular file without hard links")
                pid = self.property(RELAY, "MainPID")
                if not pid.isdecimal() or int(pid) <= 1:
                    raise UpdateError("cannot bind journal without a running relay")
                self.journal_fd = fd
                self.require_process_journal(pid)
                if self.property(RELAY, "MainPID") != pid:
                    raise UpdateError("running relay does not hold the canonical journal")
                self.journal_pid = pid
            except BaseException:
                self.journal_fd = None
                os.close(fd)
                raise
        info = os.fstat(self.journal_fd)
        current = os.lstat(JOURNAL)
        if (not stat.S_ISREG(current.st_mode) or current.st_size == 0 or current.st_nlink != 1
                or not os.path.samestat(info, current)):
            raise UpdateError("canonical journal changed during update")

    def drain(self, phase):
        if self.manifest["role"] == "bridge":
            self.require_journal_binding()
            self.phase(phase)
            try:
                self.relay_command(BIN / "ultra-relay", ["-runtime-state", JOURNAL, "-drain-journal"])
            except UpdateError as error:
                raise UpdateError("bridge journal drain failed after final checkpoint; retain start inhibit and journal: "
                                  + str(error)) from error
            self.require_journal_binding()

    def restore_files(self, checkpoint):
        self.require_inhibited_checkpoint(checkpoint)
        self.phase("rolling_back")
        for name, expected in self.state["previous"].items():
            previous = self.stage / "previous" / name
            regular(previous, executable=True)
            if digest(previous) != expected:
                raise UpdateError("previous binary checksum mismatch")
            copy_binary(previous, BIN / name)
        self.install_previous_spec()
        self.phase("rollback_starting")
        self.release_inhibit(self.state["previous"], self.state["spec_sha256"])
        self.finish_start(self.start_relay())
        self.phase("rolled_back")

    def require_inhibited_checkpoint(self, checkpoint):
        self.require_inhibited()
        self.require_stopped_checkpoint(checkpoint)

    def restore(self, expected_invocation=None):
        invocation = None
        if self.manifest["role"] == "bridge":
            previous_journal = None
            if self.journal_fd is not None:
                self.require_journal_binding()
                previous_journal = os.fstat(self.journal_fd)
                os.close(self.journal_fd)
                self.journal_fd = None
                self.journal_pid = None
            self.require_journal_binding()
            if previous_journal is not None and not os.path.samestat(previous_journal, os.fstat(self.journal_fd)):
                raise UpdateError("journal changed before rollback")
            self.validate_checkpoint_support()
            invocation = self.bridge_invocation()
            if expected_invocation is not None and invocation != expected_invocation:
                raise UpdateError("candidate bridge invocation changed; rollback checkpoint unverified")
        self.validate_inhibit_available()
        self.phase("rollback_stopping")
        checkpoint = self.stop(invocation)
        self.phase("rollback_inhibiting")
        self.inhibit_start()
        self.require_inhibited_checkpoint(checkpoint)
        self.drain("rollback_draining")
        self.restore_files(checkpoint)

    def activate(self):
        if self.state is None or self.state["phase"] != "prepared":
            raise UpdateError("only a prepared transaction can activate; inspect status")
        if self.manifest["role"] == "bridge":
            self.require_journal_binding()
        self.validate_originals()
        self.validate_running()
        self.validate_prepared_ingress()
        self.validate_inhibit_available()
        invocation = None
        if self.manifest["role"] == "bridge":
            self.validate_checkpoint_support()
            invocation = self.bridge_invocation()
        self.phase("stopping")
        checkpoint = self.stop(invocation)
        self.phase("inhibiting")
        self.inhibit_start()
        self.require_inhibited_checkpoint(checkpoint)
        self.drain("draining")
        self.require_inhibited_checkpoint(checkpoint)
        self.phase("switching")
        try:
            for name in self.names:
                copy_binary(self.stage / name, BIN / name)
            self.install_candidate_spec()
        except Exception as error:
            self.restore_files(checkpoint)
            raise UpdateError("activation failed; previous binaries restored") from error
        self.phase("starting")
        self.release_inhibit(self.manifest["sha256"], self.state["candidate_spec_sha256"])
        candidate_invocation = self.start_relay()
        try:
            self.finish_start(candidate_invocation)
        except CommandTimeout:
            # The timeout kills systemctl, not a job already accepted by the manager.
            raise
        except Exception as error:
            # The relay may already have accepted traffic when starting the bot
            # fails. Require the candidate's own checkpoint before draining it.
            self.restore(expected_invocation=candidate_invocation)
            raise UpdateError("activation failed; previous binaries restored") from error
        if invocation is not None:
            self.state["checkpoint_protocol"] = CHECKPOINT_CAPABILITY
            self.state["candidate_invocation"] = candidate_invocation
        self.phase("activated")

    def require_activation_protocol(self):
        if self.manifest["role"] == "bridge":
            invocation = self.state.get("candidate_invocation")
            if (self.state.get("checkpoint_protocol") != CHECKPOINT_CAPABILITY or not isinstance(invocation, dict)
                    or invocation.keys() != set(INVOCATION_FIELDS)):
                raise UpdateError("bridge activation has no verified checkpoint protocol; inspect status")

    def rollback(self):
        if self.state is None or self.state["phase"] != "activated":
            raise UpdateError("explicit rollback requires an activated transaction; inspect status")
        self.require_activation_protocol()
        for name in self.names:
            expected = self.manifest["sha256"][name]
            if digest(BIN / name) != expected:
                raise UpdateError("active binary differs from this transaction")
        if digest(Path(SPEC)) != self.state["candidate_spec_sha256"]:
            raise UpdateError("active spec differs from this transaction")
        self.restore(expected_invocation=self.state.get("candidate_invocation"))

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
        if manifest.get('role') == 'exit' and args.action != 'status':
            reject_unaccepted_tunnel_recovery()
        if args.action in {"activate", "rollback"}:
            unit = "ultra-update-" + manifest["id"] + "-" + args.action + ".service"
            if not args.worker:
                # The unit name is stable across reconnections. The local
                # receipt remains authoritative after systemd unloads the unit.
                command([
                    "systemd-run", "--quiet", "--no-block", "--unit=" + unit,
                    # Keep the stopped relay unit referenced so systemd cannot
                    # garbage-collect its exit status before we can verify it.
                    "--property=Type=exec", "--property=After=" + RELAY,
                    sys.executable, str(Path(__file__).resolve()),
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
            if manifest.get('role') == 'exit' and args.action != 'status':
                reject_unaccepted_tunnel_recovery()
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
