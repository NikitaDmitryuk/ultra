#!/usr/bin/env python3
"""Fail-closed planning scaffold; it does not connect to or provision a lab."""

import argparse
import ipaddress
import json
import sys


ROLES = ("operator", "bridge", "static_exit", "managed_exit", "primary",
         "standby", "external_writer", "client", "fake_provider_dns")
DOCUMENTATION_NETWORKS = tuple(ipaddress.ip_network(net) for net in (
    "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"))
PREREQUISITES = (
    "isolated_linux_vms", "systemd_cgroup_v2", "network_separation",
    "test_ssh_keys_and_credentials", "pinned_ssh_and_allowlist",
    "test_config_0600_and_private_workspaces", "test_postgresql_and_standby",
    "sanitized_database_fixture", "external_writer", "synthetic_provider_dns",
    "provider_delayed_and_ambiguous_effects", "route_capable_client",
    "isolated_happ_client", "committed_candidate", "independent_snapshots",
    "baseline_vpn_and_protected_sentinels",
)


def validate_fixture(config):
    # Only synthetic documentation addresses are accepted by this scaffold.
    # Neither an assertion of isolation nor an address range proves a real lab safe.
    if not isinstance(config, dict) or not {"lab_only", "targets"} <= set(config) or set(config) - {"lab_only", "targets", "prerequisites"}:
        raise ValueError("expected lab_only, targets and optional prerequisites; credentials are forbidden")
    if config["lab_only"] is not True:
        raise ValueError("explicit lab_only: true required")
    targets = config["targets"]
    if not isinstance(targets, dict) or set(targets) != set(ROLES):
        raise ValueError("targets must contain exactly the required lab roles")
    addresses = []
    for role in ROLES:
        value = targets[role]
        if not isinstance(value, str):
            raise ValueError("targets must be literal synthetic IP addresses")
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            raise ValueError("targets must be literal synthetic IP addresses") from None
        if address.version != 4 or not any(address in net for net in DOCUMENTATION_NETWORKS):
            raise ValueError("only RFC 5737 synthetic targets are accepted; real endpoints forbidden")
        addresses.append(address)
    if len(set(addresses)) != len(addresses):
        raise ValueError("lab roles require distinct synthetic targets")
    prerequisites = config.get("prerequisites", {})
    if not isinstance(prerequisites, dict) or set(prerequisites) - set(PREREQUISITES):
        raise ValueError("unknown prerequisites")
    if any(type(value) is not bool for value in prerequisites.values()):
        raise ValueError("prerequisites must be booleans")


def preflight(config):
    """Report declarations only: synthetic fixtures cannot prove lab readiness."""
    validate_fixture(config)
    declared = config.get("prerequisites", {})
    return [name for name in PREREQUISITES if declared.get(name) is not True]


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fixture", help="JSON synthetic topology, not a real lab config")
    args = parser.parse_args(argv)
    if not args.fixture:
        print("BLOCKED: no isolated lab configured; this scaffold cannot run lab checks", file=sys.stderr)
        return 2
    try:
        with open(args.fixture, encoding="utf-8") as file:
            config = json.load(file)
        missing = preflight(config)
    except (OSError, UnicodeError, ValueError) as error:
        print(f"BLOCKED: invalid synthetic fixture ({type(error).__name__}); no lab checks run", file=sys.stderr)
        return 2
    if missing:
        print("BLOCKED: missing prerequisite declarations: " + ", ".join(missing), file=sys.stderr)
    else:
        print("BLOCKED: prerequisite declarations are unverified, not evidence of an isolated lab", file=sys.stderr)
    print("BLOCKED: synthetic topology validated only; no VM, SSH, systemd, DB, VPN, "
          "provider, snapshots, client, or acceptance checks run", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
