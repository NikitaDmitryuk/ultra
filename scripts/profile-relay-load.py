#!/usr/bin/env python3
"""Run a bounded HTTPS download workload while profiling the bridge."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import ipaddress
import json
import math
import os
from pathlib import Path
import shlex
import subprocess
import threading
import time
from urllib.parse import urlsplit


BRIDGE_REQUEST = """
import json, pathlib, shlex, sys, time, urllib.request
def request(method, path, data):
    token = next(shlex.split(line.partition('=')[2], comments=True)[0]
                 for line in pathlib.Path('/etc/ultra-relay/environment').read_text().splitlines()
                 if line.startswith('ULTRA_RELAY_ADMIN_TOKEN='))
    req = urllib.request.Request('http://127.0.0.1:8443' + path, method=method,
                                 headers={'Authorization': 'Bearer ' + token,
                                          'Content-Type': 'application/json'},
                                 data=json.dumps(data).encode() if data is not None else None)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(req, timeout=5) as response:
        body = response.read(32 * 1024 * 1024 + 1)
    if path.endswith('/artifact'):
        if len(body) > 32 * 1024 * 1024:
            raise ValueError('artifact exceeds server cap')
        sys.stdout.buffer.write(body)
    elif path == '/v1/hardening':
        state = json.loads(body)['runtime']
        keys = ('mode', 'revision', 'applied_revision', 'confirmed_at', 'traffic_queue')
        print(json.dumps({key: state[key] for key in keys} | {'checked_unix': time.time()}))
    else:
        sys.stdout.buffer.write(body)
"""
CAPTURES = "/v1/diagnostics/captures"
ARTIFACTS = {"cpu": "pprof", "trace": "trace", "block": "zip", "mutex": "zip", "network": "json"}


def admin(command, path, method="GET", data=None):
    program = BRIDGE_REQUEST + f"\nrequest({method!r}, {path!r}, {data!r})\n"
    result = subprocess.run(command, input=program.encode(), capture_output=True, timeout=12)
    if result.returncode:
        raise RuntimeError(f"bridge request failed: {method} {path}")
    if path.endswith("/artifact") or method == "DELETE":
        return result.stdout
    return json.loads(result.stdout)


def curl(args, url, *options):
    return subprocess.run(
        ["curl", "-q", "--silent", "--noproxy", "", "--proxy", args.proxy,
         "--proto", "=https", "--connect-timeout", "4", "--max-time", "8", *options, "--", url],
        capture_output=True, text=True, timeout=10,
    )


def prove_egress(args):
    response = curl(args, args.echo, "--fail", "--max-filesize", "128")
    if response.returncode or response.stdout.strip() != str(args.exit_ip):
        raise RuntimeError("SOCKS egress did not match the expected Ultra exit")


def sample(args, worker):
    started = time.time()
    response = curl(args, args.target, "--output", "/dev/null", "--header", "Accept-Encoding: identity",
                    "--max-filesize", str(args.bytes), "--limit-rate", str(args.kib_per_second * 1024),
                    "--write-out", "%{http_code} %{size_download} %{time_starttransfer} %{time_total}")
    finished = time.time()
    code, size, ttfb, total = response.stdout.split()
    return {"worker": worker, "started_unix": started, "finished_unix": finished,
            "ok": response.returncode == 0 and code == "200" and int(size) == args.bytes,
            "curl_status": response.returncode, "http_status": int(code), "bytes": int(size),
            "ttfb_ms": float(ttfb) * 1000, "total_ms": float(total) * 1000}


def summarize(rows):
    good = [row for row in rows if row["ok"]]
    if not rows:
        return {"requests": 0}
    span = max(row["finished_unix"] for row in rows) - min(row["started_unix"] for row in rows)
    ttfb = sorted(row["ttfb_ms"] for row in good)
    return {"requests": len(rows), "errors": len(rows) - len(good),
            "bytes": sum(row["bytes"] for row in good), "elapsed_seconds": round(span, 3),
            "mbps": round(sum(row["bytes"] for row in good) * 8 / span / 1e6, 3),
            "ttfb_p50_ms": ttfb[math.ceil(len(ttfb) * .50) - 1] if ttfb else None,
            "ttfb_p95_ms": ttfb[math.ceil(len(ttfb) * .95) - 1] if ttfb else None}


def latency_probe(args, stop, phase, rows):
    while not stop.is_set():
        start = time.monotonic()
        label = phase[0]
        if label == "preflight":
            stop.wait(0.2)
            continue
        at = time.time()
        response = curl(args, args.latency_url, "--fail", "--max-filesize", "4096",
                        "--output", "/dev/null", "--write-out", "%{time_starttransfer} %{time_total}")
        ttfb, total = map(float, response.stdout.split())
        if phase[0] == label:
            rows[label].append({"started_unix": at, "finished_unix": time.time(), "bytes": 0,
                                "ok": response.returncode == 0, "ttfb_ms": ttfb * 1000, "total_ms": total * 1000})
        stop.wait(max(0, 1 - (time.monotonic() - start)))


def check_bridge(args, report, phase):
    state = admin(args.ssh, "/v1/hardening")
    report["bridge"].append({"phase": phase, **state})
    queue = state["traffic_queue"]
    if (state["mode"] != "online" or state["applied_revision"] != state["revision"]
            or not queue["ready"] or queue["batches"] > 4):
        raise RuntimeError("bridge runtime or accounting queue is unhealthy")
    return queue["batches"]


def wait_for_empty_queue(args, report, phase):
    for attempt in range(6):
        if check_bridge(args, report, phase) == 0:
            return
        if attempt < 5:
            time.sleep(3)
    raise RuntimeError(f"accounting queue did not reach zero during {phase}")


def capture_profile(args, report, kind, duration, stop, deadline):
    request = {"kind": kind, "duration_seconds": duration}
    if kind == "network":
        request["interface_name"] = args.network_interface
    capture = admin(args.ssh, CAPTURES, "POST", request)
    report["captures"][kind] = capture
    path = f"{CAPTURES}/{capture['id']}"
    try:
        while not stop.is_set() and time.monotonic() < deadline:
            capture = admin(args.ssh, path)
            report["captures"][kind] = capture
            if capture["state"] == "completed":
                artifact = admin(args.ssh, path + "/artifact")
                if not artifact or len(artifact) != capture["artifact_size_bytes"]:
                    raise RuntimeError(f"{kind} artifact size does not match capture metadata")
                (args.output / f"bridge-{kind}.{ARTIFACTS[kind]}").write_bytes(artifact)
                return
            if capture["state"] != "running":
                raise RuntimeError(f"{kind} capture ended in state {capture['state']}")
            check_bridge(args, report, "load")
            stop.wait(3)
        raise RuntimeError(f"{kind} capture did not complete under load")
    finally:
        admin(args.ssh, path, "DELETE")


def window_summary(args, capture, load):
    start = datetime.fromisoformat(capture["started_at"]).timestamp()
    end = datetime.fromisoformat(capture["expected_end_at"]).timestamp()
    for index in range(args.streams):
        rows = [row for row in load if row["worker"] == index]
        if not rows or rows[0]["started_unix"] > start or rows[-1]["finished_unix"] < end:
            raise RuntimeError(f"load did not span the {capture['kind']} window on both clocks")
    return summarize([row for row in load if row["started_unix"] >= start and row["finished_unix"] <= end])


def run(args, report, phase):
    prove_egress(args)
    report["egress_preflight"] = True
    caps = admin(args.ssh, "/v1/diagnostics/capabilities")
    durations = {option["kind"]: option["duration_seconds"] for option in caps["kinds"]}
    schedule = [(kind, args.cpu_seconds if kind == "cpu" else 10) for kind in args.kinds]
    for kind, duration in schedule:
        if duration not in durations.get(kind, []):
            raise RuntimeError(f"bridge does not support {kind} capture for {duration} seconds")
    if "network" in args.kinds and not any(
        interface["name"] == args.network_interface for interface in caps["interfaces"]
    ):
        raise RuntimeError("network interface is not available to the bridge profiler")
    wait_for_empty_queue(args, report, "baseline")
    if args.latency_url:
        phase[0] = "idle"
        time.sleep(10)
    baseline = report["samples"]["baseline"]
    phase[0] = "baseline"
    for _ in range(3):
        baseline.append(sample(args, 0))
        if not baseline[-1]["ok"]:
            raise RuntimeError("HTTPS fixture failed at baseline")

    load = report["samples"]["load"]
    phase[0] = "load"
    stop, warmed = threading.Event(), threading.Event()
    deadline = time.monotonic() + sum(duration + 12 for _, duration in schedule) + 10

    def worker(index):
        try:
            while not stop.is_set() and time.monotonic() < deadline:
                row = sample(args, index)
                load.append(row)
                if not row["ok"]:
                    raise RuntimeError("HTTPS transfer failed under load")
                warmed.set()
        except BaseException:
            stop.set()
            warmed.set()
            raise

    with ThreadPoolExecutor(max_workers=args.streams) as pool:
        workers = [pool.submit(worker, index) for index in range(args.streams)]
        try:
            if not warmed.wait(10) or stop.is_set():
                raise RuntimeError("load did not warm up")
            for kind, duration in schedule:
                if stop.is_set():
                    raise RuntimeError("load stopped before all captures completed")
                capture_profile(args, report, kind, duration, stop, deadline)
        finally:
            stop.set()
            for task in workers:
                task.result()

    report["profile_windows"] = {
        kind: window_summary(args, capture, load) for kind, capture in report["captures"].items()
    }

    prove_egress(args)
    report["egress_recovery"] = True
    phase[0] = "recovery"
    recovery = report["samples"]["recovery"]
    for _ in range(3):
        recovery.append(sample(args, 0))
    wait_for_empty_queue(args, report, "recovery")
    if not all(row["ok"] for row in recovery):
        raise RuntimeError("HTTPS fixture failed after load")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ssh", required=True, type=shlex.split,
                        help="pinned SSH command running python3 - on the bridge; reads program on stdin")
    parser.add_argument("--proxy", required=True, help="SOCKS5 hostname proxy on loopback")
    parser.add_argument("--exit-ip", required=True, type=ipaddress.ip_address)
    parser.add_argument("--echo", required=True, help="HTTPS egress IP echo endpoint")
    parser.add_argument("--target", required=True, help="HTTPS fixture returning exactly --bytes")
    parser.add_argument("--latency-url", help="optional lightweight HTTPS probe (up to 4096 bytes), at most 1 Hz")
    parser.add_argument("--bytes", type=int, default=2 * 1024 * 1024)
    parser.add_argument("--streams", type=int, choices=range(1, 9), default=2)
    parser.add_argument("--kib-per-second", type=int, default=512, help="download rate per stream")
    parser.add_argument("--cpu-seconds", type=int, choices=(10, 30), default=30)
    parser.add_argument("--kinds", nargs="+", choices=ARTIFACTS, default=["cpu"],
                        help="capture modes, in order, under the same continuous load")
    parser.add_argument("--network-interface", help="bridge interface reported by diagnostics capabilities")
    parser.add_argument("--output", required=True, type=Path, help="new private artifact directory")
    args = parser.parse_args()
    if len(args.kinds) != len(set(args.kinds)):
        parser.error("capture modes must be unique")
    if "network" in args.kinds and not args.network_interface:
        parser.error("network capture requires --network-interface")
    proxy = urlsplit(args.proxy)
    if (proxy.scheme != "socks5h" or proxy.hostname not in ("127.0.0.1", "::1")
            or not proxy.port or proxy.username is not None or proxy.path or proxy.query or proxy.fragment):
        parser.error("--proxy must be an explicit loopback socks5h:// address")
    for url in filter(None, (args.target, args.echo, args.latency_url)):
        parsed = urlsplit(url)
        if parsed.scheme != "https" or not parsed.hostname or parsed.username is not None:
            parser.error("URLs must use HTTPS without credentials")
    if (not args.ssh or not 64 <= args.kib_per_second <= 1525
            or not 65536 <= args.bytes <= 4 * 1024 * 1024
            or args.bytes > 5 * args.kib_per_second * 1024):
        parser.error("require a bridge command, 64–1525 KiB/s, and 64 KiB–4 MiB fitting in five seconds")

    os.umask(0o077)
    args.output.mkdir(mode=0o700)
    report = {"started_at": datetime.now(timezone.utc).isoformat(), "bridge": [], "captures": {},
              "settings": {key: getattr(args, key) for key in ("bytes", "streams", "kib_per_second", "cpu_seconds", "kinds")},
              "samples": {phase: [] for phase in ("baseline", "load", "recovery")}}
    phase = ["preflight"]
    stop_probe = threading.Event()
    try:
        with ThreadPoolExecutor(max_workers=1) as pool:
            probe = None
            if args.latency_url:
                report["latency_samples"] = {key: [] for key in ("idle", "baseline", "load", "recovery")}
                probe = pool.submit(latency_probe, args, stop_probe, phase, report["latency_samples"])
            try:
                run(args, report, phase)
            finally:
                stop_probe.set()
                if probe is not None:
                    probe.result()
    except (RuntimeError, ValueError, KeyError, OSError, subprocess.TimeoutExpired) as error:
        report["error"] = str(error)
    finally:
        report["summary"] = {phase: summarize(rows) for phase, rows in report["samples"].items()}
        if "latency_samples" in report:
            report["latency_summary"] = {phase: summarize(rows) for phase, rows in report["latency_samples"].items()}
        (args.output / "report.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps({"output": str(args.output), "summary": report["summary"], "error": report.get("error")}))
    return int("error" in report)


if __name__ == "__main__":
    raise SystemExit(main())
