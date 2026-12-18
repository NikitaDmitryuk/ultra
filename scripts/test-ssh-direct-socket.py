#!/usr/bin/env python3
"""Local integration coverage for the interface-bound SSH ProxyCommand helper."""

import socket
import subprocess
import sys
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HELPER = ROOT / "scripts" / "ssh-direct-socket.py"


class DirectSocketTests(unittest.TestCase):
    def test_loopback_bidirectional_relay_and_half_close(self):
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        port = server.getsockname()[1]
        observed = {}

        def serve():
            conn, _ = server.accept()
            with conn:
                observed["request"] = conn.recv(100)
                conn.sendall(b"reply:")
                observed["tail"] = conn.recv(1)
                conn.sendall(b"done")

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        result = subprocess.run(
            [sys.executable, str(HELPER), "--interface", "lo", "--source", "127.0.0.1", "--port", str(port), "--host", "127.0.0.1"],
            input=b"request",
            capture_output=True,
            timeout=5,
            check=False,
        )
        thread.join(timeout=2)
        server.close()
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
        self.assertEqual(result.stdout, b"reply:done")
        self.assertEqual(observed, {"request": b"request", "tail": b""})

    def test_bind_device_precedes_connect(self):
        source = HELPER.read_text()
        self.assertLess(source.index("socket.SO_BINDTODEVICE"), source.index("sock.connect(address)"))

    def test_failure_diagnostic_does_not_echo_addresses(self):
        target = "203.0.113.17"
        source = "192.0.2.39"
        result = subprocess.run(
            [sys.executable, str(HELPER), "--interface", "missing-iface", "--source", source, "--port", "1", "--host", target],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=5,
            check=False,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn(target.encode(), result.stdout + result.stderr)
        self.assertNotIn(source.encode(), result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
