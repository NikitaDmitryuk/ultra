#!/usr/bin/env python3
"""Open an interface-bound TCP stream for use as an OpenSSH ProxyCommand."""

import argparse
import ipaddress
import select
import socket
import sys


def parse_args():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--interface", required=True, help="network interface name")
    parser.add_argument("--source", help="optional literal source IP address")
    parser.add_argument("--timeout", type=float, default=10.0, help="connect timeout in seconds")
    parser.add_argument("--port", type=int, default=22)
    parser.add_argument("--host", required=True, help="literal IPv4 or IPv6 address")
    return parser.parse_args()


def relay(sock):
    """Relay bytes until both sides have finished, preserving TCP half-close."""
    input_fd = sys.stdin.fileno()
    input_open = True
    while True:
        readable = [sock]
        if input_open:
            readable.append(input_fd)
        ready, _, _ = select.select(readable, [], [])
        if sock in ready:
            data = sock.recv(65536)
            if not data:
                return
            sys.stdout.buffer.write(data)
            sys.stdout.buffer.flush()
        if input_fd in ready:
            data = sys.stdin.buffer.read1(65536)
            if data:
                sock.sendall(data)
            else:
                input_open = False
                sock.shutdown(socket.SHUT_WR)


def main():
    args = parse_args()
    try:
        target = ipaddress.ip_address(args.host)
        source = ipaddress.ip_address(args.source) if args.source else None
        if not args.interface or "\0" in args.interface:
            raise ValueError
        if not 0 < args.port < 65536 or args.timeout <= 0:
            raise ValueError
        if source is not None and source.version != target.version:
            raise ValueError
        family = socket.AF_INET if target.version == 4 else socket.AF_INET6
        address = (str(target), args.port) if family == socket.AF_INET else (str(target), args.port, 0, 0)
        sock = socket.socket(family, socket.SOCK_STREAM)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, args.interface.encode() + b"\0")
            if source is not None:
                bind_address = (str(source), 0) if family == socket.AF_INET else (str(source), 0, 0, 0)
                sock.bind(bind_address)
            sock.settimeout(args.timeout)
            sock.connect(address)
            sock.settimeout(None)
            relay(sock)
        finally:
            sock.close()
    except (ValueError, OSError, OverflowError):
        # ProxyCommand output is the SSH transport; diagnostics must not leak
        # supplied addresses or contaminate stdout.
        sys.stderr.write("ssh-direct-socket: connection failed\n")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
