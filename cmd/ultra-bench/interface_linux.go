//go:build linux

package main

import (
	"fmt"
	"net"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

func interfaceDialer(name, dnsServer string) (*net.Dialer, error) {
	if err := validateDNSServer(name, dnsServer); err != nil {
		return nil, err
	}
	dialer := &net.Dialer{Timeout: 3 * time.Second}
	if name == "" {
		return dialer, nil
	}
	if _, err := net.InterfaceByName(name); err != nil {
		return nil, fmt.Errorf("outbound interface is unavailable: %w", err)
	}
	dialer.Control = interfaceSocketControl(name, true, unix.SetsockoptString)
	resolverDialer := &net.Dialer{Timeout: 3 * time.Second, Control: interfaceSocketControl(name, false, unix.SetsockoptString)}
	dialer.Resolver = &net.Resolver{PreferGo: true, StrictErrors: true, Dial: resolverDialContext(resolverDialer.DialContext, dnsServer)}
	return dialer, nil
}

// Local SOCKS/HTTP proxies must remain reachable over loopback. Every socket
// leaving the host is bound to the selected device; a failed setsockopt aborts
// the dial instead of falling back to the host's VPN route.
func interfaceSocketControl(
	name string,
	allowLoopback bool,
	setOption func(int, int, int, string) error,
) func(string, string, syscall.RawConn) error {
	return func(_, address string, raw syscall.RawConn) error {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return fmt.Errorf("cannot inspect outbound socket address: %w", err)
		}
		if ip := net.ParseIP(host); allowLoopback && ip != nil && ip.IsLoopback() {
			return nil
		}
		var bindErr error
		if err := raw.Control(func(fd uintptr) {
			bindErr = setOption(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, name)
		}); err != nil {
			return fmt.Errorf("cannot access outbound socket: %w", err)
		}
		if bindErr != nil {
			return fmt.Errorf("cannot bind outbound socket to interface: %w", bindErr)
		}
		return nil
	}
}
