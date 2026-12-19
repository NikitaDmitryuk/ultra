package main

import (
	"context"
	"fmt"
	"net"
	"strconv"
)

func validateDNSServer(iface, address string) error {
	if address == "" {
		return nil
	}
	if iface == "" {
		return fmt.Errorf("-dns-server requires -interface")
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil || net.ParseIP(host) == nil {
		return fmt.Errorf("DNS server must be an IP:port")
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return fmt.Errorf("DNS server port must be 1..65535")
	}
	return nil
}

func resolverDialContext(
	dial func(context.Context, string, string) (net.Conn, error),
	server string,
) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		if server != "" {
			address = server
		}
		connection, err := dial(ctx, network, address)
		if err != nil {
			return nil, fmt.Errorf(
				"DNS socket on selected interface failed; configure -dns-server IP:port if the OS uses a loopback stub: %w",
				err,
			)
		}
		return connection, nil
	}
}
