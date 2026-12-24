//go:build !linux

package main

import (
	"fmt"
	"net"
	"time"
)

func interfaceDialer(name, dnsServer string) (*net.Dialer, error) {
	if err := validateDNSServer(name, dnsServer); err != nil {
		return nil, err
	}
	if name != "" {
		return nil, fmt.Errorf("outbound interface binding is supported only on Linux")
	}
	return &net.Dialer{Timeout: 3 * time.Second}, nil
}
