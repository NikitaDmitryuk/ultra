//go:build !linux

package main

import "fmt"

func installInterfaceDialer(name, dnsServer string) error {
	if name != "" || dnsServer != "" {
		return fmt.Errorf("outbound interface binding is supported only on Linux")
	}
	return nil
}
