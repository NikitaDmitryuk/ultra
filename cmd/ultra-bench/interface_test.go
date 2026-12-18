package main

import (
	"context"
	"errors"
	"net"
	"testing"
)

func TestExplicitBoundDNSServerValidation(t *testing.T) {
	for _, address := range []string{"192.0.2.53:53", "[2001:db8::53]:5353"} {
		if err := validateDNSServer("fixture", address); err != nil {
			t.Fatal("valid DNS IP endpoint rejected", err)
		}
	}
	for _, address := range []string{"resolver.example:53", "192.0.2.53", "192.0.2.53:0", "192.0.2.53:65536", "192.0.2.53:bad"} {
		if err := validateDNSServer("fixture", address); err == nil {
			t.Fatal("invalid DNS endpoint accepted", address)
		}
	}
	if err := validateDNSServer("", "192.0.2.53:53"); err == nil {
		t.Fatal("explicit DNS server accepted without an interface")
	}
}

func TestBoundResolverOverrideAndFailureDoNotFallback(t *testing.T) {
	want := errors.New("bind denied")
	for _, override := range []string{"", "192.0.2.53:5353"} {
		calls := 0
		dial := resolverDialContext(func(_ context.Context, network, address string) (net.Conn, error) {
			calls++
			if network != "udp" {
				t.Fatal("resolver network was changed", network)
			}
			expected := override
			if expected == "" {
				expected = "127.0.0.53:53"
			}
			if address != expected {
				t.Fatalf("DNS address %q, wanted %q", address, expected)
			}
			return nil, want
		}, override)
		if _, err := dial(context.Background(), "udp", "127.0.0.53:53"); !errors.Is(err, want) || calls != 1 {
			t.Fatal("DNS bind error was lost or fallback attempted", err, calls)
		}
	}
}
