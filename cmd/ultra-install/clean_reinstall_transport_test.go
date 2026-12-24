package main

import (
	"errors"
	"strings"
	"testing"
)

func TestCleanReinstallBoundPreflight(t *testing.T) {
	s := cleanScopeFixture()
	s.Writers[0].Addresses[0] = "::ffff:192.0.2.1"
	s.Transport.Endpoints[0].Address = "::ffff:192.0.2.1"
	s.Transport.Source = "::ffff:192.0.2.99"
	s.Transport.Endpoints[0].Pin = strings.TrimSpace(s.Transport.Endpoints[0].Pin) + " comment\n"
	tr, _ := cleanTestTransport(t)
	tr.plan.SSH.ManualUpdateDirectSource = "192.0.2.200"
	tr.plan.SSH.ManualUpdateDirectInterface = "bad0"
	calls := 0
	tr.physical = func(name string) error {
		if name != s.Transport.Interface {
			return errors.New("wrong interface")
		}
		return nil
	}
	tr.route = func(address, source string) (string, error) {
		calls++
		if address != "192.0.2.1" || source != "192.0.2.99" {
			return "", errors.New("wrong route")
		}
		return s.Transport.Interface, nil
	}
	b, err := bindCleanReinstallPreflight(s, s.Protected, "candidate", s.Transport.Endpoints[0].HostIdentity, false, tr)
	if err != nil {
		t.Fatal(err)
	}
	if err = b.preflight(false); err == nil {
		t.Fatal("pin not independently approved")
	}
	if err = b.preflight(true); err != nil {
		t.Fatal(err)
	}
	if err = b.preflight(false); err != nil {
		t.Fatal(err)
	}
	if calls != 3 {
		t.Fatalf("route checks: %d", calls)
	}
	if _, err := b.ansibleArgs(); err == nil {
		t.Fatal("Ansible accepted")
	}
	if tr.plan.SSH.ManualUpdateDirectInterface != "bad0" {
		t.Fatal("caller transport modified")
	}
}

func TestCleanReinstallBindingRejects(t *testing.T) {
	for _, name := range []string{"observation", "candidate", "endpoint", "jump", "stale scope"} {
		t.Run(name, func(t *testing.T) {
			s := cleanScopeFixture()
			observed := s.Protected
			candidate, host, jump := "candidate", s.Transport.Endpoints[0].HostIdentity, false
			switch name {
			case "observation":
				observed.Database = "different"
			case "candidate":
				candidate = "different"
			case "endpoint":
				host = "not-planned"
			case "jump":
				jump = true
			case "stale scope":
				s.Transport.Source = "192.0.2.98"
			}
			tr, _ := cleanTestTransport(t)
			if _, err := bindCleanReinstallPreflight(s, observed, candidate, host, jump, tr); err == nil {
				t.Fatal("invalid binding accepted")
			}
		})
	}
}
