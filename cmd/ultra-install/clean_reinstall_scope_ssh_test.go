package main

import (
	"os"
	"strings"
	"testing"
)

func TestCleanReinstallScopeCanonicalSSHPreflight(t *testing.T) {
	s := cleanScopeFixture()
	s.Writers[0].Addresses[0] = "::ffff:192.0.2.1"
	s.Transport.Endpoints[0].Address = "::ffff:192.0.2.1"
	s.Transport.Source = "::ffff:192.0.2.99"
	s.Transport.Endpoints[0].Pin = strings.TrimSpace(s.Transport.Endpoints[0].Pin) + " fixture-comment\n"
	// Equivalent representations retain the original approval.
	transport, err := s.canonicalTransport(s.Protected, "candidate")
	if err != nil {
		t.Fatal(err)
	}
	e := transport.Endpoints[0]
	if e.Address != "192.0.2.1" || transport.Source != "192.0.2.99" || e.Pin != cleanScopeFixture().Transport.Endpoints[0].Pin {
		t.Fatalf("unexpected canonical transport: %+v", transport)
	}
	tr, target := cleanTestTransport(t)
	tr.plan.SSH.ManualUpdateDirectInterface = transport.Interface
	tr.plan.SSH.ManualUpdateDirectSource = transport.Source
	target.Address = e.Address
	physicalCalls, routeCalls := 0, 0
	tr.physical = func(name string) error {
		physicalCalls++
		if name != transport.Interface {
			return os.ErrInvalid
		}
		return nil
	}
	tr.route = func(address, source string) (string, error) {
		routeCalls++
		if address != e.Address || source != transport.Source {
			return "", os.ErrInvalid
		}
		return transport.Interface, nil
	}
	if _, err := cleanTestSSHArgs(tr, target, e.Pin, true, "probe"); err != nil {
		t.Fatal(err)
	}
	if physicalCalls != 1 || routeCalls != 1 {
		t.Fatalf("preflight calls: physical=%d route=%d", physicalCalls, routeCalls)
	}
	if _, err := cleanTestSSHArgs(tr, target, e.Pin, false, "probe"); err != nil {
		t.Fatal(err)
	}
	if _, err := cleanTestSSHArgs(tr, target, cleanTestKey(t), true, "probe"); err == nil {
		t.Fatal("changed pin accepted")
	}
}

func TestCleanReinstallScopeCanonicalSSHRejectsChanges(t *testing.T) {
	for name, mutate := range map[string]func(*cleanReinstallScope){
		"approval": func(s *cleanReinstallScope) { s.Exclusivity.Accepted = false },
		"source":   func(s *cleanReinstallScope) { s.Transport.Source = "192.0.2.98" },
		"endpoint": func(s *cleanReinstallScope) {
			s.Writers[0].Addresses[0] = "192.0.2.10"
			s.Transport.Endpoints[0].Address = "192.0.2.10"
		},
		"pin": func(s *cleanReinstallScope) { s.Transport.Endpoints[0].Pin = cleanTestKey(t) },
		"unsupported pin options": func(s *cleanReinstallScope) {
			s.Transport.Endpoints[0].Pin = "no-port-forwarding " + s.Transport.Endpoints[0].Pin
			s.Exclusivity.ScopeID = s.scopeID()
		},
		"scoped IPv6": func(s *cleanReinstallScope) {
			s.Transport.Endpoints[0].Address = "fe80::1%eth0"
			s.Exclusivity.ScopeID = s.scopeID()
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := cleanScopeFixture()
			mutate(&s)
			if _, err := s.canonicalTransport(s.Protected, "candidate"); err == nil {
				t.Fatal("invalid or stale scope accepted")
			}
		})
	}
}
