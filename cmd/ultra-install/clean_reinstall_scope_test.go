package main

import (
	"crypto/ed25519"
	"testing"

	"golang.org/x/crypto/ssh"
)

func cleanScopeFixture() cleanReinstallScope {
	s := cleanReinstallScope{
		Writers: []cleanReinstallHost{
			{Identity: "bridge", Addresses: []string{"192.0.2.1"}, Role: "bridge"},
			{Identity: "static", Addresses: []string{"192.0.2.2"}, Role: "static"},
			{Identity: "primary", Addresses: []string{"192.0.2.3"}, Role: "primary"},
			{Identity: "managed", Addresses: []string{"192.0.2.4"}, Role: "managed"},
			{Identity: "former", Addresses: []string{"192.0.2.5"}, Role: "former"},
			{Identity: "operator", Role: "operator"},
			{Identity: "external", Role: "external"},
		},
		Targets: []cleanReinstallTarget{
			{Identity: "bridge", Role: "bridge", ConfirmedCurrent: true},
			{Identity: "static", Role: "static", ConfirmedCurrent: true},
		},
		Protected: cleanReinstallProtected{
			PrimaryIdentity:  "primary",
			SystemIdentifier: "system",
			Database:         "db",
			Migrations:       []string{"1"},
			Objects: []cleanReinstallProtectedObject{
				{
					"bridge",
					"tunnel",
					"tunnel-id",
				}, {"bridge", "replica", "replica-id"}, {"bridge", "certificate", "cert-id"}, {"bridge", "key", "key-id"}, {"managed", "route", "route-id"}, {"operator", "evidence", "evidence-id"},
			},
		},
		Exclusivity: cleanReinstallExclusivity{
			CandidateID:      "candidate",
			Window:           "window",
			Owner:            "owner",
			Accepted:         true,
			SourcesIsolated:  true,
			FullParkObserved: true,
		},
		InventoryComplete: true, IdentitySeparationObserved: true, ProtectedOverlapChecked: true,
	}
	s.Transport = cleanReinstallTransport{Interface: "eth0", Source: "192.0.2.99"}
	key, _ := ssh.NewPublicKey(ed25519.PublicKey(make([]byte, ed25519.PublicKeySize)))
	for _, h := range s.Writers[:4] {
		s.Transport.PlannedHosts = append(s.Transport.PlannedHosts, h.Identity)
		s.Transport.Endpoints = append(
			s.Transport.Endpoints,
			cleanReinstallSSHEndpoint{h.Identity, h.Addresses[0], string(ssh.MarshalAuthorizedKey(key))},
		)
	}
	s.Exclusivity.ScopeID = s.scopeID()
	return s
}

func TestCleanReinstallScope(t *testing.T) {
	fixture := cleanScopeFixture()
	if err := fixture.validate(fixture.Protected, "candidate"); err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(*cleanReinstallScope){
		"primary target":            func(s *cleanReinstallScope) { s.Targets[0] = cleanReinstallTarget{"primary", "primary", true} },
		"managed target":            func(s *cleanReinstallScope) { s.Targets[0] = cleanReinstallTarget{"managed", "managed", true} },
		"former target":             func(s *cleanReinstallScope) { s.Targets[0] = cleanReinstallTarget{"former", "former", true} },
		"unknown target":            func(s *cleanReinstallScope) { s.Targets[0].Identity = "unknown" },
		"role mismatch":             func(s *cleanReinstallScope) { s.Targets[0].Role = "static" },
		"unconfirmed":               func(s *cleanReinstallScope) { s.Targets[0].ConfirmedCurrent = false },
		"duplicate target":          func(s *cleanReinstallScope) { s.Targets[1] = s.Targets[0] },
		"alias":                     func(s *cleanReinstallScope) { s.Writers[2].Addresses = []string{"::ffff:192.0.2.1"} },
		"hostname unknown":          func(s *cleanReinstallScope) { s.Writers[0].Addresses = []string{"example.com"} },
		"identity unknown":          func(s *cleanReinstallScope) { s.IdentitySeparationObserved = false },
		"inventory unknown":         func(s *cleanReinstallScope) { s.InventoryComplete = false },
		"protected overlap unknown": func(s *cleanReinstallScope) { s.ProtectedOverlapChecked = false },
		"protected host unknown":    func(s *cleanReinstallScope) { s.Protected.Objects[0].HostIdentity = "unknown" },
		"missing migrations":        func(s *cleanReinstallScope) { s.Protected.Migrations = nil },
		"missing category":          func(s *cleanReinstallScope) { s.Protected.Objects = s.Protected.Objects[:1] },
		"approval alone":            func(s *cleanReinstallScope) { s.Exclusivity.SourcesIsolated = false },
		"park unknown":              func(s *cleanReinstallScope) { s.Exclusivity.FullParkObserved = false },
		"unknown writer":            func(s *cleanReinstallScope) { s.Writers[5].Role = "unknown" },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			s := cleanScopeFixture()
			mutate(&s)
			s.Exclusivity.ScopeID = s.scopeID()
			if s.validate(s.Protected, "candidate") == nil {
				t.Fatal("accepted invalid scope")
			}
		})
	}
	s := cleanScopeFixture()
	s.Writers[0].Addresses[0] = "192.0.2.20"
	if s.validate(s.Protected, "candidate") == nil {
		t.Fatal("accepted changed scope with old approval")
	}
}

func FuzzCleanReinstallScopeRole(f *testing.F) {
	for _, role := range []string{"bridge", "static", "primary", "managed", "", "unknown"} {
		f.Add(role)
	}
	f.Fuzz(func(t *testing.T, role string) {
		s := cleanScopeFixture()
		s.Targets[0].Role = role
		if err := s.validate(s.Protected, "candidate"); (err == nil) != (role == "bridge") {
			t.Fatalf("unexpected result for role %q: %v", role, err)
		}
	})
}

func TestCleanReinstallApprovalBinding(t *testing.T) {
	for name, change := range map[string]func(*cleanReinstallScope){
		"candidate": func(s *cleanReinstallScope) { s.Exclusivity.CandidateID = "other" },
		"owner":     func(s *cleanReinstallScope) { s.Exclusivity.Owner = "other" },
		"window":    func(s *cleanReinstallScope) { s.Exclusivity.Window = "other" },
		"interface": func(s *cleanReinstallScope) { s.Transport.Interface = "eth1" },
		"source":    func(s *cleanReinstallScope) { s.Transport.Source = "2001:db8::2" },
		"pin":       func(s *cleanReinstallScope) { s.Transport.Endpoints[0].Pin = "other" },
	} {
		t.Run(name, func(t *testing.T) {
			s := cleanScopeFixture()
			change(&s)
			if s.validate(s.Protected, s.Exclusivity.CandidateID) == nil {
				t.Fatal("stale approval accepted")
			}
		})
	}
	s := cleanScopeFixture()
	if s.validate(s.Protected, "different-candidate") == nil {
		t.Fatal("candidate mismatch accepted")
	}
}

func TestCleanReinstallProtectedObservation(t *testing.T) {
	s := cleanScopeFixture()
	s.Protected.Objects = append(s.Protected.Objects, cleanReinstallProtectedObject{"bridge", "key", "second-key"})
	s.Exclusivity.ScopeID = s.scopeID()
	observed := s.Protected
	observed.Objects = append([]cleanReinstallProtectedObject(nil), s.Protected.Objects...)
	if s.validate(
		cleanReinstallProtected{
			PrimaryIdentity:  observed.PrimaryIdentity,
			SystemIdentifier: observed.SystemIdentifier,
			Database:         observed.Database,
			Migrations:       observed.Migrations,
			Objects:          observed.Objects[:len(observed.Objects)-1],
		},
		"candidate",
	) == nil {
		t.Fatal("missing second object accepted")
	}
	observed.Objects[len(observed.Objects)-1].Identity = "different"
	if s.validate(observed, "candidate") == nil {
		t.Fatal("mismatch accepted")
	}
}

func TestCleanReinstallCanonicalScope(t *testing.T) {
	s := cleanScopeFixture()
	s.Writers[0].Addresses = append(s.Writers[0].Addresses, "2001:db8::5")
	s.Protected.Migrations = append(s.Protected.Migrations, "2")
	s.Exclusivity.ScopeID = s.scopeID()
	id := s.scopeID()
	s.Writers[0].Addresses[1] = "2001:0db8:0:0:0:0:0:5"
	s.Transport.Source = "::ffff:192.0.2.99"
	s.Writers[0].Addresses[0], s.Writers[0].Addresses[1] = s.Writers[0].Addresses[1], s.Writers[0].Addresses[0]
	s.Writers[0], s.Writers[1] = s.Writers[1], s.Writers[0]
	s.Targets[0], s.Targets[1] = s.Targets[1], s.Targets[0]
	s.Protected.Migrations[0], s.Protected.Migrations[1] = s.Protected.Migrations[1], s.Protected.Migrations[0]
	s.Protected.Objects[0], s.Protected.Objects[1] = s.Protected.Objects[1], s.Protected.Objects[0]
	s.Transport.Endpoints[0], s.Transport.Endpoints[1] = s.Transport.Endpoints[1], s.Transport.Endpoints[0]
	s.Transport.PlannedHosts[0], s.Transport.PlannedHosts[1] = s.Transport.PlannedHosts[1], s.Transport.PlannedHosts[0]
	if s.scopeID() != id || s.validate(s.Protected, "candidate") != nil {
		t.Fatal("equivalent scope changed approval")
	}
}

func TestCleanReinstallFreshProtectedIdentity(t *testing.T) {
	for name, mutate := range map[string]func(*cleanReinstallProtected){
		"primary":              func(p *cleanReinstallProtected) { p.PrimaryIdentity = "other" },
		"system":               func(p *cleanReinstallProtected) { p.SystemIdentifier = "other" },
		"database":             func(p *cleanReinstallProtected) { p.Database = "other" },
		"migrations":           func(p *cleanReinstallProtected) { p.Migrations = []string{"2"} },
		"duplicate migrations": func(p *cleanReinstallProtected) { p.Migrations = []string{"1", "1"} },
	} {
		t.Run(name, func(t *testing.T) {
			s := cleanScopeFixture()
			observed := s.Protected
			mutate(&observed)
			if s.validate(observed, "candidate") == nil {
				t.Fatal("changed observation accepted")
			}
		})
	}
	s := cleanScopeFixture()
	s.Protected.Migrations = []string{"1", "2"}
	s.Exclusivity.ScopeID = s.scopeID()
	observed := s.Protected
	observed.Migrations = []string{"2", "1"}
	if s.validate(observed, "candidate") != nil {
		t.Fatal("reordered migrations rejected")
	}
}

func TestCleanReinstallUnspecifiedSource(t *testing.T) {
	for _, source := range []string{"0.0.0.0", "::", "::ffff:0.0.0.0"} {
		t.Run(source, func(t *testing.T) {
			s := cleanScopeFixture()
			s.Transport.Source = source
			s.Exclusivity.ScopeID = s.scopeID()
			if s.validate(s.Protected, "candidate") == nil {
				t.Fatal("unspecified source accepted")
			}
		})
	}
}

func TestCleanReinstallSSHEndpoints(t *testing.T) {
	s := cleanScopeFixture()
	if err := s.validate(s.Protected, "candidate"); err != nil {
		t.Fatal("external and operator without SSH must remain valid:", err)
	}
	s.Exclusivity.SourcesIsolated = false
	if s.validate(s.Protected, "candidate") == nil {
		t.Fatal("external sources require isolation")
	}
	for name, mutate := range map[string]func(*cleanReinstallScope){
		"missing target":     func(s *cleanReinstallScope) { s.Transport.Endpoints = s.Transport.Endpoints[1:] },
		"unknown host":       func(s *cleanReinstallScope) { s.Transport.Endpoints[0].HostIdentity = "unknown" },
		"unplanned endpoint": func(s *cleanReinstallScope) { s.Transport.PlannedHosts = s.Transport.PlannedHosts[1:] },
		"planned former": func(s *cleanReinstallScope) {
			s.Transport.PlannedHosts = append(s.Transport.PlannedHosts, "former")
			s.Transport.Endpoints = append(s.Transport.Endpoints, cleanReinstallSSHEndpoint{"former", "192.0.2.5", s.Transport.Endpoints[0].Pin})
		},
		"planned without endpoint": func(s *cleanReinstallScope) { s.Transport.PlannedHosts = append(s.Transport.PlannedHosts, "former") },
		"unknown address":          func(s *cleanReinstallScope) { s.Transport.Endpoints[0].Address = "192.0.2.200" },
		"invalid pin":              func(s *cleanReinstallScope) { s.Transport.Endpoints[0].Pin = "pin-bridge" },
		"invalid interface":        func(s *cleanReinstallScope) { s.Transport.Interface = "eth0;id" },
		"interface too long":       func(s *cleanReinstallScope) { s.Transport.Interface = "abcdefghijklmnop" },
		"mismatched family":        func(s *cleanReinstallScope) { s.Transport.Source = "2001:db8::1" },
		"mixed endpoints": func(s *cleanReinstallScope) {
			s.Writers[0].Addresses = append(s.Writers[0].Addresses, "2001:db8::5")
			s.Transport.Endpoints[0].Address = "2001:db8::5"
		},
		"loopback source": func(s *cleanReinstallScope) { s.Transport.Source = "127.0.0.1" },
		"multicast endpoint": func(s *cleanReinstallScope) {
			s.Writers[0].Addresses = []string{"224.0.0.1"}
			s.Transport.Endpoints[0].Address = "224.0.0.1"
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := cleanScopeFixture()
			mutate(&s)
			s.Exclusivity.ScopeID = s.scopeID()
			if s.validate(s.Protected, "candidate") == nil {
				t.Fatal("invalid transport accepted")
			}
		})
	}
	s = cleanScopeFixture()
	s.Transport.Source = "2001:db8::1"
	for i := range s.Transport.Endpoints {
		addr := "2001:db8::" + string(rune('2'+i))
		s.Writers[i].Addresses = []string{addr}
		s.Transport.Endpoints[i].Address = addr
	}
	s.Exclusivity.ScopeID = s.scopeID()
	if err := s.validate(s.Protected, "candidate"); err != nil {
		t.Fatal("valid IPv6 transport:", err)
	}
}

func TestCleanReinstallTransportCanonicalOutput(t *testing.T) {
	s := cleanScopeFixture()
	s.Transport.Source = "::ffff:192.0.2.99"
	s.Transport.Endpoints[0].Address = "::ffff:192.0.2.1"
	tx, err := s.canonicalTransport(s.Protected, "candidate")
	if err != nil || tx.Source != "192.0.2.99" || tx.Endpoints[0].Address != "192.0.2.1" {
		t.Fatalf("canonical transport: %#v, %v", tx, err)
	}
	if s.Transport.Endpoints[0].Address != "::ffff:192.0.2.1" {
		t.Fatal("input mutated")
	}
	s.Transport.Interface = "bad interface"
	if _, err := s.canonicalTransport(s.Protected, "candidate"); err == nil {
		t.Fatal("invalid scope exported")
	}
}

func TestCleanReinstallValidTransportChangesRequireApproval(t *testing.T) {
	key, err := ssh.NewPublicKey(ed25519.PublicKey(append([]byte{1}, make([]byte, ed25519.PublicKeySize-1)...)))
	if err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*cleanReinstallScope){
		"pin":    func(s *cleanReinstallScope) { s.Transport.Endpoints[0].Pin = string(ssh.MarshalAuthorizedKey(key)) },
		"source": func(s *cleanReinstallScope) { s.Transport.Source = "192.0.2.100" },
	} {
		t.Run(name, func(t *testing.T) {
			s := cleanScopeFixture()
			mutate(&s)
			if s.validate(s.Protected, "candidate") == nil {
				t.Fatal("old approval accepted")
			}
			s.Exclusivity.ScopeID = s.scopeID()
			if err := s.validate(s.Protected, "candidate"); err != nil {
				t.Fatalf("valid changed transport rejected: %v", err)
			}
		})
	}
}
