package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"regexp"
	"sort"
	"strings"

	"golang.org/x/crypto/ssh"
)

// cleanReinstallScope is a description to be re-observed, not authorization
// for any host or filesystem operation.
type cleanReinstallScope struct {
	Writers     []cleanReinstallHost
	Targets     []cleanReinstallTarget
	Protected   cleanReinstallProtected
	Transport   cleanReinstallTransport
	Exclusivity cleanReinstallExclusivity
	// InventoryComplete and IdentitySeparationObserved must come from a fresh
	// inspection; distinct names or addresses alone do not establish separation.
	InventoryComplete          bool
	IdentitySeparationObserved bool
	ProtectedOverlapChecked    bool
}

type cleanReinstallHost struct {
	Identity  string
	Addresses []string
	Role      string
}

type cleanReinstallTransport struct {
	Interface    string
	Source       string
	PlannedHosts []string
	Endpoints    []cleanReinstallSSHEndpoint
}

type cleanReinstallSSHEndpoint struct {
	HostIdentity string
	Address      string
	Pin          string
}

type cleanReinstallTarget struct {
	Identity         string
	Role             string
	ConfirmedCurrent bool
}

type cleanReinstallProtected struct {
	PrimaryIdentity  string
	SystemIdentifier string
	Database         string
	Migrations       []string
	Objects          []cleanReinstallProtectedObject
}

type cleanReinstallProtectedObject struct {
	HostIdentity string
	Kind         string
	Identity     string
}

type cleanReinstallExclusivity struct {
	ScopeID          string
	CandidateID      string
	Window           string
	Owner            string
	Accepted         bool
	SourcesIsolated  bool
	FullParkObserved bool
}

// scopeID binds the approval inputs, but not the subsequent observations.
func (s cleanReinstallScope) scopeID() string {
	s.Writers = append([]cleanReinstallHost(nil), s.Writers...)
	for i := range s.Writers {
		s.Writers[i].Addresses = append([]string(nil), s.Writers[i].Addresses...)
		for j, a := range s.Writers[i].Addresses {
			if normalized, ok := cleanScopeAddress(a); ok {
				s.Writers[i].Addresses[j] = normalized
			}
		}
		sort.Strings(s.Writers[i].Addresses)
	}
	sort.Slice(s.Writers, func(i, j int) bool { return s.Writers[i].Identity < s.Writers[j].Identity })
	s.Targets = append([]cleanReinstallTarget(nil), s.Targets...)
	sort.Slice(s.Targets, func(i, j int) bool { return s.Targets[i].Identity < s.Targets[j].Identity })
	s.Protected.Migrations = append([]string(nil), s.Protected.Migrations...)
	sort.Strings(s.Protected.Migrations)
	s.Protected.Objects = append([]cleanReinstallProtectedObject(nil), s.Protected.Objects...)
	sortProtected(s.Protected.Objects)
	s.Transport.PlannedHosts = append([]string(nil), s.Transport.PlannedHosts...)
	sort.Strings(s.Transport.PlannedHosts)
	s.Transport.Endpoints = append([]cleanReinstallSSHEndpoint(nil), s.Transport.Endpoints...)
	for i := range s.Transport.Endpoints {
		e := &s.Transport.Endpoints[i]
		if addr, ok := cleanScopeAddress(e.Address); ok {
			e.Address = addr
		}
		if pin, ok := cleanScopePin(e.Pin); ok {
			e.Pin = pin
		}
	}
	sort.Slice(s.Transport.Endpoints, func(i, j int) bool {
		return s.Transport.Endpoints[i].HostIdentity < s.Transport.Endpoints[j].HostIdentity
	})
	if source, ok := cleanScopeAddress(s.Transport.Source); ok {
		s.Transport.Source = source
	}
	s.Exclusivity.ScopeID = ""
	s.Exclusivity.Accepted = false
	s.Exclusivity.SourcesIsolated = false
	s.Exclusivity.FullParkObserved = false
	b, err := json.Marshal(s)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func sortProtected(objects []cleanReinstallProtectedObject) {
	sort.Slice(objects, func(i, j int) bool {
		a, b := objects[i], objects[j]
		if a.HostIdentity != b.HostIdentity {
			return a.HostIdentity < b.HostIdentity
		}
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		return a.Identity < b.Identity
	})
}

func cleanScopeText(s string) bool { return s != "" && strings.TrimSpace(s) == s }

func cleanScopeAddress(s string) (string, bool) {
	if !cleanScopeText(s) {
		return "", false
	}
	// Restrict aliases to canonical IP addresses: DNS equality and resolution
	// are not reliable proofs of host identity in a pure model.
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" {
		return "", false
	}
	return a.Unmap().String(), true
}

func cleanScopePin(value string) (string, bool) {
	key, _, options, rest, err := ssh.ParseAuthorizedKey([]byte(value))
	if err != nil || len(options) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return "", false
	}
	return string(ssh.MarshalAuthorizedKey(key)), true
}

func cleanScopeUsableIP(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsValid() && !a.IsUnspecified() && !a.IsLoopback() && !a.IsMulticast() && !a.IsLinkLocalUnicast() && !a.IsLinkLocalMulticast()
}

// canonicalTransport is only a representation conversion, not an authorization
// or a substitute for transport's fresh route and host-key checks.
func (s cleanReinstallScope) canonicalTransport(observed cleanReinstallProtected, candidate string) (cleanReinstallTransport, error) {
	if err := s.validate(observed, candidate); err != nil {
		return cleanReinstallTransport{}, err
	}
	t := s.Transport
	t.Source, _ = cleanScopeAddress(t.Source)
	t.PlannedHosts = append([]string(nil), t.PlannedHosts...)
	t.Endpoints = append([]cleanReinstallSSHEndpoint(nil), t.Endpoints...)
	for i := range t.Endpoints {
		t.Endpoints[i].Address, _ = cleanScopeAddress(t.Endpoints[i].Address)
		t.Endpoints[i].Pin, _ = cleanScopePin(t.Endpoints[i].Pin)
	}
	return t, nil
}

var cleanScopeInterface = regexp.MustCompile(`^[a-zA-Z0-9_.:-]{1,15}$`)

// observedProtected is supplied by a fresh inspection; equality does not prove
// that inspection found every object or that any object is safe to mutate.
func (s cleanReinstallScope) validate(observedProtected cleanReinstallProtected, candidateID string) error {
	invalid := errors.New("clean_reinstall_scope_invalid_or_unknown")
	if !s.InventoryComplete || !s.IdentitySeparationObserved || !s.ProtectedOverlapChecked || len(s.Writers) == 0 || len(s.Targets) == 0 {
		return invalid
	}
	hosts := make(map[string]cleanReinstallHost, len(s.Writers))
	addresses := map[string]bool{}
	primaryCount := 0
	for _, h := range s.Writers {
		if !cleanScopeText(h.Identity) || (len(h.Addresses) == 0 && h.Role != "operator" && h.Role != "external") {
			return invalid
		}
		if _, ok := hosts[h.Identity]; ok {
			return invalid
		}
		switch h.Role {
		case "bridge", "static", "managed", "former", "primary", "operator", "external":
		default:
			return invalid
		}
		if h.Role == "primary" {
			primaryCount++
		}
		for _, address := range h.Addresses {
			a, ok := cleanScopeAddress(address)
			if !ok || addresses[a] {
				return invalid
			}
			addresses[a] = true
		}
		hosts[h.Identity] = h
	}
	if !cleanScopeInterface.MatchString(s.Transport.Interface) || s.Transport.Interface == "." || s.Transport.Interface == ".." {
		return invalid
	}
	source, sourceErr := netip.ParseAddr(s.Transport.Source)
	if _, valid := cleanScopeAddress(s.Transport.Source); !valid || sourceErr != nil || !cleanScopeUsableIP(source) {
		return invalid
	}
	planned := map[string]bool{}
	for _, identity := range s.Transport.PlannedHosts {
		h, ok := hosts[identity]
		if !ok || planned[identity] {
			return invalid
		}
		switch h.Role {
		case "bridge", "static", "managed", "primary":
		default:
			return invalid
		}
		planned[identity] = true
	}
	endpoints := map[string]bool{}
	for _, endpoint := range s.Transport.Endpoints {
		h, exists := hosts[endpoint.HostIdentity]
		address, valid := cleanScopeAddress(endpoint.Address)
		addr, err := netip.ParseAddr(address)
		_, pinValid := cleanScopePin(endpoint.Pin)
		if !exists || !planned[endpoint.HostIdentity] || endpoints[endpoint.HostIdentity] || !valid || err != nil ||
			!cleanScopeUsableIP(addr) ||
			addr.Unmap().Is4() != source.Unmap().Is4() ||
			!pinValid {
			return invalid
		}
		found := false
		for _, a := range h.Addresses {
			normalized, _ := cleanScopeAddress(a)
			if normalized == address {
				found = true
			}
		}
		if !found {
			return invalid
		}
		endpoints[endpoint.HostIdentity] = true
	}
	if len(endpoints) != len(planned) || !endpoints[s.Protected.PrimaryIdentity] {
		return invalid
	}
	p := s.Protected
	primary, ok := hosts[p.PrimaryIdentity]
	if !ok || primary.Role != "primary" || primaryCount != 1 || !cleanScopeText(p.SystemIdentifier) || !cleanScopeText(p.Database) ||
		len(p.Migrations) == 0 ||
		len(p.Objects) == 0 {
		return invalid
	}
	migrations := map[string]bool{}
	for _, m := range p.Migrations {
		if !cleanScopeText(m) || migrations[m] {
			return invalid
		}
		migrations[m] = true
	}
	objects := map[cleanReinstallProtectedObject]bool{}
	categories := map[string]bool{}
	for _, o := range p.Objects {
		if _, ok := hosts[o.HostIdentity]; !ok || !cleanScopeText(o.Kind) || !cleanScopeText(o.Identity) || objects[o] {
			return invalid
		}
		objects[o] = true
		categories[o.Kind] = true
	}
	for _, kind := range []string{"tunnel", "replica", "certificate", "key", "route", "evidence"} {
		if !categories[kind] {
			return invalid
		}
	}
	if observedProtected.PrimaryIdentity != p.PrimaryIdentity || observedProtected.SystemIdentifier != p.SystemIdentifier ||
		observedProtected.Database != p.Database ||
		len(observedProtected.Migrations) != len(migrations) {
		return invalid
	}
	observedMigrations := map[string]bool{}
	for _, m := range observedProtected.Migrations {
		if !migrations[m] || observedMigrations[m] {
			return invalid
		}
		observedMigrations[m] = true
	}
	if len(observedProtected.Objects) != len(objects) {
		return invalid
	}
	observed := map[cleanReinstallProtectedObject]bool{}
	for _, object := range observedProtected.Objects {
		if !objects[object] || observed[object] {
			return invalid
		}
		observed[object] = true
	}
	targets := map[string]bool{}
	for _, t := range s.Targets {
		h, ok := hosts[t.Identity]
		if !ok || !endpoints[t.Identity] || targets[t.Identity] || !t.ConfirmedCurrent || t.Role != h.Role ||
			(t.Role != "bridge" && t.Role != "static") {
			return invalid
		}
		targets[t.Identity] = true
	}
	e := s.Exclusivity
	if e.ScopeID != s.scopeID() || !cleanScopeText(candidateID) || e.CandidateID != candidateID || !cleanScopeText(e.Window) ||
		!cleanScopeText(e.Owner) ||
		!e.Accepted ||
		!e.SourcesIsolated ||
		!e.FullParkObserved {
		return invalid
	}
	return nil
}
