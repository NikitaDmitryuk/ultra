package config

import (
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"testing"

	"github.com/NikitaDmitryuk/ultra/internal/auth"
)

func TestPrimaryIngressPublicationAndListeners(t *testing.T) {
	s := bridgeSpecForAntiCensorTest()
	s.PrimaryXHTTP = &PrimaryXHTTPIngress{
		Host:               "bridge.example",
		BackendPort:        18080,
		PublicXHTTPTLSSpec: PublicXHTTPTLSSpec{Port: 443, ServerName: "site.example", Path: "/connect"},
	}
	s.GatewayVLESSPort = 18084
	u := auth.User{UUID: "2784871e-d8a9-4e1f-b831-3d86aa8653ee", IsActive: true}
	exp, err := BuildSubscriptionExport(s, u, "")
	if err != nil {
		t.Fatal(err)
	}
	uri, _ := url.Parse(exp.VLESSURI)
	if uri.User.Username() != u.UUID || uri.Query().Get("security") != "tls" || uri.Query().Get("flow") != "" ||
		uri.Hostname() != "bridge.example" {
		t.Fatal("wrong primary export")
	}

	raw, err := BuildBridgeXRayJSON(s, []auth.User{u}, nil, "", "error")
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	_ = json.Unmarshal(raw, &cfg)
	found := map[string]bool{}
	for _, v := range cfg["inbounds"].([]any) {
		in := v.(map[string]any)
		tag := in["tag"].(string)
		found[tag] = true
		if tag == "vless-in-primary-xhttp" || tag == "vless-in-gateway" {
			if in["listen"] != "127.0.0.1" {
				t.Fatal("backend public")
			}
		}
	}
	if found["vless-in"] || !found["vless-in-primary-xhttp"] || !found["vless-in-gateway"] {
		t.Fatal("wrong listener set", found)
	}
	s.PrimaryXHTTP.Published = BoolPtr(false)
	if _, err := BuildSubscriptionExport(s, u, ""); err == nil {
		t.Fatal("unpublished XHTTP/TLS endpoint was exported")
	}
}

func TestPrimaryIngressBackendRangeAvoidsGatewayVLESSPort(t *testing.T) {
	s := &Spec{
		Role:             RoleBridge,
		VLESSPort:        24443,
		AdminListen:      "127.0.0.1:8443",
		GatewayVLESSPort: 18081,
		PrimaryXHTTP: &PrimaryXHTTPIngress{
			Host:               "bridge.example",
			BackendPort:        18080,
			Published:          BoolPtr(true),
			PublicXHTTPTLSSpec: PublicXHTTPTLSSpec{Port: 443, ServerName: "bridge.example", Path: "/connect"},
		},
	}
	if err := s.validatePrimaryIngress(); err == nil || err.Error() != "ingress backend port conflict" {
		t.Fatalf("overlapping ingress backend range accepted: %v", err)
	}
	s.PrimaryXHTTP.BackendPort = 19080
	if err := s.validatePrimaryIngress(); err != nil {
		t.Fatalf("non-overlapping ingress backend range rejected: %v", err)
	}
}

func TestExperimentalDescriptorValidation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "profile.json")
	p := ExperimentalProfile{
		Host:       "bridge.example",
		StatusPort: 18082,
		Endpoint:   PublicXHTTPTLSSpec{Port: 5543, ServerName: "site.example", Path: "/test"},
	}
	write := func() {
		raw, _ := json.Marshal(p)
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write()
	if _, err := LoadExperimentalProfile(path); err != nil {
		t.Fatal(err)
	}
	p.Endpoint.KeyFile = "/secret"
	write()
	if _, err := LoadExperimentalProfile(path); err == nil {
		t.Fatal("private descriptor accepted")
	}
	p.Endpoint.KeyFile = ""
	p.Endpoint.Path = "/test?query"
	write()
	if _, err := LoadExperimentalProfile(path); err == nil {
		t.Fatal("invalid path accepted")
	}
}

func TestPrimaryIngressForwardingEntries(t *testing.T) {
	s := bridgeSpecForAntiCensorTest()
	s.PrimaryXHTTP = &PrimaryXHTTPIngress{
		Host:               "bridge.example",
		BackendPort:        18080,
		PublicXHTTPTLSSpec: PublicXHTTPTLSSpec{Port: 443, ServerName: "site.example", Path: "/connect"},
	}
	s.PublicEntries = []PublicEntry{
		{ID: "tls", Host: "backup.example", TCPPort: 8443, XHTTPTLSPort: 9443},
		{ID: "legacy", Host: "legacy.example", TCPPort: 8443},
	}
	profiles, err := BuildClientProfiles(s, auth.User{UUID: "2784871e-d8a9-4e1f-b831-3d86aa8653ee", IsActive: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(profiles) != 2 {
		t.Fatalf("got %d profiles, want primary and TLS forwarder", len(profiles))
	}
	uri, err := url.Parse(profiles[1].VLESSURI)
	if err != nil {
		t.Fatal(err)
	}
	if uri.Host != "backup.example:9443" || uri.Query().Get("sni") != "site.example" || uri.Query().Get("fp") != "firefox" {
		t.Fatal("forwarding entry must preserve TLS settings and use its own endpoint")
	}
	if s.PrimaryXHTTP.Host != "bridge.example" || s.PrimaryXHTTP.Port != 443 {
		t.Fatal("primary endpoint mutated")
	}
}

func TestClientProfilesUsePublicTLSFallbackWhenPrimaryIsUnpublished(t *testing.T) {
	s := bridgeSpecForAntiCensorTest()
	s.DevMode = false
	s.PrimaryXHTTP = &PrimaryXHTTPIngress{
		Host:               "bridge.example",
		BackendPort:        18080,
		Published:          BoolPtr(false),
		PublicXHTTPTLSSpec: PublicXHTTPTLSSpec{Port: 443, ServerName: "primary.example", Path: "/primary"},
	}
	s.PublicXHTTPTLS = &PublicXHTTPTLSSpec{Port: 8443, ServerName: "fallback.example", Path: "/fallback"}

	profiles, err := BuildClientProfiles(s, auth.User{UUID: "2784871e-d8a9-4e1f-b831-3d86aa8653ee", IsActive: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(profiles) != 1 || profiles[0].Transport != "xhttp" {
		t.Fatalf("fallback profiles = %#v, want one XHTTP TLS profile", profiles)
	}
	uri, err := url.Parse(profiles[0].VLESSURI)
	if err != nil {
		t.Fatal(err)
	}
	if uri.Host != "1.2.3.4:8443" || uri.Query().Get("sni") != "fallback.example" || uri.Query().Get("path") != "/fallback" {
		t.Fatalf("profile did not select configured public TLS fallback: %s", profiles[0].VLESSURI)
	}
}
