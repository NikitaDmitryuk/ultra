package adminapi

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	"github.com/NikitaDmitryuk/ultra/internal/auth"
	"github.com/NikitaDmitryuk/ultra/internal/config"
	"github.com/NikitaDmitryuk/ultra/internal/exits"
)

func TestSubscriptionOnlyAutoAndPublishedEnabledCountries(t *testing.T) {
	spec := &config.Spec{
		DevMode:       true,
		PublicHost:    "example.com",
		VLESSPort:     443,
		PublicEntries: []config.PublicEntry{{ID: "other", Host: "other.example.com", TCPPort: 443}},
	}
	// The public subscription uses the primary listener even when technical exports have alternatives.
	a, b, c := "a", "b", "c"
	user := auth.User{
		UUID: "owner",
		Routes: []auth.RouteCredential{
			{UUID: "nl-a", ExitID: &a, Published: true},
			{UUID: "nl-b", ExitID: &b, Published: true},
			{UUID: "de", ExitID: &c, Published: true},
		},
	}
	nodes := []exits.Node{
		{ID: a, Enabled: true, Priority: 100, CountryCode: "NL"},
		{ID: b, Enabled: true, Priority: 200, CountryCode: "NL"},
		{ID: c, Enabled: false, CountryCode: "DE"},
	}
	health := map[string]exits.Health{a: {Eligible: true}, b: {Eligible: true}, c: {Eligible: false}}
	uris, err := subscriptionURIs(spec, user, nodes, health, "")
	if err != nil || len(uris) != 2 {
		t.Fatalf("got %d profiles, err=%v", len(uris), err)
	}
	for i, want := range []string{
		automaticProfileName + "?serverDescription=" + base64.StdEncoding.EncodeToString([]byte(automaticProfileDescription)),
		"🇳🇱 Нидерланды?serverDescription=" + base64.StdEncoding.EncodeToString([]byte(countryProfileDescription)),
	} {
		u, err := url.Parse(uris[i])
		if err != nil || u.Fragment != want {
			t.Fatalf("profile %d label mismatch", i)
		}
		credential := "owner"
		if i == 1 {
			credential = "nl-a"
		}
		if u.User.Username() != credential {
			t.Fatal("wrong credential")
		}
	}
	user.Routes[0].Published = false
	user.Routes[1].Published = false
	uris, err = subscriptionURIs(spec, user, nodes, health, "")
	if err != nil || len(uris) != 1 {
		t.Fatal("unpublished location leaked")
	}
}

func TestCountryFlagUsesOnlyCountryRegionCodes(t *testing.T) {
	for code, want := range map[string]string{
		"US": "🇺🇸", "nl": "🇳🇱", "GB": "🇬🇧", "UK": "🇬🇧", "EU": "", "1A": "", "": "",
	} {
		if got := countryFlag(code); got != want {
			t.Errorf("countryFlag(%q)=%q, want %q", code, got, want)
		}
	}
}

func TestSubscriptionUsesSingleConfiguredXHTTPTransport(t *testing.T) {
	spec := &config.Spec{
		Role:       config.RoleBridge,
		PublicHost: "example.com",
		VLESSPort:  443,
		PrimaryXHTTP: &config.PrimaryXHTTPIngress{
			Host: "example.com", BackendPort: 18080, Published: config.BoolPtr(true),
			PublicXHTTPTLSSpec: config.PublicXHTTPTLSSpec{Port: 443, ServerName: "example.com", Path: "/connect"},
		},
	}
	exit := "nl"
	user := auth.User{UUID: "owner", Routes: []auth.RouteCredential{{UUID: "alias", ExitID: &exit, Published: true}}}
	uris, e := subscriptionURIs(
		spec,
		user,
		[]exits.Node{{ID: exit, Enabled: true, CountryCode: "NL"}},
		map[string]exits.Health{exit: {Eligible: true}},
		"",
	)
	if e != nil || len(uris) != 2 {
		t.Fatalf("count=%d err=%v", len(uris), e)
	}
	for _, raw := range uris {
		u, e := url.Parse(raw)
		if e != nil {
			t.Fatal(e)
		}
		q := u.Query()
		if q.Get("type") != "xhttp" || q.Get("security") != "tls" || q.Get("flow") != "" || u.Port() != "443" || q.Get("extra") == "" {
			t.Fatal("wrong subscription transport")
		}
	}
}

func TestGamingSubscriptionUsesHysteriaAndCountryOnlyName(t *testing.T) {
	spec := &config.Spec{
		Role:       config.RoleBridge,
		PublicHost: "bridge.example",
		VLESSPort:  443,
		PrimaryXHTTP: &config.PrimaryXHTTPIngress{
			Host: "bridge.example", BackendPort: 18080, Published: config.BoolPtr(true),
			PublicXHTTPTLSSpec: config.PublicXHTTPTLSSpec{Port: 443, ServerName: "bridge.example", Path: "/connect"},
		},
	}
	exit := "gaming-exit"
	user := auth.User{UUID: "owner", Routes: []auth.RouteCredential{{
		UUID: "gaming-route", LocationID: "gaming-location", Name: "Warsaw, Poland",
		ExitID: &exit, Published: true, Purpose: auth.RouteGaming,
	}}}
	nodes := []exits.Node{{ID: exit, Enabled: true, CountryCode: "PL", CountryName: "Poland", City: "Warsaw"}}
	uris, err := subscriptionURIs(spec, user, nodes, nil, "")
	if err != nil || len(uris) != 2 {
		t.Fatalf("profiles=%d err=%v", len(uris), err)
	}
	uri, err := url.Parse(uris[1])
	if err != nil || uri.Scheme != "hysteria2" || uri.User.Username() != "gaming-route" {
		t.Fatalf("gaming profile URI=%q err=%v", uris[1], err)
	}
	if !strings.Contains(uri.Fragment, "Gaming · Польша") || strings.Contains(uri.Fragment, "Warsaw") {
		t.Fatalf("gaming profile should show country only: %q", uri.Fragment)
	}
}

func TestHappProfilesPreserveRouteCredentials(t *testing.T) {
	spec := &config.Spec{DevMode: true, PublicHost: "primary.example", VLESSPort: 443, SubscriptionBridges: []config.SubscriptionBridge{
		{ID: "a", Host: "a.example", Port: 443, ServerName: "a.example", Path: "/connect"},
		{ID: "b", Host: "b.example", Port: 443, ServerName: "b.example", Path: "/connect"},
	}}
	exit := "nl"
	user := auth.User{UUID: "owner", Routes: []auth.RouteCredential{
		{UUID: "country", ExitID: &exit, Published: true},
		{UUID: "gaming", ExitID: &exit, Purpose: auth.RouteGaming},
	}}
	manager, err := exits.NewManager(selectionExitRepo{nodes: []exits.Node{{ID: exit, Enabled: true, CountryCode: "NL"}}}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	server := &Server{exits: manager}
	_, _, health, nodes := server.clientExitSelection(user)
	profiles, err := subscriptionHapp(
		spec,
		user,
		nodes,
		health,
	)
	if err != nil || len(profiles) != 2 {
		t.Fatalf("profiles=%d err=%v", len(profiles), err)
	}
	for i, profile := range profiles {
		wantName, wantDescription := automaticProfileName, automaticProfileDescription
		if i == 1 {
			wantName, wantDescription = "🇳🇱 Нидерланды", countryProfileDescription
		}
		if profile["remarks"] != wantName {
			t.Fatalf("profile %d name=%v, want %q", i, profile["remarks"], wantName)
		}
		meta, ok := profile["meta"].(map[string]any)
		if !ok || meta["serverDescription"] != wantDescription {
			t.Fatalf("profile %d metadata=%v, want description %q", i, profile["meta"], wantDescription)
		}
		for _, raw := range profile["outbounds"].([]any) {
			out := raw.(map[string]any)
			if out["protocol"] != "vless" {
				continue
			}
			credential := out["settings"].(map[string]any)["id"]
			want := "owner"
			if i == 1 {
				want = "country"
			}
			if credential != want {
				t.Fatal("changed route UUID", credential)
			}
		}
	}
	if user.UUID != "owner" || user.Routes[0].UUID != "country" {
		t.Fatal("mutated credentials")
	}
}

func TestSubscriptionXHTTPTLSPreservesCredentials(t *testing.T) {
	spec := &config.Spec{PublicHost: "bridge.example", VLESSPort: 443,
		PublicXHTTPTLS: &config.PublicXHTTPTLSSpec{Port: 5443, ServerName: "vpn.example", Path: "/connect"}}
	exit := "nl"
	user := auth.User{UUID: "owner", Routes: []auth.RouteCredential{{UUID: "country", ExitID: &exit, Published: true}}}
	nodes := []exits.Node{{ID: exit, Enabled: true, CountryCode: "NL"}}
	health := map[string]exits.Health{exit: {Eligible: true}}
	before, err := subscriptionURIs(spec, user, nodes, health, "")
	if err != nil {
		t.Fatal(err)
	}
	uris, err := subscriptionURIs(spec, user, nodes, health, "xhttp-tls")
	if err != nil || len(uris) != 2 {
		t.Fatalf("profiles=%d err=%v", len(uris), err)
	}
	for i, raw := range uris {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		old, _ := url.Parse(before[i])
		q := u.Query()
		if u.User.Username() != old.User.Username() || u.Fragment != old.Fragment || u.Hostname() != old.Hostname() {
			t.Fatal("changed identity or location")
		}
		if q.Get("type") != "xhttp" || q.Get("security") != "tls" || q.Get("flow") != "" || q.Get("sni") != "vpn.example" ||
			u.Port() != "5443" {
			t.Fatal("wrong TLS transport")
		}
	}
	if len(before) != 2 {
		t.Fatal("unselected TLS listener leaked into subscription")
	}
	after, err := subscriptionURIs(spec, user, nodes, health, "")
	if err != nil || after[0] != before[0] || after[1] != before[1] {
		t.Fatal("default subscription changed")
	}
	spec.PublicXHTTPTLS = nil
	if _, err := subscriptionURIs(spec, user, nodes, health, "xhttp-tls"); err == nil {
		t.Fatal("published absent listener")
	}
}

// A country UUID is a preferred route with server-side failover, not a live health badge.
func TestSubscriptionCountriesRemainStableAcrossHealthChanges(t *testing.T) {
	spec := &config.Spec{DevMode: true, PublicHost: "bridge.example", VLESSPort: 443}
	nl, us := "nl", "us"
	user := auth.User{
		UUID:   "owner",
		Routes: []auth.RouteCredential{{UUID: "nl-route", ExitID: &nl, Published: true}, {UUID: "us-route", ExitID: &us, Published: true}},
	}
	nodes := []exits.Node{
		{ID: nl, Enabled: true, Priority: 100, CountryCode: "NL"},
		{ID: us, Enabled: true, Priority: 200, CountryCode: "US"},
	}
	healthy := map[string]exits.Health{nl: {Eligible: true}, us: {Eligible: true}}
	for _, format := range []string{"uri", "happ"} {
		t.Run(format, func(t *testing.T) {
			export := func(health map[string]exits.Health) []byte {
				t.Helper()
				var value any
				var err error
				if format == "uri" {
					value, err = subscriptionURIs(spec, user, nodes, health, "")
				} else {
					value, err = subscriptionHapp(spec, user, nodes, health)
				}
				if err != nil {
					t.Fatal(err)
				}
				body, err := json.Marshal(value)
				if err != nil {
					t.Fatal(err)
				}
				return body
			}
			before := export(healthy)
			for _, health := range []map[string]exits.Health{nil, {nl: {Eligible: true}, us: {Eligible: false}}, healthy} {
				if after := export(health); !bytes.Equal(before, after) {
					t.Fatal("health changed country list or route credentials")
				}
			}
			user.ExcludedExitIDs = []string{us}
			if after := export(healthy); !bytes.Equal(before, after) {
				t.Fatal("temporary quota state changed published country list")
			}
			user.ExcludedExitIDs = nil
		})
	}
}
