package config

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/NikitaDmitryuk/ultra/internal/auth"
	"github.com/xtls/xray-core/core"
)

func TestHappProfilePublicBridges(t *testing.T) {
	spec := &Spec{SubscriptionBridges: []SubscriptionBridge{
		{ID: "ekb", Host: "ekb.example.com", Port: 443, ServerName: "ekb.example.com", Path: "/vpn"},
		{
			ID:         "kzn",
			Host:       "kzn.example.com",
			Port:       8443,
			ServerName: "kzn.example.com",
			Path:       "/vpn",
		},
	}}
	u := auth.User{UUID: "2784871e-d8a9-4e1f-b831-3d86aa8653ee"}
	profile, err := BuildHappProfile(spec, u, "Автоматически")
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(profile)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = core.LoadConfig("json", bytes.NewReader(data)); err != nil {
		t.Fatal(err)
	}
	outbounds := profile["outbounds"].([]any)
	if len(outbounds) != 3 || outbounds[0].(map[string]any)["protocol"] != "blackhole" {
		t.Fatal("unsafe default outbound")
	}
	for i, b := range spec.SubscriptionBridges {
		out := outbounds[i+1].(map[string]any)
		if out["tag"] != "bridge-"+b.ID {
			t.Fatal("unstable bridge tag")
		}
		server := out["settings"].(map[string]any)
		if server["address"] != b.Host || server["port"] != b.Port || server["id"] != u.UUID {
			t.Fatal("wrong endpoint or credential")
		}
	}
	balancer := profile["routing"].(map[string]any)["balancers"].([]any)[0].(map[string]any)
	if balancer["fallbackTag"] != "block" || balancer["strategy"].(map[string]any)["type"] != "leastPing" {
		t.Fatal("unsafe failover")
	}
	rules := profile["routing"].(map[string]any)["rules"].([]any)
	if len(rules) != 1 || rules[0].(map[string]any)["network"] != "tcp,udp" || rules[0].(map[string]any)["balancerTag"] != "bridges" {
		t.Fatal("traffic can bypass the fail-closed balancer")
	}
	obs := profile["burstObservatory"].(map[string]any)["pingConfig"].(map[string]any)
	if obs["interval"] != "10s" || obs["sampling"] != 1 || obs["timeout"] != "5s" {
		t.Fatal("wrong probe cadence")
	}
	for _, mutate := range []func(*SubscriptionBridge){
		func(b *SubscriptionBridge) { b.ID = "ekb" },
		func(b *SubscriptionBridge) { b.Port = 0 },
		func(b *SubscriptionBridge) { b.Host = "host/path" },
	} {
		copySpec := *spec
		copySpec.SubscriptionBridges = append([]SubscriptionBridge(nil), spec.SubscriptionBridges...)
		mutate(&copySpec.SubscriptionBridges[1])
		if _, err := BuildHappProfile(&copySpec, u, "test"); err == nil {
			t.Fatal("invalid bridge accepted")
		}
	}
}

func TestHappProfileSingleBridge(t *testing.T) {
	user := auth.User{UUID: "2784871e-d8a9-4e1f-b831-3d86aa8653ee"}
	for _, tt := range []struct {
		name, tag string
		bridges   []SubscriptionBridge
	}{
		{name: "default", tag: "bridge-primary"},
		{
			name: "explicit", tag: "bridge-custom",
			bridges: []SubscriptionBridge{{ID: "custom", Host: "bridge.example.com", Port: 443, ServerName: "bridge.example.com", Path: "/vpn"}},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			spec := &Spec{
				PrimaryXHTTP: &PrimaryXHTTPIngress{
					Host: "primary.example.com", Published: BoolPtr(true),
					PublicXHTTPTLSSpec: PublicXHTTPTLSSpec{Port: 443, ServerName: "primary.example.com", Path: "/vpn"},
				},
				SubscriptionBridges: tt.bridges,
			}
			profile, err := BuildHappProfile(spec, user, "Автоматически")
			if err != nil {
				t.Fatal(err)
			}
			outbounds := profile["outbounds"].([]any)
			if len(outbounds) != 1 || profile["routing"] != nil || profile["burstObservatory"] != nil {
				t.Fatal("the sole bridge must be the default outbound without waiting for a probe")
			}
			outbound := outbounds[0].(map[string]any)
			if outbound["tag"] != tt.tag || outbound["protocol"] != "vless" || outbound["settings"].(map[string]any)["id"] != user.UUID {
				t.Fatal("wrong bridge outbound or credential")
			}
			data, err := json.Marshal(profile)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = core.LoadConfig("json", bytes.NewReader(data)); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestHappTLSOnlyEndpoints(t *testing.T) {
	spec := &Spec{
		PrimaryXHTTP: &PrimaryXHTTPIngress{
			Host:               "primary.example",
			Published:          BoolPtr(true),
			BackendPort:        18080,
			PublicXHTTPTLSSpec: PublicXHTTPTLSSpec{Port: 443, ServerName: "primary.example", Path: "/vpn"},
		},
		SubscriptionBridges: []SubscriptionBridge{
			{
				ID:         "https",
				Host:       "primary.example",
				Port:       443,
				ServerName: "primary.example",
				Path:       "/vpn",
			},
			{
				ID:         "reserve",
				Host:       "reserve.example",
				Port:       24443,
				ServerName: "reserve.example",
				Path:       "/reserve",
			},
		},
	}
	user := auth.User{UUID: "2784871e-d8a9-4e1f-b831-3d86aa8653ee"}
	profile, err := BuildHappProfile(spec, user, "Auto")
	if err != nil {
		t.Fatal(err)
	}
	data, _ := json.Marshal(profile)
	if _, err = core.LoadConfig("json", bytes.NewReader(data)); err != nil {
		t.Fatal(err)
	}
	out := profile["outbounds"].([]any)
	for i := 0; i < 2; i++ {
		endpoint := out[i+1].(map[string]any)
		stream := endpoint["streamSettings"].(map[string]any)
		if stream["security"] != "tls" {
			t.Fatal("wrong transport", stream)
		}
		settings := endpoint["settings"].(map[string]any)
		if settings["id"] != user.UUID {
			t.Fatal("credentials changed between transports")
		}
	}
	for _, mutate := range []func(*SubscriptionBridge){func(b *SubscriptionBridge) { b.Path = "" }} {
		candidate := *spec
		candidate.SubscriptionBridges = append([]SubscriptionBridge(nil), spec.SubscriptionBridges...)
		mutate(&candidate.SubscriptionBridges[0])
		if _, err = BuildHappProfile(&candidate, user, "test"); err == nil {
			t.Fatal("invalid TLS descriptor allowed")
		}
	}
}

func TestHappFaultPreviewPreservesBalancerAndIsolation(t *testing.T) {
	spec := &Spec{SubscriptionBridges: []SubscriptionBridge{
		{
			ID:         "primary",
			Host:       "primary.example",
			Port:       443,
			ServerName: "primary.example",
			Path:       "/vpn",
		},
		{
			ID:         "reserve",
			Host:       "reserve.example",
			Port:       24443,
			ServerName: "reserve.example",
			Path:       "/reserve",
		},
	}}
	profiles, err := BuildHappFaultProfiles(spec, auth.User{UUID: "2784871e-d8a9-4e1f-b831-3d86aa8653ee"})
	if err != nil || len(profiles) != 4 {
		t.Fatal(err)
	}
	for i, p := range profiles {
		raw, _ := json.Marshal(p)
		if _, err := core.LoadConfig("json", bytes.NewReader(raw)); err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(raw, []byte(`"protocol":"freedom"`)) || !bytes.Contains(raw, []byte(`"fallbackTag":"block"`)) ||
			!bytes.Contains(raw, []byte(`"network":"tcp,udp"`)) {
			t.Fatal("lost closed fallback", i)
		}
		out := p["outbounds"].([]any)
		for j := 0; j < 2; j++ {
			address := out[j+1].(map[string]any)["settings"].(map[string]any)["address"].(string)
			down := (j == 0 && (i == 1 || i == 3)) || (j == 1 && (i == 2 || i == 3))
			if strings.HasSuffix(address, ".invalid") != down {
				t.Fatal("wrong fault injection", i, j, address)
			}
		}
	}
	if spec.SubscriptionBridges[0].Host != "primary.example" || spec.SubscriptionBridges[1].Host != "reserve.example" {
		t.Fatal("modified source descriptors")
	}
}
