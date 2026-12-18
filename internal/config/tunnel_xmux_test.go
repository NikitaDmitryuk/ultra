package config

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/NikitaDmitryuk/ultra/internal/auth"
	"github.com/NikitaDmitryuk/ultra/internal/proxy"
	"github.com/xtls/xray-core/infra/conf"
)

// The bridge→exit tunnel must multiplex inside one TLS session rather than
// open parallel sessions (TSPU freezes >3 parallel TLS conns to one SNI within
// 60s; the tunnel TLS originates in Russia). specs/001 US4.
func TestTunnelXmuxInExtraSettings(t *testing.T) {
	s := bridgeSpecForAntiCensorTest()
	s.tunnelXMux = &conf.XmuxConfig{
		MaxConnections:   conf.Int32Range{Left: 2, Right: 2},
		HMaxRequestTimes: conf.Int32Range{Left: 600, Right: 900},
		HMaxReusableSecs: conf.Int32Range{Left: 1800, Right: 3000},
	}
	extra := splithttpExtraSettings(s)
	raw, _ := json.Marshal(extra["xmux"])
	var xm map[string]any
	if err := json.Unmarshal(raw, &xm); err != nil {
		t.Fatal(err)
	}
	if xm["maxConnections"] != "2" {
		t.Fatal("tunnel xmux maxConnections not pinned to 2:", xm)
	}

	s.tunnelXMux = nil
	if got := splithttpExtraSettings(s)["xmux"]; got == nil {
		t.Fatal("production tunnel lost fixed XMUX policy")
	}
}

func TestTunnelHostIsSharedWhenOptionalHostIsOmitted(t *testing.T) {
	bridge := &Spec{Exit: ExitTunnelSpec{Address: "192.0.2.10"}}
	exit := &Spec{}
	if gotBridge, gotExit := splithttpHTTPHost(bridge), splithttpHTTPHost(exit); gotBridge != gotExit {
		t.Fatalf("bridge and exit derived different XHTTP Hosts: %q != %q", gotBridge, gotExit)
	}
	if got := splithttpHTTPHost(&Spec{SplitHTTPTLS: SplitHTTPTLSSpec{ServerName: "tunnel.example"}}); got != "tunnel.example" {
		t.Fatalf("explicit TLS server name should provide the shared Host, got %q", got)
	}
}

// The full bridge config must carry the pinned xmux on the to-exit outbound
// and remain valid for the pinned core.
func TestTunnelXmuxInBridgeConfig(t *testing.T) {
	s := bridgeSpecForAntiCensorTest()
	s.tunnelXMux = &conf.XmuxConfig{MaxConnections: conf.Int32Range{Left: 2, Right: 2}}
	u := auth.User{UUID: "2784871e-d8a9-4e1f-b831-3d86aa8653ee", IsActive: true}
	raw, err := BuildBridgeXRayJSON(s, []auth.User{u}, nil, "", "error")
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Outbounds []struct {
			Tag            string          `json:"tag"`
			StreamSettings json.RawMessage `json:"streamSettings"`
		} `json:"outbounds"`
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	validateJSON, err := tunnelOutboundJSONWithXMux(raw)
	if err != nil {
		t.Fatal(err)
	}
	var runner proxy.Runner
	if err := runner.ValidateJSON(validateJSON); err != nil {
		t.Fatalf("ValidateJSON rejected tunnel xmux config with pinned Xray: %v", err)
	}
	found := false
	for _, out := range cfg.Outbounds {
		var ss struct {
			SplithttpSettings struct {
				XMux            json.RawMessage `json:"xmux"`
				SessionIDTable  string          `json:"sessionIDTable"`
				SessionIDLength string          `json:"sessionIDLength"`
			} `json:"splithttpSettings"`
		}
		if err := json.Unmarshal(out.StreamSettings, &ss); err == nil && len(ss.SplithttpSettings.XMux) > 0 {
			if ss.SplithttpSettings.SessionIDTable != "Base62" || ss.SplithttpSettings.SessionIDLength != "16-32" {
				t.Fatalf("bridge→exit XHTTP session ID still uses canonical UUID defaults: %+v", ss.SplithttpSettings)
			}
			var xm map[string]any
			if err := json.Unmarshal(ss.SplithttpSettings.XMux, &xm); err != nil {
				t.Fatal(err)
			}
			if xm["maxConnections"] != "2" {
				t.Fatal("tunnel xmux maxConnections not pinned to 2:", xm)
			}
			found = true
		}
	}
	if !found {
		t.Fatal("no tunnel outbound with xmux found")
	}
}

// Xray's XMUX schema rejects setting maxConnections and maxConcurrency together.
// Keep that incompatibility visible in the project-level renderer test.
func TestTunnelXmuxRejectsConflictingConnectionLimits(t *testing.T) {
	s := bridgeSpecForAntiCensorTest()
	s.tunnelXMux = &conf.XmuxConfig{
		MaxConnections: conf.Int32Range{Left: 2, Right: 2},
		MaxConcurrency: conf.Int32Range{Left: 2, Right: 4},
	}
	u := auth.User{UUID: "2784871e-d8a9-4e1f-b831-3d86aa8653ee", IsActive: true}
	raw, err := BuildBridgeXRayJSON(s, []auth.User{u}, nil, "", "error")
	if err != nil {
		t.Fatal(err)
	}
	validateJSON, err := tunnelOutboundJSONWithXMux(raw)
	if err != nil {
		t.Fatal(err)
	}
	var runner proxy.Runner
	if err := runner.ValidateJSON(validateJSON); err == nil {
		t.Fatal("ValidateJSON accepted conflicting XMUX connection limits")
	}
}

func tunnelOutboundJSONWithXMux(bridgeJSON []byte) ([]byte, error) {
	var cfg struct {
		Outbounds []map[string]any `json:"outbounds"`
	}
	if err := json.Unmarshal(bridgeJSON, &cfg); err != nil {
		return nil, err
	}
	for _, outbound := range cfg.Outbounds {
		streamSettings, _ := outbound["streamSettings"].(map[string]any)
		if streamSettings == nil {
			continue
		}
		splitHTTPSettings, _ := streamSettings["splithttpSettings"].(map[string]any)
		if splitHTTPSettings == nil || splitHTTPSettings["xmux"] == nil {
			continue
		}
		return json.Marshal(map[string]any{"outbounds": []map[string]any{outbound}})
	}
	return nil, errors.New("bridge config has no tunnel outbound with xmux")
}
