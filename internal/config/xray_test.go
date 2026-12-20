package config

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/NikitaDmitryuk/ultra/internal/auth"
	"github.com/NikitaDmitryuk/ultra/internal/exits"
	"github.com/NikitaDmitryuk/ultra/internal/proxy"
)

func TestBuildBridgeDevJSON(t *testing.T) {
	spec := &Spec{
		Role:          RoleBridge,
		ListenAddress: "127.0.0.1",
		VLESSPort:     10443,
		PublicHost:    "example.com",
		DevMode:       true,
		SplitRouting:  BoolPtr(false),
		Exit: ExitTunnelSpec{
			Address:    "10.0.0.2",
			Port:       443,
			TunnelUUID: "11111111-2222-3333-4444-555555555555",
		},
	}
	b, err := BuildBridgeXRayJSON(spec, []auth.User{{UUID: "2784871e-d8a9-4e1f-b831-3d86aa8653ee", Name: "u"}}, nil, "", "warning")
	if err != nil {
		t.Fatal(err)
	}
	var root map[string]any
	if err := json.Unmarshal(b, &root); err != nil {
		t.Fatal(err)
	}
	if root["inbounds"] == nil || root["outbounds"] == nil {
		t.Fatal(root)
	}
	var runner proxy.Runner
	if err := runner.ValidateJSON(b); err != nil {
		t.Fatalf("ValidateJSON rejected generated bridge config: %v", err)
	}
}

func TestBuildBridgeEmptyClients(t *testing.T) {
	spec := &Spec{
		Role:          RoleBridge,
		ListenAddress: "127.0.0.1",
		VLESSPort:     10444,
		PublicHost:    "example.com",
		DevMode:       true,
		SplitRouting:  BoolPtr(false),
		Exit: ExitTunnelSpec{
			Address:    "10.0.0.2",
			Port:       443,
			TunnelUUID: "11111111-2222-3333-4444-555555555555",
		},
	}
	b, err := BuildBridgeXRayJSON(spec, nil, nil, "", "")
	if err != nil {
		t.Fatal(err)
	}
	var root map[string]any
	if err := json.Unmarshal(b, &root); err != nil {
		t.Fatal(err)
	}
	inbounds, _ := root["inbounds"].([]any)
	for _, raw := range inbounds {
		inbound, _ := raw.(map[string]any)
		tag, _ := inbound["tag"].(string)
		if tag == "vless-in" || tag == "vless-in-xhttp" {
			t.Fatalf("retired public listener was generated: %s", tag)
		}
	}
}

func TestBuildClientExportDev(t *testing.T) {
	spec := &Spec{
		Role:       RoleBridge,
		VLESSPort:  443,
		PublicHost: "127.0.0.1",
		DevMode:    true,
	}
	exp, err := BuildClientExport(spec, auth.User{UUID: "2784871e-d8a9-4e1f-b831-3d86aa8653ee", Name: "x"})
	if err != nil {
		t.Fatal(err)
	}
	if exp.VLESSURI == "" || exp.XRayOutboundJSON == nil {
		t.Fatal(exp)
	}
	data, err := json.Marshal(map[string]any{"outbounds": []any{exp.XRayOutboundJSON}})
	if err != nil {
		t.Fatal(err)
	}
	var runner proxy.Runner
	if err := runner.ValidateJSON(data); err != nil {
		t.Fatalf("ValidateJSON rejected generated dev client outbound: %v", err)
	}
}

func TestBuildBridgeXRayJSONAddsBlackholeWhenBlockTags(t *testing.T) {
	spec := &Spec{
		Role:             RoleBridge,
		ListenAddress:    "127.0.0.1",
		VLESSPort:        10446,
		PublicHost:       "example.com",
		DevMode:          true,
		SplitRouting:     BoolPtr(true),
		GeoAssetsDir:     "/tmp/geo",
		GeositeBlockTags: []string{"category-ads-all"},
		Exit: ExitTunnelSpec{
			Address:    "10.0.0.2",
			Port:       443,
			TunnelUUID: "11111111-2222-3333-4444-555555555555",
		},
	}
	b, err := BuildBridgeXRayJSON(spec, nil, nil, "", "warning")
	if err != nil {
		t.Fatal(err)
	}
	var root map[string]any
	if err := json.Unmarshal(b, &root); err != nil {
		t.Fatal(err)
	}
	out, _ := root["outbounds"].([]any)
	if len(out) != 4 {
		t.Fatalf("expected 4 outbounds (exit, direct, reserved probe block, geosite block), got %d", len(out))
	}
	for _, outbound := range out {
		blk, _ := outbound.(map[string]any)
		if blk["tag"] == fixedXrayProfile().OutboundBlockTag && blk["protocol"] == "blackhole" {
			return
		}
	}
	t.Fatal("missing geosite block outbound")
}

func TestBuildBridgeBlockOutboundTopologyStableWhenUserBecomesBlocked(t *testing.T) {
	spec := &Spec{
		Role:          RoleBridge,
		ListenAddress: "127.0.0.1",
		VLESSPort:     10446,
		PublicHost:    "example.com",
		DevMode:       true,
		SplitRouting:  BoolPtr(false),
	}
	nodes := []exits.Node{{
		ID: "exit-a", Address: "192.0.2.1", Port: 443,
		TunnelUUID: "11111111-2222-3333-4444-555555555555", Enabled: true,
	}}
	user := auth.User{UUID: "2784871e-d8a9-4e1f-b831-3d86aa8653ee", EffectiveExitID: "exit-a"}
	beforeJSON, err := BuildBridgeXRayJSON(spec, []auth.User{user}, nodes, "exit-a", "warning")
	if err != nil {
		t.Fatal(err)
	}
	user.EffectiveExitID = auth.BlockedExit
	afterJSON, err := BuildBridgeXRayJSON(spec, []auth.User{user}, nodes, "exit-a", "warning")
	if err != nil {
		t.Fatal(err)
	}
	var before, after struct {
		Outbounds []any `json:"outbounds"`
	}
	if err := json.Unmarshal(beforeJSON, &before); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(afterJSON, &after); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(before.Outbounds, after.Outbounds) {
		t.Fatalf("blocked eligibility changed Xray outbound topology:\nbefore: %#v\nafter:  %#v", before.Outbounds, after.Outbounds)
	}
	foundBlock := false
	for _, raw := range after.Outbounds {
		outbound, _ := raw.(map[string]any)
		if outbound["tag"] == fixedXrayProfile().OutboundBlockTag && outbound["protocol"] == "blackhole" {
			foundBlock = true
			break
		}
	}
	if !foundBlock {
		t.Fatal("block outbound missing when route is blocked")
	}
}

func TestBuildBridgeXRayJSONSplitUsesMphMatcher(t *testing.T) {
	spec := &Spec{
		Role:          RoleBridge,
		ListenAddress: "127.0.0.1",
		VLESSPort:     10445,
		PublicHost:    "example.com",
		DevMode:       true,
		SplitRouting:  BoolPtr(true),
		GeoAssetsDir:  "/nonexistent-but-unused-for-json",
		Exit: ExitTunnelSpec{
			Address:    "10.0.0.2",
			Port:       443,
			TunnelUUID: "11111111-2222-3333-4444-555555555555",
		},
	}
	b, err := BuildBridgeXRayJSON(spec, nil, nil, "", "warning")
	if err != nil {
		t.Fatal(err)
	}
	var root map[string]any
	if err := json.Unmarshal(b, &root); err != nil {
		t.Fatal(err)
	}
	rt, _ := root["routing"].(map[string]any)
	if rt == nil {
		t.Fatal("missing routing")
	}
	if rt["domainMatcher"] != "mph" {
		t.Fatalf("domainMatcher: got %#v", rt["domainMatcher"])
	}
}

func TestBuildBridgeSplitHTTPJSON(t *testing.T) {
	spec := &Spec{
		Role:          RoleBridge,
		ListenAddress: "127.0.0.1",
		VLESSPort:     10447,
		PublicHost:    "example.com",
		DevMode:       true,
		SplitRouting:  BoolPtr(false),
		SplithttpPath: "/relay/v1/tunnel",
		Exit: ExitTunnelSpec{
			Address:    "10.0.0.2",
			Port:       443,
			TunnelUUID: "11111111-2222-3333-4444-555555555555",
		},
	}
	b, err := BuildBridgeXRayJSON(spec, nil, nil, "", "warning")
	if err != nil {
		t.Fatal(err)
	}
	var root map[string]any
	if err := json.Unmarshal(b, &root); err != nil {
		t.Fatal(err)
	}
	outbounds, _ := root["outbounds"].([]any)
	exitOut, _ := outbounds[0].(map[string]any)
	ss, _ := exitOut["streamSettings"].(map[string]any)
	if ss["network"] != "splithttp" {
		t.Fatalf("expected splithttp network, got %v", ss["network"])
	}
	splitCfg, _ := ss["splithttpSettings"].(map[string]any)
	if splitCfg["mode"] != "stream-up" {
		t.Fatalf("expected stream-up mode, got %v", splitCfg["mode"])
	}
}

func TestBuildBridgeMultiExitOutbounds(t *testing.T) {
	spec := &Spec{
		Role:          RoleBridge,
		ListenAddress: "127.0.0.1",
		VLESSPort:     10443,
		PublicHost:    "example.com",
		DevMode:       true,
		SplitRouting:  BoolPtr(false),
		Exit: ExitTunnelSpec{
			Address:    "10.0.0.2",
			Port:       443,
			TunnelUUID: "11111111-2222-3333-4444-555555555555",
		},
	}
	exitNodes := []exits.Node{
		{ID: "primary-id", Name: "p", Address: "10.0.0.2", Port: 443, TunnelUUID: "uuid-primary", Priority: 100, Enabled: true},
		{ID: "backup-id", Name: "b", Address: "10.0.0.3", Port: 443, TunnelUUID: "uuid-backup", Priority: 200, Enabled: true},
	}
	b, err := BuildBridgeXRayJSON(spec, nil, exitNodes, "primary-id", "warning")
	if err != nil {
		t.Fatal(err)
	}
	var root map[string]any
	if err := json.Unmarshal(b, &root); err != nil {
		t.Fatal(err)
	}
	outbounds, _ := root["outbounds"].([]any)
	tags := map[string]bool{}
	for _, ob := range outbounds {
		m, _ := ob.(map[string]any)
		if m["protocol"] == "vless" {
			tags[m["tag"].(string)] = true
		}
	}
	for _, want := range []string{"to-exit-primary-id", "to-exit-backup-id", "to-exit"} {
		if !tags[want] {
			t.Fatalf("missing outbound %q in %#v", want, tags)
		}
	}
	routing, _ := root["routing"].(map[string]any)
	rules, _ := routing["rules"].([]any)
	var sawActive bool
	for _, r := range rules {
		m, _ := r.(map[string]any)
		if m["outboundTag"] == "to-exit-primary-id" {
			sawActive = true
		}
	}
	if !sawActive {
		t.Fatalf("routing should target active exit outbound: %#v", rules)
	}
}

func TestBuildBridgeExitOutboundsDisabledActive(t *testing.T) {
	spec := &Spec{
		Role:          RoleBridge,
		ListenAddress: "127.0.0.1",
		VLESSPort:     10443,
		PublicHost:    "example.com",
		DevMode:       true,
		SplitRouting:  BoolPtr(false),
		Exit: ExitTunnelSpec{
			Address:    "10.0.0.2",
			Port:       443,
			TunnelUUID: "11111111-2222-3333-4444-555555555555",
		},
	}
	exitNodes := []exits.Node{
		{ID: "primary-id", Name: "p", Address: "10.0.0.2", Port: 443, TunnelUUID: "uuid-primary", Priority: 100, Enabled: false},
		{ID: "backup-id", Name: "b", Address: "10.0.0.3", Port: 443, TunnelUUID: "uuid-backup", Priority: 200, Enabled: true},
	}
	b, err := BuildBridgeXRayJSON(spec, nil, exitNodes, "primary-id", "warning")
	if err != nil {
		t.Fatal(err)
	}
	var root map[string]any
	if err := json.Unmarshal(b, &root); err != nil {
		t.Fatal(err)
	}
	outbounds, _ := root["outbounds"].([]any)
	tags := map[string]bool{}
	for _, ob := range outbounds {
		m, _ := ob.(map[string]any)
		if m["protocol"] == "vless" {
			tags[m["tag"].(string)] = true
		}
	}
	for _, want := range []string{"to-exit-backup-id", "to-exit"} {
		if !tags[want] {
			t.Fatalf("missing outbound %q in %#v", want, tags)
		}
	}
}

func TestBuildBridgeBotTelegramProxy(t *testing.T) {
	spec := &Spec{
		Role:          RoleBridge,
		ListenAddress: "127.0.0.1",
		VLESSPort:     10443,
		PublicHost:    "example.com",
		DevMode:       true,
		SplitRouting:  BoolPtr(false),
		BotTelegramProxy: &BotTelegramProxySpec{
			Enabled: true,
		},
		Exit: ExitTunnelSpec{
			Address:    "10.0.0.2",
			Port:       443,
			TunnelUUID: "11111111-2222-3333-4444-555555555555",
		},
	}
	exitNodes := []exits.Node{
		{ID: "primary-id", Name: "p", Address: "10.0.0.2", Port: 443, TunnelUUID: "uuid-primary", Priority: 100, Enabled: true},
	}
	b, err := BuildBridgeXRayJSON(spec, nil, exitNodes, "primary-id", "warning")
	if err != nil {
		t.Fatal(err)
	}
	var root map[string]any
	if err := json.Unmarshal(b, &root); err != nil {
		t.Fatal(err)
	}
	inbounds, _ := root["inbounds"].([]any)
	var botSocks map[string]any
	for _, ib := range inbounds {
		m, _ := ib.(map[string]any)
		if m != nil && m["tag"] == BotTelegramProxyInboundTag {
			botSocks = m
			break
		}
	}
	if botSocks == nil {
		t.Fatal("bot-telegram-socks inbound not found")
	}
	if botSocks["listen"] != "127.0.0.1" || int(botSocks["port"].(float64)) != botTelegramProxyDefaultPort {
		t.Fatalf("bot telegram proxy inbound: got listen=%#v port=%#v", botSocks["listen"], botSocks["port"])
	}
	routing, _ := root["routing"].(map[string]any)
	rules, _ := routing["rules"].([]any)
	var sawBotRule bool
	for _, r := range rules {
		m, _ := r.(map[string]any)
		tags, _ := m["inboundTag"].([]any)
		if len(tags) == 1 && tags[0] == BotTelegramProxyInboundTag && m["outboundTag"] == "to-exit-primary-id" {
			sawBotRule = true
			break
		}
	}
	if !sawBotRule {
		t.Fatalf("missing bot telegram proxy routing rule: %#v", rules)
	}
}

func TestArchivedSOCKSDoesNotBecomePublicInboundOrVLESS(t *testing.T) {
	spec := &Spec{
		Role:             RoleBridge,
		DevMode:          true,
		VLESSPort:        10443,
		PublicHost:       "example.com",
		ListenAddress:    "0.0.0.0",
		SplitRouting:     BoolPtr(false),
		Exit:             ExitTunnelSpec{Address: "127.0.0.1", Port: 51001, TunnelUUID: "11111111-2222-3333-4444-555555555555"},
		BotTelegramProxy: &BotTelegramProxySpec{Enabled: true},
	}
	port := 10810
	encoded, err := BuildBridgeXRayJSON(
		spec,
		[]auth.User{
			{
				UUID:          "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
				Kind:          "socks5",
				IsActive:      true,
				SocksPort:     &port,
				SocksUsername: "old",
				SocksPassword: "old",
			},
		},
		nil,
		"",
		"warning",
	)
	if err != nil {
		t.Fatal(err)
	}
	var root map[string]any
	if err = json.Unmarshal(encoded, &root); err != nil {
		t.Fatal(err)
	}
	bot := false
	for _, raw := range root["inbounds"].([]any) {
		inbound := raw.(map[string]any)
		if inbound["protocol"] == "socks" {
			if inbound["listen"] != "127.0.0.1" || inbound["tag"] != BotTelegramProxyInboundTag {
				t.Fatal("public SOCKS generated")
			}
			bot = true
		}
		if inbound["protocol"] == "vless" {
			if len(inbound["settings"].(map[string]any)["clients"].([]any)) != 0 {
				t.Fatal("archived SOCKS reinterpreted as VLESS")
			}
		}
	}
	if !bot {
		t.Fatal("internal bot proxy removed")
	}
}
