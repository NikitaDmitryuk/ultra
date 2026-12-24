package config

import (
	"encoding/json"
	"net/url"
	"reflect"
	"strings"
	"testing"

	"github.com/NikitaDmitryuk/ultra/internal/auth"
	"github.com/NikitaDmitryuk/ultra/internal/exits"
	"github.com/NikitaDmitryuk/ultra/internal/proxy"
)

func TestLocationProfilesPreservePrimaryAndDistinctCredentials(t *testing.T) {
	spec := bridgeSpecForAntiCensorTest()
	spec.PrimaryXHTTP = &PrimaryXHTTPIngress{
		Host:               "vpn.example.com",
		BackendPort:        18080,
		Published:          BoolPtr(true),
		PublicXHTTPTLSSpec: PublicXHTTPTLSSpec{Port: 443, ServerName: "vpn.example.com", Path: "/connect"},
	}
	user := auth.User{UUID: "00000000-0000-0000-0000-000000000011", Kind: "vless"}
	original, e := BuildClientProfiles(spec, user)
	if e != nil {
		t.Fatal(e)
	}
	exit := "00000000-0000-0000-0000-000000000012"
	user.Routes = []auth.RouteCredential{
		{UUID: "00000000-0000-0000-0000-000000000013", LocationID: "fra", Name: "Frankfurt", ExitID: &exit, Published: true},
	}
	profiles, e := BuildClientProfiles(spec, user)
	if e != nil {
		t.Fatal(e)
	}
	if len(profiles) != 2*len(original) {
		t.Fatal("missing location profiles")
	}
	for i := range original {
		if profiles[i].ID != original[i].ID {
			t.Fatal("primary profile id changed")
		}
		uri, e := url.Parse(profiles[i].VLESSURI)
		if e != nil || uri.User.Username() != user.UUID {
			t.Fatal("primary credential changed")
		}
	}
	uri, e := url.Parse(profiles[len(original)].VLESSURI)
	if e != nil || uri.User.Username() != user.Routes[0].UUID {
		t.Fatal("location credential not exported")
	}
	user.Routes[0].Published = false
	profiles, e = BuildClientProfiles(spec, user)
	if e != nil || len(profiles) != len(original) {
		t.Fatal("unapplied location published")
	}
	expanded := auth.ExpandRoutes([]auth.User{user})
	if len(expanded) != 2 || !expanded[1].FixedExit || expanded[1].PreferredExitID == nil || *expanded[1].PreferredExitID != exit {
		t.Fatal("explicit route not pinned")
	}
	if user.PreferredExitID != nil {
		t.Fatal("explicit profile changed default")
	}
}

func TestGamingRouteExportsToBridgeAndUsesGamingExitTransport(t *testing.T) {
	spec := bridgeSpecForAntiCensorTest()
	spec.PrimaryXHTTP = &PrimaryXHTTPIngress{
		Host:               "vpn.example.com",
		BackendPort:        18080,
		Published:          BoolPtr(true),
		PublicXHTTPTLSSpec: PublicXHTTPTLSSpec{Port: 443, ServerName: "vpn.example.com", Path: "/connect"},
	}
	ordinaryID := "00000000-0000-0000-0000-000000000021"
	gamingID := "00000000-0000-0000-0000-000000000022"
	exit := "00000000-0000-0000-0000-000000000023"
	user := auth.User{
		UUID: "00000000-0000-0000-0000-000000000020",
		Kind: "vless",
		Routes: []auth.RouteCredential{
			{
				UUID:       ordinaryID,
				LocationID: "ordinary-location",
				Name:       "Ordinary",
				ExitID:     &exit,
				Published:  true,
				Purpose:    auth.RouteOrdinary,
			},
			{
				UUID:       gamingID,
				LocationID: "gaming-location",
				Name:       "Warsaw, Poland",
				ExitID:     &exit,
				Published:  true,
				Purpose:    auth.RouteGaming,
			},
		},
	}
	profiles, err := BuildClientProfiles(spec, user)
	if err != nil {
		t.Fatal(err)
	}
	foundGaming := false
	for _, profile := range profiles {
		if strings.Contains(profile.HysteriaURI, gamingID) && profile.Protocol == "hysteria2" {
			foundGaming = strings.Contains(profile.Name, "🎮 Gaming · Poland") && !strings.Contains(profile.Name, "Warsaw")
		}
	}
	if !foundGaming {
		t.Fatal("gaming VLESS-to-bridge profile was not exported")
	}
	node := exits.Node{ID: exit, Address: "192.0.2.23", Port: 443, TunnelUUID: "00000000-0000-0000-0000-000000000024", Enabled: true}
	expanded := auth.ExpandRoutes([]auth.User{user})
	for i := range expanded {
		if expanded[i].RoutePurpose == auth.RouteGaming {
			expanded[i].EffectiveExitID = exit
		}
	}
	raw, err := BuildBridgeXRayJSON(spec, expanded, []exits.Node{node}, exit, "warning")
	if err != nil {
		t.Fatal(err)
	}
	var config map[string]any
	if err := json.Unmarshal(raw, &config); err != nil {
		t.Fatal(err)
	}
	clientFound := false
	for _, item := range config["inbounds"].([]any) {
		inbound := item.(map[string]any)
		if inbound["protocol"] != "hysteria" {
			continue
		}
		settings := inbound["settings"].(map[string]any)
		for _, item := range settings["users"].([]any) {
			if item.(map[string]any)["auth"] == gamingID {
				clientFound = true
			}
		}
	}
	if !clientFound {
		t.Fatal("gaming credential not admitted by bridge Hysteria2")
	}
	masquerade := false
	transportFound := false
	for _, item := range config["outbounds"].([]any) {
		outbound := item.(map[string]any)
		if outbound["tag"] != exits.GamingOutboundTag(exit) {
			continue
		}
		transportFound = outbound["protocol"] == "hysteria"
	}
	if !transportFound {
		t.Fatal("gaming route has no bridge-to-exit Hysteria2 transport")
	}
	for _, item := range config["inbounds"].([]any) {
		inbound := item.(map[string]any)
		if inbound["protocol"] != "hysteria" {
			continue
		}
		transport := inbound["streamSettings"].(map[string]any)["hysteriaSettings"].(map[string]any)
		fallback := transport["masquerade"].(map[string]any)
		masquerade = fallback["type"] == "proxy" && fallback["url"] == "http://127.0.0.1:18082/"
	}
	if !masquerade {
		t.Fatal("Hysteria auth fallback does not share the bridge landing backend")
	}
	gamingRoute := false
	for _, item := range config["routing"].(map[string]any)["rules"].([]any) {
		rule := item.(map[string]any)
		users, _ := rule["user"].([]any)
		if len(users) == 1 && users[0] == gamingID {
			gamingRoute = gamingRoute || (rule["outboundTag"] == exits.GamingOutboundTag(exit) && rule["network"] == "tcp,udp")
		}
	}
	if !gamingRoute {
		t.Fatal("gaming profile traffic is not pinned to its selected exit")
	}

	exitSpec := &Spec{
		Role: RoleExit, GamingEnabled: true, ListenAddress: "0.0.0.0", VLESSPort: 443,
		Exit:          ExitTunnelSpec{TunnelUUID: "00000000-0000-0000-0000-000000000024"},
		ExitCertPaths: CertPaths{CertFile: "/tmp/fullchain.pem", KeyFile: "/tmp/privkey.pem"},
	}
	exitSpec.ExitCertPaths.CertFile, exitSpec.ExitCertPaths.KeyFile = testCertificate(t)
	exitJSON, err := BuildExitXRayJSON(exitSpec, "warning")
	if err != nil {
		t.Fatal(err)
	}
	var exitConfig map[string]any
	if err := json.Unmarshal(exitJSON, &exitConfig); err != nil {
		t.Fatal(err)
	}
	privateXHTTP, exitGaming := false, false
	for _, item := range exitConfig["inbounds"].([]any) {
		inbound := item.(map[string]any)
		if inbound["protocol"] == "vless" {
			stream := inbound["streamSettings"].(map[string]any)
			privateXHTTP = inbound["listen"] == "127.0.0.1" && inbound["port"] == float64(444) && stream["security"] == "none"
		}
		if inbound["protocol"] == "hysteria" {
			stream := inbound["streamSettings"].(map[string]any)
			transport := stream["hysteriaSettings"].(map[string]any)
			fallback := transport["masquerade"].(map[string]any)
			exitGaming = inbound["port"] == float64(443) && fallback["url"] == "http://127.0.0.1:445/"
		}
	}
	if !privateXHTTP || !exitGaming {
		t.Fatal("exit front door and private XHTTP/Hysteria backends are not aligned")
	}
	var runner proxy.Runner
	if err := runner.ValidateJSON(exitJSON); err != nil {
		t.Fatalf("Xray rejected gaming exit Hysteria2 masquerade: %v", err)
	}
}

func TestGamingOutboundsStayStableAcrossEligibilityChanges(t *testing.T) {
	spec := bridgeSpecForAntiCensorTest()
	firstID := "exit-a"
	secondID := "exit-b"
	exitsIn := []exits.Node{
		{ID: secondID, Address: "192.0.2.2", Port: 443, TunnelUUID: "gaming-b", Enabled: true},
		{ID: firstID, Address: "192.0.2.1", Port: 443, TunnelUUID: "gaming-a", Enabled: true},
	}
	first := auth.User{
		UUID: "gaming-user-a", RoutePurpose: auth.RouteGaming, FixedExit: true,
		PreferredExitID: &firstID, EffectiveExitID: firstID,
	}
	second := auth.User{
		UUID: "gaming-user-b", RoutePurpose: auth.RouteGaming, FixedExit: true,
		PreferredExitID: &secondID, EffectiveExitID: secondID,
	}
	before, beforeTags := buildGamingExitOutbounds(spec, exitsIn, []auth.User{first, second})

	// An unhealthy fixed gaming exit becomes blocked, while input order from
	// the runtime maps may change. Neither should alter the generated topology.
	first.EffectiveExitID = auth.BlockedExit
	after, afterTags := buildGamingExitOutbounds(spec, []exits.Node{exitsIn[1], exitsIn[0]}, []auth.User{second, first})
	if !reflect.DeepEqual(before, after) {
		t.Fatalf("gaming outbound topology changed across eligibility update:\nbefore: %#v\nafter:  %#v", before, after)
	}
	if !reflect.DeepEqual(beforeTags, afterTags) {
		t.Fatalf("gaming outbound tags changed across eligibility update: before=%v after=%v", beforeTags, afterTags)
	}
	if len(after) != 2 || after[0].(map[string]any)["tag"] != exits.GamingOutboundTag(firstID) ||
		after[1].(map[string]any)["tag"] != exits.GamingOutboundTag(secondID) {
		t.Fatalf("gaming outbounds are not emitted in deterministic ID order: %#v", after)
	}
}
