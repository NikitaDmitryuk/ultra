package auth

import (
	"testing"

	"github.com/NikitaDmitryuk/ultra/internal/exits"
)

func TestAutoAndFixedExitPolicies(t *testing.T) {
	primary := "fra"
	nodes := []exits.Node{
		{ID: primary, Enabled: true, Priority: 100},
		{ID: "ams", Enabled: true, Priority: 200},
		{ID: "other", Enabled: true, Priority: 300},
	}
	healthy := map[string]exits.Health{
		"fra":   {Eligible: true, PreferredReady: true},
		"ams":   {Eligible: true, PreferredReady: true},
		"other": {Eligible: true, PreferredReady: true},
	}
	for _, tt := range []struct {
		name     string
		fixed    bool
		active   string
		excluded []string
		health   map[string]exits.Health
		nodes    []exits.Node
		want     string
	}{
		{name: "auto ignores saved preference", active: "ams", health: healthy, nodes: nodes, want: "ams"},
		{name: "auto honors stability window", active: "ams", health: map[string]exits.Health{"fra": {Eligible: true}, "ams": {Eligible: true}}, nodes: nodes[:2], want: "ams"},
		{name: "auto skips quota by priority", active: "fra", excluded: []string{"fra"}, health: healthy, nodes: nodes, want: "ams"},
		{name: "auto finds another allowed exit", active: "fra", excluded: []string{"fra", "ams"}, health: healthy, nodes: nodes, want: "other"},
		{name: "auto blocks when all down", active: "fra", health: map[string]exits.Health{"fra": {}, "ams": {}, "other": {}}, nodes: nodes, want: BlockedExit},
		{name: "auto blocks when reserve excluded", active: "ams", excluded: []string{"ams"}, health: map[string]exits.Health{"fra": {}, "ams": {Eligible: true}}, nodes: nodes[:2], want: BlockedExit},
		{name: "fixed healthy", fixed: true, active: "ams", health: healthy, nodes: nodes, want: "fra"},
		{name: "preferred down falls back", fixed: true, active: "ams", health: map[string]exits.Health{"fra": {}, "ams": {Eligible: true}}, nodes: nodes, want: "ams"},
		{name: "preferred quota falls back", fixed: true, active: "ams", excluded: []string{"fra"}, health: healthy, nodes: nodes, want: "ams"},
		{name: "fixed deleted blocks", fixed: true, active: "ams", health: healthy, nodes: nodes[1:], want: BlockedExit},
		{name: "fixed disabled blocks", fixed: true, active: "ams", health: healthy, nodes: []exits.Node{{ID: "fra"}, nodes[1]}, want: "ams"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			u := User{PreferredExitID: &primary, FixedExit: tt.fixed, FallbackExitID: "ams", ExcludedExitIDs: tt.excluded}
			if got := u.SelectExit(tt.nodes, tt.active, tt.health); got != tt.want {
				t.Fatalf("got %s, want %s", got, tt.want)
			}
		})
	}
}

func TestLocationAliasesStayFixedAfterDeletion(t *testing.T) {
	primary := "fra"
	u := User{UUID: "auto", PreferredExitID: &primary, Routes: []RouteCredential{{UUID: "location", ExitID: nil}}}
	expanded := ExpandRoutes([]User{u})
	nodes := []exits.Node{{ID: "ams", Enabled: true}}
	if got := expanded[0].SelectExit(nodes, "ams", nil); got != "ams" {
		t.Fatal(got)
	}
	if got := expanded[1].SelectExit(nodes, "ams", nil); got != BlockedExit {
		t.Fatal("deleted location became Auto", got)
	}
	if u.FixedExit {
		t.Fatal("mutated owner")
	}
}

func TestGamingRouteNeverFallsBackToOrdinaryExit(t *testing.T) {
	primary := "gaming-location"
	u := User{
		RoutePurpose:    RouteGaming,
		PreferredExitID: &primary,
		FixedExit:       true,
		ExcludedExitIDs: []string{},
	}
	nodes := []exits.Node{
		{ID: "gaming-location", Enabled: true},
		{ID: "ordinary-only", Enabled: true},
	}
	if got := u.SelectExit(nodes, "ordinary-only", nil); got != primary {
		t.Fatalf("gaming route escaped its provisioned exit: %q", got)
	}
	u.ExcludedExitIDs = []string{primary}
	if got := u.SelectExit(nodes, "ordinary-only", map[string]exits.Health{"ordinary-only": {Eligible: true}}); got != BlockedExit {
		t.Fatalf("gaming route fell back after quota exclusion: %q", got)
	}
	u.ExcludedExitIDs = nil
	if got := u.SelectExit(nodes[1:], "ordinary-only", nil); got != BlockedExit {
		t.Fatalf("gaming route fell back after its provisioned exit disappeared: %q", got)
	}
}
