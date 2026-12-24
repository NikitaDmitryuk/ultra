package main

import (
	"context"
	"testing"

	"github.com/NikitaDmitryuk/ultra/internal/auth"
	"github.com/NikitaDmitryuk/ultra/internal/exits"
)

type classifiedProbeRunner struct {
	bridgeHostRunner
	ordinaryCalls int
	gamingCalls   int
}

func (r *classifiedProbeRunner) ProbeExit(context.Context, exits.Node, []string) exits.Health {
	r.ordinaryCalls++
	return exits.Health{InternetOK: true}
}

func (r *classifiedProbeRunner) ProbeGamingExit(context.Context, exits.Node, []string) exits.Health {
	r.gamingCalls++
	return exits.Health{InternetOK: false}
}

func TestBridgeSelectorsUseTransportSpecificProbes(t *testing.T) {
	runner := &classifiedProbeRunner{}
	ordinary, gaming := newBridgeExitSelectors(runner, []string{"https://probe.example/"})
	nodes := []exits.Node{{ID: "exit-a", Enabled: true}}

	ordinary.ProbeAndSelect(context.Background(), nodes)
	gaming.ProbeAndSelect(context.Background(), nodes)
	gaming.ProbeAndSelect(context.Background(), nodes)

	if runner.ordinaryCalls != 1 || runner.gamingCalls != 2 {
		t.Fatalf("probe calls ordinary=%d gaming=%d, want one ordinary and two gaming calls", runner.ordinaryCalls, runner.gamingCalls)
	}
	if !ordinary.HealthSnapshot()["exit-a"].Eligible {
		t.Fatal("ordinary probe result did not make ordinary exit eligible")
	}
	if gaming.HealthSnapshot()["exit-a"].Eligible {
		t.Fatal("failed gaming probe incorrectly made gaming exit eligible")
	}
}

func TestBridgeEffectiveGamingExitUsesGamingHealthOnly(t *testing.T) {
	exitID := "exit-a"
	nodes := []exits.Node{{ID: exitID, Enabled: true}}
	users := []auth.User{
		{UUID: "ordinary", FixedExit: true, PreferredExitID: &exitID},
		{UUID: "gaming", RoutePurpose: auth.RouteGaming, FixedExit: true, PreferredExitID: &exitID},
	}
	ordinaryHealth := map[string]exits.Health{exitID: {Eligible: true}}
	gamingHealth := map[string]exits.Health{exitID: {Eligible: false}}

	got := applyBridgeEffectiveUserExits(users, nodes, exitID, ordinaryHealth, gamingHealth)
	if got[0].EffectiveExitID != exitID {
		t.Fatalf("ordinary exit = %q, want %q", got[0].EffectiveExitID, exitID)
	}
	if got[1].EffectiveExitID != auth.BlockedExit {
		t.Fatalf("gaming exit = %q, want blocked", got[1].EffectiveExitID)
	}
}

func TestGamingProbeNodesOnlyIncludesAssignedGamingExits(t *testing.T) {
	exitA, exitB := "exit-a", "exit-b"
	nodes := []exits.Node{
		{ID: exitA, Enabled: true},
		{ID: exitB, Enabled: true},
	}
	users := auth.ExpandRoutes([]auth.User{{
		Routes: []auth.RouteCredential{
			{Purpose: auth.RouteGaming, ExitID: &exitB},
			{Purpose: auth.RouteOrdinary, ExitID: &exitA},
		},
	}})
	got := gamingProbeNodes(nodes, users)
	if len(got) != 1 || got[0].ID != exitB {
		t.Fatalf("gaming probe nodes = %#v, want only %q", got, exitB)
	}
}
