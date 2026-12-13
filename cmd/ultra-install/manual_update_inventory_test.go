package main

import (
	"strings"
	"testing"

	"github.com/NikitaDmitryuk/ultra/internal/installplan"
)

func TestManualUpdateInventoryIncludesManagedExit(t *testing.T) {
	static := replacementPingRoute{
		ID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", Address: "192.0.2.20", Port: 443,
		TunnelUUID: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
	}
	managed := replacementPingRoute{
		ID: "cccccccc-cccc-4ccc-8ccc-cccccccccccc", Address: "192.0.2.21", Port: 443,
		TunnelUUID:  "dddddddd-dddd-4ddd-8ddd-dddddddddddd",
		OperationID: "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee", InstanceID: "fixture",
		State: "ready", Pin: strings.Repeat("a", 64),
	}
	plan := &installplan.InstallPlan{Exits: []installplan.ExitNode{
		{SSHHost: static.Address, Port: static.Port, TunnelUUID: static.TunnelUUID},
	}}
	nodes, err := manualUpdateExitInventory(plan, replacementPrimary{PingRoutes: []replacementPingRoute{static, managed}})
	if err != nil || len(nodes) != 2 || nodes[0].Retained || !nodes[1].Retained {
		t.Fatalf("unexpected inventory: %#v, %v", nodes, err)
	}
	if _, err := manualUpdateExitInventory(plan, replacementPrimary{PingRoutes: []replacementPingRoute{managed}}); err == nil {
		t.Fatal("accepted a snapshot missing the configured static exit")
	}
	disabled := false
	plan.Exits[0].Enabled = &disabled
	if _, err := manualUpdateExitInventory(plan, replacementPrimary{PingRoutes: []replacementPingRoute{static, managed}}); err == nil {
		t.Fatal("accepted a disabled static exit that is enabled in the live registry")
	}
	plan.Exits[0].Enabled = nil
	managed.State = "pending"
	if _, err := manualUpdateExitInventory(plan, replacementPrimary{PingRoutes: []replacementPingRoute{static, managed}}); err == nil {
		t.Fatal("accepted a managed exit with an unfinished cloud operation")
	}
}
