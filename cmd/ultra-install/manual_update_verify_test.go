package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/NikitaDmitryuk/ultra/internal/config"
)

func TestManualUpdateTrafficVerifierRequiresFreshExactExitAndHappProbe(t *testing.T) {
	route := replacementPingRoute{
		ID:         "exit-a",
		Address:    "192.0.2.10",
		Port:       443,
		TunnelUUID: "00000000-0000-4000-8000-000000000001",
		Pin:        strings.Repeat("a", 64),
	}
	var commands [][]string
	var inputs [][]byte
	call := func(_ context.Context, command []string, input []byte) ([]byte, error) {
		commands = append(commands, append([]string(nil), command...))
		inputs = append(inputs, append([]byte(nil), input...))
		if len(command) == 2 && command[0] == "date" {
			return []byte("1790000000000000000\n"), nil
		}
		return nil, nil
	}
	verify := manualUpdateTrafficVerifierWithCall(
		[]replacementPingRoute{route},
		call,
		"/var/lib/ultra-update/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/ultra-install",
	)
	if err := verify(context.Background(), manualUpdateTarget{ID: route.ID, Role: "exit"}); err != nil {
		t.Fatal(err)
	}
	if len(commands) != 3 {
		t.Fatalf("got %d calls, want clock, exact payload, and Happ probe", len(commands))
	}
	if fmt.Sprint(
		commands[1],
	) != "[/var/lib/ultra-update/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/ultra-install release-probe --exit-id exit-a --since-nanos 1790000000000000000]" {
		t.Fatalf("exact fresh payload command lost binding: %v", commands[1])
	}
	if fmt.Sprint(
		commands[2],
	) != "[/var/lib/ultra-update/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/ultra-install manual-update-happ-probe --allow-unpublished --prepared-spec]" ||
		string(inputs[2]) == "" ||
		strings.Contains(strings.Join(commands[2], " "), route.TunnelUUID) {
		t.Fatalf("Happ probe should receive route privately on stdin: cmd=%v input=%q", commands[2], inputs[2])
	}
}

func TestManualUpdateBridgeTrafficVerifierRequiresReadinessAndEveryRoute(t *testing.T) {
	routes := []replacementPingRoute{{ID: "a"}, {ID: "b"}}
	var commands [][]string
	call := func(_ context.Context, command []string, _ []byte) ([]byte, error) {
		commands = append(commands, append([]string(nil), command...))
		if len(command) == 2 && command[0] == "date" {
			return []byte("1790000000000000000"), nil
		}
		return nil, nil
	}
	verify := manualUpdateTrafficVerifierWithCall(
		routes,
		call,
		"/var/lib/ultra-update/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/ultra-install",
	)
	if err := verify(context.Background(), manualUpdateTarget{ID: "bridge", Role: "bridge"}); err != nil {
		t.Fatal(err)
	}
	if len(commands) != 7 ||
		fmt.Sprint(commands[1]) != "[/var/lib/ultra-update/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/ultra-install release-probe]" ||
		fmt.Sprint(commands[2]) != "[systemctl is-active --quiet ultra-bot.service]" {
		t.Fatalf("bridge readiness or route coverage missing: %v", commands)
	}
	if commands[3][3] != "a" || commands[5][3] != "b" {
		t.Fatalf("did not probe each exact bridge exit: %v", commands)
	}
}

func TestManualUpdateTrafficVerifierRejectsUnknownExitAndMissingStagedProbe(t *testing.T) {
	call := func(context.Context, []string, []byte) ([]byte, error) { return []byte("1790000000000000000"), nil }
	if err := manualUpdateTrafficVerifierWithCall(nil, call, "/var/lib/ultra-update/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/ultra-install")(context.Background(), manualUpdateTarget{ID: "missing", Role: "exit"}); err == nil {
		t.Fatal("unknown exit accepted")
	}
	if err := manualUpdateTrafficVerifierWithCall(nil, call, "")(context.Background(), manualUpdateTarget{ID: "bridge", Role: "bridge"}); err == nil {
		t.Fatal("missing staged probe accepted")
	}
}

func TestManualUpdateBaselineVerifierAllowsExistingHappPingFailure(t *testing.T) {
	routes := []replacementPingRoute{{ID: "a"}, {ID: "b"}}
	var commands [][]string
	call := func(_ context.Context, command []string) ([]byte, error) {
		commands = append(commands, append([]string(nil), command...))
		if len(command) == 2 && command[0] == "date" {
			return []byte("1790000000000000000"), nil
		}
		return nil, nil
	}
	// This baseline intentionally has no Happ probe command. A broken ping
	// must not prevent starting a rollout whose post-switch gate will repair it.
	if err := manualUpdateBaselineVerifierWithCall(context.Background(), routes, "/var/lib/ultra-update/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/ultra-install", func(command []string) ([]byte, error) {
		return call(context.Background(), command)
	}); err != nil {
		t.Fatal(err)
	}
	if len(commands) != 5 || strings.Contains(fmt.Sprint(commands), "manual-update-happ-probe") {
		t.Fatalf("baseline unexpectedly tested Happ ping or omitted exact payload checks: %v", commands)
	}
}

func TestManualUpdateHappProbeRequiresPolicyAndValidRoute(t *testing.T) {
	input := `{"id":"exit-a","address":"192.0.2.10","port":443,"tunnel_uuid":"00000000-0000-4000-8000-000000000001","pin":"` + strings.Repeat(
		"a",
		64,
	) + `"}`
	load := func(string) (*config.Spec, error) {
		return &config.Spec{Role: config.RoleBridge, ExitPing: true, HappExitPing: true, HappProviderID: "provider-test"}, nil
	}
	var output strings.Builder
	var probed replacementPingRoute
	err := runManualUpdateHappProbeForSpecWithModeAndProbe(
		strings.NewReader(input),
		&output,
		load,
		true,
		func(_ context.Context, spec *config.Spec, route replacementPingRoute) error {
			if spec == nil || spec.Role != config.RoleBridge || !spec.ExitPing || !spec.HappExitPing ||
				spec.HappProviderID != "provider-test" {
				return errors.New("policy not enabled")
			}
			probed = route
			return nil
		},
	)
	if err != nil || probed.ID != "exit-a" || !strings.Contains(output.String(), `"verified":true`) {
		t.Fatalf("valid exact-route probe was not executed: route=%+v output=%q err=%v", probed, output.String(), err)
	}

	if manualUpdateHappPolicyAvailable(
		&config.Spec{Role: config.RoleBridge, ExitPing: true, HappExitPing: true, HappProviderID: "provider-test"},
	) != true {
		t.Fatal("valid bridge Happ ping policy rejected")
	}
	for _, spec := range []*config.Spec{
		nil,
		{Role: config.RoleExit, ExitPing: true, HappExitPing: true, HappProviderID: "provider-test"},
		{Role: config.RoleBridge, ExitPing: false, HappExitPing: true, HappProviderID: "provider-test"},
		{Role: config.RoleBridge, ExitPing: true, HappExitPing: false, HappProviderID: "provider-test"},
		{Role: config.RoleBridge, ExitPing: true, HappExitPing: true},
	} {
		if manualUpdateHappPolicyAvailable(spec) {
			t.Fatalf("invalid bridge Happ ping policy accepted: %#v", spec)
		}
	}
}
