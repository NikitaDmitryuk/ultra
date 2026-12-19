package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/NikitaDmitryuk/ultra/internal/installplan"
)

func TestManualUpdateInventoryIncludesEveryManagedVultrExit(t *testing.T) {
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
	managedAdditional := replacementPingRoute{
		ID: "ffffffff-ffff-4fff-8fff-ffffffffffff", Address: "192.0.2.22", Port: 443,
		TunnelUUID:  "11111111-1111-4111-8111-111111111111",
		OperationID: "22222222-2222-4222-8222-222222222222", InstanceID: "fixture-additional",
		State: "ready", Pin: strings.Repeat("b", 64),
	}
	plan := &installplan.InstallPlan{
		Bridge:   installplan.BridgeConfig{SSHHost: "192.0.2.1"},
		SSH:      installplan.SSHConfig{Identity: "/keys/operator"},
		Database: installplan.DatabaseConfig{PrimaryHost: "192.0.2.10"},
		Exits: []installplan.ExitNode{
			{SSHHost: static.Address, Port: static.Port, TunnelUUID: static.TunnelUUID},
		},
	}
	observed := replacementPrimary{PingRoutes: []replacementPingRoute{static, managed, managedAdditional}}
	nodes, err := manualUpdateExitInventory(plan, observed)
	if err != nil || len(nodes) != 3 || nodes[0].Retained || !nodes[1].Retained || !nodes[2].Retained {
		t.Fatalf("unexpected inventory: %#v, %v", nodes, err)
	}
	hosts, err := manualUpdateHosts(plan, nodes)
	if err != nil || len(hosts) != 4 || hosts[1].operationID != managed.OperationID ||
		hosts[2].operationID != managedAdditional.OperationID ||
		hosts[3].role != "bridge" {
		t.Fatalf("update hosts omitted a managed exit: %#v, %v", hosts, err)
	}
	if _, err := manualUpdateExitInventory(plan, replacementPrimary{PingRoutes: []replacementPingRoute{managed, managedAdditional}}); err == nil {
		t.Fatal("accepted a snapshot missing the configured static exit")
	}
	disabled := false
	plan.Exits[0].Enabled = &disabled
	if _, err := manualUpdateExitInventory(plan, observed); err == nil {
		t.Fatal("accepted a disabled static exit that is enabled in the live registry")
	}
	plan.Exits[0].Enabled = nil
	observed.PingRoutes[1].State = "pending"
	if _, err := manualUpdateExitInventory(plan, observed); err == nil {
		t.Fatal("accepted a managed exit with an unfinished cloud operation")
	}
}

func TestManualUpdateInventoryRequiresVerifiedHelperForDirectSSH(t *testing.T) {
	plan := directSSHTestPlan()
	if err := admitManualUpdateInventorySSH(plan, nil, nil); err == nil {
		t.Fatal("direct inventory SSH bypassed the candidate helper checksum")
	}
	plan.SSH.ManualUpdateDirectInterface = ""
	if err := admitManualUpdateInventorySSH(plan, nil, nil); err != nil {
		t.Fatalf("default inventory SSH changed without direct mode: %v", err)
	}
}

func TestManualUpdateSchemaAuditReportsNamesAndEnumsWithoutValues(t *testing.T) {
	path := filepath.Join(t.TempDir(), "spec.json")
	raw := []byte(
		`{"role":"bridge","schema_version":1,"tunnel_transport":"grpc","public_host":"secret.example","splithttp_path":"/private-path","exit":{"address":"192.0.2.3","tunnel_uuid":"private-uuid"},"reality":{"private_key":"private-key"},"mimic_preset":"steamlike","splithttp_tls":{"server_name":"tls.example","fingerprint":"secret-fingerprint"}}`,
	)
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	output, err := exec.Command("python3", "-c", manualUpdateSchemaAuditProgram, path).Output()
	if err != nil {
		t.Fatal(err)
	}
	var audit manualUpdateSchemaAudit
	if err := json.Unmarshal(output, &audit); err != nil {
		t.Fatal(err)
	}
	if audit.Role != "bridge" || audit.SchemaVersion != 1 || audit.TunnelCategory != "grpc" ||
		!safeSchemaAuditFields(audit.RetiredFields) || !safeSchemaAuditFields(audit.IdentityFields) {
		t.Fatalf("invalid sanitized audit result: %#v", audit)
	}
	for _, required := range []string{"reality", "mimic_preset", "tunnel_transport", "splithttp_tls.fingerprint"} {
		if !strings.Contains(strings.Join(audit.RetiredFields, ","), required) {
			t.Errorf("retired field %q absent from audit: %#v", required, audit.RetiredFields)
		}
	}
	for _, required := range []string{"public_host", "splithttp_path", "exit.address", "exit.tunnel_uuid", "splithttp_tls.server_name"} {
		if !strings.Contains(strings.Join(audit.IdentityFields, ","), required) {
			t.Errorf("identity field %q absent from audit: %#v", required, audit.IdentityFields)
		}
	}
	for _, secret := range []string{"secret.example", "/private-path", "private-uuid", "private-key", "secret-fingerprint"} {
		if strings.Contains(string(output), secret) {
			t.Errorf("schema audit disclosed a value: %q", secret)
		}
	}
}
