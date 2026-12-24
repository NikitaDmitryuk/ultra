package main

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestManualUpdatePrepareIdentityCarriesExplicitSpecConversion(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		raw, err := json.Marshal(manualUpdatePrepareIdentity{
			Role: "exit", UUID: "fixture", Port: 443, MigrateRetiredSpec: enabled,
		})
		if err != nil {
			t.Fatal(err)
		}
		var payload map[string]any
		if err := json.Unmarshal(raw, &payload); err != nil {
			t.Fatal(err)
		}
		if got, exists := payload["migrate_retired_spec"]; exists != enabled || (exists && got != true) {
			t.Fatalf("conversion acknowledgement changed: %s", raw)
		}
		if payload["role"] != "exit" || payload["uuid"] != "fixture" || payload["port"] != float64(443) {
			t.Fatal("node identity changed")
		}
	}
}

func TestManualUpdateSpecConversionCannotActivateWorktree(t *testing.T) {
	directory := t.TempDir()
	id := strings.Repeat("a", 64)
	if err := os.WriteFile(filepath.Join(directory, "release.json"),
		[]byte(`{"commit":"`+id+`","database_schema_max":1,"source_kind":"worktree"}`), 0600); err != nil {
		t.Fatal(err)
	}
	err := runManualUpdate([]string{
		"--bundle", directory, "--confirm-revision", id, "--migrate-retired-spec",
	}, io.Discard, true)
	if err == nil || !strings.Contains(err.Error(), "preparation only") {
		t.Fatalf("spec conversion bypassed committed activation boundary: %v", err)
	}
}
