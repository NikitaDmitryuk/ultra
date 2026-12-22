package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/NikitaDmitryuk/ultra/internal/installplan"
)

func TestBootstrapRejectsLegacyAttemptsBeforeFinalization(t *testing.T) {
	for _, mode := range []string{"missing", "legacy", "conflict"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			if mode != "missing" {
				raw := `{"schema_version":1}`
				if mode == "conflict" {
					raw = `{"schema_version":1,"bootstrap_engine":"components-v1"}`
					if err := os.Mkdir(filepath.Join(dir, "apply"), 0700); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(filepath.Join(dir, "apply", "job.json"), []byte(`{}`), 0600); err != nil {
						t.Fatal(err)
					}
				}
				if err := os.WriteFile(filepath.Join(dir, "execution-mode.json"), []byte(raw), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if err := applyReservedBootstrap(context.Background(), context.Background(), &installplan.InstallPlan{}, nil, nil, dir, dir, dir, "", "", "", func() {}); err == nil {
				t.Fatal("legacy attempt accepted")
			}
		})
	}
	if handlePlanSubcommand([]string{"ansible-bootstrap-components"}) {
		t.Fatal("removed legacy command accepted")
	}
}
