package main

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestManualUpdateApplyRequiresExactConfirmationBeforeConnecting(t *testing.T) {
	dir := t.TempDir()
	release := `{"commit":"` + strings.Repeat("a", 40) + `","database_schema_max":1}`
	if err := os.WriteFile(filepath.Join(dir, "release.json"), []byte(release), 0600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"--bundle", dir},
		{"--bundle", dir, "--confirm-revision", strings.Repeat("b", 40)},
	} {
		err := runManualUpdate(args, io.Discard, true)
		if err == nil || !strings.Contains(err.Error(), "live activation requires --confirm-revision") {
			t.Fatalf("unexpected admission result: %v", err)
		}
	}
}

func TestManualUpdateApplyRejectsWorktreeSnapshotEvenWithConfirmation(t *testing.T) {
	dir := t.TempDir()
	id := strings.Repeat("a", 64)
	release := `{"commit":"` + id + `","database_schema_max":1,"source_kind":"worktree"}`
	if err := os.WriteFile(filepath.Join(dir, "release.json"), []byte(release), 0600); err != nil {
		t.Fatal(err)
	}
	err := runManualUpdate([]string{"--bundle", dir, "--confirm-revision", id}, io.Discard, true)
	if err == nil || !strings.Contains(err.Error(), "preparation only") {
		t.Fatalf("unexpected snapshot admission result: %v", err)
	}
}

func TestManualUpdatePollDoesNotTrustIntermediateState(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	state, err := waitManualUpdateNode(ctx, manualUpdateTarget{ID: "exit", Role: "exit"},
		func(context.Context, manualUpdateTarget) (manualUpdateNodeState, error) {
			cancel()
			return manualUpdateStatePrepared, nil
		})
	if state != "" || !errors.Is(err, context.Canceled) {
		t.Fatalf("intermediate state was treated as complete: %q, %v", state, err)
	}
}
