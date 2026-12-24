package deployansible

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestCleanReinstallLocalLockExcludesCompetingLease(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	_, release, err := WithOperationLock(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	if _, otherRelease, err := WithOperationLock(context.Background(), dir); err == nil {
		otherRelease()
		t.Fatal("competing local lease admitted")
	}
	release()
	_, nextRelease, err := WithOperationLock(context.Background(), dir)
	if err != nil {
		t.Fatalf("lease not released: %v", err)
	}
	nextRelease()
}

func TestCleanReinstallLegacyReceiptAdmission(t *testing.T) {
	for _, tc := range []struct {
		name    string
		receipt string
	}{
		{"running", `{"state":"running"}`},
		{"failed", `{"state":"failed"}`},
		{"corrupt", `{`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, old := executionFixture(t)
			prepareExecutionFixture(t, old)
			if err := os.WriteFile(filepath.Join(old, "receipt.json"), []byte(tc.receipt), 0600); err != nil {
				t.Fatal(err)
			}
			if err := executionAdmission(filepath.Join(root, "new-job")); !errors.Is(err, ErrExecutionFenced) {
				t.Fatalf("legacy receipt did not fence admission: %v", err)
			}
		})
	}
}

func TestCleanReinstallMissingReceiptDoesNotEraseFence(t *testing.T) {
	root, old := executionFixture(t)
	prepareExecutionFixture(t, old)
	fence, err := beginExecution(old)
	if err != nil || fence == nil {
		t.Fatalf("begin: %v, %v", fence, err)
	}
	if err := ReconcileExecutionFence(*fence); !errors.Is(err, ErrExecutionFenced) {
		t.Fatalf("missing receipt reconciled fence: %v", err)
	}
	if err := executionAdmission(filepath.Join(root, "new-job")); !errors.Is(err, ErrExecutionFenced) {
		t.Fatalf("missing receipt admitted another job: %v", err)
	}
}

func TestCleanReinstallIsolationUnavailable(t *testing.T) {
	for _, scenario := range []struct{ name, reason string }{
		{"live-legacy-worker", "clean-reinstall worker isolation is not implemented; a running receipt is not proof of a live worker"},
		{"remote-or-unreachable-writer", "no authorized isolated remote lab or remote-writer observation is available"},
		{"stale-dispatch-after-isolation", "clean-reinstall namespace isolation and stale dispatcher retirement are not implemented"},
		{"fresh-namespace", "clean-reinstall fresh compatible namespace is not implemented"},
	} {
		t.Run(scenario.name, func(t *testing.T) { t.Skip(scenario.reason) })
	}
}
