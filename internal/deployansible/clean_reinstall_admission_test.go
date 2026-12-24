package deployansible

import (
	"context"
	"errors"
	"testing"
)

func TestCleanReinstallFreeLockDoesNotProveUnknownWriterStopped(t *testing.T) {
	dir := lifecycleTestDirectory(t)
	gate, err := openLifecycleGate(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer gate.close()
	if err := gate.recoveryQuiescenceBlocker(); err == nil || err.Error() != "recovery_independent_quiescence_required" {
		t.Fatalf("free lock accepted as quiescence: %v", err)
	}
}

func TestCleanReinstallReleasedLeaseCannotDispatch(t *testing.T) {
	dir := lifecycleTestDirectory(t)
	ctx, release, err := WithOperationLock(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	release()
	unlock, err := recoveryExecutionAdmission(ctx, dir)
	if err == nil {
		unlock()
		t.Fatal("released lease admitted execution")
	}
	if !errors.Is(err, errRecoveryFenced) {
		t.Fatalf("unexpected admission error: %v", err)
	}
}
