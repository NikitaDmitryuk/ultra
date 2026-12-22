package main

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/NikitaDmitryuk/ultra/internal/config"
	"github.com/NikitaDmitryuk/ultra/internal/runtimestate"
)

type orderedShutdownRunner struct {
	*shutdownRunner
	closeEntered, closeRelease chan struct{}
	drainEntered, drainRelease chan struct{}
}

func (r *orderedShutdownRunner) Close() error {
	close(r.closeEntered)
	<-r.closeRelease
	return r.shutdownRunner.Close()
}

func (r *orderedShutdownRunner) DrainAccountTraffic() map[string]map[string][2]int64 {
	close(r.drainEntered)
	<-r.drainRelease
	return map[string]map[string][2]int64{"account": {"to-exit-a": {7, 3}}}
}

func TestBridgeShutdownWaitsForRunnerAndCheckpoint(t *testing.T) {
	r, _, payload := runtimeFixture(t)
	r.spec.Database = &config.DatabaseSpec{DSN: "unused"}
	payload.Fingerprint = runtimeFingerprint(r.spec)
	path := filepath.Join(t.TempDir(), "state.db")
	state, err := runtimestate.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	if err := state.SaveSnapshot(runtimestate.Snapshot{Revision: 1, ConfirmedAt: time.Now(), Payload: raw}, payload.Limits); err != nil {
		t.Fatal(err)
	}
	if err := state.Close(); err != nil {
		t.Fatal(err)
	}
	runner := &orderedShutdownRunner{
		shutdownRunner: &shutdownRunner{testRuntimeRunner: &testRuntimeRunner{}},
		closeEntered:   make(chan struct{}), closeRelease: make(chan struct{}),
		drainEntered: make(chan struct{}), drainRelease: make(chan struct{}),
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	checkpointed := false
	done := make(chan error, 1)
	go func() {
		done <- runBridge(ctx, r.spec, "unused", path, "", runner, "error", r.log, bridgeOptions{CacheOnly: true, checkpointed: &checkpointed})
	}()
	wait := func(ch <-chan struct{}, stage string) {
		t.Helper()
		select {
		case <-ch:
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for %s", stage)
		}
	}
	notDone := func(stage string) {
		t.Helper()
		select {
		case err := <-done:
			t.Fatalf("returned during %s: %v", stage, err)
		default:
		}
	}
	wait(runner.closeEntered, "runner close")
	defer func() {
		select {
		case <-runner.closeRelease:
		default:
			close(runner.closeRelease)
		}
		select {
		case <-runner.drainRelease:
		default:
			close(runner.drainRelease)
		}
	}()
	select {
	case <-runner.drainEntered:
		t.Fatal("checkpoint started before runner close")
	default:
	}
	if _, err := runner.state.LoadSnapshot(); err != nil {
		t.Fatalf("state closed during runner close: %v", err)
	}
	notDone("runner close")
	close(runner.closeRelease)
	wait(runner.drainEntered, "checkpoint drain")
	if _, err := runner.state.LoadSnapshot(); err != nil {
		t.Fatalf("state closed during checkpoint: %v", err)
	}
	notDone("checkpoint drain")
	close(runner.drainRelease)
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("shutdown did not finish")
	}
	if !checkpointed {
		t.Fatal("missing completed checkpoint evidence")
	}
	if _, err := runner.state.LoadSnapshot(); err == nil {
		t.Fatal("state still open after shutdown")
	}
	state, err = runtimestate.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = state.Close() }()
	batches, err := state.PendingBatches(100)
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, batch := range batches {
		for _, sample := range batch.Samples {
			if sample.AccountID == "account" && sample.ExitID == "a" && sample.UplinkBytes == 7 && sample.DownlinkBytes == 3 {
				found = true
			}
		}
	}
	if !found {
		t.Fatalf("shutdown traffic not in journal: %+v", batches)
	}
}
