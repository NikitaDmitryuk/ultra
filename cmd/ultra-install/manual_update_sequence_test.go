package main

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestManualUpdateSequencePreparesThenActivatesExitsAndBridge(t *testing.T) {
	var calls []string
	targets := []manualUpdateTarget{{ID: "vultr", Role: "exit"}, {ID: "static", Role: "exit"}, {ID: "bridge", Role: "bridge"}}
	ops := manualUpdateSequenceOps{
		Prepare: func(_ context.Context, n manualUpdateTarget) error {
			calls = append(calls, "prepare:"+n.ID)
			return nil
		},
		AcquireVerifiedFence: func(context.Context) (func() error, error) {
			calls = append(calls, "fence")
			return func() error { calls = append(calls, "release"); return nil }, nil
		},
		Activate: func(_ context.Context, n manualUpdateTarget) error {
			calls = append(calls, "activate:"+n.ID)
			return nil
		},
		ReadState: func(context.Context, manualUpdateTarget) (manualUpdateNodeState, error) {
			return manualUpdateStateActivated, nil
		},
		VerifyTraffic: func(_ context.Context, n manualUpdateTarget) error { calls = append(calls, "verify:"+n.ID); return nil },
		Rollback:      func(context.Context, manualUpdateTarget) error { t.Fatal("unexpected rollback"); return nil },
	}
	if err := runManualUpdateSequence(context.Background(), targets, ops); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"prepare:vultr",
		"prepare:static",
		"prepare:bridge",
		"fence",
		"activate:vultr",
		"verify:vultr",
		"activate:static",
		"verify:static",
		"activate:bridge",
		"verify:bridge",
		"release",
	}
	if !reflect.DeepEqual(calls, want) {
		t.Fatalf("calls = %v, want %v", calls, want)
	}
}

func TestManualUpdateSequencePrepareFailureDoesNotFenceOrActivate(t *testing.T) {
	boom := errors.New("prepare failed")
	calls := 0
	ops := sequenceTestOps()
	ops.Prepare = func(context.Context, manualUpdateTarget) error { calls++; return boom }
	ops.AcquireVerifiedFence = func(context.Context) (func() error, error) {
		t.Fatal("fence acquired before all targets prepared")
		return nil, nil
	}
	err := runManualUpdateSequence(context.Background(), []manualUpdateTarget{{"exit", "exit"}, {"bridge", "bridge"}}, ops)
	if !errors.Is(err, boom) || calls != 1 {
		t.Fatalf("err=%v calls=%d", err, calls)
	}
}

func TestManualUpdateSequenceResolvesLostActivationWithoutReplay(t *testing.T) {
	calls := 0
	ops := sequenceTestOps()
	ops.Activate = func(context.Context, manualUpdateTarget) error { calls++; return errors.New("ssh lost") }
	ops.ReadState = func(context.Context, manualUpdateTarget) (manualUpdateNodeState, error) {
		return manualUpdateStateActivated, nil
	}
	err := runManualUpdateSequence(context.Background(), []manualUpdateTarget{{"exit", "exit"}, {"bridge", "bridge"}}, ops)
	if err != nil {
		t.Fatal(err)
	}
	if calls != 2 {
		t.Fatalf("activate calls = %d, want one per node", calls)
	}
}

func TestManualUpdateSequenceStopsAfterConfirmedAutomaticRollback(t *testing.T) {
	ops := sequenceTestOps()
	released, activations := false, 0
	ops.Activate = func(context.Context, manualUpdateTarget) error {
		activations++
		return errors.New("new service did not start")
	}
	ops.ReadState = func(context.Context, manualUpdateTarget) (manualUpdateNodeState, error) {
		return manualUpdateStateRolledBack, nil
	}
	ops.AcquireVerifiedFence = func(context.Context) (func() error, error) {
		return func() error { released = true; return nil }, nil
	}
	err := runManualUpdateSequence(t.Context(), []manualUpdateTarget{{"exit", "exit"}, {"bridge", "bridge"}}, ops)
	var uncertain *manualUpdateUncertainError
	if err == nil || errors.As(err, &uncertain) || !released || activations != 1 {
		t.Fatalf("err=%v released=%t activations=%d", err, released, activations)
	}
}

func TestManualUpdateSequenceRetainsFenceForUnknownActivationOutcome(t *testing.T) {
	released := false
	ops := sequenceTestOps()
	ops.Activate = func(context.Context, manualUpdateTarget) error { return errors.New("ssh lost") }
	ops.ReadState = func(context.Context, manualUpdateTarget) (manualUpdateNodeState, error) { return "switching", nil }
	ops.AcquireVerifiedFence = func(context.Context) (func() error, error) { return func() error { released = true; return nil }, nil }
	err := runManualUpdateSequence(context.Background(), []manualUpdateTarget{{"exit", "exit"}, {"bridge", "bridge"}}, ops)
	var uncertain *manualUpdateUncertainError
	if !errors.As(err, &uncertain) || !strings.Contains(err.Error(), "topology reservation retained") {
		t.Fatalf("expected uncertain error, got %v", err)
	}
	if released {
		t.Fatal("released fence after uncertain activation")
	}
}

func TestManualUpdateSequenceRetainsFenceWhenSubmittedJobHasNotWrittenPhase(t *testing.T) {
	released := false
	ops := sequenceTestOps()
	ops.Activate = func(context.Context, manualUpdateTarget) error { return errors.New("ssh lost after submission") }
	ops.ReadState = func(context.Context, manualUpdateTarget) (manualUpdateNodeState, error) {
		return manualUpdateStatePrepared, nil
	}
	ops.AcquireVerifiedFence = func(context.Context) (func() error, error) { return func() error { released = true; return nil }, nil }
	err := runManualUpdateSequence(context.Background(), []manualUpdateTarget{{"exit", "exit"}, {"bridge", "bridge"}}, ops)
	var uncertain *manualUpdateUncertainError
	if !errors.As(err, &uncertain) || released {
		t.Fatalf("err=%v released=%t", err, released)
	}
}

func TestManualUpdateSequenceRollsBackVerifiedActivatedNodeOnTrafficFailure(t *testing.T) {
	rolledBack, released := false, false
	boom := errors.New("no traffic")
	ops := sequenceTestOps()
	ops.VerifyTraffic = func(context.Context, manualUpdateTarget) error { return boom }
	ops.Rollback = func(_ context.Context, n manualUpdateTarget) error { rolledBack = n.ID == "exit"; return nil }
	ops.AcquireVerifiedFence = func(context.Context) (func() error, error) { return func() error { released = true; return nil }, nil }
	err := runManualUpdateSequence(context.Background(), []manualUpdateTarget{{"exit", "exit"}, {"bridge", "bridge"}}, ops)
	if !errors.Is(err, boom) || !rolledBack || !released {
		t.Fatalf("err=%v rolledBack=%t released=%t", err, rolledBack, released)
	}
}

func TestManualUpdateSequenceRetainsFenceWhenRollbackOutcomeIsUncertain(t *testing.T) {
	released := false
	ops := sequenceTestOps()
	ops.VerifyTraffic = func(context.Context, manualUpdateTarget) error { return errors.New("no traffic") }
	ops.Rollback = func(context.Context, manualUpdateTarget) error { return errors.New("ssh lost during rollback") }
	ops.AcquireVerifiedFence = func(context.Context) (func() error, error) { return func() error { released = true; return nil }, nil }
	err := runManualUpdateSequence(context.Background(), []manualUpdateTarget{{"exit", "exit"}, {"bridge", "bridge"}}, ops)
	var uncertain *manualUpdateUncertainError
	if !errors.As(err, &uncertain) || released {
		t.Fatalf("err=%v released=%t", err, released)
	}
}

func sequenceTestOps() manualUpdateSequenceOps {
	return manualUpdateSequenceOps{
		Prepare:              func(context.Context, manualUpdateTarget) error { return nil },
		AcquireVerifiedFence: func(context.Context) (func() error, error) { return func() error { return nil }, nil },
		Activate:             func(context.Context, manualUpdateTarget) error { return nil },
		ReadState: func(context.Context, manualUpdateTarget) (manualUpdateNodeState, error) {
			return manualUpdateStateActivated, nil
		},
		VerifyTraffic: func(context.Context, manualUpdateTarget) error { return nil },
		Rollback:      func(context.Context, manualUpdateTarget) error { return nil },
	}
}
