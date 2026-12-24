package main

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func TestManualUpdateSequencePreparesThenActivatesExitsAndBridge(t *testing.T) {
	var calls []string
	targets := []manualUpdateTarget{
		{ID: "vultr-primary", Role: "exit"},
		{ID: "vultr-additional", Role: "exit"},
		{ID: "static", Role: "exit"},
		{ID: "bridge", Role: "bridge"},
	}
	ops := manualUpdateSequenceOps{
		Prepare: func(_ context.Context, n manualUpdateTarget) error {
			calls = append(calls, "prepare:"+n.ID)
			return nil
		},
		AcquireVerifiedFence: func(context.Context) (func() error, error) {
			calls = append(calls, "fence")
			return func() error { calls = append(calls, "release"); return nil }, nil
		},
		VerifyAlternative: func(_ context.Context, n manualUpdateTarget) error {
			calls = append(calls, "alternative:"+n.ID)
			return nil
		},
		VerifyRecovery: func(context.Context, manualUpdateTarget) error { return nil },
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
		"prepare:vultr-primary",
		"prepare:vultr-additional",
		"prepare:static",
		"prepare:bridge",
		"fence",
		"alternative:vultr-primary",
		"activate:vultr-primary",
		"verify:vultr-primary",
		"alternative:vultr-additional",
		"activate:vultr-additional",
		"verify:vultr-additional",
		"alternative:static",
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
	ops.ReadState = func(context.Context, manualUpdateTarget) (manualUpdateNodeState, error) {
		if rolledBack {
			return manualUpdateStateRolledBack, nil
		}
		return manualUpdateStateActivated, nil
	}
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
	states := map[string]manualUpdateNodeState{}
	return manualUpdateSequenceOps{
		Prepare:              func(context.Context, manualUpdateTarget) error { return nil },
		AcquireVerifiedFence: func(context.Context) (func() error, error) { return func() error { return nil }, nil },
		VerifyAlternative:    func(context.Context, manualUpdateTarget) error { return nil },
		Activate: func(_ context.Context, target manualUpdateTarget) error {
			states[target.ID] = manualUpdateStateActivated
			return nil
		},
		ReadState: func(_ context.Context, target manualUpdateTarget) (manualUpdateNodeState, error) {
			return states[target.ID], nil
		},
		VerifyTraffic:  func(context.Context, manualUpdateTarget) error { return nil },
		VerifyRecovery: func(context.Context, manualUpdateTarget) error { return nil },
		Rollback: func(_ context.Context, target manualUpdateTarget) error {
			states[target.ID] = manualUpdateStateRolledBack
			return nil
		},
	}
}

func TestManualUpdateSequenceRollsBackFleetInReverseAfterLateTrafficFailure(t *testing.T) {
	for _, failure := range []string{"b", "bridge"} {
		t.Run(failure, func(t *testing.T) {
			ops := sequenceTestOps()
			var rolled []string
			rollback := ops.Rollback
			ops.Rollback = func(ctx context.Context, n manualUpdateTarget) error {
				rolled = append(rolled, n.ID)
				if ctx.Err() != nil {
					t.Fatal("rollback inherited cancellation")
				}
				return rollback(ctx, n)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			boom := errors.New("late traffic gate")
			ops.VerifyTraffic = func(_ context.Context, n manualUpdateTarget) error {
				if n.ID == failure {
					cancel()
					return boom
				}
				return nil
			}
			recovered, released := false, false
			ops.VerifyRecovery = func(ctx context.Context, _ manualUpdateTarget) error {
				if ctx.Err() != nil {
					t.Fatal("recovery inherited cancellation")
				}
				recovered = true
				return nil
			}
			ops.AcquireVerifiedFence = func(context.Context) (func() error, error) { return func() error { released = true; return nil }, nil }
			err := runManualUpdateSequence(ctx, []manualUpdateTarget{{"a", "exit"}, {"b", "exit"}, {"bridge", "bridge"}}, ops)
			want := []string{"b", "a"}
			if failure == "bridge" {
				want = []string{"bridge", "b", "a"}
			}
			if !errors.Is(err, boom) || !reflect.DeepEqual(rolled, want) || !recovered || !released {
				t.Fatalf("err=%v rolled=%v recovered=%v released=%v", err, rolled, recovered, released)
			}
		})
	}
}

func TestManualUpdateSequenceLateAlternativeFailureRollsBackConfirmedExits(t *testing.T) {
	ops := sequenceTestOps()
	boom := errors.New("alternative unavailable")
	var activated, rolled []string
	activate, rollback := ops.Activate, ops.Rollback
	ops.Activate = func(ctx context.Context, n manualUpdateTarget) error {
		activated = append(activated, n.ID)
		return activate(ctx, n)
	}
	ops.Rollback = func(ctx context.Context, n manualUpdateTarget) error {
		rolled = append(rolled, n.ID)
		return rollback(ctx, n)
	}
	ops.VerifyAlternative = func(_ context.Context, n manualUpdateTarget) error {
		if n.ID == "b" {
			return boom
		}
		return nil
	}
	err := runManualUpdateSequence(context.Background(), []manualUpdateTarget{{"a", "exit"}, {"b", "exit"}, {"bridge", "bridge"}}, ops)
	if !errors.Is(err, boom) || !reflect.DeepEqual(activated, []string{"a"}) || !reflect.DeepEqual(rolled, []string{"a"}) {
		t.Fatalf("err=%v activated=%v rolled=%v", err, activated, rolled)
	}
}

func TestManualUpdateSequenceRetainsFenceForUnverifiedFleetRecovery(t *testing.T) {
	for _, failure := range []string{"rollback", "state", "recovery"} {
		t.Run(failure, func(t *testing.T) {
			ops := sequenceTestOps()
			ops.VerifyTraffic = func(_ context.Context, n manualUpdateTarget) error {
				if n.ID == "bridge" {
					return errors.New("traffic failed")
				}
				return nil
			}
			if failure == "rollback" {
				ops.Rollback = func(context.Context, manualUpdateTarget) error { return errors.New("lost rollback") }
			}
			if failure == "state" {
				ops.ReadState = func(context.Context, manualUpdateTarget) (manualUpdateNodeState, error) {
					return manualUpdateStateActivated, nil
				}
			}
			if failure == "recovery" {
				ops.VerifyRecovery = func(context.Context, manualUpdateTarget) error {
					return errors.New("restored fleet cannot carry payload")
				}
			}
			released := false
			ops.AcquireVerifiedFence = func(context.Context) (func() error, error) { return func() error { released = true; return nil }, nil }
			err := runManualUpdateSequence(context.Background(), []manualUpdateTarget{{"a", "exit"}, {"bridge", "bridge"}}, ops)
			var uncertain *manualUpdateUncertainError
			if !errors.As(err, &uncertain) || released {
				t.Fatalf("err=%v released=%v", err, released)
			}
		})
	}
}

func TestManualUpdateSequenceSingleExitDoesNotInventAlternative(t *testing.T) {
	ops := sequenceTestOps()
	ops.VerifyAlternative = func(context.Context, manualUpdateTarget) error { t.Fatal("single exit has no alternative"); return nil }
	if err := runManualUpdateSequence(context.Background(), []manualUpdateTarget{{"a", "exit"}, {"bridge", "bridge"}}, ops); err != nil {
		t.Fatal(err)
	}
}

func TestManualUpdateAlternativeVerifierExcludesTargetAndRequiresFreshEvidence(t *testing.T) {
	var probed []string
	calls := 0
	verify := manualUpdateAlternativeVerifierWithCall(
		[]replacementPingRoute{{ID: "a"}, {ID: "b"}, {ID: "c"}},
		"/var/lib/ultra-update/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/ultra-install",
		func(_ context.Context, cmd []string) ([]byte, error) {
			if cmd[0] == "date" {
				calls++
				return []byte(fmt.Sprint(1790000000000000000 + calls)), nil
			}
			if len(cmd) > 3 && cmd[1] == "release-probe" {
				probed = append(probed, cmd[3])
				if cmd[3] == "a" {
					t.Fatal("gate probed the exit being stopped")
				}
				if len(cmd) != 6 || cmd[4] != "--since-nanos" {
					t.Fatalf("probe is not fresh: %v", cmd)
				}
				if cmd[3] == "b" {
					return nil, errors.New("unhealthy")
				}
			}
			return nil, nil
		},
	)
	if err := verify(context.Background(), manualUpdateTarget{"a", "exit"}); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(probed, []string{"b", "c"}) || calls != 2 {
		t.Fatalf("probes=%v clocks=%d", probed, calls)
	}
}

func TestManualUpdateAlternativeVerifierRejectsNoHealthyAlternative(t *testing.T) {
	for _, routes := range [][]replacementPingRoute{{{ID: "a"}}, {{ID: "a"}, {ID: "b"}}} {
		verify := manualUpdateAlternativeVerifierWithCall(
			routes,
			"/var/lib/ultra-update/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/ultra-install",
			func(context.Context, []string) ([]byte, error) { return nil, errors.New("offline") },
		)
		if err := verify(context.Background(), manualUpdateTarget{"a", "exit"}); err == nil {
			t.Fatal("missing healthy alternative accepted")
		}
		if err := verify(context.Background(), manualUpdateTarget{"missing", "exit"}); err == nil {
			t.Fatal("unknown target accepted")
		}
	}
}

func TestManualUpdateSequenceRestoresEarlierExitsAfterAutomaticRollback(t *testing.T) {
	ops := sequenceTestOps()
	var rolled []string
	read, rollback := ops.ReadState, ops.Rollback
	ops.ReadState = func(ctx context.Context, n manualUpdateTarget) (manualUpdateNodeState, error) {
		if n.ID == "b" {
			return manualUpdateStateRolledBack, nil
		}
		return read(ctx, n)
	}
	ops.Rollback = func(ctx context.Context, n manualUpdateTarget) error {
		rolled = append(rolled, n.ID)
		return rollback(ctx, n)
	}
	ops.VerifyRecovery = func(context.Context, manualUpdateTarget) error {
		if !reflect.DeepEqual(rolled, []string{"a"}) {
			t.Fatalf("checked whole fleet before restoring earlier nodes: %v", rolled)
		}
		return nil
	}
	err := runManualUpdateSequence(context.Background(), []manualUpdateTarget{{"a", "exit"}, {"b", "exit"}, {"bridge", "bridge"}}, ops)
	var uncertain *manualUpdateUncertainError
	if err == nil || errors.As(err, &uncertain) || !reflect.DeepEqual(rolled, []string{"a"}) {
		t.Fatalf("err=%v rolled=%v", err, rolled)
	}
}

func TestManualUpdateSequenceUnknownLateActivationDoesNotRaceRollback(t *testing.T) {
	ops := sequenceTestOps()
	read := ops.ReadState
	ops.ReadState = func(ctx context.Context, n manualUpdateTarget) (manualUpdateNodeState, error) {
		if n.ID == "b" {
			return "switching", nil
		}
		return read(ctx, n)
	}
	ops.Rollback = func(context.Context, manualUpdateTarget) error {
		t.Fatal("rollback raced an unresolved activation")
		return nil
	}
	released := false
	ops.AcquireVerifiedFence = func(context.Context) (func() error, error) { return func() error { released = true; return nil }, nil }
	err := runManualUpdateSequence(context.Background(), []manualUpdateTarget{{"a", "exit"}, {"b", "exit"}, {"bridge", "bridge"}}, ops)
	var uncertain *manualUpdateUncertainError
	if !errors.As(err, &uncertain) || released {
		t.Fatalf("err=%v released=%v", err, released)
	}
}
