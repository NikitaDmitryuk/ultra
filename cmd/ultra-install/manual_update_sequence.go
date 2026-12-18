package main

import (
	"context"
	"errors"
	"fmt"
	"time"
)

type manualUpdateTarget struct {
	ID   string
	Role string // "exit" or "bridge"
}

type manualUpdateNodeState string

const (
	manualUpdateStatePrepared   manualUpdateNodeState = "prepared"
	manualUpdateStateActivated  manualUpdateNodeState = "activated"
	manualUpdateStateRolledBack manualUpdateNodeState = "rolled_back"
)

// manualUpdateSequenceOps contains the side effects needed by the sequence.
// AcquireVerifiedFence must establish and verify the fleet-wide topology
// reservation. Its release function reopens topology mutations after known outcomes.
type manualUpdateSequenceOps struct {
	Prepare              func(context.Context, manualUpdateTarget) error
	AcquireVerifiedFence func(context.Context) (release func() error, err error)
	// VerifyAlternative must freshly prove payload on another exit. It is
	// required when the inventory contains multiple exits.
	VerifyAlternative func(context.Context, manualUpdateTarget) error
	Activate          func(context.Context, manualUpdateTarget) error
	ReadState         func(context.Context, manualUpdateTarget) (manualUpdateNodeState, error)
	VerifyTraffic     func(context.Context, manualUpdateTarget) error
	VerifyRecovery    func(context.Context, manualUpdateTarget) error
	Rollback          func(context.Context, manualUpdateTarget) error
}

// manualUpdateUncertainError marks outcomes where the durable node state cannot
// prove which version is serving. In that case the fleet fence is deliberately
// retained for operator recovery.
type manualUpdateUncertainError struct{ err error }

func (e *manualUpdateUncertainError) Error() string {
	return "manual update outcome uncertain; topology reservation retained: " + e.err.Error()
}
func (e *manualUpdateUncertainError) Unwrap() error { return e.err }

// runManualUpdateSequence prepares the complete fleet before activation,
// activates exits in the supplied order, and activates the sole bridge last.
// The target slice is copied before use so callers cannot alter the sequence
// while callbacks are running.
func runManualUpdateSequence(ctx context.Context, targets []manualUpdateTarget, ops manualUpdateSequenceOps) (retErr error) {
	ordered := append([]manualUpdateTarget(nil), targets...)
	if err := validateManualUpdateSequence(ordered, ops); err != nil {
		return err
	}
	for _, target := range ordered {
		if err := ops.Prepare(ctx, target); err != nil {
			return fmt.Errorf("prepare %s %s: %w", target.Role, target.ID, err)
		}
	}

	release, err := ops.AcquireVerifiedFence(ctx)
	if err != nil {
		return fmt.Errorf("acquire and verify fleet topology reservation: %w", err)
	}
	if release == nil {
		return errors.New("acquire and verify fleet topology reservation: missing release function")
	}
	defer func() {
		var uncertain *manualUpdateUncertainError
		if errors.As(retErr, &uncertain) {
			return
		}
		if err := release(); err != nil {
			retErr = errors.Join(retErr, fmt.Errorf("release fleet topology reservation: %w", err))
		}
	}()

	activated := make([]manualUpdateTarget, 0, len(ordered))
	// Roll back only nodes whose activation is durably known. An unknown
	// activation may still be running, so its fence stays reserved for recovery.
	rollbackKnown := func(cause error) error {
		if len(activated) == 0 {
			return cause
		}
		for i := len(activated) - 1; i >= 0; i-- {
			target := activated[i]
			recovery, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Minute)
			err := ops.Rollback(recovery, target)
			if err == nil {
				var state manualUpdateNodeState
				state, err = ops.ReadState(recovery, target)
				if err == nil && state != manualUpdateStateRolledBack {
					err = fmt.Errorf("durable state is %q", state)
				}
			}
			cancel()
			if err != nil {
				return &manualUpdateUncertainError{err: errors.Join(cause,
					fmt.Errorf("rollback %s %s: %w", target.Role, target.ID, err))}
			}
		}
		// Check the whole restored fleet after all reverse-order rollbacks;
		// checking midway could reject an otherwise recoverable mixed version.
		recovery, cancel := context.WithTimeout(context.WithoutCancel(ctx), 75*time.Second)
		defer cancel()
		if err := ops.VerifyRecovery(recovery, ordered[len(ordered)-1]); err != nil {
			return &manualUpdateUncertainError{err: errors.Join(cause,
				fmt.Errorf("verify restored fleet: %w", err))}
		}
		return cause
	}

	for _, target := range ordered {
		if target.Role == "exit" && len(ordered) > 2 {
			if err := ops.VerifyAlternative(ctx, target); err != nil {
				return rollbackKnown(fmt.Errorf("verify alternative before exit %s: %w", target.ID, err))
			}
		}
		activateErr := ops.Activate(ctx, target)
		state, stateErr := ops.ReadState(ctx, target)
		if stateErr != nil {
			return &manualUpdateUncertainError{
				err: fmt.Errorf(
					"resolve activation outcome for %s %s (activation error: %v): read state: %w",
					target.Role,
					target.ID,
					activateErr,
					stateErr,
				),
			}
		}
		if state == manualUpdateStateRolledBack {
			cause := fmt.Errorf("activate %s %s: node restored its previous binaries (activation error: %v)",
				target.Role, target.ID, activateErr)
			if len(activated) > 0 {
				return rollbackKnown(cause)
			}
			recovery, cancel := context.WithTimeout(context.WithoutCancel(ctx), 75*time.Second)
			defer cancel()
			if err := ops.VerifyRecovery(recovery, target); err != nil {
				return &manualUpdateUncertainError{err: errors.Join(cause,
					fmt.Errorf("verify automatically restored %s %s: %w", target.Role, target.ID, err))}
			}
			return cause
		}
		if state != manualUpdateStateActivated {
			if state != manualUpdateStatePrepared {
				return &manualUpdateUncertainError{
					err: fmt.Errorf(
						"resolve activation outcome for %s %s: durable state is %q (activation error: %v)",
						target.Role,
						target.ID,
						state,
						activateErr,
					),
				}
			}
			if activateErr != nil {
				return &manualUpdateUncertainError{
					err: fmt.Errorf(
						"activate %s %s: %w (durable state remains %q; submitted job may still be queued or running)",
						target.Role,
						target.ID,
						activateErr,
						state,
					),
				}
			}
			return &manualUpdateUncertainError{
				err: fmt.Errorf("activate %s %s returned success but durable state is %q", target.Role, target.ID, state),
			}
		}

		activated = append(activated, target)
		if err := ops.VerifyTraffic(ctx, target); err != nil {
			return rollbackKnown(fmt.Errorf("verify traffic for activated %s %s: %w", target.Role, target.ID, err))
		}
	}
	return nil
}

func validateManualUpdateSequence(targets []manualUpdateTarget, ops manualUpdateSequenceOps) error {
	if len(targets) < 2 {
		return errors.New("manual update requires at least one exit and exactly one bridge")
	}
	if ops.Prepare == nil || ops.AcquireVerifiedFence == nil || ops.Activate == nil || ops.ReadState == nil || ops.VerifyTraffic == nil ||
		ops.Rollback == nil || ops.VerifyRecovery == nil || (len(targets) > 2 && ops.VerifyAlternative == nil) {
		return errors.New("manual update sequence callbacks must all be configured")
	}
	seen := make(map[string]bool, len(targets))
	bridges := 0
	for i, target := range targets {
		if target.ID == "" {
			return errors.New("manual update target ID is empty")
		}
		if seen[target.ID] {
			return fmt.Errorf("duplicate manual update target %q", target.ID)
		}
		seen[target.ID] = true
		switch target.Role {
		case "exit":
			if bridges != 0 {
				return errors.New("all exits must precede the bridge")
			}
		case "bridge":
			bridges++
			if bridges > 1 || i != len(targets)-1 {
				return errors.New("exactly one bridge must be the final target")
			}
		default:
			return fmt.Errorf("unsupported manual update role %q", target.Role)
		}
	}
	if bridges != 1 || targets[len(targets)-1].Role != "bridge" {
		return errors.New("exactly one bridge must be the final target")
	}
	return nil
}
