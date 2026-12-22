package db

import (
	"context"
	"errors"

	"github.com/NikitaDmitryuk/ultra/internal/db/sqlc"
	"github.com/jackc/pgx/v5"
)

var (
	ErrGamingLocationUnavailable = errors.New("gaming location unavailable")
	ErrGamingGenerationConflict  = errors.New("gaming generation conflict")
	ErrGamingOperationState      = errors.New("invalid gaming operation state")
)

type GamingState string

const (
	GamingDisabled  GamingState = "disabled"
	GamingEnabling  GamingState = "enabling"
	GamingEnabled   GamingState = "enabled"
	GamingDisabling GamingState = "disabling"
	GamingFailed    GamingState = "failed"
)

type GamingPhase string

const (
	GamingIdle           GamingPhase = "idle"
	GamingExitPending    GamingPhase = "exit_pending"
	GamingBridgePending  GamingPhase = "bridge_pending"
	GamingCleanupPending GamingPhase = "cleanup_pending"
	GamingProvisioning   GamingPhase = "provisioning"
)

type GamingErrorCode string

const (
	GamingExitApplyFailed   GamingErrorCode = "exit_apply_failed"
	GamingExitVerifyFailed  GamingErrorCode = "exit_verify_failed"
	GamingBridgeApplyFailed GamingErrorCode = "bridge_apply_failed"
	GamingExitCleanupFailed GamingErrorCode = "exit_cleanup_failed"
	GamingInternalError     GamingErrorCode = "internal_error"
)

type GamingOperation struct {
	LocationID        string
	ExitID            string
	Name              string
	Generation        int64
	AppliedGeneration int64
	DesiredEnabled    bool
	State             GamingState
	Phase             GamingPhase
	ErrorCode         GamingErrorCode
	OrdinaryApplied   bool
}

func gamingOperationResult(row sqlc.VpnLocation, err error) (GamingOperation, error) {
	if errors.Is(err, pgx.ErrNoRows) {
		return GamingOperation{}, ErrGamingLocationUnavailable
	}
	if err != nil {
		return GamingOperation{}, err
	}
	return gamingOperation(row), nil
}

func gamingOperation(row sqlc.VpnLocation) GamingOperation {
	return GamingOperation{
		LocationID: fromPGUUID(row.ID), ExitID: fromPGUUID(row.ExitID), Name: row.Name,
		Generation: row.GamingGeneration, AppliedGeneration: row.GamingAppliedGeneration,
		DesiredEnabled: row.GamingEnabled, State: GamingState(row.GamingState),
		Phase: GamingPhase(row.GamingPhase), ErrorCode: GamingErrorCode(row.GamingErrorCode),
		OrdinaryApplied: row.Applied,
	}
}

func gamingOperations(rows []sqlc.VpnLocation, err error) ([]GamingOperation, error) {
	if err != nil {
		return nil, err
	}
	ops := make([]GamingOperation, 0, len(rows))
	for _, row := range rows {
		ops = append(ops, gamingOperation(row))
	}
	return ops, nil
}

func (r *RouteRepo) GamingOperation(ctx context.Context, locationID string) (GamingOperation, error) {
	id, err := toPGUUID(locationID)
	if err != nil {
		return GamingOperation{}, ErrGamingLocationUnavailable
	}
	return gamingOperationResult(r.db.Queries.GetGamingOperation(ctx, id))
}

func (r *RouteRepo) GamingOperationByExit(ctx context.Context, exitID string) (GamingOperation, error) {
	id, err := toPGUUID(exitID)
	if err != nil {
		return GamingOperation{}, ErrGamingLocationUnavailable
	}
	return gamingOperationResult(r.db.Queries.GetGamingOperationByExit(ctx, id))
}

func (r *RouteRepo) GamingLocations(ctx context.Context) ([]GamingOperation, error) {
	return gamingOperations(r.db.Queries.ListGamingLocations(ctx))
}

func (r *RouteRepo) PendingGamingOperations(ctx context.Context) ([]GamingOperation, error) {
	return gamingOperations(r.db.Queries.ListPendingGamingOperations(ctx))
}

func (r *RouteRepo) GamingCapabilityRevision(ctx context.Context) (int64, error) {
	return r.db.Queries.GetGamingCapabilityRevision(ctx)
}

// RequestGaming records a new intent or retries a failed current generation.
// The generation supplied with the original request can replay the same intent.
func (r *RouteRepo) RequestGaming(ctx context.Context, locationID string, expectedGeneration int64, enabled bool) (GamingOperation, error) {
	return r.changeGamingOperation(ctx, locationID, func(q *sqlc.Queries, current *GamingOperation) error {
		if expectedGeneration != current.Generation {
			if expectedGeneration >= 0 && expectedGeneration == current.Generation-1 && enabled == current.DesiredEnabled {
				return nil
			}
			return ErrGamingGenerationConflict
		}
		if enabled == current.DesiredEnabled {
			if current.State == GamingFailed {
				current.ErrorCode = ""
				current.State = GamingDisabling
				if enabled {
					current.State = GamingEnabling
				}
			}
			return nil
		}
		current.Generation++
		current.DesiredEnabled = enabled
		current.ErrorCode = ""
		current.State, current.Phase = GamingDisabling, GamingBridgePending
		if enabled {
			current.State, current.Phase = GamingEnabling, GamingExitPending
		}
		return deleteGamingCredentials(ctx, q, current.LocationID)
	})
}

// StageGamingCredentials is called once exit readiness has been verified.
// The bridge sees the staged credentials before subscription publication.
func (r *RouteRepo) StageGamingCredentials(ctx context.Context, locationID string, generation int64) (GamingOperation, error) {
	return r.advanceGamingOperation(ctx, locationID, generation, func(q *sqlc.Queries, op *GamingOperation) error {
		if op.DesiredEnabled && (op.State == GamingEnabled || (op.State == GamingEnabling && op.Phase == GamingBridgePending)) {
			return nil
		}
		if op.State != GamingEnabling || op.Phase != GamingExitPending {
			return ErrGamingOperationState
		}
		id, err := toPGUUID(op.LocationID)
		if err != nil {
			return err
		}
		if err := q.InsertGamingCredentials(ctx, id); err != nil {
			return err
		}
		op.Phase = GamingBridgePending
		return nil
	})
}

// AcknowledgeGamingRevocation permits exit-side cleanup after bridge denial.
func (r *RouteRepo) AcknowledgeGamingRevocation(ctx context.Context, locationID string, generation int64) (GamingOperation, error) {
	return r.advanceGamingOperation(ctx, locationID, generation, func(_ *sqlc.Queries, op *GamingOperation) error {
		if op.State == GamingDisabled || (op.State == GamingDisabling && op.Phase == GamingCleanupPending) {
			return nil
		}
		if op.State != GamingDisabling || op.Phase != GamingBridgePending {
			return ErrGamingOperationState
		}
		op.Phase = GamingCleanupPending
		return nil
	})
}

// CompleteGaming follows bridge admission on enable or exit cleanup on disable.
func (r *RouteRepo) CompleteGaming(ctx context.Context, locationID string, generation int64) (GamingOperation, error) {
	return r.advanceGamingOperation(ctx, locationID, generation, func(_ *sqlc.Queries, op *GamingOperation) error {
		switch op.State {
		case GamingEnabled, GamingDisabled:
			return nil
		case GamingEnabling:
			if op.Phase != GamingBridgePending && op.Phase != GamingProvisioning {
				return ErrGamingOperationState
			}
			op.State = GamingEnabled
		case GamingDisabling:
			if op.Phase != GamingCleanupPending {
				return ErrGamingOperationState
			}
			op.State = GamingDisabled
		default:
			return ErrGamingOperationState
		}
		op.Phase, op.AppliedGeneration = GamingIdle, generation
		return nil
	})
}

func (r *RouteRepo) FailGaming(ctx context.Context, locationID string, generation int64, code GamingErrorCode) (GamingOperation, error) {
	switch code {
	case GamingExitApplyFailed, GamingExitVerifyFailed, GamingBridgeApplyFailed, GamingExitCleanupFailed, GamingInternalError:
	default:
		return GamingOperation{}, ErrGamingOperationState
	}
	return r.advanceGamingOperation(ctx, locationID, generation, func(q *sqlc.Queries, op *GamingOperation) error {
		if op.State == GamingFailed {
			return nil
		}
		if (op.State != GamingEnabling && op.State != GamingDisabling) || op.Phase == GamingProvisioning {
			return ErrGamingOperationState
		}
		if op.DesiredEnabled {
			if err := deleteGamingCredentials(ctx, q, op.LocationID); err != nil {
				return err
			}
			op.Phase = GamingExitPending
		}
		op.State, op.ErrorCode = GamingFailed, code
		return nil
	})
}

func deleteGamingCredentials(ctx context.Context, q *sqlc.Queries, locationID string) error {
	id, err := toPGUUID(locationID)
	if err != nil {
		return err
	}
	return q.DeleteGamingCredentials(ctx, id)
}

type gamingMutation func(*sqlc.Queries, *GamingOperation) error

func (r *RouteRepo) advanceGamingOperation(
	ctx context.Context,
	locationID string,
	generation int64,
	mutate gamingMutation,
) (GamingOperation, error) {
	return r.changeGamingOperation(ctx, locationID, func(q *sqlc.Queries, op *GamingOperation) error {
		if generation != op.Generation {
			return ErrGamingGenerationConflict
		}
		return mutate(q, op)
	})
}

func (r *RouteRepo) changeGamingOperation(ctx context.Context, locationID string, mutate gamingMutation) (GamingOperation, error) {
	id, err := toPGUUID(locationID)
	if err != nil {
		return GamingOperation{}, ErrGamingLocationUnavailable
	}
	tx, err := r.db.Pool.Begin(ctx)
	if err != nil {
		return GamingOperation{}, err
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	// Match the credential creation trigger and the cloud publication path.
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(817365007)`); err != nil {
		return GamingOperation{}, err
	}
	q := r.db.Queries.WithTx(tx)
	before, err := gamingOperationResult(q.LockGamingOperation(ctx, id))
	if err != nil {
		return GamingOperation{}, err
	}
	op := before
	if err := mutate(q, &op); err != nil {
		return GamingOperation{}, err
	}
	if op != before {
		op, err = gamingOperationResult(q.SaveGamingOperation(ctx, sqlc.SaveGamingOperationParams{
			LocationID: id, ExpectedGeneration: before.Generation, Generation: op.Generation,
			AppliedGeneration: op.AppliedGeneration, DesiredEnabled: op.DesiredEnabled,
			State: string(op.State), Phase: string(op.Phase), ErrorCode: string(op.ErrorCode),
		}))
		if err != nil {
			return GamingOperation{}, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return GamingOperation{}, err
	}
	return op, nil
}
