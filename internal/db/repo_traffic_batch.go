package db

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/NikitaDmitryuk/ultra/internal/db/sqlc"
	"github.com/NikitaDmitryuk/ultra/internal/runtimestate"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

type trafficBatchIdentity struct {
	node, batch pgtype.UUID
	digest      [32]byte
}

func validateTrafficBatch(b runtimestate.TrafficBatch) (trafficBatchIdentity, error) {
	var identity trafficBatchIdentity
	if err := b.Validate(); err != nil {
		return identity, err
	}
	var err error
	if identity.node, err = toPGUUID(b.NodeID); err != nil {
		return identity, errors.New("invalid traffic batch node ID")
	}
	if identity.batch, err = toPGUUID(b.BatchID); err != nil {
		return identity, errors.New("invalid traffic batch ID")
	}
	for _, sample := range b.Samples {
		if _, err := uuid.Parse(sample.AccountID); err != nil {
			return identity, errors.New("invalid traffic sample account ID")
		}
	}
	raw, err := json.Marshal(b)
	if err != nil {
		return identity, err
	}
	identity.digest = sha256.Sum256(raw)
	return identity, nil
}

// RecordBatch acknowledges only a transaction that contains both deduplication and
// every aggregate. An ambiguous commit is safe to retry with the same identity.
func (r *TrafficRepo) RecordBatch(ctx context.Context, b runtimestate.TrafficBatch) error {
	identity, e := validateTrafficBatch(b)
	if e != nil {
		return e
	}
	tx, e := r.db.Pool.Begin(ctx)
	if e != nil {
		return e
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	qtx := r.db.Queries.WithTx(tx)
	var allowDelete bool
	if allowDelete, e = qtx.GetTrafficCompactionAllowsDelete(ctx); e != nil {
		return e
	}
	// Share the rotation lock so UUID changes cannot race lookup and legacy aggregates.
	if e = qtx.LockTrafficRotation(ctx); e != nil {
		return e
	}
	inserted, e := qtx.InsertTrafficBatchIdentity(
		ctx,
		sqlc.InsertTrafficBatchIdentityParams{NodeID: identity.node, BatchID: identity.batch, Digest: identity.digest[:]},
	)
	if e != nil {
		return e
	}
	if inserted == 0 {
		existing, e := qtx.TrafficBatchDigest(ctx, sqlc.TrafficBatchDigestParams{NodeID: identity.node, BatchID: identity.batch})
		if e != nil {
			return e
		}
		if !bytes.Equal(existing, identity.digest[:]) {
			return errors.New("traffic batch identity conflict")
		}
		return tx.Commit(ctx)
	}
	if _, e = tx.Exec(ctx, `LOCK TABLE quota_exit_membership IN SHARE MODE`); e != nil {
		return e
	}
	// Normalize a copy only after recording the digest of the original batch.
	samples := append([]runtimestate.Sample(nil), b.Samples...)
	var routes pendingBatchRoutes
	if e = routes.collect(samples, true); e != nil {
		return e
	}
	if e = routes.validate(ctx, tx); e != nil {
		return e
	}
	for i := range samples {
		s := &samples[i]
		s.AccountID = uuid.MustParse(s.AccountID).String()
		if s.Period == "" {
			s.Period = b.CollectedAt.UTC().Format("2006-01")
		}
	}
	if len(samples) > 0 {
		payload, err := json.Marshal(samples)
		if err != nil {
			return err
		}
		// Separate ordered statements ensure tombstones exist before their FK users.
		// Group at each destination's key: two routes may belong to the same owner.
		// Raw rows retain the original collection time and physical route tag.
		batch := &pgx.Batch{}
		q := sqlc.New(&queuedSQLC{batch: batch})
		arg := sqlc.InsertBatchTrafficAccountsParams{Samples: payload, CollectedAt: toPGTime(b.CollectedAt.UTC())}
		if err := q.InsertBatchTrafficAccounts(ctx, arg); err != nil {
			return err
		}
		if err := q.UpsertBatchAccountUsage(ctx, sqlc.UpsertBatchAccountUsageParams(arg)); err != nil {
			return err
		}
		if allowDelete {
			if err := q.InsertBatchHourlyTraffic(ctx, sqlc.InsertBatchHourlyTrafficParams(arg)); err != nil {
				return err
			}
			if err := q.UpsertBatchLastSeen(ctx, sqlc.UpsertBatchLastSeenParams{Samples: arg.Samples, CollectedAt: arg.CollectedAt}); err != nil {
				return err
			}
		} else if err := q.InsertBatchRawTraffic(ctx, sqlc.InsertBatchRawTrafficParams(arg)); err != nil {
			return err
		}
		if err := q.UpsertBatchDailyTraffic(ctx, sqlc.UpsertBatchDailyTrafficParams(arg)); err != nil {
			return err
		}
		if err := q.UpsertBatchMonthlyTraffic(ctx, sqlc.UpsertBatchMonthlyTrafficParams(arg)); err != nil {
			return err
		}
		if err := tx.SendBatch(ctx, batch).Close(); err != nil {
			return err
		}
	}
	if e = tx.Commit(ctx); e != nil {
		return fmt.Errorf("commit traffic batch: %w", e)
	}
	return nil
}
