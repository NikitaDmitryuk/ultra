package db

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/NikitaDmitryuk/ultra/internal/subscriptionkey"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// MemberReissue deliberately excludes credentials and the expected VPN UUID.
type MemberReissue struct {
	OperationID string     `json:"operation_id"`
	MemberID    int64      `json:"member_id"`
	Status      string     `json:"status"`
	ErrorCode   string     `json:"error_code,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
	FinishedAt  *time.Time `json:"finished_at,omitempty"`
}

const memberReissueColumns = `id::text,member_id,status,error_code,created_at,finished_at`

func scanMemberReissue(row pgx.Row) (*MemberReissue, error) {
	var job MemberReissue
	err := row.Scan(&job.OperationID, &job.MemberID, &job.Status, &job.ErrorCode, &job.CreatedAt, &job.FinishedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return &job, err
}
func (r *MemberRepo) LatestReissue(ctx context.Context, id int64) (*MemberReissue, error) {
	return scanMemberReissue(
		r.db.Pool.QueryRow(
			ctx,
			`SELECT `+memberReissueColumns+` FROM member_subscription_reissues WHERE member_id=$1 ORDER BY created_at DESC,id DESC LIMIT 1`,
			id,
		),
	)
}

// A single statement reads the member and operation from the same MVCC snapshot.
// This prevents a read racing commit from pairing the old UUID with success.
const memberReissueProjection = `(SELECT row_to_json(reissue_status) FROM
 (SELECT id AS operation_id,member_id,status,error_code,created_at,finished_at
 FROM member_subscription_reissues WHERE member_id=users.telegram_id
 ORDER BY created_at DESC,id DESC LIMIT 1) reissue_status)`

// EnqueueReissue is quick even while a worker holds the request row: duplicate
// requests use MVCC reads, and never wait for the history migration to finish.
func (r *MemberRepo) EnqueueReissue(ctx context.Context, id, actor int64, expected string) (*MemberReissue, error) {
	if _, err := uuid.Parse(expected); err != nil || id <= 0 || actor <= 0 {
		return nil, ErrEnrollmentDenied
	}
	existing := func() (*MemberReissue, error) {
		return scanMemberReissue(
			r.db.Pool.QueryRow(
				ctx,
				`SELECT `+memberReissueColumns+` FROM member_subscription_reissues WHERE member_id=$1 AND expected_uuid=$2 AND status<>'failed' ORDER BY created_at DESC LIMIT 1`,
				id,
				expected,
			),
		)
	}
	if job, err := existing(); err != nil || job != nil {
		return job, err
	}
	tx, err := r.db.Pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	var current string
	if err = tx.QueryRow(ctx, `SELECT uuid::text FROM users WHERE telegram_id=$1 AND enrollment_source IS NOT NULL FOR UPDATE`, id).Scan(&current); err != nil {
		return nil, err
	}
	if current != expected {
		return nil, ErrEnrollmentDenied
	}
	// Token issuance takes the same owner lock and refuses to replace a token
	// while a request is pending. This freezes the exact digest we invalidate.
	digest, err := subscriptionDigestTx(ctx, tx, expected)
	if err != nil {
		return nil, err
	}
	_, err = tx.Exec(ctx, `INSERT INTO member_subscription_reissues(id,member_id,actor,expected_uuid,revoked_digest)
 VALUES($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING`, uuid.NewString(), id, actor, expected, digest)
	if err != nil {
		return nil, err
	}
	job, err := scanMemberReissue(
		tx.QueryRow(
			ctx,
			`SELECT `+memberReissueColumns+` FROM member_subscription_reissues WHERE member_id=$1 AND expected_uuid=$2 AND status<>'failed' ORDER BY created_at DESC LIMIT 1`,
			id,
			expected,
		),
	)
	if err != nil {
		return nil, err
	}
	if job == nil {
		return nil, ErrEnrollmentDenied
	}
	return job, tx.Commit(ctx)
}

// ProcessNextReissue locks the durable job for the entire transaction. Other
// workers skip it; process death rolls back both UUID rotation and job outcome.
func (r *MemberRepo) ProcessNextReissue(ctx context.Context) (bool, error) {
	// Durable requests outlive process configuration. Never rotate credentials
	// until the restarted worker can issue their replacement.
	if r.Subscriptions == nil || !r.Subscriptions.Ready() {
		return false, subscriptionkey.ErrUnavailable
	}
	tx, err := r.db.Pool.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer tx.Rollback(context.Background()) //nolint:errcheck
	var op, expected string
	var id, actor int64
	err = tx.QueryRow(ctx, `SELECT id::text,member_id,actor,expected_uuid::text FROM member_subscription_reissues WHERE status='pending' AND cache_invalidated ORDER BY created_at,id FOR UPDATE SKIP LOCKED LIMIT 1`).
		Scan(&op, &id, &actor, &expected)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if _, err = tx.Exec(ctx, `SET LOCAL statement_timeout = 300000`); err != nil {
		return true, err
	}
	if _, err = tx.Exec(ctx, `SAVEPOINT reissue`); err != nil {
		return true, err
	}
	_, err = r.resetSubscriptionTx(ctx, tx, id, actor, expected)
	if err != nil {
		// Cancellation of the service is recoverable: the request remains pending.
		if ctx.Err() != nil {
			return true, err
		}
		if _, rollbackErr := tx.Exec(ctx, `ROLLBACK TO SAVEPOINT reissue`); rollbackErr != nil {
			return true, rollbackErr
		}
		if _, updateErr := tx.Exec(ctx, `UPDATE member_subscription_reissues SET status='failed',error_code='execution_failed',finished_at=clock_timestamp() WHERE id=$1`, op); updateErr != nil {
			return true, updateErr
		}
		return true, tx.Commit(ctx)
	}
	if _, err = tx.Exec(ctx, `UPDATE member_subscription_reissues SET status='succeeded',finished_at=clock_timestamp() WHERE id=$1`, op); err != nil {
		return true, err
	}
	return true, tx.Commit(ctx)
}

// RunReissueWorker survives request cancellation and resumes pending jobs on
// restart. A bounded execution timeout rolls back safely and records a failure.
func (r *MemberRepo) RunReissueWorker(ctx context.Context, changed func(), log *slog.Logger) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for ctx.Err() == nil {
		worked, err := r.ProcessNextReissue(ctx)
		if err != nil && ctx.Err() == nil && log != nil {
			log.Warn("member subscription reissue deferred", "code", "execution_unavailable")
		}
		if worked && err == nil {
			if changed != nil {
				changed()
			}
			continue
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// PendingReissueRevocations is private control-plane data for the bot cache.
func (r *MemberRepo) PendingReissueRevocations(ctx context.Context) ([]ReissueRevocation, error) {
	rows, err := r.db.Pool.Query(
		ctx,
		`SELECT id::text,revoked_digest FROM member_subscription_reissues WHERE status='pending' AND NOT cache_invalidated ORDER BY created_at LIMIT 100`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ReissueRevocation{}
	for rows.Next() {
		var v ReissueRevocation
		if err := rows.Scan(&v.OperationID, &v.Digest); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

type ReissueRevocation struct {
	OperationID string `json:"operation_id"`
	Digest      string `json:"digest"`
}

func (r *MemberRepo) AcknowledgeReissueCache(ctx context.Context, op string) error {
	_, err := r.db.Pool.Exec(ctx, `UPDATE member_subscription_reissues SET cache_invalidated=true WHERE id=$1 AND status='pending'`, op)
	return err
}
