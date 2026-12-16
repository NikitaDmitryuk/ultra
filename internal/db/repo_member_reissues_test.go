package db

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"testing"
	"time"

	"github.com/NikitaDmitryuk/ultra/internal/subscriptionkey"
	"github.com/jackc/pgx/v5"
)

func reissueFixture(t *testing.T) (*MemberRepo, Member, string) {
	t.Helper()
	d := openTestDB(t)
	ctx := context.Background()
	r := NewMemberRepo(d)
	r.Subscriptions = NewSubscriptionRepo(
		d,
		&subscriptionkey.Ring{Active: "v1", Keys: map[string]string{"v1": base64.StdEncoding.EncodeToString(make([]byte, 32))}},
	)
	invite, err := r.Invite(ctx, 123, 1)
	if err != nil {
		t.Fatal(err)
	}
	m, err := r.Enroll(ctx, 123, "async fixture", "invite", invite, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = r.db.Pool.Exec(ctx, `UPDATE users SET member_pending=false WHERE uuid=$1`, m.UUID); err != nil {
		t.Fatal(err)
	}
	token, err := r.Subscriptions.GetOrCreate(ctx, m.UUID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = r.db.Pool.Exec(ctx, `INSERT INTO traffic_stats(user_uuid,collected_at,uplink_bytes,downlink_bytes) VALUES($1,NOW(),1,2)`, m.UUID); err != nil {
		t.Fatal(err)
	}
	return r, m, token
}

func TestMemberReissueDurableIdempotentAndAtomic(t *testing.T) {
	r, m, token := reissueFixture(t)
	ctx := context.Background()
	job, err := r.EnqueueReissue(ctx, m.TelegramID, 1, m.UUID)
	if err != nil || job.Status != "pending" {
		t.Fatalf("enqueue: %+v %v", job, err)
	}
	if _, err := r.Subscriptions.Rotate(ctx, m.UUID); !errors.Is(err, ErrSubscriptionReissuePending) {
		t.Fatal("pending job allowed captured digest replacement", err)
	}
	if cached, err := r.Subscriptions.ListActiveTokens(ctx); err != nil || len(cached) != 0 {
		t.Fatal("pending token exported to offline cache", err)
	}
	if current, err := r.Subscriptions.Resolve(ctx, token); err != nil || current != m.UUID {
		t.Fatal("enqueue revoked old credential", err)
	}
	duplicate, err := r.EnqueueReissue(ctx, m.TelegramID, 1, m.UUID)
	if err != nil || duplicate.OperationID != job.OperationID {
		t.Fatal("duplicate created another request", err)
	}
	if worked, err := r.ProcessNextReissue(ctx); err != nil || worked {
		t.Fatal("worker ignored cache acknowledgement barrier", err)
	}
	if err = r.AcknowledgeReissueCache(ctx, job.OperationID); err != nil {
		t.Fatal(err)
	}
	// A new repository instance represents a restarted service using the durable DB.
	restarted := NewMemberRepo(r.db)
	restarted.Subscriptions = r.Subscriptions
	worked, err := restarted.ProcessNextReissue(ctx)
	if err != nil || !worked {
		t.Fatal("worker", worked, err)
	}
	current, err := r.Get(ctx, m.TelegramID)
	if err != nil || current.UUID == m.UUID || current.SubscriptionReissue.Status != "succeeded" {
		t.Fatalf("completion: %+v %v", current, err)
	}
	if _, err = r.Subscriptions.Resolve(ctx, token); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatal("old credential still resolves", err)
	}
	var owner string
	if err = r.db.Pool.QueryRow(ctx, `SELECT user_uuid::text FROM traffic_stats`).Scan(&owner); err != nil || owner != current.UUID {
		t.Fatal("history not migrated", owner, err)
	}
	duplicate, err = r.EnqueueReissue(ctx, m.TelegramID, 1, m.UUID)
	if err != nil || duplicate.OperationID != job.OperationID {
		t.Fatal("completed retry duplicated rotation", err)
	}
	if worked, err = r.ProcessNextReissue(ctx); err != nil || worked {
		t.Fatal("completed job was replayed", err)
	}
	members, err := r.List(ctx)
	if err != nil || len(members) != 1 || members[0].SubscriptionReissue.OperationID != job.OperationID {
		t.Fatal("list lost status", err)
	}
}

func TestMemberReissueCanceledWorkerStaysPendingAndDoesNotBlockStatus(t *testing.T) {
	r, m, token := reissueFixture(t)
	ctx := context.Background()
	job, err := r.EnqueueReissue(ctx, m.TelegramID, 1, m.UUID)
	if err != nil {
		t.Fatal(err)
	}
	if err = r.AcknowledgeReissueCache(ctx, job.OperationID); err != nil {
		t.Fatal(err)
	}
	lock, err := r.db.Pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Rollback(ctx) //nolint:errcheck
	var pid int
	if err = lock.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	if _, err = lock.Exec(ctx, `SELECT id FROM traffic_stats FOR UPDATE`); err != nil {
		t.Fatal(err)
	}
	execution, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan error, 1)
	go func() { _, err := r.ProcessNextReissue(execution); done <- err }()
	deadline := time.Now().Add(5 * time.Second)
	for {
		var blocked bool
		err = r.db.Pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid)))`, pid).
			Scan(&blocked)
		if err != nil {
			t.Fatal(err)
		}
		if blocked {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("worker never blocked on fixture row")
		}
		time.Sleep(10 * time.Millisecond)
	}
	read, stop := context.WithTimeout(ctx, time.Second)
	defer stop()
	status, err := r.LatestReissue(read, m.TelegramID)
	if err != nil || status.Status != "pending" {
		t.Fatal("status blocked", err)
	}
	duplicate, err := r.EnqueueReissue(read, m.TelegramID, 1, m.UUID)
	if err != nil || duplicate.OperationID != job.OperationID {
		t.Fatal("duplicate blocked", err)
	}
	if worked, err := r.ProcessNextReissue(read); err != nil || worked {
		t.Fatal("second worker did not skip locked job", err)
	}
	cancel()
	if err = <-done; err == nil {
		t.Fatal("canceled worker succeeded")
	}
	if _, err = r.Subscriptions.Resolve(ctx, token); err != nil {
		t.Fatal("rollback lost credential", err)
	}
	if err = lock.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(5 * time.Second); ; {
		worked, err := r.ProcessNextReissue(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if worked {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("pending request did not resume")
		}
		time.Sleep(10 * time.Millisecond)
	}
	var count int
	if err = r.db.Pool.QueryRow(ctx, `SELECT count(*) FROM vpn_member_audit WHERE action='reset'`).Scan(&count); err != nil || count != 1 {
		t.Fatal("reset was applied more than once", count, err)
	}
}

func TestMemberReissueFailedExecutionRollsBackAndRecordsOutcome(t *testing.T) {
	r, m, token := reissueFixture(t)
	ctx := context.Background()
	job, err := r.EnqueueReissue(ctx, m.TelegramID, 1, m.UUID)
	if err != nil {
		t.Fatal(err)
	}
	if err = r.AcknowledgeReissueCache(ctx, job.OperationID); err != nil {
		t.Fatal(err)
	}
	_, err = r.db.Pool.Exec(
		ctx,
		`CREATE FUNCTION refuse_history_update() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'fixture failure'; END $$;
 CREATE TRIGGER refuse_history_update BEFORE UPDATE ON traffic_stats FOR EACH ROW EXECUTE FUNCTION refuse_history_update();`,
	)
	if err != nil {
		t.Fatal(err)
	}
	if worked, err := r.ProcessNextReissue(ctx); err != nil || !worked {
		t.Fatal("failure not recorded", err)
	}
	current, err := r.Get(ctx, m.TelegramID)
	if err != nil || current.UUID != m.UUID || current.SubscriptionReissue.Status != "failed" ||
		current.SubscriptionReissue.ErrorCode != "execution_failed" {
		t.Fatalf("failure result: %+v %v", current, err)
	}
	if _, err = r.Subscriptions.Resolve(ctx, token); err != nil {
		t.Fatal("failure revoked old credential", err)
	}
	var count int
	if err = r.db.Pool.QueryRow(ctx, `SELECT count(*) FROM vpn_member_audit WHERE action='reset'`).Scan(&count); err != nil || count != 0 {
		t.Fatal("failed reset wrote audit", err)
	}
}

func TestMemberReissueCapturesTokenAfterOwnerLock(t *testing.T) {
	r, m, _ := reissueFixture(t)
	ctx := context.Background()
	lock, err := r.db.Pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Rollback(ctx) //nolint:errcheck
	var pid int
	if err = lock.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	if _, err = lock.Exec(ctx, `SELECT uuid FROM users WHERE uuid=$1 FOR UPDATE`, m.UUID); err != nil {
		t.Fatal(err)
	}
	replacement, err := NewOpaqueToken()
	if err != nil {
		t.Fatal(err)
	}
	sealed, version, err := r.Subscriptions.keys.Seal(m.UUID, replacement)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte(replacement))
	if _, err = lock.Exec(ctx, `UPDATE subscription_tokens SET token_hash=$2,encrypted_token=$3,key_version=$4 WHERE user_uuid=$1`, m.UUID, digest[:], sealed, version); err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() { _, err := r.EnqueueReissue(ctx, m.TelegramID, 1, m.UUID); result <- err }()
	deadline := time.Now().Add(5 * time.Second)
	for {
		var blocked bool
		err = r.db.Pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid)))`, pid).
			Scan(&blocked)
		if err != nil {
			t.Fatal(err)
		}
		if blocked {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("enqueue did not wait for owner lock")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err = lock.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err = <-result; err != nil {
		t.Fatal(err)
	}
	revocations, err := r.PendingReissueRevocations(ctx)
	if err != nil || len(revocations) != 1 || revocations[0].Digest != hex.EncodeToString(digest[:]) {
		t.Fatalf("did not capture committed replacement digest: %+v %v", revocations, err)
	}
	if _, err = r.Subscriptions.Rotate(ctx, m.UUID); !errors.Is(err, ErrSubscriptionReissuePending) {
		t.Fatal("captured token replaced after enqueue", err)
	}
}

func TestMemberReissueRestartWithoutKeysPreservesPendingRequestAndCredential(t *testing.T) {
	for _, kind := range []string{"missing_repo", "missing_ring", "invalid_ring"} {
		t.Run(kind, func(t *testing.T) {
			r, m, token := reissueFixture(t)
			ctx := context.Background()
			job, err := r.EnqueueReissue(ctx, m.TelegramID, 1, m.UUID)
			if err != nil {
				t.Fatal(err)
			}
			if err = r.AcknowledgeReissueCache(ctx, job.OperationID); err != nil {
				t.Fatal(err)
			}
			restarted := NewMemberRepo(r.db)
			switch kind {
			case "missing_ring":
				restarted.Subscriptions = NewSubscriptionRepo(r.db)
			case "invalid_ring":
				restarted.Subscriptions = NewSubscriptionRepo(r.db, &subscriptionkey.Ring{Active: "missing", Keys: map[string]string{}})
			}
			if worked, err := restarted.ProcessNextReissue(ctx); worked || !errors.Is(err, subscriptionkey.ErrUnavailable) {
				t.Fatalf("worker executed without usable keys: worked=%v err=%v", worked, err)
			}
			current, err := r.Get(ctx, m.TelegramID)
			if err != nil || current.UUID != m.UUID || current.SubscriptionReissue.Status != "pending" ||
				current.SubscriptionReissue.FinishedAt != nil {
				t.Fatalf("unavailable keys changed request or UUID: %+v %v", current, err)
			}
			if id, err := r.Subscriptions.Resolve(ctx, token); err != nil || id != m.UUID {
				t.Fatal("unavailable keys revoked old token", err)
			}
			var audits int
			if err = r.db.Pool.QueryRow(ctx, `SELECT count(*) FROM vpn_member_audit WHERE action='reset'`).Scan(&audits); err != nil ||
				audits != 0 {
				t.Fatal("unavailable keys wrote reset audit", audits, err)
			}
			restarted.Subscriptions = r.Subscriptions
			if worked, err := restarted.ProcessNextReissue(ctx); err != nil || !worked {
				t.Fatal("pending request did not resume after keys restored", err)
			}
			current, err = r.Get(ctx, m.TelegramID)
			if err != nil || current.UUID == m.UUID || current.SubscriptionReissue.Status != "succeeded" {
				t.Fatalf("restored keys did not complete request: %+v %v", current, err)
			}
			if _, err = r.Subscriptions.Existing(ctx, current.UUID); !errors.Is(
				err,
				pgx.ErrNoRows,
			) { // Runtime acknowledgement still gates exposing the new link.
				t.Fatal("replacement unexpectedly exposed before runtime acknowledgement", err)
			}
			var replacementExists bool
			if err = r.db.Pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM subscription_tokens WHERE user_uuid=$1 AND encrypted_token IS NOT NULL AND key_version IS NOT NULL)`, current.UUID).Scan(&replacementExists); err != nil ||
				!replacementExists {
				t.Fatal("successful worker failed to issue replacement", err)
			}
		})
	}
}
