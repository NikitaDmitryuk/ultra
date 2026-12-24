package db

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/NikitaDmitryuk/ultra/internal/runtimestate"
	"github.com/NikitaDmitryuk/ultra/internal/stats"
	"github.com/google/uuid"
	xraystats "github.com/xtls/xray-core/features/stats"
)

type lostBatchResponse struct {
	*TrafficRepo
	err error
}

type noMeasuredTraffic struct{}

func (*noMeasuredTraffic) GetStatsManager() xraystats.Manager { return nil }
func (*noMeasuredTraffic) DrainAccountTraffic() map[string]map[string][2]int64 {
	return nil
}

func seedTrafficMembership(t *testing.T, d *DB, exitID string) {
	t.Helper()
	if _, err := d.Pool.Exec(context.Background(), `INSERT INTO quota_exit_membership VALUES($1,'manual')`, exitID); err != nil {
		t.Fatal(err)
	}
}

func (r lostBatchResponse) RecordBatch(ctx context.Context, b runtimestate.TrafficBatch) error {
	if err := r.TrafficRepo.RecordBatch(ctx, b); err != nil {
		return err
	}
	return r.err
}

func TestRecordBatchV2LostResponseAfterReopen(t *testing.T) {
	d := openTestDB(t)
	seedTrafficMembership(t, d, "exit")
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "state.db")
	state, err := runtimestate.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = state.Close() }()
	account := uuid.NewString()
	at := time.Date(2026, 11, 1, 0, 1, 0, 0, time.UTC)
	b := runtimestate.TrafficBatch{Version: runtimestate.TrafficBatchV2, NodeID: state.NodeID(), BatchID: uuid.NewString(), CollectedAt: at,
		Samples: []runtimestate.Sample{
			{
				AccountID:   account,
				ExitID:      "exit",
				ExitTag:     "to-exit-exit",
				Period:      "2026-10",
				UplinkBytes: 13,
				CollectedAt: at.Add(-2 * time.Minute),
			},
		}}
	if err := state.AppendBatch(b); err != nil {
		t.Fatal(err)
	}
	repo := NewTrafficRepo(d)
	lost := errors.New("commit response lost")
	if err := stats.ReplayPending(ctx, state, lostBatchResponse{repo, lost}); !errors.Is(err, lost) {
		t.Fatalf("first replay: %v", err)
	}
	if err := state.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := runtimestate.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	state = reopened
	pending, err := state.PendingBatches(0)
	if err != nil || len(pending) != 1 || pending[0].Version != runtimestate.TrafficBatchV2 {
		t.Fatalf("lost response did not retain V2: %v %v", pending, err)
	}
	old := b
	old.Version = runtimestate.TrafficBatchV1
	old.Samples = append([]runtimestate.Sample(nil), b.Samples...)
	old.Samples[0].CollectedAt = time.Time{}
	if err := repo.RecordBatch(ctx, old); err == nil || err.Error() != "traffic batch identity conflict" {
		t.Fatalf("distinct V1 content accepted under V2 identity: %v", err)
	}
	if err := stats.ReplayPending(ctx, state, repo); err != nil {
		t.Fatal(err)
	}
	if count, _, _, err := state.PendingStats(); err != nil || count != 0 {
		t.Fatalf("confirmed journal not acknowledged: %d %v", count, err)
	}
	var up int64
	if err := d.Pool.QueryRow(ctx, `SELECT uplink_bytes FROM account_exit_usage WHERE account_id=$1 AND exit_id='exit' AND period='2026-10'`, account).Scan(&up); err != nil ||
		up != 13 {
		t.Fatalf("uncertain commit changed usage: %d %v", up, err)
	}
}

func TestReplayPreflightRetainsInvalidPage(t *testing.T) {
	d := openTestDB(t)
	ctx := context.Background()
	state, err := runtimestate.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = state.Close() })
	repo := NewTrafficRepo(d)
	account, node := uuid.NewString(), state.NodeID()
	for i := range 65 {
		owner := account
		if i == 64 {
			owner = "not-a-uuid"
		}
		id := uuid.UUID{15: byte(i + 1)}
		b := runtimestate.TrafficBatch{
			Version:     runtimestate.TrafficBatchV1,
			NodeID:      node,
			BatchID:     id.String(),
			CollectedAt: time.Now().UTC(),
			Samples:     []runtimestate.Sample{{AccountID: owner, ExitID: "direct", UplinkBytes: 1}},
		}
		if err := state.AppendBatch(b); err != nil {
			t.Fatal(err)
		}
	}
	if err := stats.ReplayPending(ctx, state, repo); err == nil || err.Error() != "invalid traffic sample account ID" {
		t.Fatalf("page preflight did not reject tail: %v", err)
	}
	if count, _, _, err := state.PendingStats(); err != nil || count != 1 {
		t.Fatalf("preflight did not retain just the invalid page: %d %v", count, err)
	}
	var count int
	if err := d.Pool.QueryRow(ctx, `SELECT count(*) FROM traffic_batches`).Scan(&count); err != nil || count != 64 {
		t.Fatalf("preflight did not commit just the valid page: %d %v", count, err)
	}
}

func TestReplayBacklogPreservesPingBlockAndResumesUncertainCommit(t *testing.T) {
	d := openTestDB(t)
	ctx := context.Background()
	state, err := runtimestate.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = state.Close() })
	account, user, exit := uuid.NewString(), uuid.NewString(), uuid.NewString()
	seedTrafficMembership(t, d, exit)
	if _, err := d.Pool.Exec(ctx, `INSERT INTO traffic_accounts(account_id) VALUES($1)`, account); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Pool.Exec(ctx, `INSERT INTO users(uuid,name,account_id) VALUES($1,'journal-backlog',$2)`, user, account); err != nil {
		t.Fatal(err)
	}
	const total = 257
	at := time.Now().UTC()
	period := at.Format("2006-01")
	for i := range total {
		id := uuid.UUID{14: byte((i + 1) >> 8), 15: byte(i + 1)}
		b := runtimestate.TrafficBatch{NodeID: state.NodeID(), BatchID: id.String(), CollectedAt: at,
			Samples: []runtimestate.Sample{
				{AccountID: account, ExitID: exit, ExitTag: "to-exit-" + exit, UplinkBytes: 2, ChargeTotalBytes: 100},
			}}
		if i%64 == 63 {
			b.Version = runtimestate.TrafficBatchV2
			b.Samples[0].CollectedAt = at
			b.Samples[0].Period = period
			b.Samples = append(b.Samples, runtimestate.Sample{AccountID: account, ExitID: "exit-ping-block", ExitTag: "exit-ping-block",
				UplinkBytes: 3, CollectedAt: at, Period: period})
		}
		if err := state.AppendBatch(b); err != nil {
			t.Fatal(err)
		}
	}
	repo := NewTrafficRepo(d)
	lost := errors.New("commit acknowledgement lost")
	if err := stats.ReplayPending(ctx, state, lostBatchResponse{repo, lost}); !errors.Is(err, lost) {
		t.Fatalf("first replay: %v", err)
	}
	if n, _, _, err := state.PendingStats(); err != nil || n != total {
		t.Fatalf("ambiguous commit removed batch: %d %v", n, err)
	}
	if err := stats.ReplayPending(ctx, state, repo); err != nil {
		t.Fatal(err)
	}
	if n, _, _, err := state.PendingStats(); err != nil || n != 0 {
		t.Fatalf("replay left entries: %d %v", n, err)
	}
	var batches, physical, charged, blocked, blockCharge, hourly int
	if err := d.Pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM traffic_batches WHERE node_id=$1),
 (SELECT uplink_bytes FROM account_exit_usage WHERE account_id=$2 AND exit_id=$3),
 (SELECT charged_bytes FROM account_exit_usage WHERE account_id=$2 AND exit_id=$3),
 (SELECT uplink_bytes FROM account_exit_usage WHERE account_id=$2 AND exit_id='block'),
 (SELECT charged_bytes FROM account_exit_usage WHERE account_id=$2 AND exit_id='block'),
 (SELECT uplink_bytes FROM traffic_hourly WHERE user_uuid=$4 AND exit_tag='exit-ping-block')`, state.NodeID(), account, exit, user).
		Scan(&batches, &physical, &charged, &blocked, &blockCharge, &hourly); err != nil ||
		batches != total || physical != total*2 || charged != 100 || blocked != 12 || blockCharge != 0 || hourly != blocked {
		t.Fatalf(
			"replay totals: batches=%d physical=%d charged=%d block=%d/%d hourly=%d err=%v",
			batches,
			physical,
			charged,
			blocked,
			blockCharge,
			hourly,
			err,
		)
	}
}

func TestReplayDeletedPre025ExitRequiresHistoricalBudgetEvidence(t *testing.T) {
	ctx := context.Background()
	d, err := OpenLazy(ctx, testSchemaDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.Close)
	tx, err := d.Pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `CREATE TABLE schema_migrations(version int PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())`); err != nil {
		t.Fatal(err)
	}
	for v := 1; v <= 24; v++ {
		if v == 23 {
			if err := repairAccountingSchema(ctx, tx); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := tx.Exec(ctx, migrationSQL(v)); err != nil {
			t.Fatalf("migration %d: %v", v, err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO schema_migrations(version) VALUES ($1)`, v); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	state, err := runtimestate.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = state.Close() })
	exit, account := uuid.NewString(), uuid.NewString()
	now := time.Now().UTC()
	period := now.Format("2006-01")
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := d.Pool.Exec(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO exit_nodes(id,name,address,port,tunnel_uuid) VALUES($1::uuid,'retired static','192.0.2.1',443,$1::text)`, exit)
	exec(`INSERT INTO exit_traffic_budgets(exit_id,monthly_bytes,source) VALUES($1,1000000,'manual')`, exit)
	exec(`INSERT INTO traffic_accounts(account_id) VALUES($1)`, account)
	exec(
		`INSERT INTO account_exit_usage(account_id,exit_id,period,uplink_bytes,charged_bytes) VALUES($1,$2,$3,11,20)`,
		account,
		exit,
		period,
	)
	// Capture the positive evidence an operator could retrieve from a pre-delete backup.
	var historicalScope string
	if err := d.Pool.QueryRow(ctx, `SELECT source FROM exit_traffic_budgets WHERE exit_id=$1`, exit).Scan(&historicalScope); err != nil ||
		historicalScope != "manual" {
		t.Fatalf("historical budget scope: %q %v", historicalScope, err)
	}
	b := runtimestate.TrafficBatch{NodeID: state.NodeID(), BatchID: uuid.NewString(), CollectedAt: now,
		Samples: []runtimestate.Sample{
			{AccountID: account, ExitID: exit, ExitTag: "to-exit-" + exit, UplinkBytes: 3, ChargeTotalBytes: 30},
		}}
	if err := state.AppendBatch(b); err != nil {
		t.Fatal(err)
	}
	exec(`DELETE FROM exit_nodes WHERE id=$1`, exit)
	if err := d.migrate(ctx); err != nil {
		t.Fatal(err)
	}
	r := NewTrafficRepo(d)
	pending, err := state.PendingBatches(1)
	if err != nil || len(pending) != 1 {
		t.Fatalf("expected original batch: %d %v", len(pending), err)
	}
	if err := stats.ReplayPending(ctx, state, r); err == nil || err.Error() != "unclassified pending quota route" {
		t.Fatalf("recorded usage was treated as scope proof: %v", err)
	}
	if err := r.RecordBatch(ctx, pending[0]); err == nil || err.Error() != "unclassified pending quota route" {
		t.Fatalf("write accepted without scope proof: %v", err)
	}
	var budget, membership, receipt bool
	if err := d.Pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM exit_traffic_budgets WHERE exit_id=$1::uuid),
 EXISTS(SELECT 1 FROM quota_exit_membership WHERE exit_id=$1::text), EXISTS(SELECT 1 FROM traffic_batches WHERE batch_id=$2)`, exit, b.BatchID).
		Scan(&budget, &membership, &receipt); err != nil || budget || membership || receipt {
		t.Fatalf("unexpected budget/membership/receipt: %v/%v/%v %v", budget, membership, receipt, err)
	}
	// Restore only the proven historical scope, not the deleted node or budget.
	exec(`INSERT INTO quota_exit_membership(exit_id,scope) VALUES($1,$2)`, exit, historicalScope)
	if err := stats.ReplayPending(ctx, state, r); err != nil {
		t.Fatal(err)
	}
	if err := r.RecordBatch(ctx, pending[0]); err != nil {
		t.Fatalf("retry of original batch: %v", err)
	}
	if n, _, _, err := state.PendingStats(); err != nil || n != 0 {
		t.Fatalf("journal not acknowledged: %d %v", n, err)
	}
	var up, charged int64
	if err := d.Pool.QueryRow(ctx, `SELECT uplink_bytes,charged_bytes FROM account_exit_usage WHERE account_id=$1 AND exit_id=$2 AND period=$3`, account, exit, period).
		Scan(&up, &charged); err != nil ||
		up != 14 ||
		charged != 30 {
		t.Fatalf("unexpected replay usage %d/%d: %v", up, charged, err)
	}
}

func TestRecordBatchLegacyReplayAfterLostAckKeepsIdentity(t *testing.T) {
	d := openTestDB(t)
	seedTrafficMembership(t, d, "exit")
	ctx := context.Background()
	const user = "33333333-3333-3333-3333-333333333333"
	const account = "44444444-4444-4444-4444-444444444444"
	if _, err := d.Pool.Exec(ctx, `INSERT INTO traffic_accounts(account_id) VALUES($1)`, account); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Pool.Exec(ctx, `INSERT INTO users(uuid,name,account_id) VALUES($1,'legacy-replay',$2)`, user, account); err != nil {
		t.Fatal(err)
	}
	const legacy = `{"version":1,"node_id":"11111111-1111-1111-1111-111111111111","batch_id":"22222222-2222-2222-2222-222222222222","collected_at":"2026-10-12T12:00:00Z","samples":[{"account_id":"44444444-4444-4444-4444-444444444444","exit_id":"exit","exit_tag":"to-exit-exit","period":"2026-10","uplink_bytes":100,"downlink_bytes":200,"charge_total_bytes":300}]}`
	var batch runtimestate.TrafficBatch
	if err := json.Unmarshal([]byte(legacy), &batch); err != nil {
		t.Fatal(err)
	}
	repo := NewTrafficRepo(d)
	if err := repo.RecordBatch(ctx, batch); err != nil {
		t.Fatal(err)
	}
	// Model a lost DB acknowledgement: replay decodes the old journal payload
	// and submits it again. The original digest must remain identical.
	if err := repo.RecordBatch(ctx, batch); err != nil {
		t.Fatalf("legacy replay conflicted after lost ACK: %v", err)
	}
	var up, down, batches int64
	if err := d.Pool.QueryRow(ctx, `SELECT (SELECT uplink_bytes FROM account_exit_usage WHERE account_id=$1 AND exit_id='exit' AND period='2026-10'), (SELECT downlink_bytes FROM account_exit_usage WHERE account_id=$1 AND exit_id='exit' AND period='2026-10'), (SELECT count(*) FROM traffic_batches)`, account).Scan(&up, &down, &batches); err != nil {
		t.Fatal(err)
	}
	if up != 100 || down != 200 || batches != 1 {
		t.Fatalf("legacy replay totals up=%d down=%d batches=%d", up, down, batches)
	}
}

func TestBatchMonthlyTrafficAcrossHoursAndMonths(t *testing.T) {
	d := openTestDB(t)
	seedTrafficMembership(t, d, "exit")
	ctx := context.Background()
	user := uuid.NewString()
	if _, err := d.Pool.Exec(ctx, `INSERT INTO users(uuid,name) VALUES($1,'monthly-batch')`, user); err != nil {
		t.Fatal(err)
	}
	u, ok, err := NewUserRepo(d).Lookup(ctx, user)
	if err != nil || !ok {
		t.Fatalf("lookup: ok=%v err=%v", ok, err)
	}
	at := time.Date(2026, 2, 1, 0, 30, 0, 0, time.UTC)
	b := runtimestate.TrafficBatch{
		Version:     runtimestate.TrafficBatchV2,
		NodeID:      uuid.NewString(),
		BatchID:     uuid.NewString(),
		CollectedAt: at,
	}
	for i, sampleAt := range []time.Time{at.Add(-2 * time.Hour), at.Add(-time.Hour), at} {
		b.Samples = append(
			b.Samples,
			runtimestate.Sample{
				AccountID:     u.AccountID,
				ExitID:        "exit",
				ExitTag:       "to-exit-exit",
				Period:        sampleAt.Format("2006-01"),
				CollectedAt:   sampleAt,
				UplinkBytes:   int64(i + 1),
				DownlinkBytes: int64((i + 1) * 10),
			},
		)
	}
	r := NewTrafficRepo(d)
	for range 2 {
		if err := r.RecordBatch(ctx, b); err != nil {
			t.Fatal(err)
		}
	}
	rows, err := d.Pool.Query(
		ctx,
		`SELECT year,month,uplink_bytes,downlink_bytes FROM monthly_traffic WHERE user_uuid=$1 ORDER BY year,month`,
		user,
	)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	want := [][4]int64{{2026, 1, 3, 30}, {2026, 2, 3, 30}}
	var got [][4]int64
	for rows.Next() {
		var row [4]int64
		if err := rows.Scan(&row[0], &row[1], &row[2], &row[3]); err != nil {
			t.Fatal(err)
		}
		got = append(got, row)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("monthly totals: got %v want %v", got, want)
	}
}

func TestBatchIdempotencyRotationAndDeletion(t *testing.T) {
	d := openTestDB(t)
	seedTrafficMembership(t, d, "exit")
	ctx := context.Background()
	user := uuid.NewString()
	if _, e := d.Pool.Exec(ctx, `INSERT INTO users(uuid,name) VALUES($1,'batch')`, user); e != nil {
		t.Fatal(e)
	}
	u, ok, e := NewUserRepo(d).Lookup(ctx, user)
	if e != nil || !ok || u.AccountID == "" {
		t.Fatalf("identity %v %v %#v", ok, e, u)
	}
	at := time.Now().UTC()
	b := runtimestate.TrafficBatch{
		Version:     runtimestate.TrafficBatchV2,
		NodeID:      uuid.NewString(),
		BatchID:     uuid.NewString(),
		CollectedAt: at,
		Samples: []runtimestate.Sample{
			{
				AccountID:        u.AccountID,
				ExitID:           "exit",
				ExitTag:          "to-exit-exit",
				Period:           at.Add(-2 * time.Hour).Format("2006-01"),
				CollectedAt:      at.Add(-2 * time.Hour),
				UplinkBytes:      100,
				DownlinkBytes:    200,
				ChargeTotalBytes: 1024,
			},
		},
	}
	r := NewTrafficRepo(d)
	for range 2 {
		if e = r.RecordBatch(ctx, b); e != nil {
			t.Fatal(e)
		}
	}
	var up, down, charge int64
	check := func(wantUp, wantDown, wantCharge int64) {
		t.Helper()
		e := d.Pool.QueryRow(ctx, `SELECT uplink_bytes,downlink_bytes,charged_bytes FROM account_exit_usage WHERE account_id=$1 AND exit_id='exit'`, u.AccountID).
			Scan(&up, &down, &charge)
		if e != nil || up != wantUp || down != wantDown || charge != wantCharge {
			t.Fatalf("usage %d %d %d %v", up, down, charge, e)
		}
	}
	check(100, 200, 1024)
	var bucket time.Time
	if e = d.Pool.QueryRow(ctx, `SELECT bucket_start FROM traffic_hourly WHERE user_uuid=$1 AND exit_tag='to-exit-exit'`, user).Scan(&bucket); e != nil {
		t.Fatal(e)
	}
	if !bucket.Equal(at.Add(-2 * time.Hour).Truncate(time.Hour)) {
		t.Fatalf("hourly bucket %v, want %v", bucket, at.Add(-2*time.Hour).Truncate(time.Hour))
	}
	conflict := b
	conflict.Samples = append([]runtimestate.Sample(nil), b.Samples...)
	conflict.Samples[0].UplinkBytes++
	if e = r.RecordBatch(ctx, conflict); e == nil {
		t.Fatal("same identity with different bytes accepted")
	}
	rotated, e := NewUserRepo(d).RotateUUID(ctx, user)
	if e != nil {
		t.Fatal(e)
	}
	v, _, e := NewUserRepo(d).Lookup(ctx, rotated)
	if e != nil || v.AccountID != u.AccountID {
		t.Fatalf("rotation changed owner %v %#v", e, v)
	}
	b.BatchID = uuid.NewString()
	b.Samples[0].ChargeTotalBytes = 2048
	if e = r.RecordBatch(ctx, b); e != nil {
		t.Fatal(e)
	}
	check(200, 400, 2048)
	if e = NewUserRepo(d).Purge(ctx, rotated); e != nil {
		t.Fatal(e)
	}
	b.BatchID = uuid.NewString()
	b.Samples[0].ChargeTotalBytes = 4096
	if e = r.RecordBatch(ctx, b); e != nil {
		t.Fatal(e)
	}
	check(300, 600, 4096)
	var count int
	if e = d.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM users WHERE account_id=$1`, u.AccountID).Scan(&count); e != nil || count != 0 {
		t.Fatalf("late batch resurrected owner %d %v", count, e)
	}
}
func TestNotificationLeaseGeneration(t *testing.T) {
	d := openTestDB(t)
	ctx := context.Background()
	r := NewTelegramRepo(d)
	if e := r.EnqueueNotification(ctx, Notification{TelegramID: 123, Type: "lease", Payload: map[string]any{}}); e != nil {
		t.Fatal(e)
	}
	first, e := r.ClaimNotifications(ctx, 1, time.Minute)
	if e != nil || len(first) != 1 {
		t.Fatalf("claim %v %v", first, e)
	}
	if _, e = d.Pool.Exec(ctx, `UPDATE notifications SET lease_until=NOW()-INTERVAL '1 second' WHERE id=$1`, first[0].ID); e != nil {
		t.Fatal(e)
	}
	second, e := r.ClaimNotifications(ctx, 1, time.Minute)
	if e != nil || len(second) != 1 || second[0].Attempts != 2 {
		t.Fatalf("reclaim %v %v", second, e)
	}
	if e = r.CompleteClaim(ctx, first[0].ID, first[0].Attempts); e == nil {
		t.Fatal("stale worker completed new lease")
	}
	if e = r.RetryClaim(ctx, first[0].ID, first[0].Attempts, time.Now(), "timeout", false); e == nil {
		t.Fatal("stale worker cleared new lease")
	}
	if e = r.CompleteClaim(ctx, second[0].ID, second[0].Attempts); e != nil {
		t.Fatal(e)
	}
	due, e := r.ClaimNotifications(ctx, 10, time.Minute)
	if e != nil || len(due) != 0 {
		t.Fatalf("sent was reclaimed %v %v", due, e)
	}
}

func TestLateBatchAfterOlderBackupCreatesOnlyAccountingTombstone(t *testing.T) {
	d := openTestDB(t)
	seedTrafficMembership(t, d, "restored-exit")
	ctx := context.Background()
	owner := uuid.NewString()
	at := time.Now().UTC()
	b := runtimestate.TrafficBatch{
		Version:     1,
		NodeID:      uuid.NewString(),
		BatchID:     uuid.NewString(),
		CollectedAt: at,
		Samples: []runtimestate.Sample{
			{
				AccountID:        owner,
				ExitID:           "restored-exit",
				ExitTag:          "to-exit-restored-exit",
				Period:           at.Format("2006-01"),
				ChargeTotalBytes: 262144,
			},
		},
	}
	if e := NewTrafficRepo(d).RecordBatch(ctx, b); e != nil {
		t.Fatal(e)
	}
	var users int
	var charge int64
	if e := d.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM users WHERE account_id=$1`, owner).Scan(&users); e != nil || users != 0 {
		t.Fatalf("resurrected owner %d %v", users, e)
	}
	if e := d.Pool.QueryRow(ctx, `SELECT charged_bytes FROM account_exit_usage WHERE account_id=$1`, owner).Scan(&charge); e != nil ||
		charge != 262144 {
		t.Fatalf("lost restored exit cost %d %v", charge, e)
	}
}
func TestMemberNotificationClaimRetryAndTerminal(t *testing.T) {
	d := openTestDB(t)
	ctx := context.Background()
	id := uuid.NewString()
	if _, e := d.Pool.Exec(ctx, `INSERT INTO users(uuid,name,telegram_id,enrollment_source) VALUES($1,'member',123456,'invite')`, id); e != nil {
		t.Fatal(e)
	}
	if _, e := d.Pool.Exec(ctx, `INSERT INTO vpn_member_notifications(member_id,admin_id) VALUES(123456,42)`); e != nil {
		t.Fatal(e)
	}
	r := NewTelegramRepo(d)
	first, e := r.ClaimMemberNotifications(ctx)
	if e != nil || len(first) != 1 || first[0].Attempts != 1 {
		t.Fatalf("claim %v %v", first, e)
	}
	if e = r.RetryMemberNotification(ctx, 123456, 42, 1, time.Now().Add(time.Hour), "rate_limit", false); e != nil {
		t.Fatal(e)
	}
	if e = r.CompleteMemberClaim(ctx, 123456, 42, 1); e == nil {
		t.Fatal("completed released claim")
	}
	if _, e = d.Pool.Exec(ctx, `UPDATE vpn_member_notifications SET next_attempt=NOW()-INTERVAL '1 second'`); e != nil {
		t.Fatal(e)
	}
	second, e := r.ClaimMemberNotifications(ctx)
	if e != nil || len(second) != 1 || second[0].Attempts != 2 {
		t.Fatalf("reclaim %v %v", second, e)
	}
	if e = r.RetryMemberNotification(ctx, 123456, 42, 1, time.Now(), "old_failure", false); e == nil {
		t.Fatal("old worker overwrote claim")
	}
	if e = r.RetryMemberNotification(ctx, 123456, 42, 2, time.Now(), "blocked", true); e != nil {
		t.Fatal(e)
	}
	pending, e := r.ClaimMemberNotifications(ctx)
	if e != nil || len(pending) != 0 {
		t.Fatalf("terminal reclaimed %v %v", pending, e)
	}
}

func TestFullCheckpointRestoresOlderDatabaseWithoutIdleLedgerGrowth(t *testing.T) {
	d := openTestDB(t)
	seedTrafficMembership(t, d, "restore-exit")
	ctx := context.Background()
	user := uuid.NewString()
	if _, err := d.Pool.Exec(ctx, `INSERT INTO users(uuid,name) VALUES($1,'restore')`, user); err != nil {
		t.Fatal(err)
	}
	u, _, err := NewUserRepo(d).Lookup(ctx, user)
	if err != nil {
		t.Fatal(err)
	}
	state, err := runtimestate.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = state.Close() }()
	now := time.Now().UTC()
	period := now.Format("2006-01")
	limits := []runtimestate.QuotaLimit{
		{AccountID: u.AccountID, ExitID: "restore-exit", Period: period, LimitBytes: 1 << 20, ExpiresAt: now.Add(time.Hour)},
		{ExitID: "restore-exit", Period: period, LimitBytes: 1 << 20, ExpiresAt: now.Add(time.Hour)},
	}
	if err = state.SaveSnapshot(runtimestate.Snapshot{ConfirmedAt: now, Payload: []byte(`{}`)}, limits); err != nil {
		t.Fatal(err)
	}
	if _, err = state.Reserve(u.AccountID, "restore-exit", 1); err != nil {
		t.Fatal(err)
	}
	repo := NewTrafficRepo(d)
	meter := &noMeasuredTraffic{}
	c := stats.NewDurable(meter, repo, state, nil)
	checkpoint := func(full bool) {
		t.Helper()
		write := c.Checkpoint
		if full {
			write = c.CheckpointFull
		}
		if err := write(ctx); err != nil {
			t.Fatal(err)
		}
		if err := c.Replay(ctx); err != nil {
			t.Fatal(err)
		}
	}
	checkpoint(false)
	var before, after int
	if err = d.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM traffic_batches WHERE node_id=$1`, state.NodeID()).Scan(&before); err != nil {
		t.Fatal(err)
	}
	for range 30 {
		checkpoint(false)
	}
	if err = d.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM traffic_batches WHERE node_id=$1`, state.NodeID()).Scan(&after); err != nil ||
		before != after {
		t.Fatalf("idle ledger grew %d -> %d: %v", before, after, err)
	}
	// Simulate restoring an older backup. Runbook fences and restarts relay before this reconciliation.
	if _, err = d.Pool.Exec(ctx, `UPDATE account_exit_usage SET charged_bytes=0 WHERE account_id=$1`, u.AccountID); err != nil {
		t.Fatal(err)
	}
	c = stats.NewDurable(meter, repo, state, nil)
	for range 3 {
		checkpoint(true)
	}
	if err = d.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM traffic_batches WHERE node_id=$1`, state.NodeID()).Scan(&after); err != nil ||
		after != before+1 {
		t.Fatalf("recovery ledger growth %d -> %d: %v", before, after, err)
	}
	var charged, up, down int64
	if err = d.Pool.QueryRow(ctx, `SELECT charged_bytes,uplink_bytes,downlink_bytes FROM account_exit_usage WHERE account_id=$1 AND exit_id='restore-exit'`, u.AccountID).Scan(&charged, &up, &down); err != nil ||
		charged != runtimestate.ReservationChunk ||
		up != 0 ||
		down != 0 {
		t.Fatalf("restore %d %d %d %v", charged, up, down, err)
	}
}
