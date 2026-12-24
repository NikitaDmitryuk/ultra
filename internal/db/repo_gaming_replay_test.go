package db

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/NikitaDmitryuk/ultra/internal/runtimestate"
	"github.com/google/uuid"
)

func TestGamingReplayIdentityAndClassification(t *testing.T) {
	d := openTestDB(t)
	ctx := context.Background()
	exit, account := uuid.NewString(), uuid.NewString()
	if _, err := d.Pool.Exec(ctx, `INSERT INTO quota_exit_membership VALUES ($1,'vultr')`, exit); err != nil {
		t.Fatal(err)
	}
	alias := "gaming-to-exit-" + exit
	b := runtimestate.TrafficBatch{
		Version:     1,
		NodeID:      uuid.NewString(),
		BatchID:     uuid.NewString(),
		CollectedAt: time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC),
		Samples:     []runtimestate.Sample{{AccountID: account, ExitID: alias, ExitTag: alias, UplinkBytes: 10}},
	}
	raw, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(raw)
	r := NewTrafficRepo(d)
	if err := r.PreflightBatches(ctx, []runtimestate.TrafficBatch{b}); err != nil {
		t.Fatal(err)
	}
	if err := r.RecordBatch(ctx, b); err != nil {
		t.Fatal(err)
	}
	var stored []byte
	var up, charge int64
	if err := d.Pool.QueryRow(ctx, `SELECT digest FROM traffic_batches WHERE node_id=$1 AND batch_id=$2`, b.NodeID, b.BatchID).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(stored, digest[:]) {
		t.Fatal("original digest changed")
	}
	if err := d.Pool.QueryRow(ctx, `SELECT uplink_bytes,charged_bytes FROM account_exit_usage WHERE account_id=$1 AND exit_id=$2`, account, exit).Scan(&up, &charge); err != nil {
		t.Fatal(err)
	}
	if up != 10 || charge != 0 {
		t.Fatalf("unexpected usage: %d %d", up, charge)
	}
	if _, err := d.Pool.Exec(ctx, `DELETE FROM quota_exit_membership WHERE exit_id=$1`, exit); err != nil {
		t.Fatal(err)
	}
	if err := r.PreflightBatches(ctx, []runtimestate.TrafficBatch{b}); err != nil {
		t.Fatal(err)
	}
	if err := r.RecordBatch(ctx, b); err != nil {
		t.Fatal(err)
	}
	if err := d.Pool.QueryRow(ctx, `SELECT uplink_bytes FROM account_exit_usage WHERE account_id=$1 AND exit_id=$2`, account, exit).Scan(&up); err != nil ||
		up != 10 {
		t.Fatalf("duplicate charged: %d %v", up, err)
	}
	conflict := b
	conflict.Samples = append([]runtimestate.Sample(nil), b.Samples...)
	conflict.Samples[0].UplinkBytes++
	if err := r.PreflightBatches(ctx, []runtimestate.TrafficBatch{conflict}); err == nil {
		t.Fatal("preflight accepted identity conflict")
	}
	if err := r.RecordBatch(ctx, conflict); err == nil {
		t.Fatal("record accepted identity conflict")
	}
}

func TestGamingReplayFailsClosed(t *testing.T) {
	d := openTestDB(t)
	ctx := context.Background()
	exit := uuid.NewString()
	alias := "gaming-to-exit-" + exit
	if _, err := d.Pool.Exec(ctx, `INSERT INTO quota_exit_membership VALUES ($1,'vultr')`, exit); err != nil {
		t.Fatal(err)
	}
	base := runtimestate.TrafficBatch{
		Version:     1,
		NodeID:      uuid.NewString(),
		CollectedAt: time.Now(),
		Samples:     []runtimestate.Sample{{AccountID: uuid.NewString(), ExitID: alias, ExitTag: alias, UplinkBytes: 1}},
	}
	check := func(b runtimestate.TrafficBatch) {
		t.Helper()
		b.BatchID = uuid.NewString()
		if err := NewTrafficRepo(d).PreflightBatches(ctx, []runtimestate.TrafficBatch{b}); err == nil {
			t.Fatal("preflight accepted unsafe route")
		}
		if err := NewTrafficRepo(d).RecordBatch(ctx, b); err == nil {
			t.Fatal("record accepted unsafe route")
		}
		var exists bool
		if err := d.Pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM traffic_batches WHERE batch_id=$1)`, b.BatchID).Scan(&exists); err != nil ||
			exists {
			t.Fatalf("unsafe identity persisted: %v %v", exists, err)
		}
	}
	b := base
	b.Samples = append([]runtimestate.Sample(nil), base.Samples...)
	b.Samples[0].ExitTag = "to-exit-" + exit
	check(b)
	b = base
	b.Samples = append([]runtimestate.Sample(nil), base.Samples...)
	b.Samples[0].ExitID = "gaming-to-exit-unknown"
	b.Samples[0].ExitTag = b.Samples[0].ExitID
	check(b)
	b = base
	b.Samples = append([]runtimestate.Sample(nil), base.Samples...)
	b.Samples[0].ExitID = "gaming-to-exit-" + uuid.NewString()
	b.Samples[0].ExitTag = b.Samples[0].ExitID
	check(b)
	b = base
	b.Samples = append([]runtimestate.Sample(nil), base.Samples...)
	b.Samples[0].ChargeTotalBytes = 1
	check(b)
	if _, err := d.Pool.Exec(ctx, `INSERT INTO quota_exit_membership VALUES ($1,'manual')`, alias); err != nil {
		t.Fatal(err)
	}
	check(base)
}

func TestGamingReplayConcurrentDedup(t *testing.T) {
	d := openTestDB(t)
	ctx := context.Background()
	exit := uuid.NewString()
	alias := "gaming-to-exit-" + exit
	if _, err := d.Pool.Exec(ctx, `INSERT INTO quota_exit_membership VALUES ($1,'vultr')`, exit); err != nil {
		t.Fatal(err)
	}
	b := runtimestate.TrafficBatch{
		Version:     1,
		NodeID:      uuid.NewString(),
		BatchID:     uuid.NewString(),
		CollectedAt: time.Now(),
		Samples:     []runtimestate.Sample{{AccountID: uuid.NewString(), ExitID: alias, ExitTag: alias, UplinkBytes: 7}},
	}
	var wg sync.WaitGroup
	errs := make(chan error, 12)
	for range 12 {
		wg.Add(1)
		go func() { defer wg.Done(); errs <- NewTrafficRepo(d).RecordBatch(ctx, b) }()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	var up int64
	if err := d.Pool.QueryRow(ctx, `SELECT uplink_bytes FROM account_exit_usage WHERE account_id=$1 AND exit_id=$2`, b.Samples[0].AccountID, exit).Scan(&up); err != nil ||
		up != 7 {
		t.Fatalf("duplicate usage %d %v", up, err)
	}
}

func TestGamingReplayPreflightChecksAllBatches(t *testing.T) {
	d := openTestDB(t)
	ctx := context.Background()
	exit := uuid.NewString()
	if _, err := d.Pool.Exec(ctx, `INSERT INTO quota_exit_membership VALUES ($1,'vultr')`, exit); err != nil {
		t.Fatal(err)
	}
	b := runtimestate.TrafficBatch{
		Version:     1,
		NodeID:      uuid.NewString(),
		BatchID:     uuid.NewString(),
		CollectedAt: time.Now(),
		Samples:     []runtimestate.Sample{{AccountID: uuid.NewString(), ExitID: exit}},
	}
	other := b
	other.BatchID = uuid.NewString()
	other.Samples = append([]runtimestate.Sample(nil), b.Samples...)
	other.Samples[0].ExitID = "unknown"
	if err := NewTrafficRepo(d).PreflightBatches(ctx, []runtimestate.TrafficBatch{b, other}); err == nil ||
		!strings.Contains(err.Error(), "unclassified") {
		t.Fatalf("preflight: %v", err)
	}
}

func TestGamingReplayRechecksMembershipAfterPreflight(t *testing.T) {
	d := openTestDB(t)
	ctx := context.Background()
	exit := uuid.NewString()
	alias := "gaming-to-exit-" + exit
	if _, err := d.Pool.Exec(ctx, `INSERT INTO quota_exit_membership VALUES ($1,'vultr')`, exit); err != nil {
		t.Fatal(err)
	}
	b := runtimestate.TrafficBatch{
		Version:     1,
		NodeID:      uuid.NewString(),
		BatchID:     uuid.NewString(),
		CollectedAt: time.Now(),
		Samples:     []runtimestate.Sample{{AccountID: uuid.NewString(), ExitID: alias, ExitTag: alias, UplinkBytes: 1}},
	}
	if err := NewTrafficRepo(d).PreflightBatches(ctx, []runtimestate.TrafficBatch{b}); err != nil {
		t.Fatal(err)
	}
	tx, err := d.Pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	if _, err = tx.Exec(ctx, `DELETE FROM quota_exit_membership WHERE exit_id=$1`, exit); err != nil {
		t.Fatal(err)
	}
	blocked, cancel := context.WithTimeout(ctx, 150*time.Millisecond)
	defer cancel()
	if err = NewTrafficRepo(d).RecordBatch(blocked, b); err == nil {
		t.Fatal("membership writer did not block replay")
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err = NewTrafficRepo(d).RecordBatch(ctx, b); err == nil {
		t.Fatal("accepted route after membership changed")
	}
	var exists bool
	if err = d.Pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM traffic_batches WHERE batch_id=$1)`, b.BatchID).Scan(&exists); err != nil ||
		exists {
		t.Fatalf("identity persisted: %v %v", exists, err)
	}
}
