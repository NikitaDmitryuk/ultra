package db

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"testing"
	"time"

	"github.com/NikitaDmitryuk/ultra/internal/runtimestate"
	"github.com/google/uuid"
)

func TestPingBlockReplay(t *testing.T) {
	d := openTestDB(t)
	ctx := context.Background()
	if _, err := d.Pool.Exec(ctx, `INSERT INTO quota_exit_membership VALUES ($1,'vultr')`, uuid.NewString()); err != nil {
		t.Fatal(err)
	}
	b := runtimestate.TrafficBatch{
		Version:     1,
		NodeID:      uuid.NewString(),
		BatchID:     uuid.NewString(),
		CollectedAt: time.Now().UTC(),
		Samples: []runtimestate.Sample{
			{AccountID: uuid.NewString(), ExitID: "exit-ping-block", ExitTag: "exit-ping-block", UplinkBytes: 10},
		},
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
	for range 2 {
		if err := r.RecordBatch(ctx, b); err != nil {
			t.Fatal(err)
		}
	}
	if b.Samples[0].ExitID != "exit-ping-block" {
		t.Fatal("original batch mutated")
	}
	var stored []byte
	if err := d.Pool.QueryRow(ctx, `SELECT digest FROM traffic_batches WHERE node_id=$1 AND batch_id=$2`, b.NodeID, b.BatchID).Scan(&stored); err != nil ||
		!bytes.Equal(stored, digest[:]) {
		t.Fatalf("digest: %x %v", stored, err)
	}
	var up, charge int64
	if err := d.Pool.QueryRow(ctx, `SELECT uplink_bytes,charged_bytes FROM account_exit_usage WHERE account_id=$1 AND exit_id='block'`, b.Samples[0].AccountID).Scan(&up, &charge); err != nil ||
		up != 10 ||
		charge != 0 {
		t.Fatalf("usage: %d %d %v", up, charge, err)
	}
	var exists bool
	if err := d.Pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM quota_exit_membership WHERE exit_id IN ('block','exit-ping-block'))`).Scan(&exists); err != nil ||
		exists {
		t.Fatalf("membership: %v %v", exists, err)
	}
	for _, tc := range []struct {
		name, id, tag string
		charge        int64
	}{
		{"charge", "exit-ping-block", "exit-ping-block", 1},
		{"canonical charge", "block", "exit-ping-block", 1},
		{"unknown", "unknown-physical", "unknown-physical", 0},
		{"mismatched tag", "exit-ping-block", "other", 0},
		{"mismatched ID", "direct", "exit-ping-block", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := b
			bad.BatchID = uuid.NewString()
			bad.Samples = append([]runtimestate.Sample(nil), b.Samples...)
			bad.Samples[0].ExitID, bad.Samples[0].ExitTag, bad.Samples[0].ChargeTotalBytes = tc.id, tc.tag, tc.charge
			if err := r.PreflightBatches(ctx, []runtimestate.TrafficBatch{bad}); err == nil {
				t.Fatal("preflight accepted unsafe route")
			}
			if err := r.RecordBatch(ctx, bad); err == nil {
				t.Fatal("record accepted unsafe route")
			}
			var exists bool
			if err := d.Pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM traffic_batches WHERE batch_id=$1)`, bad.BatchID).Scan(&exists); err != nil ||
				exists {
				t.Fatalf("identity persisted: %v %v", exists, err)
			}
		})
	}
	conflict := b
	conflict.Samples = append([]runtimestate.Sample(nil), b.Samples...)
	conflict.Samples[0].UplinkBytes++
	if err := r.PreflightBatches(ctx, []runtimestate.TrafficBatch{conflict}); err == nil {
		t.Fatal("preflight accepted conflict")
	}
	if err := r.RecordBatch(ctx, conflict); err == nil {
		t.Fatal("record accepted conflict")
	}
}

func TestReplayRequiresPhysicalMembershipWithoutVultr(t *testing.T) {
	d := openTestDB(t)
	ctx := context.Background()
	r := NewTrafficRepo(d)
	exit := uuid.NewString()
	b := runtimestate.TrafficBatch{
		Version: runtimestate.TrafficBatchV1, NodeID: uuid.NewString(), BatchID: uuid.NewString(), CollectedAt: time.Now().UTC(),
		Samples: []runtimestate.Sample{
			{AccountID: uuid.NewString(), ExitID: exit, ExitTag: "to-exit-" + exit, UplinkBytes: 3, ChargeTotalBytes: 7},
		},
	}
	check := func(wantOK bool) {
		t.Helper()
		if err := r.PreflightBatches(ctx, []runtimestate.TrafficBatch{b}); (err == nil) != wantOK {
			t.Fatalf("preflight membership: %v", err)
		}
		if err := r.RecordBatch(ctx, b); (err == nil) != wantOK {
			t.Fatalf("transaction membership: %v", err)
		}
	}
	check(false)
	var count int
	if err := d.Pool.QueryRow(ctx, `SELECT count(*) FROM traffic_batches`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("unclassified batch persisted: %d %v", count, err)
	}
	seedTrafficMembership(t, d, exit)
	check(true)
	b.BatchID = uuid.NewString()
	b.Samples[0].ExitID, b.Samples[0].ExitTag = uuid.NewString(), "other"
	check(false)
}

func TestPingBlockRouteClassification(t *testing.T) {
	samples := []runtimestate.Sample{{ExitID: "exit-ping-block", ExitTag: "exit-ping-block"}}
	var routes pendingBatchRoutes
	if err := routes.collect(samples, false); err != nil || samples[0].ExitID != "exit-ping-block" || len(routes.ids) != 0 {
		t.Fatalf("preflight: %+v %v", samples, err)
	}
	if err := routes.collect(samples, true); err != nil || samples[0].ExitID != "block" {
		t.Fatalf("normalize: %+v %v", samples, err)
	}
	samples[0] = runtimestate.Sample{ExitID: "exit-ping-block", ExitTag: "exit-ping-block", ChargeTotalBytes: 1}
	if err := routes.collect(samples, true); err == nil {
		t.Fatal("accepted charged block")
	}
}
