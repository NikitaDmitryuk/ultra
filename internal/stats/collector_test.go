package stats

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/NikitaDmitryuk/ultra/internal/runtimestate"
	"github.com/google/uuid"
	xraystats "github.com/xtls/xray-core/features/stats"
)

type measuredStub struct {
	next   map[string]map[string][2]int64
	drains int
}

type bucketMeasuredStub struct {
	values map[string]map[string]map[time.Time][2]int64
}

func (m *bucketMeasuredStub) GetStatsManager() xraystats.Manager { return nil }
func (m *bucketMeasuredStub) DrainAccountTrafficBuckets() map[string]map[string]map[time.Time][2]int64 {
	values := m.values
	m.values = nil
	return values
}

func (m *measuredStub) GetStatsManager() xraystats.Manager { return nil }
func (m *measuredStub) DrainAccountTraffic() map[string]map[string][2]int64 {
	m.drains++
	out := m.next
	m.next = nil
	return out
}

type batchStub struct {
	fail     bool
	received map[string]runtimestate.TrafficBatch
	calls    int
	check    func([]runtimestate.TrafficBatch) error
}

func (b *batchStub) PreflightBatches(_ context.Context, batches []runtimestate.TrafficBatch) error {
	if b.check != nil {
		return b.check(batches)
	}
	return nil
}

func (b *batchStub) PruneOldSamples(context.Context, time.Duration) (int64, error) { return 0, nil }
func (b *batchStub) RecordBatch(_ context.Context, v runtimestate.TrafficBatch) error {
	b.calls++
	if b.received == nil {
		b.received = map[string]runtimestate.TrafficBatch{}
	}
	if previous, ok := b.received[v.BatchID]; ok {
		before, e1 := json.Marshal(previous)
		after, e2 := json.Marshal(v)
		if e1 != nil || e2 != nil || string(before) != string(after) {
			return errors.New("traffic batch identity conflict")
		}
	}
	b.received[v.BatchID] = v
	if b.fail {
		return errors.New("commit response lost")
	}
	return nil
}

func TestCloseReportsFinalCheckpointFailure(t *testing.T) {
	state, err := runtimestate.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err = state.Close(); err != nil {
		t.Fatal(err)
	}
	meter := &measuredStub{next: map[string]map[string][2]int64{uuid.NewString(): {"to-exit-exit": {1, 2}}}}
	c := NewDurable(meter, nil, state, nil)
	c.Start()
	if err = c.Close(); err == nil {
		t.Fatal("final checkpoint failure was ignored")
	}
	if c.pending == nil || meter.drains != 1 {
		t.Fatal("failed batch was not retained")
	}
}
func TestDurableReplayKeepsBatchOnAmbiguousCommit(t *testing.T) {
	state, e := runtimestate.Open(filepath.Join(t.TempDir(), "state.db"))
	if e != nil {
		t.Fatal(e)
	}
	defer func() { _ = state.Close() }()
	owner := uuid.NewString()
	meter := &measuredStub{next: map[string]map[string][2]int64{owner: {"to-exit-exit": {100, 200}}}}
	database := &batchStub{fail: true}
	c := NewDurable(meter, database, state, nil)
	ctx := context.Background()
	if e = c.Checkpoint(ctx); e != nil {
		t.Fatal(e)
	}
	if e = c.Replay(ctx); e == nil {
		t.Fatal("failed commit acknowledged")
	}
	count, _, _, _ := state.PendingStats()
	if count != 1 {
		t.Fatalf("lost batch %d", count)
	}
	database.fail = false
	if e = c.Replay(ctx); e != nil {
		t.Fatal(e)
	}
	if database.calls != 2 || len(database.received) != 1 {
		t.Fatal("retry changed batch identity")
	}
	count, _, _, _ = state.PendingStats()
	if count != 0 {
		t.Fatal("ack did not remove batch")
	}
	for _, b := range database.received {
		if len(b.Samples) != 1 || b.Samples[0].AccountID != owner || b.Samples[0].UplinkBytes != 100 {
			t.Fatalf("wrong attribution %#v", b)
		}
	}
}
func TestCheckpointWithoutDatabase(t *testing.T) {
	state, e := runtimestate.Open(filepath.Join(t.TempDir(), "state.db"))
	if e != nil {
		t.Fatal(e)
	}
	defer func() { _ = state.Close() }()
	meter := &measuredStub{next: map[string]map[string][2]int64{uuid.NewString(): {"to-exit-exit": {1, 2}}}}
	c := NewDurable(meter, nil, state, nil)
	if c.interval != 5*time.Second {
		t.Fatalf("interval %v", c.interval)
	}
	if e = c.Checkpoint(context.Background()); e != nil {
		t.Fatal(e)
	}
	count, _, _, _ := state.PendingStats()
	if count != 1 {
		t.Fatal("offline traffic not journaled")
	}
}

func TestDurableRequiresState(t *testing.T) {
	c := NewDurable(&measuredStub{}, &batchStub{}, nil, nil)
	if err := c.Checkpoint(context.Background()); err == nil {
		t.Fatal("checkpoint accepted missing durable store")
	}
	if err := c.Replay(context.Background()); err == nil {
		t.Fatal("replay accepted missing durable store")
	}
}

func TestCheckpointNormalizesGamingExitID(t *testing.T) {
	state, err := runtimestate.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = state.Close() }()
	owner := uuid.NewString()
	const tag = "gaming-to-exit-exit"
	database := &batchStub{}
	meter := &measuredStub{next: map[string]map[string][2]int64{owner: {tag: {1, 2}}}}
	c := NewDurable(meter, database, state, nil)
	if err = c.Checkpoint(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err = c.Replay(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, batch := range database.received {
		if len(batch.Samples) != 1 || batch.Samples[0].ExitID != "exit" || batch.Samples[0].ExitTag != tag {
			t.Fatalf("gaming traffic stored with wrong route identity: %#v", batch.Samples)
		}
		return
	}
	t.Fatal("traffic batch was not replayed")
}

func TestCheckpointPreservesAdmissionHour(t *testing.T) {
	state, err := runtimestate.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = state.Close() }()
	owner := uuid.NewString()
	hour := time.Date(2026, 11, 30, 23, 57, 13, 0, time.UTC)
	database := &batchStub{}
	meter := &bucketMeasuredStub{values: map[string]map[string]map[time.Time][2]int64{
		owner: {"to-exit-exit": {hour: {13, 17}}},
	}}
	c := NewDurable(meter, database, state, nil)
	if err := c.Checkpoint(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := c.Replay(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, batch := range database.received {
		if batch.Version != runtimestate.TrafficBatchV2 || len(batch.Samples) != 1 || !batch.Samples[0].CollectedAt.Equal(hour) ||
			batch.Samples[0].Period != "2026-11" {
			t.Fatalf("sample = %#v", batch.Samples)
		}
		return
	}
	t.Fatal("traffic batch was not recorded")
}

func TestReplayPreflightChecksWholeSnapshotAndDefersConcurrentAppend(t *testing.T) {
	state, err := runtimestate.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = state.Close() })
	node, account := state.NodeID(), uuid.NewString()
	appendBatch := func(id int) {
		t.Helper()
		b := runtimestate.TrafficBatch{Version: runtimestate.TrafficBatchV1, NodeID: node,
			BatchID: fmt.Sprintf("%03d", id), CollectedAt: time.Now().UTC(),
			Samples: []runtimestate.Sample{{AccountID: account, ExitID: "exit", UplinkBytes: 1}}}
		if err := state.AppendBatch(b); err != nil {
			t.Fatal(err)
		}
	}
	for i := range 65 {
		appendBatch(i)
	}
	invalid := errors.New("last batch rejected")
	stub := &batchStub{check: func(b []runtimestate.TrafficBatch) error {
		if len(b) != 65 || b[64].BatchID != "064" {
			t.Fatalf("preflight missed the former page boundary: %d", len(b))
		}
		return invalid
	}}
	c := NewDurable(nil, stub, state, nil)
	if err := c.Replay(context.Background()); !errors.Is(err, invalid) || stub.calls != 0 {
		t.Fatalf("replay wrote before preflight: calls=%d err=%v", stub.calls, err)
	}
	if count, _, _, err := state.PendingStats(); err != nil || count != 65 {
		t.Fatalf("preflight failure modified queue: count=%d err=%v", count, err)
	}
	stub.check = func(b []runtimestate.TrafficBatch) error {
		appendBatch(65)
		return nil
	}
	if err := c.Replay(context.Background()); err != nil || stub.calls != 65 {
		t.Fatalf("replay escaped preflight snapshot: calls=%d err=%v", stub.calls, err)
	}
	pending, err := state.PendingBatches(0)
	if err != nil || len(pending) != 1 || pending[0].BatchID != "065" {
		t.Fatalf("unvalidated batch not deferred: %v %v", pending, err)
	}
}

func TestRetryRetainsFullReconciliationMode(t *testing.T) {
	state, e := runtimestate.Open(filepath.Join(t.TempDir(), "state.db"))
	if e != nil {
		t.Fatal(e)
	}
	defer func() { _ = state.Close() }()
	now := time.Now().UTC()
	owner := uuid.NewString()
	period := now.Format("2006-01")
	limits := []runtimestate.QuotaLimit{
		{AccountID: owner, ExitID: "exit", Period: period, LimitBytes: 1 << 20, ExpiresAt: now.Add(time.Hour)},
		{ExitID: "exit", Period: period, LimitBytes: 1 << 20, ExpiresAt: now.Add(time.Hour)},
	}
	if e = state.SaveSnapshot(runtimestate.Snapshot{ConfirmedAt: now, Payload: []byte(`{}`)}, limits); e != nil {
		t.Fatal(e)
	}
	if _, e = state.Reserve(owner, "exit", 1); e != nil {
		t.Fatal(e)
	}
	c := NewDurable(&measuredStub{}, &batchStub{}, state, nil)
	ctx := context.Background()
	if e = c.Checkpoint(ctx); e != nil {
		t.Fatal(e)
	}
	if e = c.Replay(ctx); e != nil {
		t.Fatal(e)
	}
	// Disk failure retains the requested reconciliation mode along with the drained identity.
	pending := runtimestate.TrafficBatch{NodeID: state.NodeID(), BatchID: uuid.NewString(), CollectedAt: now}
	c.pending = &pending
	c.pendingFull = true
	if e = c.Checkpoint(ctx); e != nil {
		t.Fatal(e)
	}
	batches, e := state.PendingBatches(10)
	if e != nil || len(batches) != 1 || batches[0].BatchID != pending.BatchID ||
		batches[0].Samples[0].ChargeTotalBytes != runtimestate.ReservationChunk {
		t.Fatalf("full retry lost %v %v", batches, e)
	}
	if c.pending != nil || c.pendingFull {
		t.Fatal("acknowledged memory batch retained")
	}
}
