package runtimestate

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"sync"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
	boltErrors "go.etcd.io/bbolt/errors"
)

func TestTransferAdmissionWhileFlushCommits(t *testing.T) {
	s, _, _, _ := fixture(t, 1000)
	defer func() { _ = s.Close() }()
	ctx := context.Background()
	first, err := s.BeginTransfer(ctx, "account", "exit", 600)
	if err != nil {
		t.Fatal(err)
	}
	first.Complete(true)

	started, release := make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	finishCommit := func() { releaseOnce.Do(func() { close(release) }) }
	defer finishCommit()
	var startOnce sync.Once
	s.mu.Lock()
	s.transfers.update = func(fn func(*bolt.Tx) error) error {
		startOnce.Do(func() { close(started) })
		<-release
		return s.db.Update(fn)
	}
	s.mu.Unlock()
	flushed := make(chan error, 1)
	go func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		flushed <- s.flushTransfers()
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("quota commit did not start")
	}

	transferred := make(chan error, 1)
	go func() {
		second, err := s.BeginTransfer(ctx, "account", "exit", 250)
		if err != nil {
			transferred <- err
			return
		}
		second.Complete(true)
		extra, err := s.BeginTransfer(ctx, "account", "exit", 151)
		if err == nil {
			extra.Complete(false)
		}
		if !errors.Is(err, ErrQuota) {
			transferred <- fmt.Errorf("admission ignored pending spend: %v", err)
			return
		}
		transferred <- nil
	}()
	select {
	case err := <-transferred:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("transfers blocked on the quota commit")
	}
	finishCommit()
	if err := <-flushed; err != nil {
		t.Fatal(err)
	}
	if left, err := s.Remaining("account", "exit"); err != nil || left != 150 {
		t.Fatalf("remaining after concurrent completion = %d, %v; want 150", left, err)
	}
}

func TestAmbiguousTransferCommitFailsClosedWithoutRetry(t *testing.T) {
	for _, committed := range []bool{false, true} {
		t.Run(map[bool]string{false: "not-committed", true: "committed"}[committed], func(t *testing.T) {
			s, path, now, _ := fixture(t, 1000)
			tr, err := s.BeginTransfer(context.Background(), "account", "exit", 100)
			if err != nil {
				t.Fatal(err)
			}
			tr.Complete(true)
			ambiguous := errors.New("ambiguous commit")
			calls := 0
			s.transfers.mu.Lock()
			s.transfers.update = func(fn func(*bolt.Tx) error) error {
				calls++
				if committed {
					if err := s.db.Update(fn); err != nil {
						return err
					}
				} else {
					if err := s.db.Update(func(tx *bolt.Tx) error {
						if err := fn(tx); err != nil {
							return err
						}
						return ambiguous
					}); !errors.Is(err, ambiguous) {
						return err
					}
				}
				return ambiguous
			}
			s.transfers.mu.Unlock()
			s.mu.Lock()
			err = s.flushTransfers()
			s.mu.Unlock()
			if !errors.Is(err, ambiguous) {
				t.Fatalf("flush: %v", err)
			}
			if _, err := s.BeginTransfer(context.Background(), "account", "exit", 1); !errors.Is(err, ambiguous) {
				t.Fatalf("admit: %v", err)
			}
			if _, err := s.Reserve("account", "exit", 1); !errors.Is(err, ambiguous) {
				t.Fatalf("reserve: %v", err)
			}
			if err := s.Close(); !errors.Is(err, ambiguous) {
				t.Fatalf("close: %v", err)
			}
			if calls != 1 {
				t.Fatalf("commit attempts: %d", calls)
			}
			reopened, err := Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = reopened.Close() }()
			reopened.now = func() time.Time { return *now }
			left, err := reopened.Remaining("account", "exit")
			want := int64(1000)
			if committed {
				want = 900
			}
			if err != nil || left != want {
				t.Fatalf("remaining=%d, err=%v; want %d", left, err, want)
			}
		})
	}
}

func TestAmbiguousPolicyCommitFailsClosed(t *testing.T) {
	for _, operation := range []string{"save", "limits", "restore"} {
		for _, committed := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/%t", operation, committed), func(t *testing.T) {
				s, _, now, limits := fixture(t, 1000)
				defer func() { _ = s.Close() }()
				ambiguous := errors.New("ambiguous policy commit")
				s.update = func(fn func(*bolt.Tx) error) error {
					if committed {
						if err := s.db.Update(fn); err != nil {
							return err
						}
					} else {
						if err := s.db.Update(func(tx *bolt.Tx) error {
							if err := fn(tx); err != nil {
								return err
							}
							return ambiguous
						}); !errors.Is(err, ambiguous) {
							return err
						}
					}
					return ambiguous
				}
				var err error
				snapshot := Snapshot{ConfirmedAt: *now, Payload: []byte(`{}`)}
				switch operation {
				case "save":
					err = s.SaveSnapshot(snapshot, limits)
				case "limits":
					err = s.SetQuotaLimits(limits)
				case "restore":
					err = s.RestoreSnapshot(&snapshot, limits)
				}
				if !errors.Is(err, ambiguous) {
					t.Fatal(err)
				}
				if _, err = s.BeginTransfer(context.Background(), "account", "exit", 1); !errors.Is(err, ambiguous) {
					t.Fatalf("transfer: %v", err)
				}
				if _, err = s.Reserve("account", "exit", 1); !errors.Is(err, ambiguous) {
					t.Fatalf("reserve: %v", err)
				}
				if err = s.SetQuotaLimits(limits); !errors.Is(err, ambiguous) {
					t.Fatalf("policy retry: %v", err)
				}
			})
		}
	}
}

// Observe when BeginTransfer reaches its backlog wait, before injecting a failure.
type admissionWaitContext struct {
	context.Context
	waiting chan struct{}
	once    sync.Once
}

func (c *admissionWaitContext) Done() <-chan struct{} {
	c.once.Do(func() { close(c.waiting) })
	return c.Context.Done()
}

func TestAmbiguousReserveCommitFailsClosed(t *testing.T) {
	for _, committed := range []bool{false, true} {
		t.Run(fmt.Sprintf("committed=%t", committed), func(t *testing.T) {
			s, path, now, _ := fixture(t, ReservationChunk)
			defer func() { _ = s.Close() }()
			ambiguous := errors.New("ambiguous reserve commit")
			s.update = func(fn func(*bolt.Tx) error) error {
				if err := s.db.Update(func(tx *bolt.Tx) error {
					if err := fn(tx); err != nil {
						return err
					}
					if !committed {
						return ambiguous
					}
					return nil
				}); err != nil {
					return err
				}
				return ambiguous
			}
			if n, err := s.Reserve("account", "exit", ReservationChunk); n != 0 || !errors.Is(err, ambiguous) {
				t.Fatalf("reserve: %d, %v", n, err)
			}
			if tr, err := s.BeginTransfer(context.Background(), "account", "exit", 1); !errors.Is(err, ambiguous) {
				tr.Complete(false)
				t.Fatalf("transfer after ambiguous reserve: %v", err)
			}
			if err := s.ValidateTransferAuthorization("account"); !errors.Is(err, ambiguous) {
				t.Fatalf("direct after ambiguous reserve: %v", err)
			}
			if n, err := s.Reserve("account", "exit", 1); n != 0 || !errors.Is(err, ambiguous) {
				t.Fatalf("reserve retry: %d, %v", n, err)
			}
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			reopened, err := Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = reopened.Close() }()
			reopened.now = func() time.Time { return *now }
			want := int64(ReservationChunk)
			if committed {
				want = 0
			}
			if left, err := reopened.Remaining("account", "exit"); left != want || err != nil {
				t.Fatalf("remaining after reopening: %d, %v; want %d", left, err, want)
			}
		})
	}
}

func TestWaitingAdmissionWakesOnAccountingFailure(t *testing.T) {
	for _, operation := range []string{"policy", "journal", "reserve"} {
		t.Run(operation, func(t *testing.T) {
			s, _, _, limits := fixture(t, MaxUncommittedTransferBytes*2)
			defer func() { _ = s.Close() }()
			held, err := s.BeginTransfer(context.Background(), "account", "exit", MaxUncommittedTransferBytes)
			if err != nil {
				t.Fatal(err)
			}
			defer held.Complete(false)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			waitCtx := &admissionWaitContext{Context: ctx, waiting: make(chan struct{})}
			result := make(chan error, 1)
			go func() {
				tr, err := s.BeginTransfer(waitCtx, "account", "exit", 1)
				tr.Complete(false)
				result <- err
			}()
			select {
			case <-waitCtx.waiting:
			case <-time.After(time.Second):
				t.Fatal("admission did not wait for backlog")
			}
			ambiguous := errors.New("ambiguous commit")
			s.update = func(fn func(*bolt.Tx) error) error {
				if err := s.db.Update(fn); err != nil {
					return err
				}
				return ambiguous
			}
			want := ambiguous
			switch operation {
			case "policy":
				err = s.SetQuotaLimits(limits)
			case "journal":
				err = s.AckBatch("batch")
				want = ErrJournalFull
			case "reserve":
				_, err = s.Reserve("account", "exit", 1)
			}
			if !errors.Is(err, ambiguous) {
				t.Fatalf("operation: %v", err)
			}
			select {
			case err := <-result:
				if !errors.Is(err, want) {
					t.Fatalf("waiting admission: %v, want %v", err, want)
				}
			case <-time.After(time.Second):
				t.Fatal("waiting admission did not wake on failure")
			}
		})
	}
}

func TestDirectAuthorizationTracksTransferAndJournal(t *testing.T) {
	s, _, _, _ := fixture(t, 100)
	defer func() { _ = s.Close() }()
	tr, err := s.BeginTransfer(context.Background(), "account", "exit", 100)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ValidateAuthorization("account"); !errors.Is(err, ErrQuota) {
		t.Fatalf("held: %v", err)
	}
	tr.Complete(true)
	if err := s.ValidateAuthorization("account"); !errors.Is(err, ErrQuota) {
		t.Fatalf("completed: %v", err)
	}
	s.transfers.mu.Lock()
	s.transfers.journalFull = true
	s.transfers.mu.Unlock()
	if err := s.ValidateTransferAuthorization("account"); !errors.Is(err, ErrJournalFull) {
		t.Fatalf("journal: %v", err)
	}
}

func TestHeldRemovedExitMigratesToPool(t *testing.T) {
	s, _, now, _ := fixture(t, 1000)
	defer func() { _ = s.Close() }()
	held, err := s.BeginTransfer(context.Background(), "account", "exit", 300)
	if err != nil {
		t.Fatal(err)
	}
	pool := ProviderPoolID("provider")
	limits := []QuotaLimit{
		{AccountID: "account", ExitID: "other", PoolScope: "provider", Period: "2026-10", LimitBytes: 1000, ExpiresAt: now.Add(time.Hour)},
		{ExitID: "other", PoolScope: "provider", Period: "2026-10", LimitBytes: 1000, ExpiresAt: now.Add(time.Hour)},
		{AccountID: "account", ExitID: pool, Scope: "provider_pool", Period: "2026-10", LimitBytes: 400, ExpiresAt: now.Add(time.Hour)},
		{
			ExitID:     pool,
			Scope:      "provider_pool",
			Members:    []string{"exit", "other"},
			Period:     "2026-10",
			LimitBytes: 400,
			ExpiresAt:  now.Add(time.Hour),
		},
	}
	if err := s.SetQuotaLimits(limits); err != nil {
		t.Fatal(err)
	}
	if err := s.SetQuotaLimits(limits); err != nil {
		t.Fatal(err)
	}
	if _, err := s.BeginTransfer(context.Background(), "account", "other", 101); !errors.Is(err, ErrQuota) {
		t.Fatalf("overspend: %v", err)
	}
	held.Complete(true)
	s.mu.Lock()
	err = s.flushTransfers()
	s.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	user, global, err := s.PoolUsage("account", "provider")
	if err != nil || user != 300 || global != 300 {
		t.Fatalf("pool usage %d %d: %v", user, global, err)
	}
}

func TestHeldTransferMigratesWhenOwnerIsRevoked(t *testing.T) {
	for _, removedExit := range []bool{false, true} {
		t.Run(fmt.Sprintf("removed-exit=%t", removedExit), func(t *testing.T) {
			s, path, now, _ := fixture(t, 1000)
			defer func() { _ = s.Close() }()
			held, err := s.BeginTransfer(context.Background(), "account", "exit", 300)
			if err != nil {
				t.Fatal(err)
			}
			delivered := false
			defer func() {
				if !delivered {
					held.Complete(false)
				}
			}()
			pool := ProviderPoolID("provider")
			limits := []QuotaLimit{
				{
					AccountID:  "other",
					ExitID:     "replacement",
					PoolScope:  "provider",
					Period:     "2026-10",
					LimitBytes: 1000,
					ExpiresAt:  now.Add(time.Hour),
				},
				{ExitID: "replacement", PoolScope: "provider", Period: "2026-10", LimitBytes: 1000, ExpiresAt: now.Add(time.Hour)},
				{
					AccountID:  "other",
					ExitID:     pool,
					Scope:      "provider_pool",
					Period:     "2026-10",
					LimitBytes: 400,
					ExpiresAt:  now.Add(time.Hour),
				},
				{
					ExitID:     pool,
					Scope:      "provider_pool",
					Members:    []string{"exit", "replacement"},
					Period:     "2026-10",
					LimitBytes: 400,
					ExpiresAt:  now.Add(time.Hour),
				},
			}
			if !removedExit {
				limits = append(
					limits,
					QuotaLimit{ExitID: "exit", PoolScope: "provider", Period: "2026-10", LimitBytes: 1000, ExpiresAt: now.Add(time.Hour)},
				)
			}
			for range 2 {
				if err := s.SetQuotaLimits(limits); err != nil {
					t.Fatal(err)
				}
			}
			if tr, err := s.BeginTransfer(context.Background(), "account", "exit", 1); !errors.Is(err, ErrQuota) {
				tr.Complete(false)
				t.Fatalf("revoked account: %v", err)
			}
			if left, err := s.Remaining("other", "replacement"); err != nil || left != 100 {
				t.Fatalf("remaining while held: %d, %v", left, err)
			}
			held.Complete(true)
			delivered = true
			batch := TrafficBatch{BatchID: "revoked", NodeID: s.NodeID(), CollectedAt: *now}
			if err := s.AppendBatch(batch); err != nil {
				t.Fatalf("flush revoked owner's transfer: %v", err)
			}
			if user, global, err := s.PoolUsage("account", "provider"); err != nil || user != 300 || global != 300 {
				t.Fatalf("pool usage %d %d: %v", user, global, err)
			}
			batches, err := s.PendingBatches(1)
			if err != nil || len(batches) != 1 || len(batches[0].Samples) != 1 {
				t.Fatalf("physical charge missing from journal: %v, %v", batches, err)
			}
			sample := batches[0].Samples[0]
			if sample.AccountID != "account" || sample.ExitID != "exit" || sample.ChargeTotalBytes != 300 {
				t.Fatalf("unexpected journal sample: %+v", sample)
			}
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			reopened, err := Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = reopened.Close() }()
			reopened.now = func() time.Time { return *now }
			limits = append(
				limits,
				QuotaLimit{
					AccountID:  "account",
					ExitID:     "replacement",
					PoolScope:  "provider",
					Period:     "2026-10",
					LimitBytes: 1000,
					ExpiresAt:  now.Add(time.Hour),
				},
				QuotaLimit{
					AccountID:  "account",
					ExitID:     pool,
					Scope:      "provider_pool",
					Period:     "2026-10",
					LimitBytes: 350,
					ExpiresAt:  now.Add(time.Hour),
				},
			)
			if err := reopened.SetQuotaLimits(limits); err != nil {
				t.Fatal(err)
			}
			if left, err := reopened.Remaining("account", "replacement"); err != nil || left != 50 {
				t.Fatalf("remaining after reauthorization: %d, %v", left, err)
			}
		})
	}
}

func TestHeldTransferPreservesEmergencyEpisodeAcrossRollback(t *testing.T) {
	const emergencyBytes = 5_000_000_000
	for _, mode := range []string{"held", "completed", "restart"} {
		t.Run(mode, func(t *testing.T) {
			s, path, now, limits := fixture(t, 2*emergencyBytes)
			defer func() {
				if s != nil {
					_ = s.Close()
				}
			}()
			limits[1].UsedBytes = 1234
			limits[1].EmergencyAfter = *now
			limits[1].EmergencyBytes = emergencyBytes
			if err := s.SetQuotaLimits(limits); err != nil {
				t.Fatal(err)
			}
			old, err := s.LoadSnapshot()
			if err != nil {
				t.Fatal(err)
			}
			held, err := s.BeginTransfer(context.Background(), "account", "exit", 1024)
			if err != nil {
				t.Fatal(err)
			}
			delivered := false
			defer func() {
				if !delivered {
					held.Complete(false)
				}
			}()
			candidate := append([]QuotaLimit(nil), limits...)
			candidate[1].EmergencyAfter = now.Add(time.Hour)
			if err := s.SaveSnapshot(Snapshot{ConfirmedAt: *now, Payload: []byte(`{"candidate":true}`)}, candidate); err != nil {
				t.Fatal(err)
			}
			if mode != "held" {
				held.Complete(true)
				delivered = true
			}
			if mode == "restart" {
				if err := s.Close(); err != nil {
					t.Fatal(err)
				}
				s, err = Open(path)
				if err != nil {
					t.Fatal(err)
				}
				s.now = func() time.Time { return *now }
			}
			if err := s.RestoreSnapshot(&old, limits); err != nil {
				t.Fatal(err)
			}
			if left, err := s.Remaining("account", "exit"); err != nil || left != emergencyBytes-1024 {
				t.Fatalf("rollback renewed emergency budget: %d, %v", left, err)
			}
			// The stored baseline matters after completion as well as while held.
			// A read while held could otherwise hide the reset by counting the hold.
			if !delivered {
				held.Complete(true)
				delivered = true
				s.mu.Lock()
				err := s.flushTransfers()
				s.mu.Unlock()
				if err != nil {
					t.Fatal(err)
				}
				if left, err := s.Remaining("account", "exit"); err != nil || left != emergencyBytes-1024 {
					t.Fatalf("completion changed emergency budget: %d, %v", left, err)
				}
			}
		})
	}
}

func TestHeldTransferChargesPoolAfterAmbiguousPolicyCommit(t *testing.T) {
	for _, committed := range []bool{false, true} {
		t.Run(fmt.Sprintf("committed=%t", committed), func(t *testing.T) {
			s, path, now, limits := fixture(t, 1000)
			defer func() { _ = s.Close() }()
			held, err := s.BeginTransfer(context.Background(), "account", "exit", 300)
			if err != nil {
				t.Fatal(err)
			}
			delivered := false
			defer func() {
				if !delivered {
					held.Complete(false)
				}
			}()
			pool := ProviderPoolID("provider")
			for i := range limits {
				limits[i].PoolScope = "provider"
			}
			limits = append(
				limits,
				QuotaLimit{
					AccountID:  "account",
					ExitID:     pool,
					Scope:      "provider_pool",
					Period:     "2026-10",
					LimitBytes: 400,
					ExpiresAt:  now.Add(time.Hour),
				},
				QuotaLimit{
					ExitID:     pool,
					Scope:      "provider_pool",
					Members:    []string{"exit"},
					Period:     "2026-10",
					LimitBytes: 400,
					ExpiresAt:  now.Add(time.Hour),
				},
			)
			ambiguous := errors.New("ambiguous pool migration")
			s.update = func(fn func(*bolt.Tx) error) error {
				if err := s.db.Update(func(tx *bolt.Tx) error {
					if err := fn(tx); err != nil {
						return err
					}
					if !committed {
						return ambiguous
					}
					return nil
				}); err != nil {
					return err
				}
				return ambiguous
			}
			if err := s.SetQuotaLimits(limits); !errors.Is(err, ambiguous) {
				t.Fatal(err)
			}
			held.Complete(true)
			delivered = true
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			reopened, err := Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = reopened.Close() }()
			reopened.now = func() time.Time { return *now }
			if user, global, err := reopened.PoolUsage("account", "provider"); err != nil || user != 300 || global != 300 {
				t.Fatalf("pool charge lost after ambiguous commit: %d %d: %v", user, global, err)
			}
			if err := reopened.SetQuotaLimits(limits); err != nil {
				t.Fatal(err)
			}
			if left, err := reopened.Remaining("account", "exit"); err != nil || left != 100 {
				t.Fatalf("remaining after reopening: %d, %v", left, err)
			}
		})
	}
}

func TestReserveKeepsBaselineEstablishedByHeldTransfer(t *testing.T) {
	s, _, now, limits := fixture(t, ReservationChunk*4)
	defer func() { _ = s.Close() }()
	limits[1].EmergencyAfter = now.Add(time.Minute)
	limits[1].EmergencyBytes = ReservationChunk
	if err := s.SetQuotaLimits(limits); err != nil {
		t.Fatal(err)
	}
	prior, err := s.BeginTransfer(context.Background(), "account", "exit", ReservationChunk)
	if err != nil {
		t.Fatal(err)
	}
	prior.Complete(true)
	*now = limits[1].EmergencyAfter
	held, err := s.BeginTransfer(context.Background(), "account", "exit", ReservationChunk/4)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Complete(false)
	if n, err := s.Reserve("account", "exit", ReservationChunk/2); err != nil || n != ReservationChunk/2 {
		t.Fatalf("reserve: %d, %v", n, err)
	}
	if left, err := s.Remaining("account", "exit"); err != nil || left != ReservationChunk/4 {
		t.Fatalf("remaining after reserve: %d, %v", left, err)
	}
	if n, err := s.Reserve("account", "exit", ReservationChunk/4); err != nil || n != ReservationChunk/4 {
		t.Fatalf("remaining prepaid reserve: %d, %v", n, err)
	}
}

func TestAmbiguousJournalCommitFailsClosed(t *testing.T) {
	for _, op := range []string{"append", "ack"} {
		for _, committed := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/%t", op, committed), func(t *testing.T) {
				s, path, now, _ := fixture(t, 1000)
				batch := TrafficBatch{
					NodeID:      s.NodeID(),
					BatchID:     "batch",
					CollectedAt: *now,
					Samples:     []Sample{{AccountID: "account", ExitID: "exit", UplinkBytes: 1}},
				}
				if op == "ack" {
					if err := s.AppendBatch(batch); err != nil {
						t.Fatal(err)
					}
				}
				ambiguous := errors.New("ambiguous journal commit")
				s.update = func(fn func(*bolt.Tx) error) error {
					if committed {
						if err := s.db.Update(fn); err != nil {
							return err
						}
					} else {
						if err := s.db.Update(func(tx *bolt.Tx) error {
							if err := fn(tx); err != nil {
								return err
							}
							return ambiguous
						}); !errors.Is(err, ambiguous) {
							return err
						}
					}
					return ambiguous
				}
				var err error
				if op == "append" {
					err = s.AppendBatch(batch)
				} else {
					err = s.AckBatch(batch.BatchID)
				}
				if !errors.Is(err, ambiguous) {
					t.Fatal(err)
				}
				if _, err := s.BeginTransfer(context.Background(), "account", "exit", 1); !errors.Is(err, ErrJournalFull) {
					t.Fatalf("transfer: %v", err)
				}
				if _, err := s.Reserve("account", "exit", 1); !errors.Is(err, ambiguous) {
					t.Fatalf("reserve: %v", err)
				}
				if err := s.AckBatch(batch.BatchID); !errors.Is(err, ambiguous) {
					t.Fatalf("retry: %v", err)
				}
				if err := s.Close(); err != nil {
					t.Fatal(err)
				}
				r, err := Open(path)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = r.Close() }()
				_, size, _, err := r.PendingStats()
				if err != nil || size != r.journalSize {
					t.Fatalf("reopened size=%d cache=%d err=%v", size, r.journalSize, err)
				}
			})
		}
	}
}

func TestRemainingTracksTransfersDuringFlush(t *testing.T) {
	s, _, _, _ := fixture(t, 10000)
	defer func() { _ = s.Close() }()
	completed, err := s.BeginTransfer(context.Background(), "account", "exit", 1000)
	if err != nil {
		t.Fatal(err)
	}
	completed.Complete(true)
	held, err := s.BeginTransfer(context.Background(), "account", "exit", 2000)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Complete(false)
	check := func() {
		t.Helper()
		left, err := s.Remaining("account", "exit")
		if err != nil || left != 7000 {
			t.Fatalf("Remaining = %d, %v", left, err)
		}
		many, err := s.RemainingMany([]QuotaPair{{AccountID: "account", ExitID: "exit"}})
		if err != nil || many[0].Err != nil || many[0].Bytes != 7000 {
			t.Fatalf("RemainingMany = %v, %v", many, err)
		}
	}
	check()
	var wg sync.WaitGroup
	wg.Go(func() {
		for range 100 {
			s.mu.Lock()
			err := s.flushTransfers()
			s.mu.Unlock()
			if err != nil {
				t.Error(err)
				return
			}
		}
	})
	for range 100 {
		check()
	}
	wg.Wait()
	check()
}

func TestCloseWaitsForAdmittedTransfersAndRejectsWaiters(t *testing.T) {
	s, path, now, _ := fixture(t, MaxUncommittedTransferBytes*2)
	held, err := s.BeginTransfer(context.Background(), "account", "exit", MaxUncommittedTransferBytes)
	if err != nil {
		t.Fatal(err)
	}
	waiter := make(chan error, 1)
	go func() { _, err := s.BeginTransfer(context.Background(), "account", "exit", 1); waiter <- err }()
	closed := make(chan error, 1)
	go func() { closed <- s.Close() }()
	select {
	case err := <-waiter:
		if !errors.Is(err, boltErrors.ErrDatabaseNotOpen) {
			t.Fatalf("admission error = %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("admission not closed")
	}
	select {
	case err := <-closed:
		t.Fatalf("closed before completion: %v", err)
	default:
	}
	held.Complete(true)
	select {
	case err := <-closed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("close did not finish")
	}
	reopened, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reopened.Close() }()
	reopened.now = func() time.Time { return *now }
	left, err := reopened.Remaining("account", "exit")
	if err != nil || left != MaxUncommittedTransferBytes {
		t.Fatalf("reopened remaining = %d, %v", left, err)
	}
}

func TestHeldTransferMigratesToNewPoolWithoutWaitingForWriter(t *testing.T) {
	s, _, now, limits := fixture(t, 1000)
	defer func() { _ = s.Close() }()
	transfer, err := s.BeginTransfer(context.Background(), "account", "exit", 300)
	if err != nil {
		t.Fatal(err)
	}
	for i := range limits {
		limits[i].PoolScope = "provider"
	}
	pool := ProviderPoolID("provider")
	limits = append(
		limits,
		QuotaLimit{
			AccountID:  "account",
			ExitID:     pool,
			Scope:      "provider_pool",
			Period:     "2026-10",
			LimitBytes: 400,
			ExpiresAt:  now.Add(time.Hour),
		},
		QuotaLimit{
			ExitID:     pool,
			Scope:      "provider_pool",
			Members:    []string{"exit"},
			Period:     "2026-10",
			LimitBytes: 400,
			ExpiresAt:  now.Add(time.Hour),
		},
	)
	updated := make(chan error, 1)
	go func() { updated <- s.SetQuotaLimits(limits) }()
	select {
	case err := <-updated:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("policy update waited for held writer")
	}
	left, err := s.Remaining("account", "exit")
	if err != nil || left != 100 {
		t.Fatalf("held pool remaining = %d, %v", left, err)
	}
	if _, err := s.BeginTransfer(context.Background(), "account", "exit", 101); !errors.Is(err, ErrQuota) {
		t.Fatalf("pool overspend: %v", err)
	}
	transfer.Complete(true)
	s.mu.Lock()
	err = s.flushTransfers()
	s.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	user, global, err := s.PoolUsage("account", "provider")
	if err != nil || user != 300 || global != 300 {
		t.Fatalf("pool charges = %d, %d, %v", user, global, err)
	}
}

func TestReserveAndTransfersShareQuota(t *testing.T) {
	s, _, _, _ := fixture(t, 1000)
	defer func() { _ = s.Close() }()
	held, err := s.BeginTransfer(context.Background(), "account", "exit", 400)
	if err != nil {
		t.Fatal(err)
	}
	completed, err := s.BeginTransfer(context.Background(), "account", "exit", 200)
	if err != nil {
		t.Fatal(err)
	}
	completed.Complete(true)
	n, err := s.Reserve("account", "exit", 1000)
	if err != nil || n != 400 {
		t.Fatalf("reserve = %d, %v", n, err)
	}
	if _, err := s.BeginTransfer(context.Background(), "account", "exit", 1); !errors.Is(err, ErrQuota) {
		t.Fatalf("overspend: %v", err)
	}
	held.Complete(true)
	s.mu.Lock()
	err = s.flushTransfers()
	s.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	left, err := s.Remaining("account", "exit")
	if err != nil || left != 0 {
		t.Fatalf("remaining = %d, %v", left, err)
	}
}

func TestConcurrentReserveAndTransferDoNotOverspend(t *testing.T) {
	for range 30 {
		s, _, _, _ := fixture(t, 1000)
		start := make(chan struct{})
		var wg sync.WaitGroup
		var reserved int64
		var transfer Transfer
		var transferErr error
		wg.Go(func() { <-start; reserved, _ = s.Reserve("account", "exit", 700) })
		wg.Go(func() { <-start; transfer, transferErr = s.BeginTransfer(context.Background(), "account", "exit", 700) })
		close(start)
		wg.Wait()
		if transferErr == nil {
			if reserved+700 > 1000 {
				t.Fatalf("overspend: reserve=%d", reserved)
			}
			transfer.Complete(true)
		} else if !errors.Is(transferErr, ErrQuota) {
			t.Fatal(transferErr)
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestCloseRetainsPendingAfterFlushFailure(t *testing.T) {
	s, _, _, _ := fixture(t, ReservationChunk*2)
	if _, err := s.Reserve("account", "exit", 1); err != nil {
		t.Fatal(err)
	}
	transfer, err := s.BeginTransfer(context.Background(), "account", "exit", 100)
	if err != nil {
		t.Fatal(err)
	}
	transfer.Complete(true)
	a := s.transfers
	a.mu.Lock()
	a.completed["missing"] = 1
	a.mu.Unlock()
	if err := s.Close(); err == nil {
		t.Fatal("expected flush failure")
	}
	if n, err := s.Reserve("account", "exit", 1); n != 0 || !errors.Is(err, boltErrors.ErrDatabaseNotOpen) {
		t.Errorf("reserve after failed close = %d, %v", n, err)
	}
	a.mu.Lock()
	delete(a.completed, "missing")
	a.mu.Unlock()
	if err := s.Close(); err != nil {
		t.Fatalf("retry close: %v", err)
	}
}

func TestReserveRejectedWhileCloseWaits(t *testing.T) {
	s, _, _, _ := fixture(t, ReservationChunk*2)
	if _, err := s.Reserve("account", "exit", 1); err != nil {
		t.Fatal(err)
	}
	held, err := s.BeginTransfer(context.Background(), "account", "exit", 1)
	if err != nil {
		t.Fatal(err)
	}
	closed := make(chan error, 1)
	go func() { closed <- s.Close() }()
	<-s.transfers.stop
	n, reserveErr := s.Reserve("account", "exit", 1)
	held.Complete(false)
	if err := <-closed; err != nil {
		t.Fatal(err)
	}
	if n != 0 || !errors.Is(reserveErr, boltErrors.ErrDatabaseNotOpen) {
		t.Fatalf("reserve while closing = %d, %v", n, reserveErr)
	}
}

func TestAdmissionsWaitForPolicyCommit(t *testing.T) {
	s, _, _, limits := fixture(t, 1000)
	defer func() { _ = s.Close() }()
	for i := range limits {
		limits[i].LimitBytes = 0
	}
	tx, err := s.db.Begin(true)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if tx != nil {
			_ = tx.Rollback()
		}
	}()
	updated := make(chan error, 1)
	go func() { updated <- s.SetQuotaLimits(limits) }()
	deadline := time.Now().Add(time.Second)
	for s.transfers.mu.TryLock() {
		s.transfers.mu.Unlock()
		if time.Now().After(deadline) {
			t.Fatal("policy update did not start")
		}
		runtime.Gosched()
	}
	admitted := make(chan error, 1)
	go func() {
		tr, err := s.BeginTransfer(context.Background(), "account", "exit", 1)
		if err == nil {
			tr.Complete(false)
		}
		admitted <- err
	}()
	select {
	case err := <-admitted:
		t.Fatalf("admission during policy commit: %v", err)
	default:
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	tx = nil
	if err := <-updated; err != nil {
		t.Fatal(err)
	}
	if err := <-admitted; !errors.Is(err, ErrQuota) {
		t.Fatalf("admission after commit: %v", err)
	}
}
