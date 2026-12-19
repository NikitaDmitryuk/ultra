package runtimestate

import (
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	bolt "go.etcd.io/bbolt"
)

func TestPoolMigrationUsesMaxPerHistoricalOwnerExit(t *testing.T) {
	s, _, now, _ := fixture(t, 1000)
	defer func() { _ = s.Close() }()
	limits := []QuotaLimit{
		{AccountID: "account", ExitID: "a", Period: "2026-10", UsedBytes: 50, LimitBytes: 1000, ExpiresAt: now.Add(time.Hour)},
		{AccountID: "account", ExitID: "b", Period: "2026-10", UsedBytes: 100, LimitBytes: 1000, ExpiresAt: now.Add(time.Hour)},
		{ExitID: "a", Period: "2026-10", UsedBytes: 50, LimitBytes: 1000, ExpiresAt: now.Add(time.Hour)},
		{ExitID: "b", Period: "2026-10", UsedBytes: 100, LimitBytes: 1000, ExpiresAt: now.Add(time.Hour)},
	}
	if err := s.SetQuotaLimits(limits); err != nil {
		t.Fatal(err)
	}
	pool := ProviderPoolID("vultr")
	migrated := []QuotaLimit{
		{
			AccountID:  "account",
			ExitID:     "a",
			PoolScope:  "vultr",
			Period:     "2026-10",
			UsedBytes:  100,
			LimitBytes: 100,
		}, // removed route: deliberately expired
		{AccountID: "account", ExitID: "b", PoolScope: "vultr", Period: "2026-10", LimitBytes: 1000, ExpiresAt: now.Add(time.Hour)},
		{ExitID: "b", PoolScope: "vultr", Period: "2026-10", LimitBytes: 1000, ExpiresAt: now.Add(time.Hour)},
		{
			AccountID:  "account",
			ExitID:     pool,
			Scope:      "provider_pool",
			Period:     "2026-10",
			UsedBytes:  100,
			LimitBytes: 300,
			ExpiresAt:  now.Add(time.Hour),
		},
		{
			ExitID:     pool,
			Scope:      "provider_pool",
			Members:    []string{"a", "b"},
			Period:     "2026-10",
			UsedBytes:  100,
			LimitBytes: 300,
			ExpiresAt:  now.Add(time.Hour),
		},
	}
	if err := s.SetQuotaLimits(migrated); err != nil {
		t.Fatal(err)
	}
	user, global, err := s.PoolUsage("account", "vultr")
	if err != nil || user != 200 || global != 200 {
		t.Fatal("historical spend refunded", user, global, err)
	}
	if left, err := s.Remaining("account", "b"); err != nil || left != 100 {
		t.Fatal(left, err)
	}
	if _, err := s.Remaining("account", "a"); !errors.Is(err, ErrExpired) {
		t.Fatal("deleted route authorized", err)
	}
	if err := s.AppendBatch(TrafficBatch{BatchID: uuid.NewString(), NodeID: s.NodeID(), CollectedAt: *now}); err != nil {
		t.Fatal(err)
	}
	batches, err := s.PendingBatches(0)
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range batches {
		for _, sample := range b.Samples {
			if sample.ExitID == pool {
				t.Fatal("virtual pool sent as traffic")
			}
		}
	}
}

func TestExpiredPoolRowRevokesPrepaidFastPath(t *testing.T) {
	s, _, now, _ := fixture(t, ReservationChunk*2)
	defer func() { _ = s.Close() }()
	pool := ProviderPoolID("provider")
	limits := []QuotaLimit{
		{
			AccountID:  "account",
			ExitID:     "exit",
			PoolScope:  "provider",
			Period:     "2026-10",
			LimitBytes: ReservationChunk * 2,
			ExpiresAt:  now.Add(time.Hour),
		},
		{ExitID: "exit", PoolScope: "provider", Period: "2026-10", LimitBytes: ReservationChunk * 2, ExpiresAt: now.Add(time.Hour)},
		{
			AccountID:  "account",
			ExitID:     pool,
			Scope:      "provider_pool",
			Period:     "2026-10",
			LimitBytes: ReservationChunk * 2,
			ExpiresAt:  now.Add(30 * time.Second),
		},
		{
			ExitID:     pool,
			Scope:      "provider_pool",
			Members:    []string{"exit"},
			Period:     "2026-10",
			LimitBytes: ReservationChunk * 2,
			ExpiresAt:  now.Add(time.Hour),
		},
	}
	if err := s.SaveSnapshot(Snapshot{Revision: 2, ConfirmedAt: *now, Payload: []byte(`{}`)}, limits); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Reserve("account", "exit", 1); err != nil {
		t.Fatal(err)
	}
	*now = now.Add(31 * time.Second)
	if n, err := s.Reserve("account", "exit", 1); !errors.Is(err, ErrExpired) || n != 0 {
		t.Fatalf("prepaid credit bypassed naturally expired pool row: %d %v", n, err)
	}
}

func TestRemainingManyMatchesIndividualReadsWithSharedProviderPool(t *testing.T) {
	s, _, now, _ := fixture(t, ReservationChunk*10)
	defer func() { _ = s.Close() }()
	pool := ProviderPoolID("vultr")
	limits := []QuotaLimit{{
		ExitID: pool, Scope: "provider_pool", Members: []string{"a", "b"},
		Period: "2026-10", LimitBytes: ReservationChunk * 3, ExpiresAt: now.Add(time.Hour),
	}}
	for _, account := range []string{"one", "two"} {
		limits = append(limits, QuotaLimit{
			AccountID: account, ExitID: pool, Scope: "provider_pool", Period: "2026-10",
			LimitBytes: ReservationChunk * 2, ExpiresAt: now.Add(time.Hour),
		})
		for _, exit := range []string{"a", "b"} {
			limits = append(limits, QuotaLimit{
				AccountID: account, ExitID: exit, PoolScope: "vultr", Period: "2026-10",
				LimitBytes: ReservationChunk * 8, ExpiresAt: now.Add(time.Hour),
			})
			limits = append(limits, QuotaLimit{
				ExitID: exit, PoolScope: "vultr", Period: "2026-10",
				LimitBytes: ReservationChunk * 8, ExpiresAt: now.Add(time.Hour),
			})
		}
	}
	if err := s.SaveSnapshot(Snapshot{Revision: 2, ConfirmedAt: *now, Payload: []byte(`{}`)}, limits); err != nil {
		t.Fatal(err)
	}
	pairs := []QuotaPair{
		{AccountID: "one", ExitID: "a"},
		{AccountID: "two", ExitID: "a"},
		{AccountID: "one", ExitID: "b"},
		{AccountID: "one", ExitID: "a"},
	}
	got, err := s.RemainingMany(pairs)
	if err != nil {
		t.Fatal(err)
	}
	for i, pair := range pairs {
		want, wantErr := s.Remaining(pair.AccountID, pair.ExitID)
		if got[i].Bytes != want || !errors.Is(got[i].Err, wantErr) || (got[i].Err == nil) != (wantErr == nil) {
			t.Fatalf("RemainingMany[%d]=(%d,%v), Remaining=(%d,%v)", i, got[i].Bytes, got[i].Err, want, wantErr)
		}
	}
}

func TestRemainingManyIsolatesQuotaRowFailureAndFailsClosedOnTransactionError(t *testing.T) {
	s, _, now, _ := fixture(t, 1000)
	limits := []QuotaLimit{
		{AccountID: "broken", ExitID: "exit", Period: "2026-10", LimitBytes: 1000, ExpiresAt: now.Add(time.Hour)},
		{AccountID: "healthy", ExitID: "exit", Period: "2026-10", LimitBytes: 1000, ExpiresAt: now.Add(time.Hour)},
		{ExitID: "exit", Period: "2026-10", LimitBytes: 1000, ExpiresAt: now.Add(time.Hour)},
	}
	if err := s.SaveSnapshot(Snapshot{Revision: 2, ConfirmedAt: *now, Payload: []byte(`{}`)}, limits); err != nil {
		t.Fatal(err)
	}
	if err := s.db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(quotaBucket).Put([]byte(quotaKey("broken", "exit", "2026-10")), []byte("{"))
	}); err != nil {
		t.Fatal(err)
	}
	got, err := s.RemainingMany([]QuotaPair{{AccountID: "broken", ExitID: "exit"}, {AccountID: "healthy", ExitID: "exit"}})
	if err != nil {
		t.Fatal(err)
	}
	if got[0].Err == nil || got[1].Err != nil || got[1].Bytes != 1000 {
		t.Fatalf("row errors were not isolated: %#v", got)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	failed, viewErr := s.RemainingMany([]QuotaPair{{AccountID: "healthy", ExitID: "exit"}, {AccountID: "broken", ExitID: "exit"}})
	if viewErr == nil || len(failed) != 2 || failed[0].Err == nil || failed[1].Err == nil {
		t.Fatalf("transaction failure did not fail all pairs: %#v, %v", failed, viewErr)
	}
}

func TestFiveClientsAcrossExitsShareOnePool(t *testing.T) {
	s, _, now, _ := fixture(t, ReservationChunk*10)
	defer func() { _ = s.Close() }()
	pool := ProviderPoolID("vultr")
	limits := []QuotaLimit{
		{
			ExitID:     pool,
			Scope:      "provider_pool",
			Members:    []string{"a", "b"},
			Period:     "2026-10",
			LimitBytes: ReservationChunk * 3,
			ExpiresAt:  now.Add(time.Hour),
		},
	}
	for _, exit := range []string{"a", "b"} {
		limits = append(
			limits,
			QuotaLimit{
				ExitID:     exit,
				PoolScope:  "vultr",
				Period:     "2026-10",
				LimitBytes: ReservationChunk * 10,
				ExpiresAt:  now.Add(time.Hour),
			},
		)
	}
	for _, owner := range []string{"1", "2", "3", "4", "5"} {
		limits = append(
			limits,
			QuotaLimit{
				AccountID:  owner,
				ExitID:     pool,
				Scope:      "provider_pool",
				Period:     "2026-10",
				LimitBytes: ReservationChunk * 10,
				ExpiresAt:  now.Add(time.Hour),
			},
		)
		for _, exit := range []string{"a", "b"} {
			limits = append(
				limits,
				QuotaLimit{
					AccountID:  owner,
					ExitID:     exit,
					PoolScope:  "vultr",
					Period:     "2026-10",
					LimitBytes: ReservationChunk * 10,
					ExpiresAt:  now.Add(time.Hour),
				},
			)
		}
	}
	if err := s.SetQuotaLimits(limits); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	var total int64
	for _, owner := range []string{"1", "2", "3", "4", "5"} {
		wg.Go(func() {
			for i := range 1024 {
				exit := []string{"a", "b"}[i%2]
				n, err := s.Reserve(owner, exit, 1024)
				if err != nil && !errors.Is(err, ErrQuota) {
					t.Error(err)
				}
				mu.Lock()
				total += n
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	if total != ReservationChunk*3 {
		t.Fatal("shared pool multiplied by clients/exits", total)
	}
	for _, exit := range []string{"a", "b"} {
		if n, err := s.Reserve("1", exit, 1); n != 0 || !errors.Is(err, ErrQuota) {
			t.Fatal("exhausted pool allowed traffic", n, err)
		}
	}
}

func TestPoolPersonalLimitCannotResetWithNewExitOrRestart(t *testing.T) {
	s, path, now, _ := fixture(t, ReservationChunk)
	pool := ProviderPoolID("vultr")
	limits := []QuotaLimit{
		{
			ExitID:     pool,
			Scope:      "provider_pool",
			Members:    []string{"exit", "replacement"},
			Period:     "2026-10",
			LimitBytes: ReservationChunk * 10,
			ExpiresAt:  now.Add(time.Hour),
		},
		{
			AccountID:  "account",
			ExitID:     pool,
			Scope:      "provider_pool",
			Period:     "2026-10",
			LimitBytes: ReservationChunk,
			ExpiresAt:  now.Add(time.Hour),
		},
	}
	for _, exit := range []string{"exit", "replacement"} {
		for _, account := range []string{"", "account"} {
			limits = append(
				limits,
				QuotaLimit{
					ExitID:     exit,
					AccountID:  account,
					PoolScope:  "vultr",
					Period:     "2026-10",
					LimitBytes: ReservationChunk * 10,
					ExpiresAt:  now.Add(time.Hour),
				},
			)
		}
	}
	if err := s.SetQuotaLimits(limits); err != nil {
		t.Fatal(err)
	}
	if n, err := s.Reserve("account", "exit", 1); n != 1 || err != nil {
		t.Fatal(n, err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	s.now = func() time.Time { return *now }
	if err = s.SetQuotaLimits(limits); err != nil {
		t.Fatal(err)
	}
	if n, err := s.Reserve("account", "replacement", 1); n != 0 || !errors.Is(err, ErrQuota) {
		t.Fatal("replacement refunded durable reservation", n, err)
	}
}
