package runtimestate

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func benchmarkStore(b *testing.B) *Store {
	return benchmarkStoreWithPayload(b, []byte(`{}`))
}

func benchmarkStoreWithPayload(b *testing.B, payload []byte) *Store {
	b.Helper()
	store, err := Open(filepath.Join(b.TempDir(), "state.db"))
	if err != nil {
		b.Fatal(err)
	}
	now := time.Now().UTC()
	quota := []QuotaLimit{
		{AccountID: "account", ExitID: "exit", Period: now.Format("2006-01"), LimitBytes: 1 << 40, ExpiresAt: now.Add(24 * time.Hour)},
		{ExitID: "exit", Period: now.Format("2006-01"), LimitBytes: 1 << 40, ExpiresAt: now.Add(24 * time.Hour)},
	}
	if err := store.SaveSnapshot(Snapshot{Revision: 1, ConfirmedAt: now, Payload: payload}, quota); err != nil {
		_ = store.Close()
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = store.Close() })
	return store
}

// BenchmarkReserveSnapshotPayload confirms that the prepaid hot path does not
// scale with the serialized runtime snapshot size.
func BenchmarkReserveSnapshotPayload(b *testing.B) {
	for _, tc := range []struct {
		name string
		size int
	}{{"1KiB", 1 << 10}, {"100KiB", 100 << 10}, {"1MiB", 1 << 20}} {
		b.Run(tc.name, func(b *testing.B) {
			payload, err := json.Marshal(strings.Repeat("x", tc.size))
			if err != nil {
				b.Fatal(err)
			}
			store := benchmarkStoreWithPayload(b, payload)
			if _, err := store.Reserve("account", "exit", ReservationChunk/2); err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if _, err := store.Reserve("account", "exit", 16*1024); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkValidateAuthorizationQuotaCount(b *testing.B) {
	for _, count := range []int{1, 100, 1000} {
		b.Run(fmt.Sprintf("%d_accounts", count), func(b *testing.B) {
			store, err := Open(filepath.Join(b.TempDir(), "state.db"))
			if err != nil {
				b.Fatal(err)
			}
			now := time.Now().UTC()
			period := now.Format("2006-01")
			limits := make([]QuotaLimit, 0, count+1)
			for i := 0; i < count; i++ {
				limits = append(limits, QuotaLimit{AccountID: fmt.Sprintf("account-%d", i), ExitID: "exit", Period: period,
					LimitBytes: 1 << 40, ExpiresAt: now.Add(24 * time.Hour)})
			}
			limits = append(limits, QuotaLimit{ExitID: "exit", Period: period, LimitBytes: int64(count) << 40,
				ExpiresAt: now.Add(24 * time.Hour)})
			if err := store.SaveSnapshot(Snapshot{Revision: 1, ConfirmedAt: now, Payload: []byte(`{}`)}, limits); err != nil {
				_ = store.Close()
				b.Fatal(err)
			}
			b.Cleanup(func() { _ = store.Close() })
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if err := store.ValidateAuthorization("account-0"); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// BenchmarkReserveAmortizedCredit measures the warm prepaid path with 16 KiB
// buffer requests. bbolt work occurs only when a new durable chunk is needed.
func BenchmarkReserveAmortizedCredit(b *testing.B) {
	store := benchmarkStore(b)
	if _, err := store.Reserve("account", "exit", ReservationChunk/2); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := store.Reserve("account", "exit", 16*1024); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkReserveAmortizedCreditParallel measures the same path under
// concurrent callers, including periodic synchronous bbolt updates.
func BenchmarkReserveAmortizedCreditParallel(b *testing.B) {
	store := benchmarkStore(b)
	if _, err := store.Reserve("account", "exit", ReservationChunk/2); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if _, err := store.Reserve("account", "exit", 16*1024); err != nil {
				b.Error(err)
				return
			}
		}
	})
}

func BenchmarkTransferParallel(b *testing.B) {
	for _, tc := range []struct {
		name   string
		noSync bool
	}{{"durable", false}, {"no_sync_unsafe", true}} {
		b.Run(tc.name, func(b *testing.B) {
			store := benchmarkStore(b)
			store.db.NoSync = tc.noSync
			ctx := context.Background()
			b.SetBytes(16 * 1024)
			b.ReportAllocs()
			b.ResetTimer()
			b.RunParallel(func(pb *testing.PB) {
				for pb.Next() {
					transfer, err := store.BeginTransfer(ctx, "account", "exit", 16*1024)
					if err != nil {
						b.Error(err)
						return
					}
					transfer.Complete(true)
				}
			})
		})
	}
}

// BenchmarkReserveDurableChunk includes synchronous bbolt updates when the
// previous reservation credit has been fully consumed by the buffer request.
func BenchmarkReserveDurableChunk(b *testing.B) {
	store := benchmarkStore(b)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := store.Reserve("account", "exit", ReservationChunk); err != nil {
			b.Fatal(err)
		}
	}
}
