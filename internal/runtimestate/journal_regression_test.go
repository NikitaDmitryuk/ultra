package runtimestate

import (
	"context"
	"encoding/binary"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	bolt "go.etcd.io/bbolt"
)

func TestAppendBatchFlushesTransferBeforeJournalWithHeldWriter(t *testing.T) {
	s, path, now, _ := fixture(t, 1000)
	tr, err := s.BeginTransfer(context.Background(), "account", "exit", 100)
	if err != nil {
		t.Fatal(err)
	}
	s.transfers.mu.Lock()
	s.transfers.closing = true
	close(s.transfers.stop)
	s.transfers.mu.Unlock()
	<-s.transfers.done
	tr.Complete(true)
	writer, err := s.db.Begin(true)
	if err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{})
	proceed := make(chan struct{})
	done := make(chan error, 1)
	completed := false
	var release sync.Once
	defer func() {
		release.Do(func() { close(proceed) })
		_ = writer.Rollback()
		if !completed {
			state := s
			go func() { _ = errors.Join(<-done, state.Close()) }()
			return
		}
		if s != nil {
			_ = s.Close()
		}
	}()
	flushed := make(chan struct{})
	s.transfers.mu.Lock()
	s.transfers.update = func(fn func(*bolt.Tx) error) error {
		close(started)
		<-proceed
		err := s.db.Update(fn)
		if err == nil {
			close(flushed)
		}
		return err
	}
	s.transfers.mu.Unlock()
	s.update = func(fn func(*bolt.Tx) error) error {
		select {
		case <-flushed:
		default:
			return errors.New("journal update preceded transfer flush")
		}
		return s.db.Update(fn)
	}
	batch := TrafficBatch{NodeID: s.NodeID(), BatchID: uuid.NewString(), CollectedAt: *now}
	go func() { done <- s.AppendBatch(batch) }()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("transfer flush did not reach writer")
	}
	// The hook gates entry to Update; it does not prove bbolt has blocked on the lock.
	release.Do(func() { close(proceed) })
	if err := writer.Rollback(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		completed = true
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("append did not finish after writer released")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = nil
	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	s.now = func() time.Time { return *now }
	pending, err := s.PendingBatches(10)
	if err != nil || len(pending) != 1 || pending[0].BatchID != batch.BatchID || len(pending[0].Samples) != 1 ||
		pending[0].Samples[0].ChargeTotalBytes != 100 {
		t.Fatalf("reopened batch: %+v, %v", pending, err)
	}
	left, err := s.Remaining("account", "exit")
	if err != nil || left != 900 {
		t.Fatalf("remaining: %d, %v", left, err)
	}
}

func TestAppendBatchRollbackAndRetryAfterReopen(t *testing.T) {
	s, path, now, _ := fixture(t, ReservationChunk*2)
	defer func() { _ = s.Close() }()
	if _, err := s.Reserve("account", "exit", ReservationChunk); err != nil {
		t.Fatal(err)
	}
	previous := TrafficBatch{NodeID: s.NodeID(), BatchID: uuid.NewString(), CollectedAt: *now}
	if err := s.AppendBatch(previous); err != nil {
		t.Fatal(err)
	}
	if err := s.AckBatch(previous.BatchID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Reserve("account", "exit", ReservationChunk); err != nil {
		t.Fatal(err)
	}
	key := []byte(quotaKey("account", "exit", "2026-10"))
	batch := TrafficBatch{NodeID: s.NodeID(), BatchID: uuid.NewString(), CollectedAt: *now}
	injected := errors.New("rollback after batch mutation")
	s.update = func(fn func(*bolt.Tx) error) error {
		return s.db.Update(func(tx *bolt.Tx) error {
			if err := fn(tx); err != nil {
				return err
			}
			watermark := tx.Bucket(chargeWatermarkBucket).Get(key)
			if tx.Bucket(batchBucket).Get([]byte(batch.BatchID)) == nil || len(watermark) != 8 ||
				binary.BigEndian.Uint64(watermark) != uint64(ReservationChunk*2) {
				return errors.New("batch and watermark not written before rollback")
			}
			return injected
		})
	}
	if err := s.AppendBatch(batch); !errors.Is(err, injected) {
		t.Fatalf("append: %v", err)
	}
	if err := s.Close(); err != nil && !errors.Is(err, injected) {
		t.Fatal(err)
	}
	var err error
	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	s.now = func() time.Time { return *now }
	if err := s.db.View(func(tx *bolt.Tx) error {
		watermark := tx.Bucket(chargeWatermarkBucket).Get(key)
		if tx.Bucket(batchBucket).Get([]byte(batch.BatchID)) != nil || tx.Bucket(batchInputBucket).Get([]byte(batch.BatchID)) != nil || len(watermark) != 8 || binary.BigEndian.Uint64(watermark) != uint64(ReservationChunk) {
			return errors.New("rolled-back journal state persisted")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.AppendBatch(batch); err != nil {
		t.Fatal(err)
	}
	pending, err := s.PendingBatches(10)
	if err != nil || len(pending) != 1 || pending[0].BatchID != batch.BatchID || len(pending[0].Samples) != 1 ||
		pending[0].Samples[0].ChargeTotalBytes != ReservationChunk*2 {
		t.Fatalf("retry batch: %+v, %v", pending, err)
	}
	if err := s.AppendBatch(batch); err != nil {
		t.Fatal(err)
	}
	if err := s.AckBatch(batch.BatchID); err != nil {
		t.Fatal(err)
	}
	batch.BatchID = uuid.NewString()
	if err := s.AppendBatch(batch); err != nil {
		t.Fatal(err)
	}
	pending, err = s.PendingBatches(10)
	if err != nil || len(pending) != 0 {
		t.Fatalf("idle append after retry: %+v, %v", pending, err)
	}
}
