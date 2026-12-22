package runtimestate

import (
	"errors"

	bolt "go.etcd.io/bbolt"
)

// ValidateJournal checks stored batches using the relay's journal decoder and
// rejects nested batch-input buckets that would break startup or acknowledgement,
// without creating buckets, changing the journal, or starting runtime workers.
func ValidateJournal(tx *bolt.Tx) error {
	meta, batches := tx.Bucket(metaBucket), tx.Bucket(batchBucket)
	if meta == nil || batches == nil {
		return errors.New("runtime journal buckets missing")
	}
	node := string(meta.Get([]byte("node_id")))
	if node == "" {
		return errors.New("runtime journal node identity missing")
	}
	if inputs := tx.Bucket(batchInputBucket); inputs != nil {
		if err := inputs.ForEach(func(_, v []byte) error {
			if v == nil {
				return errors.New("nested batch_inputs bucket")
			}
			return nil
		}); err != nil {
			return err
		}
	}
	return batches.ForEach(func(k, v []byte) error {
		_, err := decodeJournalBatch(k, v, node)
		return err
	})
}
