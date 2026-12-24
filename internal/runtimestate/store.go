// Package runtimestate owns the relay's single-writer, crash-consistent local state.
// PostgreSQL remains authoritative for access; this store bounds disconnected use.
package runtimestate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	bolt "go.etcd.io/bbolt"
	boltErrors "go.etcd.io/bbolt/errors"
)

const ReservationChunk int64 = 256 * 1024
const SnapshotTTL = 24 * time.Hour
const MaxPendingBytes = 128 * 1024 * 1024

var ErrQuota = errors.New("runtime quota exhausted or unavailable")
var ErrExpired = errors.New("runtime authorization expired")
var ErrNoSnapshot = errors.New("runtime snapshot unavailable")
var ErrJournalFull = errors.New("runtime traffic journal full")

type Snapshot struct {
	Revision    uint64          `json:"revision"`
	ConfirmedAt time.Time       `json:"confirmed_at"`
	Payload     json.RawMessage `json:"payload"`
}

// ProviderPoolID is an internal quota key, never a physical traffic destination.
func ProviderPoolID(scope string) string { return "@pool:" + scope }

type QuotaLimit struct {
	ChargeOnly     bool      `json:"charge_only,omitempty"`
	Scope          string    `json:"scope,omitempty"`
	PoolScope      string    `json:"pool_scope,omitempty"`
	Members        []string  `json:"members,omitempty"`
	AccountID      string    `json:"account_id"`
	ExitID         string    `json:"exit_id"`
	Period         string    `json:"period"`
	LimitBytes     int64     `json:"limit_bytes"`
	UsedBytes      int64     `json:"used_bytes"`
	ExpiresAt      time.Time `json:"expires_at"`
	EmergencyAfter time.Time `json:"emergency_after,omitempty"`
	EmergencyBytes int64     `json:"emergency_bytes,omitempty"`
}
type Sample struct {
	AccountID        string `json:"account_id"`
	ExitID           string `json:"exit_id"`
	ExitTag          string `json:"exit_tag"`
	Period           string `json:"period"`
	UplinkBytes      int64  `json:"uplink_bytes"`
	DownlinkBytes    int64  `json:"downlink_bytes"`
	ChargeTotalBytes int64  `json:"charge_total_bytes"`
	// CollectedAt is the latest admission time in the measured hour (V2 only).
	CollectedAt      time.Time `json:"collected_at,omitempty"`
	collectedAtField bool
	collectedAtNull  bool
}

// MarshalJSON keeps the byte representation of pre-admission-time samples
// unchanged. encoding/json does not omit a zero time.Time with omitempty, so a
// plain struct tag would change the digest of every old journal batch after a
// decode/re-encode during replay.
func (s Sample) MarshalJSON() ([]byte, error) {
	type encodedSample struct {
		AccountID        string          `json:"account_id"`
		ExitID           string          `json:"exit_id"`
		ExitTag          string          `json:"exit_tag"`
		Period           string          `json:"period"`
		UplinkBytes      int64           `json:"uplink_bytes"`
		DownlinkBytes    int64           `json:"downlink_bytes"`
		ChargeTotalBytes int64           `json:"charge_total_bytes"`
		CollectedAt      json.RawMessage `json:"collected_at,omitempty"`
	}
	var admittedAt json.RawMessage
	if s.collectedAtNull {
		admittedAt = json.RawMessage("null")
	} else if !s.CollectedAt.IsZero() || s.collectedAtField {
		var err error
		admittedAt, err = json.Marshal(s.CollectedAt)
		if err != nil {
			return nil, err
		}
	}
	return json.Marshal(encodedSample{
		AccountID: s.AccountID, ExitID: s.ExitID, ExitTag: s.ExitTag,
		Period: s.Period, UplinkBytes: s.UplinkBytes, DownlinkBytes: s.DownlinkBytes,
		ChargeTotalBytes: s.ChargeTotalBytes, CollectedAt: admittedAt,
	})
}

func (s *Sample) UnmarshalJSON(data []byte) error {
	type decodedSample struct {
		AccountID        string     `json:"account_id"`
		ExitID           string     `json:"exit_id"`
		ExitTag          string     `json:"exit_tag"`
		Period           string     `json:"period"`
		UplinkBytes      int64      `json:"uplink_bytes"`
		DownlinkBytes    int64      `json:"downlink_bytes"`
		ChargeTotalBytes int64      `json:"charge_total_bytes"`
		CollectedAt      *time.Time `json:"collected_at"`
	}
	var decoded decodedSample
	if err := json.Unmarshal(data, &decoded); err != nil {
		return err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return err
	}
	s.AccountID, s.ExitID, s.ExitTag, s.Period = decoded.AccountID, decoded.ExitID, decoded.ExitTag, decoded.Period
	s.UplinkBytes, s.DownlinkBytes, s.ChargeTotalBytes = decoded.UplinkBytes, decoded.DownlinkBytes, decoded.ChargeTotalBytes
	s.CollectedAt = time.Time{}
	s.collectedAtField = false
	s.collectedAtNull = false
	if decoded.CollectedAt != nil {
		s.CollectedAt = *decoded.CollectedAt
	}
	if raw, ok := fields["collected_at"]; ok {
		s.collectedAtField = true
		s.collectedAtNull = string(raw) == "null"
	}
	return nil
}

type TrafficBatch struct {
	Version     int       `json:"version"`
	NodeID      string    `json:"node_id"`
	BatchID     string    `json:"batch_id"`
	CollectedAt time.Time `json:"collected_at"`
	Samples     []Sample  `json:"samples"`
}

const (
	TrafficBatchV1 = 1
	TrafficBatchV2 = 2
)

func (b TrafficBatch) Validate() error {
	if b.Version != TrafficBatchV1 && b.Version != TrafficBatchV2 {
		return fmt.Errorf("unsupported traffic batch version %d", b.Version)
	}
	if b.BatchID == "" || b.NodeID == "" || b.CollectedAt.IsZero() {
		return errors.New("invalid traffic batch envelope")
	}
	for _, s := range b.Samples {
		if s.AccountID == "" || strings.HasPrefix(s.ExitID, "@pool:") || strings.ContainsRune(s.ExitID, 0) ||
			strings.ContainsRune(s.ExitTag, 0) ||
			s.UplinkBytes < 0 ||
			s.DownlinkBytes < 0 ||
			s.ChargeTotalBytes < 0 {
			return errors.New("invalid traffic sample")
		}
		if s.Period != "" {
			if period, err := time.Parse("2006-01", s.Period); err != nil || period.Format("2006-01") != s.Period {
				return errors.New("invalid traffic sample period")
			}
		}
		hasTime := s.collectedAtField || !s.CollectedAt.IsZero()
		if b.Version == TrafficBatchV1 {
			if hasTime {
				return errors.New("traffic batch V1 cannot contain sample collected_at")
			}
			continue
		}
		measured := s.UplinkBytes != 0 || s.DownlinkBytes != 0
		if measured != hasTime || (hasTime && (s.CollectedAt.IsZero() || s.Period != s.CollectedAt.UTC().Format("2006-01"))) {
			return errors.New("invalid traffic batch V2 sample admission time or period")
		}
	}
	return nil
}

func decodeJournalBatch(k, raw []byte, node string) (TrafficBatch, error) {
	var b TrafficBatch
	if err := json.Unmarshal(raw, &b); err != nil {
		return TrafficBatch{}, fmt.Errorf("decode traffic journal: %w", err)
	}
	if err := b.Validate(); err != nil {
		return TrafficBatch{}, err
	}
	canonical, err := json.Marshal(b)
	if err != nil {
		return TrafficBatch{}, err
	}
	if string(k) != b.BatchID || node != b.NodeID || !bytes.Equal(raw, canonical) {
		return TrafficBatch{}, errors.New("traffic journal envelope or digest encoding mismatch")
	}
	return b, nil
}

type quotaState struct {
	QuotaLimit
	Spent             int64  `json:"spent"`
	EmergencyBaseline *int64 `json:"emergency_baseline,omitempty"`
}
type quotaAuthorizationKey struct {
	account string
	period  string
}
type Store struct {
	mu sync.Mutex
	db *bolt.DB
	// snapshotConfirmedAt caches only the lease timestamp. Runtime Snapshot
	// payloads can be large and are immutable between Save/Restore commits; they
	// must not be decoded for every quota reservation on a data buffer.
	snapshotConfirmedAt time.Time
	snapshotErr         error
	// quotaExits avoids decoding and scanning the entire quota bucket for every
	// direct-flow buffer. Membership changes only with a committed limit set.
	quotaExits    map[quotaAuthorizationKey][]string
	quotaIndexErr error
	// Credits are already durably charged, shared across every connection/direction.
	// On restart they are intentionally lost, never returned to the allowance.
	credits map[string]int64
	// creditPolicyUntil records the latest lease/quota-row expiry validated for
	// each prepaid credit. Policy writes invalidate this map; numeric reductions
	// do not revoke bytes that were already charged.
	creditPolicyUntil map[string]time.Time
	// journalSize mirrors meta.journal_bytes while mu is held. Append and ack
	// update it only after their bbolt transaction commits.
	journalSize     int64
	journalErr      error
	journalRejected map[[32]byte]struct{}
	policyErr       error
	update          func(func(*bolt.Tx) error) error
	now             func() time.Time
	transfers       *transferAccounting
}

var metaBucket = []byte("meta")
var quotaBucket = []byte("quotas")
var batchBucket = []byte("batches")
var chargeWatermarkBucket = []byte("charge_watermarks")
var batchInputBucket = []byte("batch_inputs")
var emergencyBaselineBucket = []byte("emergency_baselines")

func Open(path string) (*Store, error) {
	// bbolt initializes a zero-length file as a brand-new database. An existing
	// truncated journal must never be mistaken for first boot and refund charges.
	info, statErr := os.Lstat(path)
	if statErr == nil {
		if !info.Mode().IsRegular() || info.Size() == 0 {
			return nil, errors.New("existing runtime state is empty or not a regular database")
		}
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return nil, statErr
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, err
	}
	db, err := bolt.Open(path, 0600, &bolt.Options{Timeout: time.Second})
	if err != nil {
		return nil, err
	}
	s := &Store{db: db, credits: map[string]int64{}, creditPolicyUntil: map[string]time.Time{}, now: time.Now}
	var size int64
	err = db.Update(func(tx *bolt.Tx) error {
		for _, b := range [][]byte{metaBucket, quotaBucket, batchBucket, chargeWatermarkBucket, batchInputBucket, emergencyBaselineBucket} {
			if _, e := tx.CreateBucketIfNotExists(b); e != nil {
				return e
			}
		}
		// A compatible older binary acknowledges batches without knowing this index.
		// Reclaim its orphan digests while retaining cumulative watermarks.
		inputs := tx.Bucket(batchInputBucket)
		var orphaned [][]byte
		if err := inputs.ForEach(func(k, _ []byte) error {
			if tx.Bucket(batchBucket).Get(k) == nil {
				orphaned = append(orphaned, bytes.Clone(k))
			}
			return nil
		}); err != nil {
			return err
		}
		for _, k := range orphaned {
			if err := inputs.Delete(k); err != nil {
				return err
			}
		}
		b := tx.Bucket(metaBucket)
		if b.Get([]byte("node_id")) == nil {
			if err := b.Put([]byte("node_id"), []byte(uuid.NewString())); err != nil {
				return err
			}
		}
		node := string(b.Get([]byte("node_id")))
		if err := tx.Bucket(batchBucket).ForEach(func(k, v []byte) error {
			if _, err := decodeJournalBatch(k, v, node); err != nil {
				return err
			}
			size += int64(len(v))
			return nil
		}); err != nil {
			return err
		}
		return putJournalBytes(tx, size)
	})
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	s.journalSize = size
	snapshot, snapshotErr := s.LoadSnapshot()
	if snapshotErr != nil {
		s.snapshotErr = snapshotErr
	} else {
		s.snapshotConfirmedAt = snapshot.ConfirmedAt
	}
	s.quotaIndexErr = s.loadQuotaExits()
	s.startTransfers()
	return s, nil
}
func (s *Store) Close() error {
	if a := s.transfers; a != nil {
		a.mu.Lock()
		if !a.closing {
			a.closing = true
			close(a.stop)
			a.signalChanged()
		}
		for a.heldBytes != 0 {
			changed := a.changed
			a.mu.Unlock()
			<-changed
			a.mu.Lock()
		}
		a.mu.Unlock()
		<-a.done
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.creditPolicyUntil = map[string]time.Time{}
	if err := s.flushTransfers(); err != nil {
		s.transfers.mu.Lock()
		ambiguous := s.transfers.flushErr != nil
		s.transfers.mu.Unlock()
		if ambiguous {
			return errors.Join(err, s.db.Close())
		}
		return err
	}
	return s.db.Close()
}
func (s *Store) NodeID() string {
	var id string
	_ = s.db.View(func(tx *bolt.Tx) error { id = string(tx.Bucket(metaBucket).Get([]byte("node_id"))); return nil })
	return id
}
func quotaKey(account, exit, period string) string { return period + "/" + exit + "/" + account }

func (s *Store) updateState(fn func(*bolt.Tx) error) (error, bool) {
	update := s.db.Update
	if s.update != nil {
		update = s.update
	}
	called, callbackOK := false, false
	err := update(func(tx *bolt.Tx) error {
		called = true
		err := fn(tx)
		callbackOK = err == nil
		return err
	})
	return err, err != nil && (!called || callbackOK)
}

func (s *Store) failPolicy(err error) {
	s.policyErr = err
	s.snapshotErr = err
	s.creditPolicyUntil = map[string]time.Time{}
	if a := s.transfers; a != nil {
		a.err = err
		a.signalChanged()
	}
}
func (s *Store) SaveSnapshot(snapshot Snapshot, limits []QuotaLimit) error {
	if len(snapshot.Payload) == 0 || !json.Valid(snapshot.Payload) || snapshot.ConfirmedAt.IsZero() {
		return errors.New("invalid runtime snapshot")
	}
	if snapshot.ConfirmedAt.After(s.now().Add(time.Minute)) {
		return errors.New("snapshot timestamp is in the future")
	}
	raw, e := json.Marshal(snapshot)
	if e != nil {
		return e
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.transfers.mu.Lock()
	defer s.transfers.mu.Unlock()
	e = s.commitLimits(limits, func(tx *bolt.Tx) error {
		if old := tx.Bucket(metaBucket).Get([]byte("snapshot")); old != nil {
			var v Snapshot
			if e := json.Unmarshal(old, &v); e != nil {
				return e
			}
			if snapshot.ConfirmedAt.Before(v.ConfirmedAt) {
				return errors.New("snapshot confirmation regressed")
			}
		}
		return tx.Bucket(metaBucket).Put([]byte("snapshot"), raw)
	})
	if e != nil {
		return e
	}
	s.snapshotConfirmedAt = snapshot.ConfirmedAt
	s.snapshotErr = nil
	s.setQuotaExits(limits)
	s.creditPolicyUntil = map[string]time.Time{}
	s.refreshTransferPolicyLocked()
	return nil
}
func (s *Store) LoadSnapshot() (Snapshot, error) {
	var snap Snapshot
	e := s.db.View(func(tx *bolt.Tx) error {
		raw := tx.Bucket(metaBucket).Get([]byte("snapshot"))
		if raw == nil {
			return ErrNoSnapshot
		}
		return json.Unmarshal(raw, &snap)
	})
	return snap, e
}
func (s *Store) SetQuotaLimits(limits []QuotaLimit) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.transfers.mu.Lock()
	defer s.transfers.mu.Unlock()
	if err := s.commitLimits(limits, nil); err != nil {
		return err
	}
	s.setQuotaExits(limits)
	s.creditPolicyUntil = map[string]time.Time{}
	s.refreshTransferPolicyLocked()
	return nil
}

// Both writer locks are held across the policy transaction and migration of held
// records, so a completion cannot observe only half of the new charging policy.
func (s *Store) commitLimits(limits []QuotaLimit, updateSnapshot func(*bolt.Tx) error) error {
	if err := s.flushTransfersLocked(false); err != nil {
		return err
	}
	if s.policyErr != nil {
		return s.policyErr
	}
	a := s.transfers
	expanded, migrations := a.planPoolMigration(limits)
	if err, ambiguous := s.updateState(func(tx *bolt.Tx) error {
		if err := setLimits(tx, expanded, a.rows); err != nil {
			return err
		}
		if updateSnapshot != nil {
			return updateSnapshot(tx)
		}
		return nil
	}); err != nil {
		if ambiguous {
			a.applyPoolMigration(migrations, true)
			s.failPolicy(err)
		}
		return err
	}
	a.applyPoolMigration(migrations, false)
	return nil
}

func addQuotaExit(index map[quotaAuthorizationKey]map[string]struct{}, account, period, exit string) {
	key := quotaAuthorizationKey{account: account, period: period}
	if index[key] == nil {
		index[key] = map[string]struct{}{}
	}
	index[key][exit] = struct{}{}
}

func flattenQuotaExits(index map[quotaAuthorizationKey]map[string]struct{}) map[quotaAuthorizationKey][]string {
	result := make(map[quotaAuthorizationKey][]string, len(index))
	for key, exits := range index {
		for exit := range exits {
			result[key] = append(result[key], exit)
		}
		sort.Strings(result[key])
	}
	return result
}

func quotaIndexPeriodFloor(now time.Time) string {
	now = now.UTC()
	monthStart := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
	return monthStart.AddDate(0, -1, 0).Format("2006-01")
}

func (s *Store) setQuotaExits(limits []QuotaLimit) {
	if s.quotaExits == nil {
		s.quotaExits = make(map[quotaAuthorizationKey][]string)
	}
	indexTime := s.snapshotConfirmedAt
	if indexTime.IsZero() {
		indexTime = s.now()
	}
	floor := quotaIndexPeriodFloor(indexTime)
	for key := range s.quotaExits {
		if key.period < floor {
			delete(s.quotaExits, key)
		}
	}
	for _, q := range limits {
		if q.AccountID == "" || q.Scope != "" || q.Period < floor {
			continue
		}
		key := quotaAuthorizationKey{account: q.AccountID, period: q.Period}
		exits := s.quotaExits[key]
		i := sort.SearchStrings(exits, q.ExitID)
		if i < len(exits) && exits[i] == q.ExitID {
			continue
		}
		exits = append(exits, "")
		copy(exits[i+1:], exits[i:])
		exits[i] = q.ExitID
		s.quotaExits[key] = exits
	}
	s.quotaIndexErr = nil
}

func (s *Store) loadQuotaExits() error {
	index := make(map[quotaAuthorizationKey]map[string]struct{})
	indexTime := s.snapshotConfirmedAt
	if indexTime.IsZero() {
		indexTime = s.now()
	}
	floor := quotaIndexPeriodFloor(indexTime)
	err := s.db.View(func(tx *bolt.Tx) error {
		return tx.Bucket(quotaBucket).ForEach(func(_, raw []byte) error {
			var q quotaState
			if err := json.Unmarshal(raw, &q); err != nil {
				return err
			}
			if q.AccountID != "" && q.Scope == "" && q.Period >= floor {
				addQuotaExit(index, q.AccountID, q.Period, q.ExitID)
			}
			return nil
		})
	})
	s.quotaExits = flattenQuotaExits(index)
	return err
}
func setLimits(tx *bolt.Tx, limits []QuotaLimit, policies map[string]quotaState) error {
	limits = append([]QuotaLimit(nil), limits...)
	b := tx.Bucket(quotaBucket)
	// Expire removed entries; never mutate a bucket while its cursor is traversing.
	prior := map[string]quotaState{}
	if err := b.ForEach(func(k, v []byte) error {
		var q quotaState
		if err := json.Unmarshal(v, &q); err != nil {
			return err
		}
		prior[string(k)] = q
		return nil
	}); err != nil {
		return err
	}
	for k, q := range prior {
		// A held transfer can have established an outage baseline without any
		// completed bytes to flush. Preserve it even if this policy changes the
		// deadline or removes the row before the buffer completes.
		if p := policies[k]; q.EmergencyBaseline == nil && q.EmergencyAfter.Equal(p.EmergencyAfter) {
			q.EmergencyBaseline = p.EmergencyBaseline
		}
		// Preserve the original outage baseline before replacing an observation.
		// A failed candidate may restore this observation after its quota row changed.
		if q.AccountID == "" && !q.EmergencyAfter.IsZero() && q.EmergencyBaseline != nil {
			var value [8]byte
			binary.BigEndian.PutUint64(value[:], uint64(*q.EmergencyBaseline))
			if err := tx.Bucket(emergencyBaselineBucket).Put([]byte(emergencyKey(q.QuotaLimit)), value[:]); err != nil {
				return err
			}
		}
		q.ExpiresAt = time.Time{}
		raw, err := json.Marshal(q)
		if err != nil {
			return err
		}
		if err = b.Put([]byte(k), raw); err != nil {
			return err
		}
	}
	// Upgrade cumulative charges before enabling pool reservations. Include removed
	// members and max each physical pair before summing, never add DB and local totals.
	for i, l := range limits {
		if l.Scope != "provider_pool" {
			continue
		}
		members := l.Members
		if l.AccountID != "" {
			for _, g := range limits {
				if g.Scope == "provider_pool" && g.ExitID == l.ExitID && g.AccountID == "" && g.Period == l.Period {
					members = g.Members
					break
				}
			}
		}
		var total int64
		for _, exit := range members {
			values := map[string]int64{}
			for _, q := range prior {
				if q.Scope == "" && q.ExitID == exit && q.Period == l.Period {
					values[q.AccountID] = max(values[q.AccountID], q.Spent)
				}
			}
			for _, q := range limits {
				if q.Scope == "" && q.ExitID == exit && q.Period == l.Period {
					values[q.AccountID] = max(values[q.AccountID], q.UsedBytes)
				}
			}
			physical := values[l.AccountID]
			if l.AccountID == "" {
				var owners int64
				for account, value := range values {
					if account != "" {
						if owners > int64(^uint64(0)>>1)-value {
							return errors.New("pool charge overflow")
						}
						owners += value
					}
				}
				physical = max(physical, owners)
			}
			if physical > 0 && total > int64(^uint64(0)>>1)-physical {
				return errors.New("pool charge overflow")
			}
			total += physical
		}
		limits[i].UsedBytes = max(l.UsedBytes, total)
	}
	for _, l := range limits {
		if l.Scope != "" && (l.Scope != "provider_pool" || !bytes.HasPrefix([]byte(l.ExitID), []byte("@pool:"))) {
			return errors.New("invalid runtime quota scope")
		}
		if l.Scope == "" && bytes.HasPrefix([]byte(l.ExitID), []byte("@pool:")) {
			return errors.New("physical quota uses reserved pool identifier")
		}
		if l.ExitID == "" || l.Period == "" || l.LimitBytes < 0 || l.UsedBytes < 0 {
			return errors.New("invalid runtime quota")
		}
		key := []byte(quotaKey(l.AccountID, l.ExitID, l.Period))
		q := quotaState{QuotaLimit: l, Spent: l.UsedBytes}
		if raw := b.Get(key); raw != nil {
			var old quotaState
			if e := json.Unmarshal(raw, &old); e != nil {
				return e
			}
			q.Spent = max(q.Spent, old.Spent)
			if q.EmergencyAfter.Equal(old.EmergencyAfter) {
				q.EmergencyBaseline = old.EmergencyBaseline
			}
		}
		if q.AccountID == "" && !q.EmergencyAfter.IsZero() && q.EmergencyBaseline == nil {
			if value := tx.Bucket(emergencyBaselineBucket).Get([]byte(emergencyKey(l))); value != nil {
				if len(value) != 8 || binary.BigEndian.Uint64(value) > uint64(^uint64(0)>>1) {
					return errors.New("invalid emergency baseline")
				}
				baseline := int64(binary.BigEndian.Uint64(value))
				q.EmergencyBaseline = &baseline
			}
		}
		raw, _ := json.Marshal(q)
		if e := b.Put(key, raw); e != nil {
			return e
		}
	}
	return nil
}
func emergencyKey(q QuotaLimit) string {
	return quotaKey("", q.ExitID, q.Period) + "/" + q.EmergencyAfter.UTC().Format(time.RFC3339Nano)
}
func loadQuota(tx *bolt.Tx, key string, now time.Time) (quotaState, error) {
	var q quotaState
	raw := tx.Bucket(quotaBucket).Get([]byte(key))
	if raw == nil {
		return q, ErrQuota
	}
	if err := json.Unmarshal(raw, &q); err != nil {
		return q, err
	}
	if q.ChargeOnly || q.ExpiresAt.IsZero() || !now.Before(q.ExpiresAt) {
		return q, ErrExpired
	}
	return q, nil
}
func (s *Store) remainingWithLoader(
	account, exit string,
	now time.Time,
	load func(string) (quotaState, error),
) (int64, quotaState, quotaState, error) {
	if s.snapshotErr != nil {
		return 0, quotaState{}, quotaState{}, s.snapshotErr
	}
	if now.Before(s.snapshotConfirmedAt.Add(-time.Minute)) || !now.Before(s.snapshotConfirmedAt.Add(SnapshotTTL)) {
		return 0, quotaState{}, quotaState{}, ErrExpired
	}
	period := now.UTC().Format("2006-01")
	key := quotaKey(account, exit, period)
	u, e := load(key)
	if e != nil {
		return 0, u, quotaState{}, e
	}
	g, e := load(quotaKey("", exit, period))
	if e != nil {
		return 0, u, g, e
	}
	credit := s.credits[key]
	left := max(0, min(u.LimitBytes-u.Spent, quotaAvailable(g, now)))
	extra, err := poolQuotasWithLoader(u, g, load)
	if err != nil {
		return 0, u, g, err
	}
	for _, q := range extra {
		left = min(left, quotaAvailable(q, now))
	}
	return max(0, left+credit), u, g, nil
}
func poolQuotas(tx *bolt.Tx, u, g quotaState, now time.Time) ([]quotaState, error) {
	return poolQuotasWithLoader(u, g, func(key string) (quotaState, error) {
		return loadQuota(tx, key, now)
	})
}
func poolQuotasWithLoader(u, g quotaState, load func(string) (quotaState, error)) ([]quotaState, error) {
	if u.PoolScope != g.PoolScope {
		return nil, ErrQuota
	}
	if u.PoolScope == "" {
		return nil, nil
	}
	id := ProviderPoolID(u.PoolScope)
	personal, err := load(quotaKey(u.AccountID, id, u.Period))
	if err != nil {
		return nil, err
	}
	global, err := load(quotaKey("", id, u.Period))
	if err != nil {
		return nil, err
	}
	if personal.Scope != "provider_pool" || global.Scope != "provider_pool" {
		return nil, ErrQuota
	}
	return []quotaState{personal, global}, nil
}

// creditPolicyExpiry validates every quota row whose continued existence and
// expiry gate consumption of an already prepaid credit. Numeric limits and
// emergency budgets deliberately do not cap that credit.
func (s *Store) creditPolicyExpiry(tx *bolt.Tx, account, exit string, now time.Time) (time.Time, error) {
	period := now.UTC().Format("2006-01")
	u, err := loadQuota(tx, quotaKey(account, exit, period), now)
	if err != nil {
		return time.Time{}, err
	}
	g, err := loadQuota(tx, quotaKey("", exit, period), now)
	if err != nil {
		return time.Time{}, err
	}
	extra, err := poolQuotas(tx, u, g, now)
	if err != nil {
		return time.Time{}, err
	}
	until := s.snapshotConfirmedAt.Add(SnapshotTTL)
	if u.ExpiresAt.Before(until) {
		until = u.ExpiresAt
	}
	if g.ExpiresAt.Before(until) {
		until = g.ExpiresAt
	}
	for _, q := range extra {
		if q.ExpiresAt.Before(until) {
			until = q.ExpiresAt
		}
	}
	return until, nil
}

func (s *Store) Remaining(account, exit string) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.transfers
	if a != nil {
		a.mu.Lock()
		defer a.mu.Unlock()
	}
	var left int64
	e := s.db.View(func(tx *bolt.Tx) error {
		var e error
		now := s.now()
		left, _, _, e = s.remainingWithLoader(account, exit, now, func(key string) (quotaState, error) {
			return a.loadRemainingQuota(tx, key, now)
		})
		return e
	})
	return left, e
}

type QuotaPair struct {
	AccountID string
	ExitID    string
}

type QuotaRemaining struct {
	Bytes int64
	Err   error
}

// RemainingMany returns results in request order at one instant under one read
// transaction. Row errors affect only dependent pairs. A transaction error
// invalidates every result; callers must fail closed for the entire request.
// Decoded rows are shared only within this call, never across policy changes.
func (s *Store) RemainingMany(pairs []QuotaPair) ([]QuotaRemaining, error) {
	results := make([]QuotaRemaining, len(pairs))
	if len(pairs) == 0 {
		return results, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.transfers
	if a != nil {
		a.mu.Lock()
		defer a.mu.Unlock()
	}
	now := s.now()
	err := s.db.View(func(tx *bolt.Tx) error {
		type rowResult struct {
			quota quotaState
			err   error
		}
		rows := make(map[string]rowResult)
		load := func(key string) (quotaState, error) {
			if row, ok := rows[key]; ok {
				return row.quota, row.err
			}
			quota, err := a.loadRemainingQuota(tx, key, now)
			rows[key] = rowResult{quota: quota, err: err}
			return quota, err
		}
		for i, pair := range pairs {
			results[i].Bytes, _, _, results[i].Err = s.remainingWithLoader(pair.AccountID, pair.ExitID, now, load)
		}
		return nil
	})
	if err != nil {
		for i := range results {
			results[i] = QuotaRemaining{Err: err}
		}
	}
	return results, err
}

// Reserve authorizes up to want bytes, reserving durable chunks before transmission.
// Partial results are allowed at a quota boundary; callers must never transmit more.
func (s *Store) Reserve(account, exit string, want int64) (int64, error) {
	if account == "" || exit == "" || want < 0 {
		return 0, ErrQuota
	}
	if want == 0 {
		return 0, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.transfers
	if a != nil {
		a.mu.Lock()
		defer a.mu.Unlock()
		if a.closing {
			return 0, boltErrors.ErrDatabaseNotOpen
		}
		if a.flushErr != nil {
			return 0, a.flushErr
		}
	}
	if s.policyErr != nil {
		return 0, s.policyErr
	}
	if s.journalErr != nil {
		return 0, s.journalErr
	}
	if len(s.journalRejected) != 0 {
		return 0, ErrJournalFull
	}
	now := s.now()
	key := quotaKey(account, exit, now.UTC().Format("2006-01"))
	fastGrant := min(want, ReservationChunk)
	if s.credits[key] >= fastGrant && s.journalSize < MaxPendingBytes-1024*1024 {
		until, ok := s.creditPolicyUntil[key]
		leaseValid := s.snapshotErr == nil && !s.snapshotConfirmedAt.IsZero() &&
			!now.Before(s.snapshotConfirmedAt.Add(-time.Minute)) && now.Before(s.snapshotConfirmedAt.Add(SnapshotTTL))
		if ok && leaseValid && now.Before(until) {
			s.credits[key] -= fastGrant
			return fastGrant, nil
		}
	}
	var grant, reserved int64
	var validUntil time.Time
	// Spending an already synced reservation requires no disk commit. The read
	// below validates policy and journal capacity when the prepaid cache misses.
	e := s.db.View(func(tx *bolt.Tx) error {
		left, _, _, err := s.remainingWithLoader(account, exit, now, func(key string) (quotaState, error) {
			return a.loadRemainingQuota(tx, key, now)
		})
		if err != nil {
			return err
		}
		if left <= 0 {
			return ErrQuota
		}
		if journalBytes(tx) >= MaxPendingBytes-1024*1024 {
			return ErrJournalFull
		}
		validUntil, err = s.creditPolicyExpiry(tx, account, exit, now)
		if err != nil {
			return err
		}
		grant = min(want, ReservationChunk, left)
		return nil
	})
	if e != nil {
		return 0, e
	}
	if s.credits[key] >= grant {
		s.credits[key] -= grant
		s.creditPolicyUntil[key] = validUntil
		return grant, nil
	}
	// Persist earlier completed bytes before capturing a durable emergency baseline.
	// Otherwise a crash could leave the baseline ahead of the durable spend.
	if a != nil {
		if err := s.flushTransfersLocked(false); err != nil {
			return 0, err
		}
	}
	e, ambiguous := s.updateState(func(tx *bolt.Tx) error {
		left, _, _, e := s.remainingWithLoader(account, exit, now, func(key string) (quotaState, error) {
			return a.loadRemainingQuota(tx, key, now)
		})
		if e != nil {
			return e
		}
		if left <= 0 {
			return ErrQuota
		}
		credit := s.credits[key]
		grant = min(want, ReservationChunk, left)
		if journalBytes(tx) >= MaxPendingBytes-1024*1024 {
			return ErrJournalFull
		}
		if credit < grant {
			reserve := min(ReservationChunk-credit, max(0, left-credit))
			if reserve == 0 {
				grant = min(grant, credit)
			} else {
				reserved = reserve
				u, err := loadQuota(tx, key, now)
				if err != nil {
					return err
				}
				g, err := loadQuota(tx, quotaKey("", exit, now.UTC().Format("2006-01")), now)
				if err != nil {
					return err
				}
				extra, err := poolQuotas(tx, u, g, now)
				if err != nil {
					return err
				}
				states := append([]quotaState{u, g}, extra...)
				for _, q := range states {
					k := quotaKey(q.AccountID, q.ExitID, q.Period)
					if q.EmergencyBaseline == nil && !q.EmergencyAfter.IsZero() && !now.Before(q.EmergencyAfter) {
						baseline := q.Spent
						if a != nil {
							if p := a.rows[k]; p.EmergencyBaseline != nil && p.EmergencyAfter.Equal(q.EmergencyAfter) {
								baseline = *p.EmergencyBaseline
							}
						}
						q.EmergencyBaseline = &baseline
					}
					q.Spent += reserve
					raw, _ := json.Marshal(q)
					if e := tx.Bucket(quotaBucket).Put([]byte(quotaKey(q.AccountID, q.ExitID, q.Period)), raw); e != nil {
						return e
					}
				}
				credit += reserve
			}
			grant = min(grant, credit)
		}
		if grant <= 0 {
			return ErrQuota
		}
		return nil
	})
	if e != nil {
		if ambiguous {
			s.failPolicy(e)
		}
		return 0, e
	}
	s.credits[key] += reserved - grant
	if reserved > 0 {
		if a != nil {
			s.refreshTransferPolicyLocked()
		}
	}
	if grant > 0 {
		s.creditPolicyUntil[key] = validUntil
	}
	return grant, nil
}

// AppendBatch queues only measured deltas or cumulative reservations not already
// queued. The watermark shares the transaction with the immutable journal entry.
func (s *Store) AppendBatch(batch TrafficBatch) error { return s.appendBatch(batch, false) }

// AppendBatchFull reconciles an older PostgreSQL backup after startup/recovery.
func (s *Store) AppendBatchFull(batch TrafficBatch) error { return s.appendBatch(batch, true) }
func (s *Store) appendBatch(batch TrafficBatch, full bool) error {
	if batch.Version == 0 {
		batch.Version = TrafficBatchV1
	}
	if err := batch.Validate(); err != nil {
		return err
	}
	batch.Samples = append([]Sample(nil), batch.Samples...)
	for i := range batch.Samples {
		if batch.Samples[i].Period == "" {
			batch.Samples[i].Period = batch.CollectedAt.UTC().Format("2006-01")
		}
	}
	sortTrafficSamples(batch.Samples)
	input, err := json.Marshal(struct {
		Full  bool
		Batch TrafficBatch
	}{full, batch})
	if err != nil {
		return err
	}
	digest := sha256.Sum256(input)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.journalErr != nil {
		return s.journalErr
	}
	if err := s.flushTransfers(); err != nil {
		return err
	}
	var newJournalSize int64
	var ambiguous bool
	err, ambiguous = s.updateState(func(tx *bolt.Tx) error {
		if batch.NodeID != string(tx.Bucket(metaBucket).Get([]byte("node_id"))) {
			return errors.New("traffic batch node does not own journal")
		}
		bucket := tx.Bucket(batchBucket)
		key := []byte(batch.BatchID)
		inputs := tx.Bucket(batchInputBucket)
		if bucket.Get(key) != nil {
			if bytes.Equal(inputs.Get(key), digest[:]) {
				return nil
			}
			return errors.New("traffic batch identity conflict")
		}
		charges := map[string]quotaState{}
		watermarks := tx.Bucket(chargeWatermarkBucket)
		if err := tx.Bucket(quotaBucket).ForEach(func(_, v []byte) error {
			var q quotaState
			if err := json.Unmarshal(v, &q); err != nil {
				return err
			}
			if q.AccountID != "" && q.Scope == "" {
				charges[quotaKey(q.AccountID, q.ExitID, q.Period)] = q
			}
			return nil
		}); err != nil {
			return err
		}
		actual := batch.Samples
		batch.Samples = nil
		queued := map[string]int64{}
		for _, sample := range actual {
			if bytes.HasPrefix([]byte(sample.ExitID), []byte("@pool:")) {
				return errors.New("pool counters cannot be traffic samples")
			}
			if sample.UplinkBytes == 0 && sample.DownlinkBytes == 0 && sample.ChargeTotalBytes == 0 {
				continue
			}
			k := quotaKey(sample.AccountID, sample.ExitID, sample.Period)
			if q, ok := charges[k]; ok {
				sample.ChargeTotalBytes = q.Spent
				queued[k] = q.Spent
				delete(charges, k)
			}
			batch.Samples = append(batch.Samples, sample)
		}
		for k, q := range charges {
			v := watermarks.Get([]byte(k))
			var last int64
			if len(v) == 8 {
				last = int64(binary.BigEndian.Uint64(v))
			}
			if q.Spent > 0 && (full || q.Spent > last) {
				batch.Samples = append(
					batch.Samples,
					Sample{
						AccountID:        q.AccountID,
						ExitID:           q.ExitID,
						ExitTag:          "to-exit-" + q.ExitID,
						Period:           q.Period,
						ChargeTotalBytes: q.Spent,
					},
				)
				queued[k] = q.Spent
			}
		}
		if len(batch.Samples) == 0 {
			return nil
		}
		if err := batch.Validate(); err != nil {
			return err
		}
		sortTrafficSamples(batch.Samples)
		raw, err := json.Marshal(batch)
		if err != nil {
			return err
		}
		size := journalBytes(tx)
		if size+int64(len(raw)) > MaxPendingBytes {
			return ErrJournalFull
		}
		if err = bucket.Put(key, raw); err != nil {
			return err
		}
		if err = inputs.Put(key, digest[:]); err != nil {
			return err
		}
		for k, total := range queued {
			var v [8]byte
			binary.BigEndian.PutUint64(v[:], uint64(total))
			if err = watermarks.Put([]byte(k), v[:]); err != nil {
				return err
			}
		}
		newJournalSize = size + int64(len(raw))
		return putJournalBytes(tx, newJournalSize)
	})
	if ambiguous {
		s.failJournal(err)
	}
	if err == nil && newJournalSize > 0 {
		s.journalSize = newJournalSize
	}
	if errors.Is(err, ErrJournalFull) {
		if s.journalRejected == nil {
			s.journalRejected = make(map[[32]byte]struct{})
		}
		s.journalRejected[digest] = struct{}{}
		s.updateTransferJournalStatus()
	} else if err == nil {
		delete(s.journalRejected, digest)
		s.updateTransferJournalStatus()
	}
	return err
}
func sortTrafficSamples(samples []Sample) {
	sort.SliceStable(samples, func(i, j int) bool {
		a, b := samples[i], samples[j]
		if a.AccountID != b.AccountID {
			return a.AccountID < b.AccountID
		}
		if a.ExitID != b.ExitID {
			return a.ExitID < b.ExitID
		}
		if a.Period != b.Period {
			return a.Period < b.Period
		}
		if a.ExitTag != b.ExitTag {
			return a.ExitTag < b.ExitTag
		}
		if a.UplinkBytes != b.UplinkBytes {
			return a.UplinkBytes < b.UplinkBytes
		}
		if a.DownlinkBytes != b.DownlinkBytes {
			return a.DownlinkBytes < b.DownlinkBytes
		}
		if !a.CollectedAt.Equal(b.CollectedAt) {
			return a.CollectedAt.Before(b.CollectedAt)
		}
		return a.ChargeTotalBytes < b.ChargeTotalBytes
	})
}
func (s *Store) PendingBatches(limit int) ([]TrafficBatch, error) {
	out := []TrafficBatch{}
	e := s.db.View(func(tx *bolt.Tx) error {
		node := string(tx.Bucket(metaBucket).Get([]byte("node_id")))
		c := tx.Bucket(batchBucket).Cursor()
		for k, v := c.First(); k != nil && (limit <= 0 || len(out) < limit); k, v = c.Next() {
			b, err := decodeJournalBatch(k, v, node)
			if err != nil {
				return err
			}
			out = append(out, b)
		}
		return nil
	})
	if e != nil {
		return nil, e
	}
	return out, e
}

// PendingBatchIDs takes a key-only snapshot; replay decodes its immutable payloads
// separately so it can make progress before reading the full backlog.
func (s *Store) PendingBatchIDs(ctx context.Context) ([]string, error) {
	var ids []string
	err := s.db.View(func(tx *bolt.Tx) error {
		c := tx.Bucket(batchBucket).Cursor()
		for k, _ := c.First(); k != nil; k, _ = c.Next() {
			if err := ctx.Err(); err != nil {
				return err
			}
			ids = append(ids, string(k))
		}
		return nil
	})
	return ids, err
}

// PendingBatchPage reads an initial segment of ids with a bounded decoder input.
// A single large batch must still be replayable and cannot be split without
// changing its accounting identity.
func (s *Store) PendingBatchPage(ctx context.Context, ids []string) ([]TrafficBatch, error) {
	const maxPageBytes = 1 << 20
	var batches []TrafficBatch
	err := s.db.View(func(tx *bolt.Tx) error {
		node := string(tx.Bucket(metaBucket).Get([]byte("node_id")))
		bucket := tx.Bucket(batchBucket)
		size := 0
		for _, id := range ids {
			if err := ctx.Err(); err != nil {
				return err
			}
			k := []byte(id)
			raw := bucket.Get(k)
			if raw == nil {
				return errors.New("pending traffic batch missing from replay snapshot")
			}
			if len(batches) != 0 && size+len(raw) > maxPageBytes {
				break
			}
			b, err := decodeJournalBatch(k, raw, node)
			if err != nil {
				return err
			}
			batches = append(batches, b)
			size += len(raw)
		}
		return nil
	})
	return batches, err
}

func (s *Store) AckBatch(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.journalErr != nil {
		return s.journalErr
	}
	var newJournalSize int64
	err, ambiguous := s.updateState(func(tx *bolt.Tx) error {
		b := tx.Bucket(batchBucket)
		old := b.Get([]byte(id))
		n := int64(len(old))
		if err := b.Delete([]byte(id)); err != nil {
			return err
		}
		if err := tx.Bucket(batchInputBucket).Delete([]byte(id)); err != nil {
			return err
		}
		newJournalSize = max(0, journalBytes(tx)-n)
		return putJournalBytes(tx, newJournalSize)
	})
	if ambiguous {
		s.failJournal(err)
	}
	if err == nil {
		s.journalSize = newJournalSize
		s.updateTransferJournalStatus()
	}
	return err
}
func (s *Store) PendingStats() (count int, bytes int64, oldest time.Time, err error) {
	err = s.db.View(func(tx *bolt.Tx) error {
		return tx.Bucket(batchBucket).ForEach(func(_, v []byte) error {
			var b TrafficBatch
			if e := json.Unmarshal(v, &b); e != nil {
				return e
			}
			count++
			bytes += int64(len(v))
			if oldest.IsZero() || b.CollectedAt.Before(oldest) {
				oldest = b.CollectedAt
			}
			return nil
		})
	})
	return
}

func quotaAvailable(q quotaState, now time.Time) int64 {
	left := q.LimitBytes - q.Spent
	if !q.EmergencyAfter.IsZero() && !now.Before(q.EmergencyAfter) {
		baseline := q.Spent
		if q.EmergencyBaseline != nil {
			baseline = *q.EmergencyBaseline
		}
		left = min(left, q.EmergencyBytes-max(0, q.Spent-baseline))
	}
	return max(0, left)
}

// RestoreSnapshot is exclusively for rolling back a failed core apply. Durable
// reservations remain monotonic; rollback never refunds bytes transmitted meanwhile.
func (s *Store) RestoreSnapshot(snapshot *Snapshot, limits []QuotaLimit) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.transfers.mu.Lock()
	defer s.transfers.mu.Unlock()
	err := s.commitLimits(limits, func(tx *bolt.Tx) error {
		b := tx.Bucket(metaBucket)
		if snapshot == nil {
			return b.Delete([]byte("snapshot"))
		}
		raw, err := json.Marshal(snapshot)
		if err != nil {
			return err
		}
		return b.Put([]byte("snapshot"), raw)
	})
	if err != nil {
		return err
	}
	if snapshot == nil {
		s.snapshotConfirmedAt = time.Time{}
		s.snapshotErr = ErrNoSnapshot
	} else {
		s.snapshotConfirmedAt = snapshot.ConfirmedAt
		s.snapshotErr = nil
	}
	s.setQuotaExits(limits)
	s.creditPolicyUntil = map[string]time.Time{}
	s.refreshTransferPolicyLocked()
	return nil
}
func journalBytes(tx *bolt.Tx) int64 {
	v := tx.Bucket(metaBucket).Get([]byte("journal_bytes"))
	if len(v) != 8 {
		return 0
	}
	return int64(binary.BigEndian.Uint64(v))
}
func putJournalBytes(tx *bolt.Tx, n int64) error {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], uint64(n))
	return tx.Bucket(metaBucket).Put([]byte("journal_bytes"), b[:])
}

// ValidateAuthorization gates bridge-local direct traffic without charging an exit.
// At least one current account allowance must remain; the raw client never goes direct.
func (s *Store) ValidateAuthorization(account string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.journalErr != nil {
		return s.journalErr
	}
	if len(s.journalRejected) != 0 {
		return ErrJournalFull
	}
	if s.journalSize >= MaxPendingBytes-1024*1024 {
		return ErrJournalFull
	}
	if a := s.transfers; a != nil {
		a.mu.Lock()
		defer a.mu.Unlock()
		if err := a.validateLease(s.now()); err != nil {
			return err
		}
	}
	if s.quotaIndexErr != nil {
		return s.quotaIndexErr
	}
	now := s.now()
	exits := s.quotaExits[quotaAuthorizationKey{account: account, period: now.UTC().Format("2006-01")}]
	if len(exits) == 0 {
		return ErrQuota
	}
	return s.db.View(func(tx *bolt.Tx) error {
		permitted := false
		var leaseErr error
		for _, exit := range exits {
			left, _, _, err := s.remainingWithLoader(account, exit, now, func(key string) (quotaState, error) {
				return s.transfers.loadRemainingQuota(tx, key, now)
			})
			if err != nil {
				leaseErr = err
			} else if left > 0 {
				permitted = true
			}
		}
		if permitted {
			return nil
		}
		if leaseErr != nil {
			return leaseErr
		}
		return ErrQuota
	})
}

// PoolUsage exposes durable charge totals, including unsent reservations, without
// exposing credentials or converting virtual counters into traffic samples.
func (s *Store) PoolUsage(account, scope string) (personal, global int64, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	err = s.db.View(func(tx *bolt.Tx) error {
		for i, id := range []string{account, ""} {
			raw := tx.Bucket(quotaBucket).Get([]byte(quotaKey(id, ProviderPoolID(scope), s.now().UTC().Format("2006-01"))))
			if raw == nil {
				return ErrQuota
			}
			var q quotaState
			if err := json.Unmarshal(raw, &q); err != nil {
				return err
			}
			if i == 0 {
				personal = q.Spent
			} else {
				global = q.Spent
			}
		}
		return nil
	})
	return
}
