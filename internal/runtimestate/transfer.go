package runtimestate

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"slices"
	"sync"
	"time"

	bolt "go.etcd.io/bbolt"
	boltErrors "go.etcd.io/bbolt/errors"
)

const (
	transferFlushInterval  = 5 * time.Second
	transferFlushThreshold = 8 << 20
	// This bounds data that can be lost on abrupt exit and bounds writes already
	// authorized when a quota changes. It is shared across all flows on a bridge.
	MaxUncommittedTransferBytes = 32 << 20
)

type transferAccounting struct {
	mu          sync.Mutex
	rows        map[string]quotaState
	exits       map[quotaAuthorizationKey][]string
	confirmed   time.Time
	err         error
	flushErr    error
	update      func(func(*bolt.Tx) error) error
	journalFull bool
	closing     bool

	held                      map[string]int64
	completed                 map[string]int64
	active                    map[*transferRecord]struct{}
	uncertainPoolRows         map[string]QuotaLimit
	heldBytes, completedBytes int64
	changed                   chan struct{}
	wake                      chan struct{}
	stop                      chan struct{}
	done                      chan struct{}
}

// Transfer identifies one buffer handed to the data plane. Complete must be
// called exactly once after the handoff, even when the underlying write fails.
type Transfer struct {
	accounting *transferAccounting
	record     *transferRecord
}

type transferRecord struct {
	keys                  []string
	account, exit, period string
	n                     int64
	admittedAt            time.Time
}

func (s *Store) startTransfers() {
	a := &transferAccounting{
		held: map[string]int64{}, completed: map[string]int64{}, active: map[*transferRecord]struct{}{},
		changed: make(chan struct{}), wake: make(chan struct{}, 1),
		stop: make(chan struct{}), done: make(chan struct{}),
	}
	s.transfers = a
	s.refreshTransferPolicy()
	go func() {
		defer close(a.done)
		ticker := time.NewTicker(transferFlushInterval)
		defer ticker.Stop()
		for {
			select {
			case <-a.stop:
				return
			case <-a.wake:
			case <-ticker.C:
			}
			s.mu.Lock()
			_ = s.flushTransfers()
			s.mu.Unlock()
		}
	}()
}

// refreshTransferPolicy is called with the store transaction mutex held or at
// initialization.
func (s *Store) refreshTransferPolicy() {
	a := s.transfers
	if a == nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	s.refreshTransferPolicyLocked()
}

func (s *Store) refreshTransferPolicyLocked() {
	a := s.transfers
	rows := map[string]quotaState{}
	err := s.db.View(func(tx *bolt.Tx) error {
		return tx.Bucket(quotaBucket).ForEach(func(key, raw []byte) error {
			var q quotaState
			if err := json.Unmarshal(raw, &q); err != nil {
				return err
			}
			if !q.ChargeOnly && !q.ExpiresAt.IsZero() {
				rows[string(key)] = q
			}
			return nil
		})
	})
	for k, q := range rows {
		old := a.rows[k]
		if q.EmergencyBaseline == nil && q.EmergencyAfter.Equal(old.EmergencyAfter) {
			q.EmergencyBaseline = old.EmergencyBaseline
			rows[k] = q
		}
	}
	hadError, wasFull := a.err != nil, a.journalFull
	a.rows = rows
	a.exits = s.quotaExits
	a.confirmed = s.snapshotConfirmedAt
	a.err = errors.Join(err, s.snapshotErr, s.quotaIndexErr)
	a.journalFull = s.journalErr != nil || len(s.journalRejected) != 0 || s.journalSize >= MaxPendingBytes-1024*1024
	if hadError || a.err != nil || wasFull != a.journalFull {
		a.signalChanged()
	}
}

// Plan charges for already admitted buffers before committing a new policy.
// Revoked owners may have no personal pool limit, but their bytes still need a
// durable destination. Such a row only carries charges; it cannot authorize traffic.
func (a *transferAccounting) planPoolMigration(limits []QuotaLimit) ([]QuotaLimit, map[*transferRecord][]QuotaLimit) {
	migrations := map[*transferRecord][]QuotaLimit{}
	if len(a.active) == 0 {
		return limits, migrations
	}
	known := make(map[string]bool, len(limits))
	for _, limit := range limits {
		known[quotaKey(limit.AccountID, limit.ExitID, limit.Period)] = true
	}
	expanded := slices.Clone(limits)
	for record := range a.active {
		pools := map[string]bool{}
		for _, limit := range limits {
			if limit.Period != record.period {
				continue
			}
			if limit.Scope == "" && limit.ExitID == record.exit && limit.PoolScope != "" &&
				(limit.AccountID == record.account || limit.AccountID == "") {
				pools[ProviderPoolID(limit.PoolScope)] = true
			}
			if limit.Scope == "provider_pool" && limit.AccountID == "" && slices.Contains(limit.Members, record.exit) {
				pools[limit.ExitID] = true
			}
		}
		for id := range pools {
			for _, account := range []string{record.account, ""} {
				key := quotaKey(account, id, record.period)
				if slices.Contains(record.keys, key) {
					continue
				}
				charge := QuotaLimit{
					Scope: "provider_pool", ChargeOnly: true, AccountID: account, ExitID: id, Period: record.period,
				}
				migrations[record] = append(migrations[record], charge)
				if !known[key] {
					expanded = append(expanded, charge)
					known[key] = true
				}
			}
		}
	}
	return expanded, migrations
}

func (a *transferAccounting) applyPoolMigration(migrations map[*transferRecord][]QuotaLimit, ambiguous bool) {
	if ambiguous {
		// Admission has failed closed. In-flight traffic must still count if the
		// candidate actually committed. If it did not, the same charge can be
		// retained conservatively in an unauthorized row created during flush.
		a.uncertainPoolRows = map[string]QuotaLimit{}
	}
	for record, charges := range migrations {
		for _, charge := range charges {
			key := quotaKey(charge.AccountID, charge.ExitID, charge.Period)
			record.keys = append(record.keys, key)
			a.held[key] += record.n
			if ambiguous {
				a.uncertainPoolRows[key] = charge
			}
		}
	}
}

func (a *transferAccounting) validateLease(now time.Time) error {
	if a.closing {
		return boltErrors.ErrDatabaseNotOpen
	}
	if a.err != nil {
		return a.err
	}
	if a.flushErr != nil {
		return a.flushErr
	}
	if now.Before(a.confirmed.Add(-time.Minute)) || !now.Before(a.confirmed.Add(SnapshotTTL)) {
		return ErrExpired
	}
	return nil
}

func (a *transferAccounting) available(key string, now time.Time, accountQuota bool) (quotaState, int64, error) {
	q, ok := a.rows[key]
	if !ok {
		return q, 0, ErrQuota
	}
	if !now.Before(q.ExpiresAt) {
		return q, 0, ErrExpired
	}
	// Include writes already admitted, so concurrent streams and shared pools
	// cannot independently spend the same headroom.
	pending := a.completed[key]
	inFlight := a.held[key]
	if pending > math.MaxInt64-q.Spent || inFlight > math.MaxInt64-q.Spent-pending {
		return q, 0, ErrQuota
	}
	q.Spent += pending
	if !q.EmergencyAfter.IsZero() && !now.Before(q.EmergencyAfter) && q.EmergencyBaseline == nil {
		baseline := q.Spent
		q.EmergencyBaseline = &baseline
	}
	q.Spent += inFlight
	if accountQuota {
		return q, max(0, q.LimitBytes-q.Spent), nil
	}
	return q, quotaAvailable(q, now), nil
}

// Store.mu precedes a.mu, so the database and pending deltas cannot straddle a flush.
func (a *transferAccounting) loadRemainingQuota(tx *bolt.Tx, key string, now time.Time) (quotaState, error) {
	q, err := loadQuota(tx, key, now)
	if err != nil || a == nil {
		return q, err
	}
	if a.flushErr != nil {
		return q, a.flushErr
	}
	pending, held := a.completed[key], a.held[key]
	if pending > math.MaxInt64-q.Spent || held > math.MaxInt64-q.Spent-pending {
		return q, ErrQuota
	}
	q.Spent += pending
	if q.EmergencyBaseline == nil {
		if policy, ok := a.rows[key]; ok && q.EmergencyAfter.Equal(policy.EmergencyAfter) {
			q.EmergencyBaseline = policy.EmergencyBaseline
		}
		if q.EmergencyBaseline == nil && !q.EmergencyAfter.IsZero() && !now.Before(q.EmergencyAfter) {
			baseline := q.Spent
			q.EmergencyBaseline = &baseline
		}
	}
	q.Spent += held
	return q, nil
}

func (a *transferAccounting) admit(account, exit, period string, n int64, now time.Time, hold bool) (Transfer, error) {
	u := quotaKey(account, exit, period)
	g := quotaKey("", exit, period)
	personal, left, err := a.available(u, now, true)
	if err != nil {
		return Transfer{}, err
	}
	global, sharedLeft, err := a.available(g, now, false)
	if err != nil {
		return Transfer{}, err
	}
	if left < n || sharedLeft < n || personal.PoolScope != global.PoolScope {
		return Transfer{}, ErrQuota
	}
	record := &transferRecord{keys: []string{u, g}, account: account, exit: exit, period: period, n: n, admittedAt: now.UTC()}
	t := Transfer{accounting: a, record: record}
	if personal.PoolScope != "" {
		id := ProviderPoolID(personal.PoolScope)
		record.keys = append(record.keys, quotaKey(account, id, period), quotaKey("", id, period))
		for _, k := range record.keys[2:] {
			row, remaining, err := a.available(k, now, false)
			if err != nil {
				return Transfer{}, err
			}
			if row.Scope != "provider_pool" || remaining < n {
				return Transfer{}, ErrQuota
			}
		}
	}
	if hold {
		for _, k := range record.keys {
			row := a.rows[k]
			if !row.EmergencyAfter.IsZero() && !now.Before(row.EmergencyAfter) && row.EmergencyBaseline == nil {
				baseline := row.Spent + a.completed[k]
				row.EmergencyBaseline = &baseline
				a.rows[k] = row
			}
			a.held[k] += n
		}
		a.heldBytes += n
		a.active[record] = struct{}{}
	}
	return t, nil
}

// AdmissionTime is the trusted time at which this buffer was authorized.
// Callers use it for traffic attribution, not for quota calculation.
func (t Transfer) AdmissionTime() time.Time {
	if t.record == nil {
		return time.Time{}
	}
	return t.record.admittedAt
}

// BeginTransfer admits a buffer without waiting for bbolt in the ordinary
// case. If the bounded backlog fills, it waits for committed space or cancel.
func (s *Store) BeginTransfer(ctx context.Context, account, exit string, n int64) (Transfer, error) {
	a := s.transfers
	if n <= 0 || n > MaxUncommittedTransferBytes || account == "" || exit == "" {
		return Transfer{}, ErrQuota
	}
	for {
		a.mu.Lock()
		now := s.now()
		if err := a.validateLease(now); err != nil {
			a.mu.Unlock()
			return Transfer{}, err
		}
		if a.journalFull {
			a.mu.Unlock()
			return Transfer{}, ErrJournalFull
		}
		if a.heldBytes+a.completedBytes+n <= MaxUncommittedTransferBytes {
			t, err := a.admit(account, exit, now.UTC().Format("2006-01"), n, now, true)
			a.mu.Unlock()
			return t, err
		}
		changed := a.changed
		a.mu.Unlock()
		select {
		case <-ctx.Done():
			return Transfer{}, ctx.Err()
		case <-changed:
		}
	}
}

// ValidateTransferAuthorization gates bridge-local direct traffic against the
// same in-memory policy without charging an exit.
func (s *Store) ValidateTransferAuthorization(account string) error {
	_, err := s.ValidateTransferAuthorizationAt(account)
	return err
}

// ValidateTransferAuthorizationAt is the direct-route counterpart of
// BeginTransfer. It returns the admission time without reserving bytes.
func (s *Store) ValidateTransferAuthorizationAt(account string) (time.Time, error) {
	a := s.transfers
	a.mu.Lock()
	defer a.mu.Unlock()
	now := s.now()
	if err := a.validateLease(now); err != nil {
		return time.Time{}, err
	}
	if a.journalFull {
		return time.Time{}, ErrJournalFull
	}
	period := now.UTC().Format("2006-01")
	for _, exit := range a.exits[quotaAuthorizationKey{account: account, period: period}] {
		if _, err := a.admit(account, exit, period, 1, now, false); err == nil {
			return now.UTC(), nil
		}
	}
	return time.Time{}, ErrQuota
}

func (t Transfer) Complete(delivered bool) {
	a := t.accounting
	if a == nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	record := t.record
	for _, k := range record.keys {
		a.held[k] -= record.n
		if a.held[k] == 0 {
			delete(a.held, k)
		}
		if delivered {
			a.completed[k] += record.n
		}
	}
	delete(a.active, record)
	a.heldBytes -= record.n
	a.signalChanged()
	if !delivered {
		return
	}
	a.completedBytes += record.n
	if a.completedBytes >= transferFlushThreshold && a.completedBytes-record.n < transferFlushThreshold {
		select {
		case a.wake <- struct{}{}:
		default:
		}
	}
}

func (a *transferAccounting) signalChanged() {
	close(a.changed)
	a.changed = make(chan struct{})
}

// A callback failure is safe to retry. A commit error is ambiguous: never
// retry it in this process, as the same deltas might already be durable.
// The caller holds Store.mu, which serializes durable changes to quota policy.
func (s *Store) flushTransfers() error {
	a := s.transfers
	if a == nil {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return s.flushTransfersLocked(true)
}

// Policy transitions and prepaid reservations keep the accounting lock throughout
// their transaction. Ordinary flushes can admit new buffers against the unchanged
// policy while the snapshot is being committed.
func (s *Store) flushTransfersLocked(allowConcurrentTransfers bool) error {
	a := s.transfers
	if a.flushErr != nil {
		return a.flushErr
	}
	if a.completedBytes == 0 {
		return nil
	}
	completedBytes := a.completedBytes
	deltas := make(map[string]int64, len(a.completed))
	policies := make(map[string]quotaState, len(a.completed))
	for k, n := range a.completed {
		deltas[k] = n
		policies[k] = a.rows[k]
	}
	update := s.db.Update
	if a.update != nil {
		update = a.update
	}
	// Policy changes need Store.mu, so this map is stable for the transaction.
	uncertainPoolRows := a.uncertainPoolRows
	write := func(tx *bolt.Tx) error {
		rows := tx.Bucket(quotaBucket)
		for k, n := range deltas {
			key := []byte(k)
			var q quotaState
			raw := rows.Get(key)
			if charge, ok := uncertainPoolRows[k]; raw == nil && ok {
				q.QuotaLimit = charge
			} else if err := json.Unmarshal(raw, &q); err != nil {
				return err
			}
			if n > math.MaxInt64-q.Spent {
				return errors.New("transfer charge overflow")
			}
			if p := policies[k]; q.EmergencyBaseline == nil && q.EmergencyAfter.Equal(p.EmergencyAfter) {
				q.EmergencyBaseline = p.EmergencyBaseline
			}
			q.Spent += n
			raw, err := json.Marshal(q)
			if err != nil {
				return err
			}
			if err := rows.Put(key, raw); err != nil {
				return err
			}
		}
		return nil
	}
	var callbackErr error
	err := func() error {
		// Keep the snapshot in completed until commit succeeds, so admissions still
		// charge it against both quota and the bounded uncommitted byte budget.
		if allowConcurrentTransfers {
			a.mu.Unlock()
			defer a.mu.Lock()
		}
		return update(func(tx *bolt.Tx) error {
			callbackErr = write(tx)
			return callbackErr
		})
	}()
	if err != nil {
		if callbackErr == nil {
			a.flushErr = err
			a.signalChanged()
		}
		return err
	}
	for k, n := range deltas {
		a.completed[k] -= n
		if a.completed[k] == 0 {
			delete(a.completed, k)
		}
		if q, ok := a.rows[k]; ok {
			q.Spent += n
			a.rows[k] = q
		}
	}
	a.completedBytes -= completedBytes
	if a.completedBytes >= transferFlushThreshold {
		select {
		case a.wake <- struct{}{}:
		default:
		}
	}
	a.signalChanged()
	return nil
}

func (s *Store) updateTransferJournalStatus() {
	if a := s.transfers; a != nil {
		a.mu.Lock()
		full := s.journalErr != nil || len(s.journalRejected) != 0 || s.journalSize >= MaxPendingBytes-1024*1024
		if full != a.journalFull {
			a.journalFull = full
			a.signalChanged()
		}
		a.mu.Unlock()
	}
}

func (s *Store) failJournal(err error) {
	s.journalErr = err
	s.updateTransferJournalStatus()
}
