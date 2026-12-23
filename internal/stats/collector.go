// Package stats checkpoints measured traffic and replays durable batches to PostgreSQL.
package stats

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/NikitaDmitryuk/ultra/internal/runtimestate"
	"github.com/google/uuid"

	xraystats "github.com/xtls/xray-core/features/stats"
)

// XrayInstance is the subset of proxy.Runner used by the collector.
// Declared as an interface to keep the stats package decoupled from proxy.
type XrayInstance interface {
	// GetStatsManager returns the Xray stats.Manager feature, or nil if stats are not enabled.
	GetStatsManager() xraystats.Manager
}

// TrafficDB is the subset of db.TrafficRepo used by the collector.
type TrafficDB interface {
	BatchReceiver
	PruneOldSamples(ctx context.Context, retention time.Duration) (int64, error)
}

// BatchReceiver validates a replay snapshot and commits individual batches.
type BatchReceiver interface {
	PreflightBatches(ctx context.Context, batches []runtimestate.TrafficBatch) error
	RecordBatch(ctx context.Context, batch runtimestate.TrafficBatch) error
}

// SampleRetention is how long raw traffic_stats rows are kept before pruning.
// Monthly aggregates in monthly_traffic are unaffected and kept indefinitely.
const SampleRetention = 60 * 24 * time.Hour // 60 days

// Collector periodically checkpoints measured traffic for durable replay.
type Collector struct {
	xray     XrayInstance
	traffic  TrafficDB
	interval time.Duration
	log      *slog.Logger

	state              *runtimestate.Store
	mu                 sync.Mutex
	pending            *runtimestate.TrafficBatch
	pendingFull        bool
	recoveryCheckpoint bool
	replaying          chan struct{}
	stop               chan struct{}
	done               chan struct{}
	closeErr           error
}

// NewDurable checkpoints independently of PostgreSQL availability every five seconds.
func NewDurable(xray XrayInstance, traffic TrafficDB, state *runtimestate.Store, log *slog.Logger) *Collector {
	if log == nil {
		log = slog.Default()
	}
	return &Collector{
		xray:      xray,
		traffic:   traffic,
		interval:  5 * time.Second,
		log:       log,
		state:     state,
		replaying: make(chan struct{}, 1),
		stop:      make(chan struct{}),
		done:      make(chan struct{}),
	}
}

// Start launches the background collection loop.
func (c *Collector) Start() {
	go c.loop()
}

// Close stops the collection loop and waits for it to finish.
func (c *Collector) Close() error {
	close(c.stop)
	<-c.done
	return c.closeErr
}

func (c *Collector) loop() {
	defer close(c.done)
	workerDone := make(chan struct{})
	go func() { defer close(workerDone); c.replayLoop() }()
	defer func() { <-workerDone }()
	t := time.NewTicker(c.interval)
	defer t.Stop()
	prune := time.NewTicker(time.Minute)
	defer prune.Stop()
	// Prune once on startup so stale rows are removed immediately after a long downtime.
	c.prune()
	for {
		select {
		case <-c.stop:
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			c.closeErr = c.Checkpoint(ctx)
			cancel()
			return
		case <-t.C:
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			if err := c.Checkpoint(ctx); err != nil {
				c.log.Warn("stats: checkpoint failed", "err", err)
			}
			cancel()
		case <-prune.C:
			c.prune()
		}
	}
}

func (c *Collector) prune() {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	c.mu.Lock()
	traffic := c.traffic
	c.mu.Unlock()
	if traffic == nil {
		return
	}
	n, err := traffic.PruneOldSamples(ctx, SampleRetention)
	if err != nil {
		c.log.Warn("stats: prune old samples failed", "err", err)
		return
	}
	if n > 0 {
		c.log.Info("stats: pruned old traffic samples", "deleted", n, "retention_days", int(SampleRetention.Hours()/24))
	}
}

func (c *Collector) SetTrafficDB(traffic TrafficDB) { c.mu.Lock(); c.traffic = traffic; c.mu.Unlock() }

// Checkpoint retains a drained batch in memory on a disk error; it never drains twice.
func (c *Collector) Checkpoint(ctx context.Context) error { return c.checkpoint(ctx, false) }

// CheckpointFull queues one recovery reconciliation per process, independent of
// replay or control refresh failures. Restoring an older DB requires a restart.
func (c *Collector) CheckpointFull(ctx context.Context) error { return c.checkpoint(ctx, true) }
func (c *Collector) checkpoint(ctx context.Context, full bool) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.state == nil {
		return errors.New("durable store unavailable")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if c.pending != nil {
		appendPending := c.state.AppendBatch
		if c.pendingFull {
			appendPending = c.state.AppendBatchFull
		}
		if err := appendPending(*c.pending); err != nil {
			return err
		}
		c.recoveryCheckpoint = c.recoveryCheckpoint || c.pendingFull
		c.pending = nil
		c.pendingFull = false
	}
	full = full && !c.recoveryCheckpoint
	meter, ok := c.xray.(interface {
		DrainAccountTrafficBuckets() map[string]map[string]map[time.Time][2]int64
	})
	if !ok {
		legacy, legacyOK := c.xray.(interface {
			DrainAccountTraffic() map[string]map[string][2]int64
		})
		if !legacyOK {
			return errors.New("route traffic meter required")
		}
		return c.appendCheckpoint(full, c.legacyBatch(legacy.DrainAccountTraffic()))
	}
	measured := meter.DrainAccountTrafficBuckets()
	batch := runtimestate.TrafficBatch{
		Version:     runtimestate.TrafficBatchV1,
		NodeID:      c.state.NodeID(),
		BatchID:     uuid.NewString(),
		CollectedAt: time.Now().UTC(),
	}
	for account, tags := range measured {
		for tag, byHour := range tags {
			for admittedAt, n := range byHour {
				if n[0] == 0 && n[1] == 0 {
					continue
				}
				batch.Version = runtimestate.TrafficBatchV2
				admittedAt = admittedAt.UTC()
				batch.Samples = append(batch.Samples, runtimestate.Sample{
					AccountID: account, ExitID: exitIDFromOutboundTag(tag), ExitTag: tag,
					Period: admittedAt.Format("2006-01"), CollectedAt: admittedAt,
					UplinkBytes: n[0], DownlinkBytes: n[1],
				})
			}
		}
	}
	return c.appendCheckpoint(full, batch)
}

func (c *Collector) legacyBatch(measured map[string]map[string][2]int64) runtimestate.TrafficBatch {
	at := time.Now().UTC()
	batch := runtimestate.TrafficBatch{
		Version:     runtimestate.TrafficBatchV1,
		NodeID:      c.state.NodeID(),
		BatchID:     uuid.NewString(),
		CollectedAt: at,
	}
	for account, tags := range measured {
		for tag, n := range tags {
			batch.Samples = append(
				batch.Samples,
				runtimestate.Sample{
					AccountID:     account,
					ExitID:        exitIDFromOutboundTag(tag),
					ExitTag:       tag,
					Period:        at.Format("2006-01"),
					UplinkBytes:   n[0],
					DownlinkBytes: n[1],
				},
			)
		}
	}
	return batch
}

func (c *Collector) appendCheckpoint(full bool, batch runtimestate.TrafficBatch) error {
	// Empty measurement still flushes conservative durable reservations after a crash.
	appendBatch := c.state.AppendBatch
	if full {
		appendBatch = c.state.AppendBatchFull
	}
	if err := appendBatch(batch); err != nil {
		c.pending = &batch
		c.pendingFull = full
		return err
	}
	c.recoveryCheckpoint = c.recoveryCheckpoint || full
	return nil
}

func exitIDFromOutboundTag(tag string) string {
	if tag == "exit-ping-block" {
		return "block"
	}
	if id := strings.TrimPrefix(tag, "to-exit-"); id != tag {
		return id
	}
	return strings.TrimPrefix(tag, "gaming-to-exit-")
}
func (c *Collector) Replay(ctx context.Context) error {
	select {
	case c.replaying <- struct{}{}:
		defer func() { <-c.replaying }()
	case <-ctx.Done():
		return ctx.Err()
	}
	c.mu.Lock()
	traffic := c.traffic
	c.mu.Unlock()
	if traffic == nil {
		return errors.New("traffic database unavailable")
	}
	return ReplayPending(ctx, c.state, traffic)
}

// ReplayPending preflights bounded pages of a fixed key snapshot before writing
// them. An invalid page remains queued; earlier confirmed pages stay committed.
// Checkpoints appended during replay wait for the next pass. Callers must
// serialize replay; offline drain owns the store exclusively.
func ReplayPending(ctx context.Context, state *runtimestate.Store, receiver BatchReceiver) error {
	if state == nil {
		return errors.New("durable store unavailable")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	ids, err := state.PendingBatchIDs(ctx)
	if err != nil {
		return err
	}
	const maxPageBatches = 64
	for len(ids) != 0 {
		batches, err := state.PendingBatchPage(ctx, ids[:min(len(ids), maxPageBatches)])
		if err != nil {
			return err
		}
		if err := receiver.PreflightBatches(ctx, batches); err != nil {
			return err
		}
		for _, b := range batches {
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := receiver.RecordBatch(ctx, b); err != nil {
				return err
			}
			if err := state.AckBatch(b.BatchID); err != nil {
				return err
			}
		}
		ids = ids[len(batches):]
	}
	return nil
}
func (c *Collector) replayLoop() {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	prune := time.NewTicker(24 * time.Hour)
	defer prune.Stop()
	for {
		select {
		case <-c.stop:
			return
		case <-ticker.C:
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			err := c.Replay(ctx)
			cancel()
			if err != nil {
				c.log.Warn("stats: replay deferred", "err", err)
			}
		case <-prune.C:
			c.prune()
		}
	}
}
