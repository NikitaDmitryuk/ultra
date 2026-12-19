package db

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/NikitaDmitryuk/ultra/internal/db/sqlc"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
)

// TrafficSample is a single per-user traffic delta collected from Xray.
type TrafficSample struct {
	ExitTag       string
	UserUUID      string
	CollectedAt   time.Time
	UplinkBytes   int64
	DownlinkBytes int64
}

// MonthlyTotal holds aggregated traffic for a user in one calendar month.
type MonthlyTotal struct {
	UserUUID      string
	Year          int
	Month         int
	UplinkBytes   int64
	DownlinkBytes int64
	TotalBytes    int64
}

// MonthlyHistoryPoint holds total traffic across all users for one calendar month.
type MonthlyHistoryPoint struct {
	Year          int
	Month         int
	UplinkBytes   int64
	DownlinkBytes int64
	TotalBytes    int64
}

// TrafficTimelinePoint holds per-user traffic aggregated into a time bucket.
type TrafficTimelinePoint struct {
	BucketStart   time.Time `json:"bucket_start"`
	UplinkBytes   int64     `json:"uplink_bytes"`
	DownlinkBytes int64     `json:"downlink_bytes"`
	TotalBytes    int64     `json:"total_bytes"`
}

// UserLastSeen holds the most recent activity timestamp for a user.
type UserLastSeen struct {
	UserUUID string
	LastSeen time.Time
}

// TrafficRepo handles traffic stats storage.
type TrafficRepo struct {
	db *DB
}

// NewTrafficRepo creates a TrafficRepo backed by db.
func NewTrafficRepo(db *DB) *TrafficRepo { return &TrafficRepo{db: db} }

// TrafficTimelineByBuckets exposes the Mini App traffic timeline through the
// TelegramRepo, which already owns the bot-side database connection.
func (r *TelegramRepo) TrafficTimelineByBuckets(
	ctx context.Context,
	userUUID string,
	window time.Duration,
	bucket string,
) ([]TrafficTimelinePoint, error) {
	return trafficTimelineByBuckets(ctx, r.db.Pool, userUUID, window, bucket)
}

func trafficBucketExpr(bucket string) (string, error) {
	switch bucket {
	case "5m", "1h", "6h", "1d":
		return bucket, nil
	default:
		return "", fmt.Errorf("unsupported bucket: %s", bucket)
	}
}

// RecordSamples inserts raw traffic deltas and atomically updates monthly aggregates.
// Samples with both counters at zero are skipped.
func (r *TrafficRepo) RecordSamples(ctx context.Context, samples []TrafficSample) error {
	tx, err := r.db.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	q := r.db.Queries.WithTx(tx)
	var allowDelete bool
	if err := tx.QueryRow(ctx, `SELECT allow_delete FROM traffic_compaction_state WHERE singleton`).Scan(&allowDelete); err != nil {
		return err
	}
	for _, s := range samples {
		if s.UplinkBytes == 0 && s.DownlinkBytes == 0 {
			continue
		}
		userUUID, err := toPGUUID(s.UserUUID)
		if err != nil {
			return err
		}

		exitID := strings.TrimPrefix(s.ExitTag, "to-exit-")
		_, err = tx.Exec(
			ctx,
			`INSERT INTO account_exit_usage(account_id,exit_id,period,uplink_bytes,downlink_bytes) SELECT account_id,$2,$3,$4,$5 FROM users WHERE uuid=$1 ON CONFLICT(account_id,exit_id,period) DO UPDATE SET uplink_bytes=account_exit_usage.uplink_bytes+EXCLUDED.uplink_bytes,downlink_bytes=account_exit_usage.downlink_bytes+EXCLUDED.downlink_bytes`,
			s.UserUUID,
			exitID,
			s.CollectedAt.UTC().Format("2006-01"),
			s.UplinkBytes,
			s.DownlinkBytes,
		)
		if err != nil {
			return err
		}
		if allowDelete {
			bucket := s.CollectedAt.UTC().Truncate(time.Hour)
			if _, err := tx.Exec(ctx, `INSERT INTO traffic_hourly(user_uuid,bucket_start,exit_tag,uplink_bytes,downlink_bytes) VALUES($1,$2,$3,$4,$5) ON CONFLICT(user_uuid,bucket_start,exit_tag) DO UPDATE SET uplink_bytes=traffic_hourly.uplink_bytes+EXCLUDED.uplink_bytes,downlink_bytes=traffic_hourly.downlink_bytes+EXCLUDED.downlink_bytes`, userUUID, toPGTime(bucket), s.ExitTag, s.UplinkBytes, s.DownlinkBytes); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `INSERT INTO traffic_last_seen(user_uuid,last_seen_at) VALUES($1,$2) ON CONFLICT(user_uuid) DO UPDATE SET last_seen_at=GREATEST(traffic_last_seen.last_seen_at,EXCLUDED.last_seen_at)`, userUUID, toPGTime(s.CollectedAt)); err != nil {
				return err
			}
		} else if err := q.InsertTrafficSample(ctx, sqlc.InsertTrafficSampleParams{
			UserUuid:      userUUID,
			ExitTag:       s.ExitTag,
			CollectedAt:   toPGTime(s.CollectedAt),
			UplinkBytes:   s.UplinkBytes,
			DownlinkBytes: s.DownlinkBytes,
		}); err != nil {
			return err
		}
		if s.ExitTag != "" {
			day := time.Date(s.CollectedAt.UTC().Year(), s.CollectedAt.UTC().Month(), s.CollectedAt.UTC().Day(), 0, 0, 0, 0, time.UTC)
			if err := q.UpsertDailyRouteTraffic(ctx, sqlc.UpsertDailyRouteTrafficParams{UserUuid: userUUID, Day: pgtype.Date{Time: day, Valid: true}, ExitTag: s.ExitTag, UplinkBytes: s.UplinkBytes, DownlinkBytes: s.DownlinkBytes}); err != nil {
				return err
			}
		}
		year, month, _ := s.CollectedAt.UTC().Date()
		if err := q.UpsertMonthlyTraffic(ctx, sqlc.UpsertMonthlyTrafficParams{
			UserUuid:      userUUID,
			Year:          int32(year),
			Month:         int32(month),
			UplinkBytes:   s.UplinkBytes,
			DownlinkBytes: s.DownlinkBytes,
		}); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

// GetMonthlyAll returns monthly totals for every user in the given year/month.
func (r *TrafficRepo) GetMonthlyAll(ctx context.Context, year, month int) ([]MonthlyTotal, error) {
	rows, err := r.db.Queries.GetMonthlyAll(ctx, sqlc.GetMonthlyAllParams{Year: int32(year), Month: int32(month)})
	if err != nil {
		return nil, err
	}
	out := make([]MonthlyTotal, 0, len(rows))
	for _, row := range rows {
		total := MonthlyTotal{
			UserUUID:      fromPGUUID(row.UserUuid),
			Year:          int(row.Year),
			Month:         int(row.Month),
			UplinkBytes:   row.UplinkBytes,
			DownlinkBytes: row.DownlinkBytes,
		}
		total.TotalBytes = total.UplinkBytes + total.DownlinkBytes
		out = append(out, total)
	}
	return out, nil
}

// GetMonthlyUser returns the monthly total for a single user.
// Returns zero MonthlyTotal (not an error) when no data exists yet.
func (r *TrafficRepo) GetMonthlyUser(ctx context.Context, userUUID string, year, month int) (MonthlyTotal, error) {
	pgUUID, err := toPGUUID(userUUID)
	if err != nil {
		return MonthlyTotal{UserUUID: userUUID, Year: year, Month: month}, err
	}
	t := MonthlyTotal{UserUUID: userUUID, Year: year, Month: month}
	row, err := r.db.Queries.GetMonthlyUser(ctx, sqlc.GetMonthlyUserParams{UserUuid: pgUUID, Year: int32(year), Month: int32(month)})
	if errors.Is(err, pgx.ErrNoRows) {
		return MonthlyTotal{UserUUID: userUUID, Year: year, Month: month}, nil
	}
	if err != nil {
		return t, err
	}
	t.UplinkBytes = row.UplinkBytes
	t.DownlinkBytes = row.DownlinkBytes
	t.TotalBytes = t.UplinkBytes + t.DownlinkBytes
	return t, nil
}

// GetMonthlyHistory returns total traffic across all users for the last N calendar months,
// sorted from oldest to newest.
func (r *TrafficRepo) GetMonthlyHistory(ctx context.Context, months int) ([]MonthlyHistoryPoint, error) {
	rows, err := r.db.Queries.GetMonthlyHistory(ctx, int32(months))
	if err != nil {
		return nil, err
	}
	out := make([]MonthlyHistoryPoint, 0, len(rows))
	for _, row := range rows {
		p := MonthlyHistoryPoint{
			Year:          int(row.Year),
			Month:         int(row.Month),
			UplinkBytes:   row.UplinkBytes,
			DownlinkBytes: row.DownlinkBytes,
		}
		p.TotalBytes = p.UplinkBytes + p.DownlinkBytes
		out = append(out, p)
	}
	// Reverse so result is oldest→newest.
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out, nil
}

// TrafficTimelineByBuckets returns per-user raw traffic deltas aggregated into
// buckets over the requested window.
func (r *TrafficRepo) TrafficTimelineByBuckets(
	ctx context.Context,
	userUUID string,
	window time.Duration,
	bucket string,
) ([]TrafficTimelinePoint, error) {
	return trafficTimelineByBuckets(ctx, r.db.Pool, userUUID, window, bucket)
}

// PruneOldSamples deletes raw traffic samples older than the given retention period.
// Monthly aggregates in monthly_traffic are not affected — they are permanent.
// Returns the number of rows deleted.
func (r *TrafficRepo) PruneOldSamples(ctx context.Context, retention time.Duration) (int64, error) {
	if err := r.CompactTrafficBatch(ctx, 10_000); err != nil {
		return 0, err
	}
	cutoff := time.Now().Add(-retention)
	if _, err := r.db.Pool.Exec(ctx, `DELETE FROM traffic_hourly WHERE bucket_start < $1`, cutoff); err != nil {
		return 0, err
	}
	return 0, nil
}

// CompactTrafficBatch folds a bounded, checkpointed range of legacy samples into
// hourly buckets. Each batch and its cursor advance commit together, so restart is safe.
func (r *TrafficRepo) CompactTrafficBatch(ctx context.Context, limit int) error {
	if limit < 1 {
		return nil
	}
	tx, err := r.db.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(817365007)`); err != nil {
		return err
	}
	var phase string
	var high, cursor, deleteCursor int64
	var allowDelete bool
	if err = tx.QueryRow(ctx, `SELECT phase,high_id,cursor_id,delete_cursor,allow_delete FROM traffic_compaction_state WHERE singleton FOR UPDATE`).Scan(&phase, &high, &cursor, &deleteCursor, &allowDelete); err != nil {
		return err
	}
	if phase == "done" {
		if !allowDelete {
			return tx.Commit(ctx)
		}
		phase = "delete"
		if _, err = tx.Exec(ctx, `UPDATE traffic_compaction_state SET phase='delete' WHERE singleton`); err != nil {
			return err
		}
	}
	switch phase {
	case "backfill":
		var next int64
		if err = tx.QueryRow(ctx, `SELECT COALESCE(MAX(id),$1) FROM (SELECT id FROM traffic_stats WHERE id>$1 ORDER BY id LIMIT $2) s`, cursor, limit).Scan(&next); err != nil {
			return err
		}
		if next > cursor {
			_, err = tx.Exec(ctx, `INSERT INTO traffic_hourly(user_uuid,bucket_start,exit_tag,uplink_bytes,downlink_bytes)
SELECT user_uuid,date_trunc('hour',collected_at),exit_tag,SUM(uplink_bytes),SUM(downlink_bytes) FROM traffic_stats WHERE id>$1 AND id<=$2 AND NOT compacted GROUP BY user_uuid,date_trunc('hour',collected_at),exit_tag
ON CONFLICT(user_uuid,bucket_start,exit_tag) DO UPDATE SET uplink_bytes=traffic_hourly.uplink_bytes+EXCLUDED.uplink_bytes,downlink_bytes=traffic_hourly.downlink_bytes+EXCLUDED.downlink_bytes`, cursor, next)
			if err != nil {
				return err
			}
			_, err = tx.Exec(
				ctx,
				`INSERT INTO traffic_last_seen(user_uuid,last_seen_at) SELECT user_uuid,MAX(collected_at) FROM traffic_stats WHERE id>$1 AND id<=$2 AND NOT compacted AND uplink_bytes+downlink_bytes>0 GROUP BY user_uuid ON CONFLICT(user_uuid) DO UPDATE SET last_seen_at=GREATEST(traffic_last_seen.last_seen_at,EXCLUDED.last_seen_at)`,
				cursor,
				next,
			)
			if err != nil {
				return err
			}
			if _, err = tx.Exec(ctx, `UPDATE traffic_stats SET compacted=true WHERE id>$1 AND id<=$2 AND NOT compacted`, cursor, next); err != nil {
				return err
			}
			if _, err = tx.Exec(ctx, `UPDATE traffic_compaction_state SET cursor_id=$1,high_id=GREATEST(high_id,$1) WHERE singleton`, next); err != nil {
				return err
			}
		} else if allowDelete {
			if _, err = tx.Exec(ctx, `UPDATE traffic_compaction_state SET phase='delete',high_id=GREATEST(high_id,COALESCE((SELECT MAX(id) FROM traffic_stats),0)) WHERE singleton`); err != nil {
				return err
			}
		} else {
			if _, err = tx.Exec(ctx, `UPDATE traffic_compaction_state SET phase='done',high_id=GREATEST(high_id,COALESCE((SELECT MAX(id) FROM traffic_stats),0)) WHERE singleton`); err != nil {
				return err
			}
		}
	case "delete":
		var next int64
		if err = tx.QueryRow(ctx, `SELECT COALESCE(MAX(id),$1) FROM (SELECT id FROM traffic_stats WHERE id>$1 ORDER BY id LIMIT $2) s`, deleteCursor, limit).Scan(&next); err != nil {
			return err
		}
		if next > deleteCursor {
			if _, err = tx.Exec(ctx, `DELETE FROM traffic_stats WHERE id>$1 AND id<=$2`, deleteCursor, next); err != nil {
				return err
			}
			if _, err = tx.Exec(ctx, `UPDATE traffic_compaction_state SET delete_cursor=$1,high_id=GREATEST(high_id,$1) WHERE singleton`, next); err != nil {
				return err
			}
		} else if _, err = tx.Exec(ctx, `UPDATE traffic_compaction_state SET phase='done' WHERE singleton`); err != nil {
			return err
		}
	default:
		return fmt.Errorf("unknown traffic compaction phase %q", phase)
	}

	return tx.Commit(ctx)
}

// GetLastSeenAll returns the most recent activity timestamp for each user that has ever
// transferred traffic. Users with no traffic samples are omitted.
func (r *TrafficRepo) GetLastSeenAll(ctx context.Context) ([]UserLastSeen, error) {
	rows, err := r.db.Pool.Query(ctx, `WITH compaction AS (
		SELECT phase,cursor_id,high_id FROM traffic_compaction_state WHERE singleton
	), history AS (
		SELECT user_uuid,last_seen_at FROM traffic_last_seen
		UNION ALL
		SELECT t.user_uuid,t.collected_at FROM traffic_stats t CROSS JOIN compaction c
		WHERE c.phase='backfill' AND t.id>c.cursor_id AND NOT t.compacted AND t.uplink_bytes+t.downlink_bytes>0
	)
	SELECT user_uuid,MAX(last_seen_at)::timestamptz AS last_seen FROM history GROUP BY user_uuid`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]UserLastSeen, 0)
	for rows.Next() {
		var userUUID pgtype.UUID
		var lastSeen pgtype.Timestamptz
		if err := rows.Scan(&userUUID, &lastSeen); err != nil {
			return nil, err
		}
		out = append(out, UserLastSeen{UserUUID: fromPGUUID(userUUID), LastSeen: timeFromPG(lastSeen)})
	}
	return out, rows.Err()
}

func trafficTimelineByBuckets(
	ctx context.Context,
	pool *pgxpool.Pool,
	userUUID string,
	window time.Duration,
	bucket string,
) ([]TrafficTimelinePoint, error) {
	pgUUID, err := toPGUUID(userUUID)
	if err != nil {
		return nil, err
	}
	group := map[string]string{
		"5m": "(date_trunc('hour', bucket_start) + ((extract(minute from bucket_start)::int / 5) * interval '5 minutes'))",
		"1h": "date_trunc('hour', bucket_start)",
		"6h": "((date_trunc('day', bucket_start AT TIME ZONE 'UTC') + ((extract(hour from bucket_start AT TIME ZONE 'UTC')::int / 6) * interval '6 hours')) AT TIME ZONE 'UTC')",
		"1d": "(date_trunc('day', bucket_start AT TIME ZONE 'UTC') AT TIME ZONE 'UTC')",
	}[bucket]
	if group == "" {
		return nil, fmt.Errorf("unsupported bucket: %s", bucket)
	}
	query := `WITH compaction AS (SELECT phase,cursor_id,high_id FROM traffic_compaction_state WHERE singleton), history AS (
 SELECT user_uuid,bucket_start,exit_tag,uplink_bytes,downlink_bytes FROM traffic_hourly
 UNION ALL
 SELECT t.user_uuid,date_trunc('hour',t.collected_at),t.exit_tag,t.uplink_bytes,t.downlink_bytes FROM traffic_stats t CROSS JOIN compaction c
 WHERE c.phase='backfill' AND t.id>c.cursor_id AND NOT t.compacted
) SELECT ` + group + ` AS bucket_start,SUM(h.uplink_bytes)::bigint,SUM(h.downlink_bytes)::bigint FROM history h
WHERE h.user_uuid=$1 AND h.bucket_start+INTERVAL '1 hour'>NOW()-$2::interval GROUP BY 1 ORDER BY 1`
	rows, err := pool.Query(ctx, query, pgUUID, toPGInterval(window))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TrafficTimelinePoint{}
	for rows.Next() {
		var p TrafficTimelinePoint
		if err := rows.Scan(&p.BucketStart, &p.UplinkBytes, &p.DownlinkBytes); err != nil {
			return nil, err
		}
		p.TotalBytes = p.UplinkBytes + p.DownlinkBytes
		out = append(out, p)
	}
	return out, rows.Err()
}
