package db

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/NikitaDmitryuk/ultra/internal/runtimestate"
	"github.com/google/uuid"
)

type trafficFixtureSample struct {
	ExitTag       string
	UserUUID      string
	CollectedAt   time.Time
	UplinkBytes   int64
	DownlinkBytes int64
}

func recordTrafficFixtures(ctx context.Context, d *DB, samples []trafficFixtureSample) error {
	for _, s := range samples {
		var account string
		if err := d.Pool.QueryRow(ctx, `SELECT account_id::text FROM users WHERE uuid=$1`, s.UserUUID).Scan(&account); err != nil {
			return err
		}
		exitID := strings.TrimPrefix(s.ExitTag, "to-exit-")
		if strings.HasPrefix(s.ExitTag, "gaming-to-exit-") {
			exitID = strings.TrimPrefix(s.ExitTag, "gaming-to-exit-")
		}
		// Fixture routes include removed/manual exits; seed their historical scope.
		if exitID != "" && exitID != "direct" && exitID != "block" {
			if _, err := d.Pool.Exec(ctx, `INSERT INTO quota_exit_membership VALUES($1,'manual') ON CONFLICT DO NOTHING`, exitID); err != nil {
				return err
			}
		}
		batch := runtimestate.TrafficBatch{
			Version: runtimestate.TrafficBatchV2, NodeID: uuid.NewString(), BatchID: uuid.NewString(), CollectedAt: s.CollectedAt,
			Samples: []runtimestate.Sample{{AccountID: account, ExitID: exitID, ExitTag: s.ExitTag,
				Period: s.CollectedAt.UTC().Format("2006-01"), CollectedAt: s.CollectedAt,
				UplinkBytes: s.UplinkBytes, DownlinkBytes: s.DownlinkBytes}},
		}
		if err := NewTrafficRepo(d).RecordBatch(ctx, batch); err != nil {
			return err
		}
	}
	return nil
}

func TestTrafficBucketExpr(t *testing.T) {
	tests := []struct {
		bucket  string
		wantErr bool
	}{
		{bucket: "5m", wantErr: true},
		{bucket: "1h"},
		{bucket: "6h"},
		{bucket: "1d"},
		{bucket: "bad", wantErr: true},
	}
	for _, tc := range tests {
		got, err := trafficBucketExpr(tc.bucket)
		if tc.wantErr {
			if err == nil {
				t.Fatalf("expected error for bucket %q, got expr=%q", tc.bucket, got)
			}
			continue
		}
		if err != nil {
			t.Fatalf("unexpected error for %q: %v", tc.bucket, err)
		}
		if got == "" {
			t.Fatalf("empty expression for bucket %q", tc.bucket)
		}
	}
}

func TestTrafficTimelineByBuckets(t *testing.T) {
	database := openTestDB(t)
	ctx := context.Background()
	repo := NewTrafficRepo(database)

	userUUID := uuid.NewString()
	t.Cleanup(func() {
		_, _ = database.Pool.Exec(context.Background(), `DELETE FROM users WHERE uuid=$1`, userUUID)
	})
	if _, err := database.Pool.Exec(ctx, `INSERT INTO users(uuid, name) VALUES($1, 'traffic-timeline-test')`, userUUID); err != nil {
		t.Fatalf("insert user: %v", err)
	}

	now := time.Now().UTC()
	hourStart := now.Truncate(time.Hour)
	samples := []trafficFixtureSample{
		{UserUUID: userUUID, CollectedAt: hourStart.Add(5 * time.Minute), UplinkBytes: 100, DownlinkBytes: 200},
		{UserUUID: userUUID, CollectedAt: hourStart.Add(35 * time.Minute), UplinkBytes: 300, DownlinkBytes: 400},
	}
	if err := recordTrafficFixtures(ctx, database, samples); err != nil {
		t.Fatalf("record samples: %v", err)
	}

	points, err := repo.TrafficTimelineByBuckets(ctx, userUUID, time.Hour, "1h")
	if err != nil {
		t.Fatalf("timeline: %v", err)
	}
	if len(points) != 1 {
		t.Fatalf("point count=%d, want 1: %+v", len(points), points)
	}
	if points[0].UplinkBytes != 400 || points[0].DownlinkBytes != 600 || points[0].TotalBytes != 1000 {
		t.Fatalf("unexpected totals: %+v", points[0])
	}
	monthly, err := repo.GetMonthlyUser(ctx, userUUID, hourStart.Year(), int(hourStart.Month()))
	if err != nil || monthly.UplinkBytes != 400 || monthly.DownlinkBytes != 600 {
		t.Fatalf("monthly totals: %+v, err=%v", monthly, err)
	}
	lastSeen, err := repo.GetLastSeenAll(ctx)
	if err != nil || len(lastSeen) != 1 || !lastSeen[0].LastSeen.Equal(hourStart.Add(35*time.Minute)) {
		t.Fatalf("last seen: %+v, err=%v", lastSeen, err)
	}
}

func TestCompactTrafficBatchPreservesTotalsAndResumes(t *testing.T) {
	database := openTestDB(t)
	ctx := context.Background()
	repo := NewTrafficRepo(database)
	userUUID := uuid.NewString()
	t.Cleanup(func() { _, _ = database.Pool.Exec(context.Background(), `DELETE FROM users WHERE uuid=$1`, userUUID) })
	if _, err := database.Pool.Exec(ctx, `INSERT INTO users(uuid,name) VALUES($1,'traffic-compact-test')`, userUUID); err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 1, 2, 3, 17, 0, 0, time.UTC)
	for i := 0; i < 5; i++ {
		if _, err := database.Pool.Exec(ctx, `INSERT INTO traffic_stats(user_uuid,exit_tag,collected_at,uplink_bytes,downlink_bytes) VALUES($1,'direct',$2,$3,2)`, userUUID, at.Add(time.Duration(i)*time.Minute), i+1); err != nil {
			t.Fatal(err)
		}
	}
	var high int64
	if err := database.Pool.QueryRow(ctx, `SELECT max(id) FROM traffic_stats WHERE user_uuid=$1`, userUUID).Scan(&high); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Pool.Exec(ctx, `UPDATE traffic_stats SET compacted=false WHERE user_uuid=$1`, userUUID); err != nil {
		t.Fatal(err)
	}
	for _, query := range []string{`DELETE FROM traffic_hourly WHERE user_uuid=$1`, `DELETE FROM traffic_last_seen WHERE user_uuid=$1`} {
		if _, err := database.Pool.Exec(ctx, query, userUUID); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := database.Pool.Exec(ctx, `UPDATE traffic_compaction_state SET phase='backfill',high_id=$1,cursor_id=0,delete_cursor=0,allow_delete=true WHERE singleton`, high); err != nil {
		t.Fatal(err)
	}
	if err := repo.CompactTrafficBatch(ctx, 2); err != nil {
		t.Fatal(err)
	}
	if err := repo.CompactTrafficBatch(ctx, 2); err != nil {
		t.Fatal(err)
	}
	if err := repo.CompactTrafficBatch(ctx, 2); err != nil {
		t.Fatal(err)
	}
	var up, down int64
	if err := database.Pool.QueryRow(ctx, `SELECT uplink_bytes,downlink_bytes FROM traffic_hourly WHERE user_uuid=$1 AND exit_tag='direct'`, userUUID).Scan(&up, &down); err != nil ||
		up != 15 ||
		down != 10 {
		t.Fatalf("hourly total=%d/%d err=%v", up, down, err)
	}
	var last time.Time
	if err := database.Pool.QueryRow(ctx, `SELECT last_seen_at FROM traffic_last_seen WHERE user_uuid=$1`, userUUID).Scan(&last); err != nil ||
		!last.Equal(at.Add(4*time.Minute)) {
		t.Fatalf("last seen=%v err=%v", last, err)
	}
	for i := 0; i < 10; i++ {
		if err := repo.CompactTrafficBatch(ctx, 2); err != nil {
			t.Fatal(err)
		}
	}
	var remaining int
	if err := database.Pool.QueryRow(ctx, `SELECT count(*) FROM traffic_stats WHERE id<=$1`, high).Scan(&remaining); err != nil ||
		remaining != 0 {
		t.Fatalf("legacy rows=%d err=%v", remaining, err)
	}
}

func TestTrafficTimelinesMergeUncompactedHistoryAndGroupBuckets(t *testing.T) {
	database := openTestDB(t)
	ctx := context.Background()
	repo := NewTrafficRepo(database)
	userUUID := uuid.NewString()
	t.Cleanup(func() { _, _ = database.Pool.Exec(context.Background(), `DELETE FROM users WHERE uuid=$1`, userUUID) })
	if _, err := database.Pool.Exec(ctx, `INSERT INTO users(uuid,name) VALUES($1,'traffic-merge-test')`, userUUID); err != nil {
		t.Fatal(err)
	}
	var oldPhase string
	var oldHigh, oldCursor, oldDelete int64
	if err := database.Pool.QueryRow(ctx, `SELECT phase,high_id,cursor_id,delete_cursor FROM traffic_compaction_state WHERE singleton`).Scan(&oldPhase, &oldHigh, &oldCursor, &oldDelete); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = database.Pool.Exec(
			context.Background(),
			`UPDATE traffic_compaction_state SET phase=$1,high_id=$2,cursor_id=$3,delete_cursor=$4 WHERE singleton`,
			oldPhase,
			oldHigh,
			oldCursor,
			oldDelete,
		)
	})
	day := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -1)
	for _, h := range []int{1, 2, 7} {
		if _, err := database.Pool.Exec(ctx, `INSERT INTO traffic_hourly(user_uuid,bucket_start,exit_tag,uplink_bytes) VALUES($1,$2,'x',1)`, userUUID, day.Add(time.Duration(h)*time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	for _, h := range []int{8, 9} {
		if _, err := database.Pool.Exec(ctx, `INSERT INTO traffic_stats(user_uuid,exit_tag,collected_at,uplink_bytes) VALUES($1,'x',$2,1)`, userUUID, day.Add(time.Duration(h)*time.Hour+time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := database.Pool.Exec(ctx, `UPDATE traffic_stats SET compacted=false WHERE user_uuid=$1`, userUUID); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Pool.Exec(ctx, `DELETE FROM traffic_hourly WHERE user_uuid=$1 AND bucket_start >= $2`, userUUID, day.Add(8*time.Hour)); err != nil {
		t.Fatal(err)
	}
	var high int64
	if err := database.Pool.QueryRow(ctx, `SELECT max(id) FROM traffic_stats`).Scan(&high); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Pool.Exec(ctx, `UPDATE traffic_compaction_state SET phase='backfill',high_id=$1,cursor_id=0,delete_cursor=0 WHERE singleton`, high); err != nil {
		t.Fatal(err)
	}
	points, err := repo.TrafficTimelineByBuckets(ctx, userUUID, 48*time.Hour, "6h")
	if err != nil {
		t.Fatal(err)
	}
	if len(points) != 2 || points[0].UplinkBytes != 2 || points[1].UplinkBytes != 3 {
		t.Fatalf("6h points=%+v", points)
	}
	points, err = repo.TrafficTimelineByBuckets(ctx, userUUID, 48*time.Hour, "1d")
	if err != nil {
		t.Fatal(err)
	}
	if len(points) != 1 || points[0].UplinkBytes != 5 {
		t.Fatalf("daily points=%+v", points)
	}
}

func TestLastSeenUsesLegacyFallbackDuringBackfill(t *testing.T) {
	database := openTestDB(t)
	ctx := context.Background()
	repo := NewTrafficRepo(database)
	userUUID := uuid.NewString()
	t.Cleanup(func() { _, _ = database.Pool.Exec(context.Background(), `DELETE FROM users WHERE uuid=$1`, userUUID) })
	if _, err := database.Pool.Exec(ctx, `INSERT INTO users(uuid,name) VALUES($1,'last-seen-fallback-test')`, userUUID); err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC().Add(-2 * time.Hour).Truncate(time.Second)
	if _, err := database.Pool.Exec(ctx, `INSERT INTO traffic_stats(user_uuid,collected_at,uplink_bytes) VALUES($1,$2,1)`, userUUID, at); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Pool.Exec(ctx, `UPDATE traffic_stats SET compacted=false WHERE user_uuid=$1`, userUUID); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Pool.Exec(ctx, `DELETE FROM traffic_hourly WHERE user_uuid=$1`, userUUID); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Pool.Exec(ctx, `DELETE FROM traffic_last_seen WHERE user_uuid=$1`, userUUID); err != nil {
		t.Fatal(err)
	}
	var oldPhase string
	var oldHigh, oldCursor, oldDelete int64
	if err := database.Pool.QueryRow(ctx, `SELECT phase,high_id,cursor_id,delete_cursor FROM traffic_compaction_state WHERE singleton`).Scan(&oldPhase, &oldHigh, &oldCursor, &oldDelete); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = database.Pool.Exec(
			context.Background(),
			`UPDATE traffic_compaction_state SET phase=$1,high_id=$2,cursor_id=$3,delete_cursor=$4 WHERE singleton`,
			oldPhase,
			oldHigh,
			oldCursor,
			oldDelete,
		)
	})
	if _, err := database.Pool.Exec(ctx, `DELETE FROM traffic_hourly WHERE user_uuid=$1`, userUUID); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Pool.Exec(ctx, `DELETE FROM traffic_last_seen WHERE user_uuid=$1`, userUUID); err != nil {
		t.Fatal(err)
	}
	var high int64
	if err := database.Pool.QueryRow(ctx, `SELECT max(id) FROM traffic_stats`).Scan(&high); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Pool.Exec(ctx, `UPDATE traffic_compaction_state SET phase='backfill',high_id=$1,cursor_id=0,delete_cursor=0 WHERE singleton`, high); err != nil {
		t.Fatal(err)
	}
	assertLastSeen := func() {
		t.Helper()
		seen, err := repo.GetLastSeenAll(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, user := range seen {
			if user.UserUUID == userUUID && user.LastSeen.Equal(at) {
				return
			}
		}
		t.Fatalf("last-seen fallback missing or changed for %s: %+v", userUUID, seen)
	}
	assertLastSeen()
	if err := repo.CompactTrafficBatch(ctx, 10_000); err != nil {
		t.Fatal(err)
	}
	assertLastSeen()
}

func TestLegacyTrafficWriterMirrorsUntilRollbackWindowCloses(t *testing.T) {
	database := openTestDB(t)
	ctx := context.Background()
	userUUID := uuid.NewString()
	t.Cleanup(func() { _, _ = database.Pool.Exec(context.Background(), `DELETE FROM users WHERE uuid=$1`, userUUID) })
	if _, err := database.Pool.Exec(ctx, `INSERT INTO users(uuid,name) VALUES($1,'legacy-writer-test')`, userUUID); err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC().Truncate(time.Hour)
	if _, err := database.Pool.Exec(ctx, `INSERT INTO traffic_stats(user_uuid,exit_tag,collected_at,uplink_bytes) VALUES($1,'exit',$2,11)`, userUUID, at); err != nil {
		t.Fatal(err)
	}
	var compacted bool
	if err := database.Pool.QueryRow(ctx, `SELECT compacted FROM traffic_stats WHERE user_uuid=$1`, userUUID).Scan(&compacted); err != nil ||
		!compacted {
		t.Fatalf("legacy row not marked mirrored: compacted=%v err=%v", compacted, err)
	}
	var rawCount int
	if err := database.Pool.QueryRow(ctx, `SELECT count(*) FROM traffic_stats WHERE user_uuid=$1`, userUUID).Scan(&rawCount); err != nil ||
		rawCount != 1 {
		t.Fatalf("rollback history raw count=%d err=%v", rawCount, err)
	}
	if _, err := database.Pool.Exec(ctx, `UPDATE traffic_compaction_state SET allow_delete=true WHERE singleton`); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Pool.Exec(ctx, `INSERT INTO traffic_stats(user_uuid,exit_tag,collected_at,uplink_bytes) VALUES($1,'exit',$2,13)`, userUUID, at.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := database.Pool.QueryRow(ctx, `SELECT count(*) FROM traffic_stats WHERE user_uuid=$1`, userUUID).Scan(&rawCount); err != nil ||
		rawCount != 1 {
		t.Fatalf("post-close raw count=%d err=%v", rawCount, err)
	}
	var total int64
	if err := database.Pool.QueryRow(ctx, `SELECT sum(uplink_bytes) FROM traffic_hourly WHERE user_uuid=$1`, userUUID).Scan(&total); err != nil ||
		total != 24 {
		t.Fatalf("mirrored hourly total=%d err=%v", total, err)
	}
}

func TestLegacyUUIDRotationMovesMirroredHourlyTraffic(t *testing.T) {
	database := openTestDB(t)
	ctx := context.Background()
	oldUUID, newUUID := uuid.NewString(), uuid.NewString()
	for _, userUUID := range []string{oldUUID, newUUID} {
		if _, err := database.Pool.Exec(ctx, `INSERT INTO users(uuid,name) VALUES($1,'legacy-rotation-test')`, userUUID); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		_, _ = database.Pool.Exec(context.Background(), `DELETE FROM users WHERE uuid IN ($1,$2)`, oldUUID, newUUID)
	})
	at := time.Now().UTC().Truncate(time.Hour)
	for i, bytes := range []int{11, 13} {
		if _, err := database.Pool.Exec(ctx, `INSERT INTO traffic_stats(user_uuid,exit_tag,collected_at,uplink_bytes) VALUES($1,'exit',$2,$3)`, oldUUID, at.Add(time.Duration(i)*time.Hour), bytes); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := database.Pool.Exec(ctx, `UPDATE traffic_stats SET user_uuid=$2 WHERE user_uuid=$1`, oldUUID, newUUID); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Pool.Exec(ctx, `DELETE FROM users WHERE uuid=$1`, oldUUID); err != nil {
		t.Fatal(err)
	}
	var sum int64
	if err := database.Pool.QueryRow(ctx, `SELECT COALESCE(sum(uplink_bytes),0) FROM traffic_hourly WHERE user_uuid=$1`, newUUID).Scan(&sum); err != nil ||
		sum != 24 {
		t.Fatalf("rotated hourly sum=%d err=%v", sum, err)
	}
	var oldCount int
	if err := database.Pool.QueryRow(ctx, `SELECT count(*) FROM traffic_hourly WHERE user_uuid=$1`, oldUUID).Scan(&oldCount); err != nil ||
		oldCount != 0 {
		t.Fatalf("old hourly rows=%d err=%v", oldCount, err)
	}
	var last time.Time
	if err := database.Pool.QueryRow(ctx, `SELECT last_seen_at FROM traffic_last_seen WHERE user_uuid=$1`, newUUID).Scan(&last); err != nil ||
		!last.Equal(at.Add(time.Hour)) {
		t.Fatalf("new last seen=%s err=%v", last, err)
	}
}

func TestUncompactedUUIDRotationDoesNotDoubleCountTail(t *testing.T) {
	database := openTestDB(t)
	ctx := context.Background()
	oldUUID, newUUID := uuid.NewString(), uuid.NewString()
	for _, userUUID := range []string{oldUUID, newUUID} {
		if _, err := database.Pool.Exec(ctx, `INSERT INTO users(uuid,name) VALUES($1,'uncompacted-rotation-test')`, userUUID); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		_, _ = database.Pool.Exec(context.Background(), `DELETE FROM users WHERE uuid IN ($1,$2)`, oldUUID, newUUID)
	})
	at := time.Now().UTC().Truncate(time.Hour)
	if _, err := database.Pool.Exec(ctx, `INSERT INTO traffic_stats(user_uuid,exit_tag,collected_at,uplink_bytes) VALUES($1,'exit',$2,17)`, oldUUID, at); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Pool.Exec(ctx, `UPDATE traffic_stats SET compacted=false WHERE user_uuid=$1`, oldUUID); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Pool.Exec(ctx, `DELETE FROM traffic_hourly WHERE user_uuid=$1`, oldUUID); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Pool.Exec(ctx, `DELETE FROM traffic_last_seen WHERE user_uuid=$1`, oldUUID); err != nil {
		t.Fatal(err)
	}
	var high int64
	if err := database.Pool.QueryRow(ctx, `SELECT max(id) FROM traffic_stats`).Scan(&high); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Pool.Exec(ctx, `UPDATE traffic_compaction_state SET phase='backfill',high_id=$1,cursor_id=0,delete_cursor=0,allow_delete=false WHERE singleton`, high); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Pool.Exec(ctx, `UPDATE traffic_stats SET user_uuid=$2 WHERE user_uuid=$1`, oldUUID, newUUID); err != nil {
		t.Fatal(err)
	}
	repo := NewTrafficRepo(database)
	points, err := repo.TrafficTimelineByBuckets(ctx, newUUID, 48*time.Hour, "1h")
	if err != nil || len(points) != 1 || points[0].UplinkBytes != 17 {
		t.Fatalf("before backfill points=%+v err=%v", points, err)
	}
	if err = repo.CompactTrafficBatch(ctx, 100); err != nil {
		t.Fatal(err)
	}
	points, err = repo.TrafficTimelineByBuckets(ctx, newUUID, 48*time.Hour, "1h")
	if err != nil || len(points) != 1 || points[0].UplinkBytes != 17 {
		t.Fatalf("after backfill points=%+v err=%v", points, err)
	}
}

func TestTrafficTimelineIncludesHourOverlappingWindowStart(t *testing.T) {
	database := openTestDB(t)
	ctx := context.Background()
	userUUID := uuid.NewString()
	t.Cleanup(func() { _, _ = database.Pool.Exec(context.Background(), `DELETE FROM users WHERE uuid=$1`, userUUID) })
	if _, err := database.Pool.Exec(ctx, `INSERT INTO users(uuid,name) VALUES($1,'traffic-window-edge-test')`, userUUID); err != nil {
		t.Fatal(err)
	}
	bucket := time.Now().UTC().Truncate(time.Hour).Add(-time.Hour)
	if _, err := database.Pool.Exec(ctx, `INSERT INTO traffic_hourly(user_uuid,bucket_start,uplink_bytes) VALUES($1,$2,23)`, userUUID, bucket); err != nil {
		t.Fatal(err)
	}
	points, err := NewTrafficRepo(database).TrafficTimelineByBuckets(ctx, userUUID, time.Hour, "1h")
	if err != nil || len(points) != 1 || points[0].UplinkBytes != 23 {
		t.Fatalf("overlapping hour points=%+v err=%v", points, err)
	}
	if _, err := database.Pool.Exec(ctx, `INSERT INTO traffic_hourly(user_uuid,bucket_start,uplink_bytes) VALUES($1,$2,5),($1,$3,7),($1,$4,11)`, userUUID, bucket.Add(-time.Hour), bucket.Add(time.Hour), bucket.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	points, err = NewTrafficRepo(database).TrafficTimelineByBuckets(ctx, userUUID, time.Hour, "1h")
	if err != nil || len(points) != 2 || !points[0].BucketStart.Equal(bucket) || points[0].UplinkBytes != 23 ||
		!points[1].BucketStart.Equal(bucket.Add(time.Hour)) ||
		points[1].UplinkBytes != 7 {
		t.Fatalf("window boundaries points=%+v err=%v", points, err)
	}
}
