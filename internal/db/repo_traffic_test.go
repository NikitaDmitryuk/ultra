package db

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestTrafficBucketExpr(t *testing.T) {
	tests := []struct {
		bucket  string
		wantErr bool
	}{
		{bucket: "5m"},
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
	samples := []TrafficSample{
		{UserUUID: userUUID, CollectedAt: hourStart.Add(5 * time.Minute), UplinkBytes: 100, DownlinkBytes: 200},
		{UserUUID: userUUID, CollectedAt: hourStart.Add(35 * time.Minute), UplinkBytes: 300, DownlinkBytes: 400},
	}
	if err := repo.RecordSamples(ctx, samples); err != nil {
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
	if _, err := database.Pool.Exec(ctx, `UPDATE traffic_compaction_state SET phase='backfill',high_id=$1,cursor_id=0,delete_cursor=0 WHERE singleton`, high); err != nil {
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
	day := time.Now().UTC().Truncate(24 * time.Hour)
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
