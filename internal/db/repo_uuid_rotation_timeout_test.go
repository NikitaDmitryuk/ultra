package db

import (
	"bytes"
	"context"
	"encoding/base64"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/NikitaDmitryuk/ultra/internal/subscriptionkey"
)

// TestManualReissueLogsBlockedTrafficStatsAndRollsBack is an isolated PostgreSQL
// reproducer for a slow history migration. It holds a synthetic row lock, times
// out the reissue, and verifies that the old credential and history remain intact.
func TestManualReissueLogsBlockedTrafficStatsAndRollsBack(t *testing.T) {
	d := openTestDB(t)
	ctx := context.Background()
	keys := &subscriptionkey.Ring{
		Active: "v1",
		Keys:   map[string]string{"v1": base64.StdEncoding.EncodeToString(make([]byte, 32))},
	}
	subscriptions := NewSubscriptionRepo(d, keys)
	users := NewUserRepo(d, subscriptions)
	user, err := users.Add(ctx, "vless", "uuid rotation timeout fixture")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = users.Purge(context.Background(), user.UUID) })
	oldToken, err := subscriptions.Rotate(ctx, user.UUID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Pool.Exec(ctx, `INSERT INTO traffic_stats(user_uuid,collected_at,uplink_bytes,downlink_bytes) VALUES($1,NOW(),1,2)`, user.UUID); err != nil {
		t.Fatal(err)
	}
	lockTx, err := d.Pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer lockTx.Rollback(ctx) //nolint:errcheck
	var rowID int64
	if err := lockTx.QueryRow(ctx, `SELECT id FROM traffic_stats WHERE user_uuid=$1 FOR UPDATE`, user.UUID).Scan(&rowID); err != nil {
		t.Fatal(err)
	}

	var logs bytes.Buffer
	previousLogger := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previousLogger) })

	requestCtx, cancel := context.WithTimeout(ctx, 750*time.Millisecond)
	defer cancel()
	if _, _, err := users.ReissueManualSubscription(requestCtx, user.UUID); err == nil {
		t.Fatal("expected blocked traffic_stats update to time out")
	}
	if err := lockTx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}

	logText := logs.String()
	if !strings.Contains(logText, `stage=traffic_stats`) || !strings.Contains(logText, `msg="UUID rotation step failed"`) {
		t.Fatalf("failed DB stage was not logged: %s", logText)
	}
	if strings.Contains(logText, user.UUID) || strings.Contains(logText, oldToken) {
		t.Fatal("rotation logs contain credential identifiers")
	}
	if _, found, err := users.Lookup(ctx, user.UUID); err != nil || !found {
		t.Fatalf("failed reissue did not preserve the old user: found=%v err=%v", found, err)
	}
	if id, err := subscriptions.Resolve(ctx, oldToken); err != nil || id != user.UUID {
		t.Fatalf("failed reissue did not preserve the old subscription: id=%q err=%v", id, err)
	}
	var statsOwner string
	if err := d.Pool.QueryRow(ctx, `SELECT user_uuid::text FROM traffic_stats WHERE id=$1`, rowID).Scan(&statsOwner); err != nil ||
		statsOwner != user.UUID {
		t.Fatalf("failed reissue changed traffic history: owner=%q err=%v", statsOwner, err)
	}
}
