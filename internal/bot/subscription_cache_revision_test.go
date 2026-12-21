package bot

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func TestSubscriptionCacheRevisionInvalidatesLegacySnapshotDurably(t *testing.T) {
	ctx := context.Background()
	var revision atomic.Int64
	entries := map[string]cachedSubscription{"token?format=uri": {Body: []byte("old"), ConfirmedAt: time.Now()}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/subscriptions/cache/revision", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-token" {
			t.Error("missing control-plane auth")
		}
		_ = json.NewEncoder(w).Encode(map[string]int64{"revision": revision.Load()})
	})
	mux.HandleFunc("GET /v1/subscriptions/cache", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(subscriptionCacheSnapshot{Version: 1, Revision: revision.Load(), Entries: entries})
	})
	server := httptest.NewServer(mux)
	defer server.Close()
	path := filepath.Join(t.TempDir(), "subscriptions.json")
	legacyData, err := json.Marshal(subscriptionCacheSnapshot{Version: 1, Entries: entries})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, legacyData, 0600); err != nil {
		t.Fatal(err)
	}
	b := &Bot{adminAPIURL: server.URL, adminAPIToken: "test-token"}
	if err := b.ConfigureSubscriptionCache(path); err != nil {
		t.Fatal(err)
	}
	if changed, err := b.syncSubscriptionCacheRevision(ctx); err != nil || changed || !b.subscriptionCache.fresh() {
		t.Fatalf("initial revision should preserve the legacy fallback, changed=%v err=%v", changed, err)
	}

	revision.Store(7)
	if changed, err := b.syncSubscriptionCacheRevision(ctx); err != nil || !changed || b.subscriptionCache.fresh() {
		t.Fatalf("revision change should clear the live cache, changed=%v err=%v", changed, err)
	}
	restarted := &Bot{adminAPIURL: server.URL, adminAPIToken: "test-token"}
	if err := restarted.ConfigureSubscriptionCache(path); err != nil {
		t.Fatal(err)
	}
	if restarted.subscriptionCache.fresh() || restarted.subscriptionCache.revision != 7 {
		t.Fatal("restart recovered stale bodies or lost the revision")
	}
	if err := restarted.refreshSubscriptionCache(ctx); err != nil || !restarted.subscriptionCache.fresh() {
		t.Fatalf("bulk response for the matching revision should populate the cache: %v", err)
	}
	if changed, err := restarted.syncSubscriptionCacheRevision(ctx); err != nil || changed || !restarted.subscriptionCache.fresh() {
		t.Fatalf("unchanged revision should preserve new bodies, changed=%v err=%v", changed, err)
	}
	revision.Store(0)
	if err := restarted.refreshSubscriptionCache(ctx); subscriptionCacheFailureReason(err) != "revision_mismatch" {
		t.Fatalf("bulk response for an unobserved revision was accepted: %v", err)
	}
	if changed, err := restarted.syncSubscriptionCacheRevision(ctx); err != nil || !changed || restarted.subscriptionCache.fresh() {
		t.Fatalf("revision rollback should clear the cache, changed=%v err=%v", changed, err)
	}
}

func TestSubscriptionCacheRevisionRejectsInflightRefresh(t *testing.T) {
	var revision atomic.Int64
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	started, release := make(chan struct{}), make(chan struct{})
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/subscriptions/cache/revision", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]int64{"revision": revision.Load()})
	})
	mux.HandleFunc("GET /v1/subscriptions/cache", func(w http.ResponseWriter, r *http.Request) {
		close(started)
		select {
		case <-r.Context().Done():
			return
		case <-release:
		}
		_ = json.NewEncoder(w).Encode(subscriptionCacheSnapshot{
			Version: 1,
			Entries: map[string]cachedSubscription{"token?format=uri": {Body: []byte("old"), ConfirmedAt: time.Now()}},
		})
	})
	server := httptest.NewServer(mux)
	defer func() { cancel(); server.Close() }()
	b := &Bot{adminAPIURL: server.URL, subscriptionCache: &subscriptionCache{}}
	finished := make(chan error, 1)
	go func() { finished <- b.refreshSubscriptionCache(ctx) }()
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal("refresh did not start")
	}
	// Returning to the original revision still supersedes the older request.
	for _, next := range []int64{7, 0} {
		revision.Store(next)
		if changed, err := b.syncSubscriptionCacheRevision(ctx); err != nil || !changed {
			t.Fatalf("did not observe revision %d during the bulk refresh: %v", next, err)
		}
	}
	close(release)
	select {
	case err := <-finished:
		if subscriptionCacheFailureReason(err) != "superseded_by_revocation" || b.subscriptionCache.fresh() {
			t.Fatalf("in-flight bulk response repopulated a fenced cache: %v", err)
		}
	case <-ctx.Done():
		t.Fatal("refresh did not finish")
	}
}

func TestSubscriptionCacheRevisionRetriesPersistence(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"revision":9}`))
	}))
	defer server.Close()
	path := filepath.Join(t.TempDir(), "subscriptions.json")
	b := &Bot{adminAPIURL: server.URL}
	if err := b.ConfigureSubscriptionCache(path); err != nil {
		t.Fatal(err)
	}
	if err := b.subscriptionCache.replace(map[string]cachedSubscription{"token?format=uri": {ConfirmedAt: time.Now()}}); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path, path+".unavailable"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if changed, err := b.syncSubscriptionCacheRevision(ctx); err == nil || changed || b.subscriptionCache.fresh() {
		t.Fatalf("failed persistence should still clear the live cache, changed=%v err=%v", changed, err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if changed, err := b.syncSubscriptionCacheRevision(ctx); err != nil || !changed {
		t.Fatalf("same revision should retry disk persistence, changed=%v err=%v", changed, err)
	}
	restarted := &Bot{}
	if err := restarted.ConfigureSubscriptionCache(path); err != nil {
		t.Fatal(err)
	}
	if restarted.subscriptionCache.fresh() || restarted.subscriptionCache.revision != 9 {
		t.Fatal("retried persistence did not commit the empty cache and new revision")
	}
}
