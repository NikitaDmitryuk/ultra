package bot

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/NikitaDmitryuk/ultra/internal/db"
)

func TestReissueAcknowledgesOnlyDurableCacheInvalidation(t *testing.T) {
	for _, persistFailure := range []bool{false, true} {
		t.Run(map[bool]string{false: "persisted", true: "disk_failure"}[persistFailure], func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "subscriptions.json")
			b := &Bot{adminAPIToken: "test-token"}
			if err := b.ConfigureSubscriptionCache(path); err != nil {
				t.Fatal(err)
			}
			digest := strings.Repeat("a", 64)
			key := digest + "?format=uri"
			if err := b.subscriptionCache.replace(map[string]cachedSubscription{key: {Body: []byte("vless://old"), ConfirmedAt: time.Now()}}); err != nil {
				t.Fatal(err)
			}
			if persistFailure {
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(path, 0700); err != nil {
					t.Fatal(err)
				}
			}
			acknowledged := false
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Authorization") != "Bearer test-token" {
					t.Error("missing control-plane auth")
					http.Error(w, "forbidden", http.StatusForbidden)
					return
				}
				switch r.Method + " " + r.URL.Path {
				case "GET /v1/member-reissues/cache-revocations":
					_ = json.NewEncoder(w).Encode([]db.ReissueRevocation{{OperationID: "operation", Digest: digest}})
				case "POST /v1/member-reissues/operation/cache-invalidated":
					restarted := &Bot{}
					if err := restarted.ConfigureSubscriptionCache(path); err != nil {
						t.Error("ack before durable cache", err)
					}
					if _, ok := restarted.subscriptionCache.get(key); ok {
						t.Error("revoked cache survives restart")
					}
					acknowledged = true
					w.WriteHeader(204)
				default:
					http.NotFound(w, r)
				}
			}))
			defer server.Close()
			b.adminAPIURL = server.URL
			err := b.syncReissueCache(context.Background())
			if persistFailure {
				if err == nil || acknowledged {
					t.Fatal("cache persistence failure acknowledged")
				}
			} else if err != nil || !acknowledged {
				t.Fatal("durable revocation not acknowledged", err)
			}
		})
	}
}
