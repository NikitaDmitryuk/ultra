package bot

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/NikitaDmitryuk/ultra/internal/db"
)

func TestGroupMemberAdmission(t *testing.T) {
	for _, tc := range []struct {
		status       string
		member, want bool
	}{{"creator", false, true}, {"administrator", false, true}, {"member", false, true}, {"restricted", true, true}, {"restricted", false, false}, {"left", false, false}, {"kicked", false, false}, {"pending", true, false}, {"", true, false}} {
		if allowedMember(tc.status, tc.member) != tc.want {
			t.Errorf("wrong admission for %s / %v", tc.status, tc.member)
		}
	}
}

type nonAdmin struct{ fakeAdminLister }

func (*nonAdmin) IsAdmin(context.Context, int64) (bool, error) { return false, nil }
func TestSelfOwnerAndAdminIsolation(t *testing.T) {
	requests := []string{}
	relay := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests = append(requests, r.URL.Path)
		switch r.URL.Path {
		case "/v1/members/123":
			_ = json.NewEncoder(w).Encode(db.Member{UUID: "owner", TelegramID: 123, Active: true})
		case "/v1/client/users/owner/exits":
			_, _ = w.Write([]byte(`{"exits":[]}`))
		default:
			t.Error("unexpected owner route", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer relay.Close()
	b := &Bot{botToken: "test-token", adminRepo: &nonAdmin{}, adminAPIURL: relay.URL}
	mux := http.NewServeMux()
	b.registerMiniAppRoutes(mux)
	for _, path := range []string{"/api/self/exits?uuid=other", "/api/members", "/api/cloud/operations"} {
		req := httptest.NewRequest("GET", path, nil)
		req.Header.Set(initDataHeader, signedInitData(t, b.botToken, 123))
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, req)
		want := http.StatusForbidden
		if strings.HasPrefix(path, "/api/self/") {
			want = http.StatusOK
		}
		if w.Code != want {
			t.Fatalf("%s: %d", path, w.Code)
		}
	}
	if len(requests) != 2 {
		t.Fatal("admin route reached relay")
	}
	for _, signature := range []string{"forged", signedInitData(t, b.botToken, 123) + "&user=other"} {
		req := httptest.NewRequest("GET", "/api/self", nil)
		req.Header.Set(initDataHeader, signature)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, req)
		if w.Code != http.StatusUnauthorized {
			t.Fatal("invalid session accepted")
		}
	}
}

func TestSelfTrafficOwnerIsolation(t *testing.T) {
	calls := 0
	relay := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		switch r.URL.Path {
		case "/v1/members/123":
			_ = json.NewEncoder(w).Encode(db.Member{TelegramID: 123, Active: false})
		case "/v1/members/123/traffic":
			_, _ = w.Write(
				[]byte(
					`{"month":"2026-09","routes":[{"tag":"to-exit-old","name":"Atlanta, US","group":"location:US:atlanta","pool_scope":"vultr","uplink_bytes":10},{"tag":"to-exit-hidden","name":"Secret node","kind":"exit"},{"tag":"direct","name":"Напрямую с bridge"}],"day_routes":[{"tag":"to-exit-old","uplink_bytes":10}],"hours":[{"tag":"to-exit-old","uplink_bytes":10}],"limits":[{"exit_id":"old","name":"Atlanta, US"},{"exit_id":"hidden","name":"Secret node"}],"quota_pools":[{"scope":"vultr","state":"available"}],"days":[]}`,
				),
			)
		default:
			t.Errorf("wrong owner: %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer relay.Close()
	b := &Bot{botToken: "test-token", adminRepo: &nonAdmin{}, adminAPIURL: relay.URL}
	mux := http.NewServeMux()
	b.registerMiniAppRoutes(mux)
	for _, valid := range []bool{false, true} {
		req := httptest.NewRequest("GET", "/api/self/traffic?telegram_id=456&uuid=other", nil)
		if valid {
			req.Header.Set(initDataHeader, signedInitData(t, b.botToken, 123))
		} else {
			req.Header.Set(initDataHeader, "forged")
		}
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, req)
		want := http.StatusUnauthorized
		if valid {
			want = http.StatusOK
		}
		if w.Code != want {
			t.Fatalf("status %d want %d", w.Code, want)
		}
		if valid {
			body := w.Body.String()
			if strings.Contains(body, "vultr") || strings.Contains(body, "Atlanta") || strings.Contains(body, "Secret") ||
				strings.Contains(body, "old") ||
				strings.Contains(body, "hidden") ||
				!strings.Contains(body, `"quota_kind":"shared"`) ||
				!strings.Contains(body, `"quota_kind":"direct"`) ||
				!strings.Contains(body, `"name":"Выход 1"`) ||
				strings.Count(body, `"tag":"exit-1"`) != 3 ||
				!strings.Contains(body, `"exit_id":"exit-1"`) ||
				!strings.Contains(body, `"exit_id":"exit-2"`) {
				t.Fatal("public traffic leaked provider or lost neutral labels", body)
			}
		}
		if w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("private statistics may be cached")
		}
	}
	if calls != 2 {
		t.Fatalf("unexpected requests %d", calls)
	}
}

func TestPublicMemberTrafficPreservesSeparateLimitsAcrossVersions(t *testing.T) {
	for _, raw := range []string{
		`{"routes":[{"tag":"remote","name":"Private","monthly_bytes":999,"uplink_bytes":5}],"day_routes":[{"tag":"remote","uplink_bytes":5}],"limits":[{"exit_id":"private-id","name":"Private","remaining_bytes":123,"state":"available"}]}`,
		`{"routes":[{"tag":"to-exit-private-id","name":"Private","kind":"exit","monthly_bytes":999}],"limits":[{"exit_id":"private-id","name":"Private","remaining_bytes":123,"state":"available"}]}`,
	} {
		result, err := publicMemberTraffic(json.RawMessage(raw))
		if err != nil {
			t.Fatal(err)
		}
		encoded, err := json.Marshal(result)
		if err != nil {
			t.Fatal(err)
		}
		body := string(encoded)
		for _, secret := range []string{"Private", "private-id", `"remote"`, `"monthly_bytes"`, `"quota_kind":"separate"`} {
			if strings.Contains(body, secret) {
				t.Fatalf("unexpected %q in %s", secret, body)
			}
		}
		if !strings.Contains(body, `"remaining_bytes":123`) || !strings.Contains(body, `"name":"Выход `) {
			t.Fatalf("separate limit lost: %s", body)
		}
	}
}

func TestPublicMemberTrafficSharedPoolAndKnownSeparateRoute(t *testing.T) {
	raw := json.RawMessage(
		`{"routes":[{"tag":"to-exit-a","name":"Private A","pool_scope":"vultr","monthly_bytes":999,"uplink_bytes":1},{"tag":"to-exit-b","name":"Private B","monthly_bytes":200,"uplink_bytes":1}],"limits":[{"exit_id":"b","name":"Private B","remaining_bytes":42}],"quota_pools":[{"scope":"vultr","personal_limit_bytes":70,"remaining_bytes":50}]}`,
	)
	result, err := publicMemberTraffic(raw)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	body := string(encoded)
	for _, want := range []string{`"quota_kind":"shared"`, `"quota_kind":"separate"`, `"remaining_bytes":50`, `"remaining_bytes":42`} {
		if !strings.Contains(body, want) {
			t.Fatalf("missing %s: %s", want, body)
		}
	}
	for _, secret := range []string{"Private", "vultr", "to-exit-", "monthly_bytes"} {
		if strings.Contains(body, secret) {
			t.Fatalf("unexpected %s: %s", secret, body)
		}
	}
}

func TestPublicMemberTrafficLegacyRoutes(t *testing.T) {
	raw := json.RawMessage(
		`{"routes":[{"tag":"to-exit-old","name":"Atlanta, US","group":"location:US:atlanta","pool_scope":"vultr"},{"tag":"remote","name":"Private remote","downlink_bytes":3},{"tag":"to-exit-hidden","name":"Hidden","group":"location:US:hidden"}],"day_routes":[{"tag":"to-exit-old","uplink_bytes":4},{"tag":"remote","downlink_bytes":3}],"hours":[{"tag":"to-exit-old","uplink_bytes":4}]}`,
	)
	result, err := publicMemberTraffic(raw)
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	body := string(b)
	for _, secret := range []string{"Atlanta", "Private remote", "Hidden", "to-exit-", "location:", "vultr", `"remote"`} {
		if strings.Contains(body, secret) {
			t.Fatalf("legacy response leaked %q: %s", secret, body)
		}
	}
	if !strings.Contains(body, `"name":"Выход 1"`) || !strings.Contains(body, `"name":"Выход 2"`) ||
		strings.Count(body, `"tag":"exit-1"`) != 3 ||
		strings.Count(body, `"tag":"exit-2"`) != 2 {
		t.Fatalf("legacy routes lost neutral labels or points: %s", body)
	}
}

type startMemberRepo struct {
	fakeAdminLister
	consumed int
}

func (r *startMemberRepo) ConsumeInviteToken(context.Context, string, int64, string) error {
	r.consumed++
	return nil
}

func TestStartMemberOpensCabinetWithoutConsumingAdminInvite(t *testing.T) {
	repo := &startMemberRepo{}
	sender := &fakeMsgSender{}
	b := &Bot{adminRepo: repo, msgSender: sender, miniAppURL: "https://access.example.net"}
	msg := &telegramMessage{
		From:     &telegramUser{ID: 42},
		Chat:     &telegramChat{ID: 42, Type: "private"},
		Text:     "/start member",
		Entities: []telegramMessageEntity{{Type: "bot_command", Offset: 0, Length: 6}},
	}
	b.handleStart(context.Background(), msg)
	if repo.consumed != 0 || sender.calls != 1 {
		t.Fatalf("member route consumed invite or did not send cabinet: consumed=%d sends=%d", repo.consumed, sender.calls)
	}
}
