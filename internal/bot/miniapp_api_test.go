package bot

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/NikitaDmitryuk/ultra/internal/db"
	"github.com/google/uuid"
)

func TestParseWindow(t *testing.T) {
	tests := []struct {
		name    string
		in      string
		want    time.Duration
		wantErr bool
	}{
		{name: "default", in: "", want: 24 * time.Hour},
		{name: "1h", in: "1h", want: time.Hour},
		{name: "24h", in: "24h", want: 24 * time.Hour},
		{name: "7d", in: "7d", want: 7 * 24 * time.Hour},
		{name: "30d", in: "30d", want: 30 * 24 * time.Hour},
		{name: "invalid", in: "2d", wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseWindow(tc.in)
			if tc.wantErr {
				if err == nil {
					t.Fatal("expected error, got nil")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tc.want {
				t.Fatalf("duration mismatch: got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestDefaultBucketForWindow(t *testing.T) {
	tests := []struct {
		window time.Duration
		want   string
	}{
		{window: time.Hour, want: "5m"},
		{window: 24 * time.Hour, want: "5m"},
		{window: 48 * time.Hour, want: "1h"},
		{window: 7 * 24 * time.Hour, want: "1h"},
		{window: 10 * 24 * time.Hour, want: "6h"},
		{window: 30 * 24 * time.Hour, want: "6h"},
		{window: 90 * 24 * time.Hour, want: "1d"},
	}
	for _, tc := range tests {
		got := defaultBucketForWindow(tc.window)
		if got != tc.want {
			t.Fatalf("bucket mismatch for %v: got %q, want %q", tc.window, got, tc.want)
		}
	}
}

func TestDefaultTrafficBucketForWindow(t *testing.T) {
	tests := []struct {
		window time.Duration
		want   string
	}{
		{window: time.Hour, want: "1h"},
		{window: 24 * time.Hour, want: "1h"},
		{window: 48 * time.Hour, want: "6h"},
		{window: 7 * 24 * time.Hour, want: "6h"},
		{window: 10 * 24 * time.Hour, want: "1d"},
		{window: 30 * 24 * time.Hour, want: "1d"},
		{window: 90 * 24 * time.Hour, want: "1d"},
	}
	for _, tc := range tests {
		got := defaultTrafficBucketForWindow(tc.window)
		if got != tc.want {
			t.Fatalf("traffic bucket mismatch for %v: got %q, want %q", tc.window, got, tc.want)
		}
	}
}

func TestHandleUserTrafficTimeline(t *testing.T) {
	dsn := os.Getenv("DATABASE_URL")
	if dsn == "" {
		t.Skip("DATABASE_URL not set")
	}
	ctx := context.Background()
	database, err := db.Open(ctx, dsn)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(database.Close)

	userUUID := uuid.NewString()
	t.Cleanup(func() {
		_, _ = database.Pool.Exec(context.Background(), `DELETE FROM users WHERE uuid=$1`, userUUID)
	})
	if _, err := database.Pool.Exec(ctx, `INSERT INTO users(uuid, name) VALUES($1, 'timeline-api-test')`, userUUID); err != nil {
		t.Fatalf("insert user: %v", err)
	}
	now := time.Now().UTC()
	hourStart := now.Truncate(time.Hour)
	if _, err := database.Pool.Exec(ctx, `INSERT INTO traffic_hourly(user_uuid,bucket_start,exit_tag,uplink_bytes,downlink_bytes) VALUES($1,$2,'',40,60)`, userUUID, hourStart); err != nil {
		t.Fatalf("insert hourly traffic: %v", err)
	}

	const token = "test-token"
	b := &Bot{
		botToken:  token,
		adminRepo: &fakeAdminLister{},
		teleRepo:  db.NewTelegramRepo(database),
	}
	req := httptest.NewRequest(http.MethodGet, "/api/users/"+userUUID+"/traffic/timeline?window=24h", nil)
	req.Header.Set(initDataHeader, signedInitData(t, token, 123))
	rr := httptest.NewRecorder()
	b.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rr.Code, rr.Body.String())
	}
	var resp struct {
		Window string                    `json:"window"`
		Bucket string                    `json:"bucket"`
		Points []db.TrafficTimelinePoint `json:"points"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if resp.Window != "24h" || resp.Bucket != "1h" {
		t.Fatalf("unexpected window/bucket: %+v", resp)
	}
	if len(resp.Points) != 1 {
		t.Fatalf("point count=%d, want 1: %+v", len(resp.Points), resp.Points)
	}
	if resp.Points[0].UplinkBytes != 40 || resp.Points[0].DownlinkBytes != 60 || resp.Points[0].TotalBytes != 100 {
		t.Fatalf("unexpected point totals: %+v", resp.Points[0])
	}
	req = httptest.NewRequest(http.MethodGet, "/api/users/"+userUUID+"/traffic/timeline?window=1h&bucket=5m", nil)
	req.Header.Set(initDataHeader, signedInitData(t, token, 123))
	rr = httptest.NewRecorder()
	b.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK || json.Unmarshal(rr.Body.Bytes(), &resp) != nil || resp.Bucket != "1h" {
		t.Fatalf("legacy bucket response status=%d body=%s", rr.Code, rr.Body.String())
	}
}

func signedInitData(t *testing.T, botToken string, telegramID int64) string {
	t.Helper()
	userJSON := `{"id":` + strconv.FormatInt(telegramID, 10) + `,"first_name":"Test"}`
	authDate := strconv.FormatInt(time.Now().Unix(), 10)
	dataCheck := "auth_date=" + authDate + "\nuser=" + userJSON

	secretMAC := hmac.New(sha256.New, []byte("WebAppData"))
	secretMAC.Write([]byte(botToken))
	secret := secretMAC.Sum(nil)
	hashMAC := hmac.New(sha256.New, secret)
	hashMAC.Write([]byte(dataCheck))
	hash := hex.EncodeToString(hashMAC.Sum(nil))

	vals := url.Values{}
	vals.Set("auth_date", authDate)
	vals.Set("user", userJSON)
	vals.Set("hash", hash)
	return vals.Encode()
}

func TestCreateSOCKSUserPreservesRelayRejection(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/users" {
			t.Errorf("unexpected upstream request: %s %s", r.Method, r.URL.Path)
		}
		var payload map[string]string
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil || payload["kind"] != "socks5" {
			t.Errorf("unexpected payload: %v, error: %v", payload, err)
		}
		http.Error(w, "invalid kind", http.StatusBadRequest)
	}))
	defer upstream.Close()
	b := &Bot{
		botToken:    "test-token",
		adminRepo:   &fakeAdminLister{},
		adminAPIURL: upstream.URL,
		log:         slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	mux := http.NewServeMux()
	b.registerMiniAppRoutes(mux)
	req := httptest.NewRequest(http.MethodPost, "/api/users", strings.NewReader(`{"name":"removed","kind":"socks5"}`))
	req.Header.Set(initDataHeader, signedInitData(t, b.botToken, 123))
	response := httptest.NewRecorder()
	mux.ServeHTTP(response, req)
	if response.Code != http.StatusBadRequest || strings.TrimSpace(response.Body.String()) != "invalid kind" {
		t.Fatalf("got status %d body %q, want 400 invalid kind", response.Code, response.Body.String())
	}
}

func TestSelfSubscriptionPassesRotationNotice(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/members/123/subscription" {
			t.Errorf("unexpected upstream request: %s %s", r.Method, r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"token":"new-token","rotated":true}`)
	}))
	defer upstream.Close()
	b := &Bot{
		botToken: "test-token", adminRepo: &fakeAdminLister{}, adminAPIURL: upstream.URL,
		miniAppURL: "https://vpn.example", log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	mux := http.NewServeMux()
	b.registerMiniAppRoutes(mux)
	req := httptest.NewRequest(http.MethodPost, "/api/self/subscription", nil)
	req.Header.Set(initDataHeader, signedInitData(t, b.botToken, 123))
	response := httptest.NewRecorder()
	mux.ServeHTTP(response, req)
	if response.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	var got struct {
		URL       string `json:"url"`
		ImportURL string `json:"import_url"`
		Rotated   bool   `json:"rotated"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if !got.Rotated || got.URL != "https://vpn.example/sub/new-token" || got.ImportURL != "https://vpn.example/happ#new-token" {
		t.Fatalf("unexpected response: %+v", got)
	}
}

func TestSelfSubscriptionFailureLogsStatusWithoutUpstreamBody(t *testing.T) {
	const body = "secret upstream response"
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, body, http.StatusServiceUnavailable)
	}))
	defer upstream.Close()
	var logOutput bytes.Buffer
	b := &Bot{
		botToken: "test-token", adminRepo: &fakeAdminLister{}, adminAPIURL: upstream.URL,
		miniAppURL: "https://vpn.example", log: slog.New(slog.NewTextHandler(&logOutput, nil)),
	}
	mux := http.NewServeMux()
	b.registerMiniAppRoutes(mux)
	req := httptest.NewRequest(http.MethodPost, "/api/self/subscription", nil)
	req.Header.Set(initDataHeader, signedInitData(t, b.botToken, 123))
	response := httptest.NewRecorder()
	mux.ServeHTTP(response, req)
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("status=%d, want %d", response.Code, http.StatusServiceUnavailable)
	}
	logged := logOutput.String()
	if !strings.Contains(logged, "subscription issuance unavailable") || !strings.Contains(logged, "upstream_status=503") {
		t.Fatalf("missing sanitized diagnostic fields: %q", logged)
	}
	if strings.Contains(logged, body) || strings.Contains(logged, "test-token") {
		t.Fatalf("log exposed upstream or bot secret: %q", logged)
	}
}

func TestMiniAppMonthlyTrafficUnavailable(t *testing.T) {
	for _, path := range []string{"/api/users", "/api/stats"} {
		for _, unavailable := range []bool{false, true} {
			t.Run(path+"/unavailable="+strconv.FormatBool(unavailable), func(t *testing.T) {
				upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					switch r.URL.Path {
					case "/v1/users":
						_, _ = io.WriteString(w, `[{"uuid":"test-user"}]`)
					case "/v1/traffic/monthly":
						if unavailable {
							http.Error(w, "unavailable", http.StatusServiceUnavailable)
							return
						}
						_, _ = io.WriteString(w, `[{"UserUUID":"test-user","UplinkBytes":11,"DownlinkBytes":22}]`)
					case "/v1/traffic/last-seen":
						_, _ = io.WriteString(w, `[]`)
					default:
						t.Errorf("unexpected upstream path %s", r.URL.Path)
						http.NotFound(w, r)
					}
				}))
				defer upstream.Close()
				b := &Bot{botToken: "test-token", adminRepo: &fakeAdminLister{}, adminAPIURL: upstream.URL,
					log: slog.New(slog.NewTextHandler(io.Discard, nil))}
				mux := http.NewServeMux()
				b.registerMiniAppRoutes(mux)
				req := httptest.NewRequest(http.MethodGet, path, nil)
				req.Header.Set(initDataHeader, signedInitData(t, b.botToken, 123))
				response := httptest.NewRecorder()
				mux.ServeHTTP(response, req)
				if unavailable {
					if response.Code != http.StatusBadGateway || strings.Contains(response.Body.String(), "total_bytes") {
						t.Fatalf("traffic failure became successful usage: status=%d body=%s", response.Code, response.Body.String())
					}
					return
				}
				if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `:33`) {
					t.Fatalf("monthly usage missing: status=%d body=%s", response.Code, response.Body.String())
				}
			})
		}
	}
}
