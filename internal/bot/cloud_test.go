package bot

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestGamingProxyAdminAndContract(t *testing.T) {
	calls := 0
	relay := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.Header.Get("Authorization") != "Bearer relay-secret" {
			t.Error("missing relay authorization")
		}
		if r.Method == http.MethodPost {
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body["actor"] != float64(123) ||
				body["expected_generation"] != float64(4) ||
				body["enabled"] != true {
				t.Errorf("incorrect request body: %v, %v", body, err)
			}
			w.WriteHeader(http.StatusAccepted)
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/cloud/locations":
			_, _ = w.Write([]byte(`{"locations":[{"location_id":"location-1"}]}`))
		case (r.Method == http.MethodGet || r.Method == http.MethodPost) && r.URL.Path == "/v1/cloud/locations/location-1/gaming":
			_, _ = w.Write([]byte(`{"location_id":"location-1","gaming":{"generation":4}}`))
		default:
			t.Errorf("unexpected relay request %s %s", r.Method, r.URL.Path)
		}
	}))
	defer relay.Close()
	for _, tc := range []struct{ method, path, body string }{
		{"GET", "/api/cloud/locations", ""},
		{"GET", "/api/cloud/locations/location-1/gaming", ""},
		{"POST", "/api/cloud/locations/location-1/gaming", `{"actor":999,"enabled":true,"expected_generation":4}`},
	} {
		for _, admin := range []bool{false, true} {
			b := &Bot{botToken: "test-token", adminRepo: &fakeAdminLister{}, adminAPIURL: relay.URL, adminAPIToken: "relay-secret"}
			if !admin {
				b.adminRepo = &nonAdmin{}
			}
			mux := http.NewServeMux()
			b.registerMiniAppRoutes(mux)
			r := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
			r.Header.Set(initDataHeader, signedInitData(t, b.botToken, 123))
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, r)
			want := http.StatusForbidden
			if admin {
				want = http.StatusOK
				if tc.method == http.MethodPost {
					want = http.StatusAccepted
				}
			}
			if w.Code != want {
				t.Errorf("%s %s admin=%v: status=%d body=%s", tc.method, tc.path, admin, w.Code, w.Body)
			}
			if admin &&
				(w.Header().Get("Cache-Control") != "no-store" || !strings.Contains(w.Body.String(), `"location_id":"location-1"`)) {
				t.Errorf("%s %s: unexpected headers or response %v %s", tc.method, tc.path, w.Header(), w.Body)
			}
		}
	}
	if calls != 3 {
		t.Fatalf("relay calls=%d, want 3", calls)
	}
}

func TestGamingProxyFailuresAndPrecision(t *testing.T) {
	calls := 0
	relay := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.URL.EscapedPath() != "/v1/cloud/locations/location%2Fid/gaming" {
			t.Errorf("unexpected escaped path: %s", r.URL.EscapedPath())
		}
		var body struct {
			Actor      int64 `json:"actor"`
			Generation int64 `json:"expected_generation"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Actor != 123 || body.Generation != 9007199254740993 {
			t.Errorf("incorrect request: %+v, %v", body, err)
		}
		w.WriteHeader(http.StatusConflict)
		_, _ = w.Write([]byte(`{"code":"generation_conflict","private":"must-not-leak"}`))
	}))
	defer relay.Close()
	b := &Bot{botToken: "test-token", adminRepo: &fakeAdminLister{}, adminAPIURL: relay.URL, adminAPIToken: "relay-secret"}
	mux := http.NewServeMux()
	b.registerMiniAppRoutes(mux)
	path := "/api/cloud/locations/location%2Fid/gaming"
	for _, tc := range []struct {
		name, auth, body string
		status           int
	}{
		{"missing auth", "", `{}`, http.StatusUnauthorized},
		{"invalid auth", "invalid", `{}`, http.StatusUnauthorized},
		{"invalid body", "valid", `{`, http.StatusBadRequest},
		{"conflict", "valid", `{"enabled":false,"expected_generation":9007199254740993}`, http.StatusConflict},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(tc.body))
			if tc.auth == "valid" {
				r.Header.Set(initDataHeader, signedInitData(t, b.botToken, 123))
			} else if tc.auth != "" {
				r.Header.Set(initDataHeader, tc.auth)
			}
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, r)
			if w.Code != tc.status {
				t.Fatalf("status=%d body=%s", w.Code, w.Body)
			}
			if tc.status == http.StatusConflict &&
				(!strings.Contains(w.Body.String(), `"code":"generation_conflict"`) || strings.Contains(w.Body.String(), "must-not-leak")) {
				t.Fatalf("unexpected error body: %s", w.Body)
			}
		})
	}
	if calls != 1 {
		t.Fatalf("relay calls=%d, want 1", calls)
	}
}

func TestDatabaseProxyAdminIsolation(t *testing.T) {
	calls := 0
	relay := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.URL.Path != "/v1/database" || r.Header.Get("Authorization") != "Bearer relay-secret" {
			t.Errorf("incorrect relay request: %s", r.URL.Path)
		}
		_, _ = w.Write([]byte(`{"configured_host":"127.0.0.1","configured_port":25432,"observed_role":"primary","reachable":true}`))
	}))
	defer relay.Close()
	for _, admin := range []bool{false, true} {
		b := &Bot{botToken: "test-token", adminRepo: &fakeAdminLister{}, adminAPIURL: relay.URL, adminAPIToken: "relay-secret"}
		if !admin {
			b.adminRepo = &nonAdmin{}
		}
		mux := http.NewServeMux()
		b.registerMiniAppRoutes(mux)
		r := httptest.NewRequest("GET", "/api/database", nil)
		r.Header.Set(initDataHeader, signedInitData(t, b.botToken, 123))
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		want := http.StatusForbidden
		if admin {
			want = http.StatusOK
		}
		if w.Code != want {
			t.Fatalf("admin=%v: status=%d body=%s", admin, w.Code, w.Body)
		}
	}
	if calls != 1 {
		t.Fatalf("unauthorized request reached relay: calls=%d", calls)
	}
}
