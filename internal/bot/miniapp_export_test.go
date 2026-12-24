package bot

import (
	"bytes"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestConfigExportAuthorizationAndNoStore(t *testing.T) {
	const payload = `{"xray_client_json":{"protocol":"vless"},"full_xray_config_base64":"e30=","profiles":[{"xray_client_json":{"protocol":"vless"},"full_xray_config_base64":"e30="}]}`
	calls := 0
	fail := false
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.URL.Path != "/v1/users/u1/client" || r.Header.Get("Authorization") != "Bearer test-admin-token" {
			t.Error("unexpected upstream request")
		}
		if fail {
			http.Error(w, "synthetic-secret", http.StatusInternalServerError)
			return
		}
		_, _ = io.WriteString(w, payload)
	}))
	defer upstream.Close()
	var logs bytes.Buffer
	b := &Bot{
		botToken:      "test-token",
		adminRepo:     &fakeAdminLister{},
		adminAPIURL:   upstream.URL,
		adminAPIToken: "test-admin-token",
		log:           slog.New(slog.NewTextHandler(&logs, nil)),
	}
	mux := http.NewServeMux()
	b.registerMiniAppRoutes(mux)
	request := func(init string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, "/api/users/u1/config", nil)
		if init != "" {
			r.Header.Set(initDataHeader, init)
		}
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		if w.Header().Get("Cache-Control") != "no-store" {
			t.Error("missing no-store")
		}
		return w
	}
	if got := request(""); got.Code != http.StatusUnauthorized || calls != 0 {
		t.Fatal("unauthenticated request reached upstream")
	}
	b.adminRepo = &nonAdmin{}
	if got := request(signedInitData(t, b.botToken, 123)); got.Code != http.StatusForbidden || calls != 0 {
		t.Fatal("non-admin request reached upstream")
	}
	b.adminRepo = &fakeAdminLister{}
	if got := request(signedInitData(t, b.botToken, 123)); got.Code != http.StatusOK || got.Body.String() != payload {
		t.Fatal("export response changed")
	}
	fail = true
	if got := request(signedInitData(t, b.botToken, 123)); got.Code != http.StatusBadGateway ||
		strings.Contains(got.Body.String(), "synthetic-secret") {
		t.Fatal("upstream failure exposed")
	}
	if strings.Contains(logs.String(), "synthetic-secret") || strings.Contains(logs.String(), "test-admin-token") {
		t.Fatal("secret in log")
	}
}
