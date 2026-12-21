package bot

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type diagnosticAdmins struct{ fakeAdminLister }

func (diagnosticAdmins) IsAdmin(_ context.Context, id int64) (bool, error) {
	return id == 123, nil
}

func TestDiagnosticProxyAuthenticatesAndStreamsAttachment(t *testing.T) {
	const token = "test-token"
	const id = "20d1c521-6231-4636-808b-b201456a8077"
	const capPath = "/api/diagnostics/captures/" + id + "/artifact"
	const filename = "attachment; filename=relay-" + id + ".trace"
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer private-relay-token" ||
			r.Header.Get(initDataHeader) != "" ||
			r.URL.Path != "/v1/diagnostics/captures/"+id+"/artifact" ||
			r.URL.RawQuery != "" {
			t.Errorf("unexpected upstream route or credentials")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", filename)
		w.Header().Set("Content-Length", "4")
		_, _ = fmt.Fprint(w, "data")
	}))
	t.Cleanup(upstream.Close)
	b := &Bot{
		botToken: token, adminRepo: &diagnosticAdmins{},
		adminAPIURL: upstream.URL, adminAPIToken: "private-relay-token",
	}
	handler := b.Handler()
	check := func(initData string, status int) *httptest.ResponseRecorder {
		t.Helper()
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, capPath+"?ignored=true", strings.NewReader(""))
		r.Header.Set(initDataHeader, initData)
		handler.ServeHTTP(w, r)
		if w.Code != status || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("status=%d header=%v body=%q; want %d no-store", w.Code, w.Header(), w.Body, status)
		}
		return w
	}
	check("", http.StatusUnauthorized)
	check(signedInitData(t, token, 456), http.StatusForbidden)
	w := check(signedInitData(t, token, 123), http.StatusOK)
	if w.Header().Get("Content-Disposition") != filename || w.Header().Get("X-Accel-Buffering") != "no" ||
		w.Body.String() != "data" {
		t.Fatalf("unexpected attachment headers or body: %v, %q", w.Header(), w.Body.String())
	}
}
