package bot

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestPublicLandingAndMiniAppRoutes(t *testing.T) {
	b := &Bot{}
	mux := http.NewServeMux()
	b.registerMiniAppRoutes(mux)

	root := httptest.NewRecorder()
	mux.ServeHTTP(root, httptest.NewRequest(http.MethodGet, "/", nil))
	if root.Code != http.StatusOK || !strings.Contains(root.Body.String(), "Workbench") ||
		strings.Contains(strings.ToLower(root.Body.String()), "vpn") || strings.Contains(root.Body.String(), "Ultra") {
		t.Fatalf("unexpected public landing page: status=%d", root.Code)
	}

	app := httptest.NewRecorder()
	mux.ServeHTTP(app, httptest.NewRequest(http.MethodGet, "/app", nil))
	if app.Code != http.StatusOK || !strings.Contains(app.Body.String(), "id=\"app\"") ||
		app.Header().Get("Cache-Control") != "no-store" || app.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("Mini App unavailable: status=%d", app.Code)
	}

	for _, path := range []string{"/index.html", "/member.html"} {
		got := httptest.NewRecorder()
		mux.ServeHTTP(got, httptest.NewRequest(http.MethodGet, path, nil))
		if got.Code != http.StatusNotFound {
			t.Errorf("internal page %s exposed directly: status=%d", path, got.Code)
		}
	}

	member := httptest.NewRecorder()
	mux.ServeHTTP(member, httptest.NewRequest(http.MethodGet, "/member", nil))
	if member.Code != http.StatusOK || !strings.Contains(member.Body.String(), "id=\"app\"") {
		t.Fatalf("member Mini App unavailable: status=%d", member.Code)
	}
}
