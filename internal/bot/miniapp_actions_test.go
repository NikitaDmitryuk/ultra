package bot

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestMiniAppMutationReportsCorrelationWithoutPrivateInputs(t *testing.T) {
	var logs bytes.Buffer
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/members/{id}/action", func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
	})
	handler := observeMiniAppActions(slog.New(slog.NewJSONHandler(&logs, nil)), mux)
	id := "60ee404a-26cb-480d-ad3a-e4c5f024c4df"
	req := httptest.NewRequest(
		http.MethodPost,
		"/api/members/private-identity/action?token=private-token",
		strings.NewReader("private-body"),
	)
	req.Header.Set(miniAppActionIDHeader, id)
	resp := httptest.NewRecorder()
	handler.ServeHTTP(resp, req)
	if resp.Code != http.StatusServiceUnavailable || resp.Header().Get(miniAppActionIDHeader) != id {
		t.Fatalf("unexpected mutation response: %d / %q", resp.Code, resp.Header().Get(miniAppActionIDHeader))
	}
	output := logs.String()
	if !strings.Contains(output, id) || !strings.Contains(output, "/api/members/{id}/action") {
		t.Fatalf("missing action ID or route pattern: %s", output)
	}
	if strings.Contains(output, "private-") {
		t.Fatalf("request data leaked: %s", output)
	}
}
