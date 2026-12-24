package adminapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/NikitaDmitryuk/ultra/internal/config"
	"github.com/NikitaDmitryuk/ultra/internal/diagnostics"
)

func TestDiagnosticAPIAuthCaptureAndAttachment(t *testing.T) {
	s, err := NewServer("127.0.0.1:0", "test-token", nil, nil, &config.Spec{}, nil, nil, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	s.Diagnostics, err = diagnostics.New(filepath.Join(t.TempDir(), "diagnostics"), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Diagnostics.Close)

	const captures = "/v1/diagnostics/captures"
	request := func(method, path, body string, authenticated bool, want int) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		if authenticated {
			r.Header.Set("Authorization", "Bearer test-token")
		}
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s %s: got %d, want %d: %s", method, path, w.Code, want, w.Body)
		}
		if strings.HasPrefix(path, "/v1/diagnostics/") && w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s %s: missing no-store", method, path)
		}
		return w
	}
	request("GET", "/debug/pprof/", "", true, http.StatusNotFound)
	request("POST", captures, `{"kind":"mutex","duration_seconds":5}`, false, http.StatusUnauthorized)
	request("POST", captures, `{"kind":"cpu","duration_seconds":15}`, true, http.StatusBadRequest)
	request("POST", captures, `{"kind":"cpu","duration_seconds":10,"path":"other"}`, true, http.StatusBadRequest)
	request("POST", captures, `{"kind":"network","duration_seconds":10,"interface_name":"bad/name"}`,
		true, http.StatusServiceUnavailable)
	caps := request("GET", "/v1/diagnostics/capabilities", "", true, http.StatusOK)
	var options diagnostics.Capabilities
	if err := json.Unmarshal(caps.Body.Bytes(), &options); err != nil || len(options.Kinds) != 5 ||
		options.MaxArtifactSizeBytes != diagnostics.MaxArtifactBytes ||
		options.MaxTotalSizeBytes != diagnostics.MaxTotalBytes || options.RetentionSeconds != 600 {
		t.Fatalf("unexpected capabilities %s (%v)", caps.Body, err)
	}

	start := request("POST", captures, `{"kind":"mutex","duration_seconds":5}`, true, http.StatusAccepted)
	var capture diagnostics.Capture
	if err := json.Unmarshal(start.Body.Bytes(), &capture); err != nil || !diagnostics.ValidID(capture.ID) {
		t.Fatalf("start response %s (%v)", start.Body, err)
	}
	path := captures + "/" + capture.ID
	request("POST", captures, `{"kind":"cpu","duration_seconds":10}`, true, http.StatusConflict)
	request("GET", path, "", false, http.StatusUnauthorized)
	request("GET", path+"/artifact", "", false, http.StatusUnauthorized)
	request("GET", path+"/artifact", "", true, http.StatusNotFound)

	deadline := time.Now().Add(10 * time.Second)
	for capture.State == "running" && time.Now().Before(deadline) {
		time.Sleep(250 * time.Millisecond)
		status := request("GET", path, "", true, http.StatusOK)
		if err := json.Unmarshal(status.Body.Bytes(), &capture); err != nil {
			t.Fatal(err)
		}
	}
	if capture.State != "completed" || capture.ArtifactSizeBytes == 0 || capture.ExpiresAt == nil {
		t.Fatalf("capture did not complete: %+v", capture)
	}
	attachment := request("GET", path+"/artifact", "", true, http.StatusOK)
	if attachment.Header().Get("Content-Type") != "application/zip" ||
		attachment.Header().Get("Content-Length") != strconv.FormatInt(capture.ArtifactSizeBytes, 10) ||
		attachment.Header().Get("Content-Disposition") != "attachment; filename=relay-"+capture.ID+".mutex.zip" ||
		int64(attachment.Body.Len()) != capture.ArtifactSizeBytes {
		t.Fatalf("unexpected attachment headers or size: %v", attachment.Header())
	}
	request("DELETE", path, "", true, http.StatusNoContent)
	request("DELETE", path, "", true, http.StatusNoContent)
	request("GET", path, "", true, http.StatusNotFound)
	request("GET", path+"/artifact", "", true, http.StatusNotFound)
}

func TestDiagnosticAPICancel(t *testing.T) {
	s, err := NewServer("127.0.0.1:0", "test-token", nil, nil, &config.Spec{}, nil, nil, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	s.Diagnostics, err = diagnostics.New(filepath.Join(t.TempDir(), "diagnostics"), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Diagnostics.Close)
	capture, err := s.Diagnostics.Start(diagnostics.Request{Kind: "cpu", DurationSeconds: 30})
	if err != nil {
		t.Fatal(err)
	}
	path := "/v1/diagnostics/captures/" + capture.ID
	r := httptest.NewRequest("DELETE", path, nil)
	r.Header.Set("Authorization", "Bearer test-token")
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusAccepted {
		t.Fatalf("cancel returned %d: %s", w.Code, w.Body)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if state, err := s.Diagnostics.Status(capture.ID); err == nil && state.State == "cancelled" {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("cancellation did not stop the recorder")
}
