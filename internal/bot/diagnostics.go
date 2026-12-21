package bot

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/NikitaDmitryuk/ultra/internal/adminapi"
	"github.com/NikitaDmitryuk/ultra/internal/diagnostics"
)

const miniAppDiagnosticBase = "/api/diagnostics/"
const miniAppDiagnosticCaptures = miniAppDiagnosticBase + "captures/"

var diagnosticDownloadClient = &http.Client{
	Timeout: adminapi.DiagnosticsDownloadTimeout,
	CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	},
}

var diagnosticControlClient = &http.Client{
	Timeout: adminHTTPClient.Timeout,
	CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	},
}

func isDiagnosticDownload(r *http.Request) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	tail, ok := strings.CutPrefix(r.URL.Path, miniAppDiagnosticCaptures)
	if !ok {
		return false
	}
	id, ok := strings.CutSuffix(tail, "/artifact")
	return ok && diagnostics.ValidID(id)
}

func (b *Bot) diagnosticRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET "+miniAppDiagnosticBase+"capabilities", b.proxyDiagnostic("capabilities", false))
	mux.HandleFunc("POST "+miniAppDiagnosticBase+"captures", b.proxyDiagnostic("captures", false))
	mux.HandleFunc("GET "+miniAppDiagnosticCaptures+"{captureID}", b.proxyDiagnostic("captures", false))
	mux.HandleFunc("DELETE "+miniAppDiagnosticCaptures+"{captureID}", b.proxyDiagnostic("captures", false))
	mux.HandleFunc("GET "+miniAppDiagnosticCaptures+"{captureID}/artifact", b.proxyDiagnostic("captures", true))
}

func (b *Bot) proxyDiagnostic(endpoint string, download bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if _, ok := b.mustAdmin(w, r); !ok {
			return
		}
		if id := r.PathValue("captureID"); id != "" {
			if !diagnostics.ValidID(id) {
				if r.Method == http.MethodDelete {
					w.WriteHeader(http.StatusNoContent)
					return
				}
				miniAppDiagnosticError(w, http.StatusNotFound, "capture_not_found")
				return
			}
			endpoint := endpoint + "/" + id
			if download {
				b.forwardDiagnostic(w, r, endpoint+"/artifact", true)
				return
			}
			b.forwardDiagnostic(w, r, endpoint, false)
			return
		}
		b.forwardDiagnostic(w, r, endpoint, false)
	}
}

func (b *Bot) forwardDiagnostic(w http.ResponseWriter, r *http.Request, endpoint string, download bool) {
	var body io.Reader
	if r.Method == http.MethodPost {
		payload, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1024))
		if err != nil {
			miniAppDiagnosticError(w, http.StatusBadRequest, "invalid_request")
			return
		}
		body = bytes.NewReader(payload)
	}
	req, err := http.NewRequestWithContext(r.Context(), r.Method, b.adminAPIURL+"/v1/diagnostics/"+endpoint, body)
	if err != nil {
		miniAppDiagnosticError(w, http.StatusServiceUnavailable, "diagnostics_unavailable")
		return
	}
	req.Header.Set("Authorization", "Bearer "+b.adminAPIToken)
	req.Header.Set("Accept-Encoding", "identity")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	client := diagnosticControlClient
	if download {
		client = diagnosticDownloadClient
	}
	resp, err := client.Do(req)
	if err != nil {
		miniAppDiagnosticError(w, http.StatusServiceUnavailable, "diagnostics_unavailable")
		return
	}
	defer func() { _ = resp.Body.Close() }()

	if download && resp.StatusCode == http.StatusOK {
		if resp.ContentLength <= 0 || resp.ContentLength > diagnostics.MaxArtifactBytes ||
			resp.Header.Get("Content-Disposition") == "" {
			miniAppDiagnosticError(w, http.StatusServiceUnavailable, "diagnostics_unavailable")
			return
		}
		_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(adminapi.DiagnosticsDownloadTimeout))
		w.Header().Set("X-Accel-Buffering", "no")
		w.Header().Set("Content-Disposition", resp.Header.Get("Content-Disposition"))
		w.Header().Set("Content-Length", strconv.FormatInt(resp.ContentLength, 10))
		w.Header().Set("Content-Type", resp.Header.Get("Content-Type"))
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if r.Method != http.MethodHead {
			_, _ = io.CopyN(w, resp.Body, resp.ContentLength)
		}
		return
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		miniAppDiagnosticError(w, http.StatusServiceUnavailable, "diagnostics_unavailable")
		return
	}
	if retry := resp.Header.Get("Retry-After"); retry != "" {
		w.Header().Set("Retry-After", retry)
	}
	if resp.StatusCode != http.StatusNoContent {
		w.Header().Set("Content-Type", "application/json")
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, io.LimitReader(resp.Body, 256<<10))
}

func miniAppDiagnosticError(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": code})
}
