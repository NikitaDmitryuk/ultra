package bot

import (
	"bytes"
	"encoding/json"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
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

func isDiagnosticSend(r *http.Request) bool {
	if r.Method != http.MethodPost {
		return false
	}
	tail, ok := strings.CutPrefix(r.URL.Path, miniAppDiagnosticCaptures)
	if !ok {
		return false
	}
	id, ok := strings.CutSuffix(tail, "/send")
	return ok && diagnostics.ValidID(id)
}

type diagnosticSendState struct {
	sync.Mutex
	active map[string]bool
}

type diagnosticArtifactReader struct{ limited io.LimitedReader }

func (r *diagnosticArtifactReader) Read(p []byte) (int, error) {
	n, err := r.limited.Read(p)
	if err == io.EOF && r.limited.N > 0 {
		return n, io.ErrUnexpectedEOF
	}
	return n, err
}

type diagnosticMultipartBody struct {
	io.Reader
	io.Closer
}

type diagnosticCloseOnce struct {
	io.ReadCloser
	once sync.Once
	err  error
}

func (r *diagnosticCloseOnce) Close() error {
	r.once.Do(func() { r.err = r.ReadCloser.Close() })
	return r.err
}

type diagnosticMultipartTail struct {
	*bytes.Reader
	complete atomic.Bool
}

func (r *diagnosticMultipartTail) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	if r.Len() == 0 {
		r.complete.Store(true)
	}
	return n, err
}

func (b *Bot) diagnosticRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET "+miniAppDiagnosticBase+"capabilities", b.proxyDiagnostic("capabilities", false))
	mux.HandleFunc("POST "+miniAppDiagnosticBase+"captures", b.proxyDiagnostic("captures", false))
	mux.HandleFunc("GET "+miniAppDiagnosticCaptures+"{captureID}", b.proxyDiagnostic("captures", false))
	mux.HandleFunc("DELETE "+miniAppDiagnosticCaptures+"{captureID}", b.proxyDiagnostic("captures", false))
	mux.HandleFunc("GET "+miniAppDiagnosticCaptures+"{captureID}/artifact", b.proxyDiagnostic("captures", true))
	mux.HandleFunc("POST "+miniAppDiagnosticCaptures+"{captureID}/send", b.sendDiagnostic)
}

func (b *Bot) sendDiagnostic(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(adminapi.DiagnosticsDownloadTimeout))
	admin, ok := b.mustAdmin(w, r)
	if !ok {
		return
	}
	id := r.PathValue("captureID")
	if !diagnostics.ValidID(id) {
		miniAppDiagnosticError(w, http.StatusNotFound, "capture_not_found")
		return
	}
	key := strconv.FormatInt(admin.user.ID, 10) + ":" + id
	b.diagnosticSends.Lock()
	if b.diagnosticSends.active == nil {
		b.diagnosticSends.active = make(map[string]bool)
	}
	if b.diagnosticSends.active[key] || len(b.diagnosticSends.active) >= 4 {
		b.diagnosticSends.Unlock()
		miniAppDiagnosticError(w, http.StatusTooManyRequests, "send_in_progress")
		return
	}
	b.diagnosticSends.active[key] = true
	b.diagnosticSends.Unlock()
	defer func() { b.diagnosticSends.Lock(); delete(b.diagnosticSends.active, key); b.diagnosticSends.Unlock() }()

	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, b.adminAPIURL+"/v1/diagnostics/captures/"+id+"/artifact", nil)
	if err != nil {
		miniAppDiagnosticError(w, http.StatusServiceUnavailable, "diagnostics_unavailable")
		return
	}
	req.Header.Set("Authorization", "Bearer "+b.adminAPIToken)
	req.Header.Set("Accept-Encoding", "identity")
	resp, err := diagnosticDownloadClient.Do(req)
	if err != nil {
		miniAppDiagnosticError(w, http.StatusServiceUnavailable, "diagnostics_unavailable")
		return
	}
	artifactBody := &diagnosticCloseOnce{ReadCloser: resp.Body}
	defer artifactBody.Close() //nolint:errcheck
	if resp.StatusCode == http.StatusNotFound {
		miniAppDiagnosticError(w, http.StatusNotFound, "capture_not_found")
		return
	}
	if resp.StatusCode != http.StatusOK || resp.ContentLength <= 0 || resp.ContentLength > diagnostics.MaxArtifactBytes {
		miniAppDiagnosticError(w, http.StatusServiceUnavailable, "diagnostics_unavailable")
		return
	}
	_, params, err := mime.ParseMediaType(resp.Header.Get("Content-Disposition"))
	name := params["filename"]
	if err != nil || name == "" || name != filepath.Base(name) || strings.ContainsAny(name, "\\\r\n") {
		miniAppDiagnosticError(w, http.StatusServiceUnavailable, "diagnostics_unavailable")
		return
	}
	if b.api == nil {
		miniAppDiagnosticError(w, http.StatusBadGateway, "delivery_failed")
		return
	}
	var framing bytes.Buffer
	multi := multipart.NewWriter(&framing)
	if err = multi.WriteField("chat_id", strconv.FormatInt(admin.user.ID, 10)); err == nil {
		_, err = multi.CreateFormFile("document", name)
	}
	prefix := bytes.Clone(framing.Bytes())
	framing.Reset()
	if err == nil {
		err = multi.Close()
	}
	if err != nil {
		miniAppDiagnosticError(w, http.StatusServiceUnavailable, "diagnostics_unavailable")
		return
	}
	tail := &diagnosticMultipartTail{Reader: bytes.NewReader(framing.Bytes())}
	body := &diagnosticMultipartBody{
		Reader: io.MultiReader(
			bytes.NewReader(prefix),
			&diagnosticArtifactReader{limited: io.LimitedReader{R: artifactBody, N: resp.ContentLength}},
			tail,
		),
		Closer: artifactBody,
	}
	req, err = http.NewRequestWithContext(r.Context(), http.MethodPost, "https://api.telegram.org/bot"+b.botToken+"/sendDocument", body)
	if err != nil {
		miniAppDiagnosticError(w, http.StatusBadGateway, "delivery_failed")
		return
	}
	req.Header.Set("Content-Type", multi.FormDataContentType())
	req.ContentLength = int64(len(prefix)+tail.Len()) + resp.ContentLength
	client := *b.api
	client.Timeout = adminapi.DiagnosticsDownloadTimeout
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	telegramResp, err := client.Do(req)
	if err != nil {
		miniAppDiagnosticError(w, http.StatusBadGateway, "delivery_failed")
		return
	}
	defer telegramResp.Body.Close() //nolint:errcheck
	var result struct {
		OK bool `json:"ok"`
	}
	data, err := io.ReadAll(io.LimitReader(telegramResp.Body, (1<<20)+1))
	if err != nil || !tail.complete.Load() || len(data) > 1<<20 || telegramResp.StatusCode != http.StatusOK ||
		json.Unmarshal(data, &result) != nil ||
		!result.OK {
		miniAppDiagnosticError(w, http.StatusBadGateway, "delivery_failed")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"sent":true}`))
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
