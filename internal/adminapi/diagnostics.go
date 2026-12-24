package adminapi

import (
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/NikitaDmitryuk/ultra/internal/diagnostics"
)

const diagnosticRoutePrefix = "/v1/diagnostics/"
const DiagnosticsDownloadTimeout = 90 * time.Second

func (s *Server) diagnosticRoutes() {
	s.mux.HandleFunc("GET "+diagnosticRoutePrefix+"capabilities", s.withDiagnostics(s.diagnosticCapabilities))
	s.mux.HandleFunc("POST "+diagnosticRoutePrefix+"captures", s.withDiagnostics(s.startDiagnostic))
	s.mux.HandleFunc("GET "+diagnosticRoutePrefix+"captures/{captureID}", s.withDiagnostics(s.diagnosticStatus))
	s.mux.HandleFunc("DELETE "+diagnosticRoutePrefix+"captures/{captureID}", s.withDiagnostics(s.cancelDiagnostic))
	s.mux.HandleFunc("GET "+diagnosticRoutePrefix+"captures/{captureID}/artifact", s.withDiagnostics(s.downloadDiagnostic))
}

func isDiagnosticRoute(path string) bool { return strings.HasPrefix(path, diagnosticRoutePrefix) }

func (s *Server) withDiagnostics(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.Diagnostics == nil {
			diagnosticError(w, diagnostics.ErrUnavailable)
			return
		}
		if id := r.PathValue("captureID"); id != "" && !diagnostics.ValidID(id) {
			if r.Method == http.MethodDelete {
				w.WriteHeader(http.StatusNoContent)
				return
			}
			diagnosticError(w, diagnostics.ErrNotFound)
			return
		}
		next(w, r)
	}
}

func diagnosticJSON(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}

func diagnosticError(w http.ResponseWriter, err error) {
	var code error
	var status int
	switch {
	case errors.Is(err, diagnostics.ErrInvalid):
		code, status = diagnostics.ErrInvalid, http.StatusBadRequest
	case errors.Is(err, diagnostics.ErrNotFound):
		code, status = diagnostics.ErrNotFound, http.StatusNotFound
	case errors.Is(err, diagnostics.ErrActive):
		code, status = diagnostics.ErrActive, http.StatusConflict
	case errors.Is(err, diagnostics.ErrArtifactLimit):
		code, status = diagnostics.ErrArtifactLimit, http.StatusRequestEntityTooLarge
	case errors.Is(err, diagnostics.ErrRateLimited):
		code, status = diagnostics.ErrRateLimited, http.StatusTooManyRequests
		w.Header().Set("Retry-After", strconv.Itoa(int(diagnostics.StartInterval.Seconds())))
	default:
		code, status = diagnostics.ErrUnavailable, http.StatusServiceUnavailable
	}
	details := map[string]string{"error": code.Error()}
	switch {
	case errors.Is(err, diagnostics.ErrInterfaceUnavailable):
		details["reason"] = diagnostics.ErrInterfaceUnavailable.Error()
	case errors.Is(err, diagnostics.ErrStorageUnavailable):
		details["reason"] = diagnostics.ErrStorageUnavailable.Error()
	}
	diagnosticJSON(w, status, details)
}

func (s *Server) diagnosticCapabilities(w http.ResponseWriter, _ *http.Request) {
	diagnosticJSON(w, http.StatusOK, s.Diagnostics.Capabilities())
}

func (s *Server) startDiagnostic(w http.ResponseWriter, r *http.Request) {
	reader := http.MaxBytesReader(w, r.Body, 1024)
	decoder := json.NewDecoder(reader)
	decoder.DisallowUnknownFields()
	var req diagnostics.Request
	if err := decoder.Decode(&req); err != nil || decoder.Decode(new(any)) != io.EOF {
		diagnosticError(w, diagnostics.ErrInvalid)
		return
	}
	capture, err := s.Diagnostics.Start(req)
	if err != nil {
		diagnosticError(w, err)
		return
	}
	diagnosticJSON(w, http.StatusAccepted, capture)
}

func (s *Server) diagnosticStatus(w http.ResponseWriter, r *http.Request) {
	capture, err := s.Diagnostics.Status(r.PathValue("captureID"))
	if err != nil {
		diagnosticError(w, err)
		return
	}
	diagnosticJSON(w, http.StatusOK, capture)
}

func (s *Server) cancelDiagnostic(w http.ResponseWriter, r *http.Request) {
	if s.Diagnostics.Cancel(r.PathValue("captureID")) {
		diagnosticJSON(w, http.StatusAccepted, map[string]string{"state": "running"})
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) downloadDiagnostic(w http.ResponseWriter, r *http.Request) {
	artifact, err := s.Diagnostics.Open(r.PathValue("captureID"))
	if err != nil {
		diagnosticError(w, err)
		return
	}
	defer artifact.Close()
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(DiagnosticsDownloadTimeout))

	w.Header().Set("Content-Type", artifact.MediaType)
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": artifact.Name}))
	w.Header().Set("Content-Length", strconv.FormatInt(artifact.Reader.Size(), 10))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.Method != http.MethodHead {
		_, _ = io.Copy(w, artifact.Reader)
	}
}
