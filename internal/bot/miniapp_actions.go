package bot

import (
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
)

const miniAppActionIDHeader = "X-Ultra-Action-ID"

func observeMiniAppActions(log *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/api/") || !miniAppMutationMethod(r.Method) {
			next.ServeHTTP(w, r)
			return
		}
		actionID := r.Header.Get(miniAppActionIDHeader)
		if id, err := uuid.Parse(actionID); err != nil || id.Version() != 4 || id.String() != actionID {
			generated, err := uuid.NewRandom()
			if err == nil {
				actionID = generated.String()
			} else {
				actionID = ""
			}
		}
		if actionID != "" {
			w.Header().Set(miniAppActionIDHeader, actionID)
		}
		result := &actionResponse{ResponseWriter: w}
		start := time.Now()
		next.ServeHTTP(result, r)
		elapsed := time.Since(start)
		if log != nil && r.Pattern != "" && (result.status >= 500 || elapsed >= 2*time.Second || r.Context().Err() != nil) {
			log.Warn("Mini App mutation outcome",
				"action_id", actionID, "route", r.Pattern,
				"status", result.status, "duration_ms", elapsed.Milliseconds(),
				"context_ended", r.Context().Err() != nil)
		}
	})
}

func miniAppMutationMethod(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	default:
		return false
	}
}

type actionResponse struct {
	http.ResponseWriter
	status int
}

func (w *actionResponse) WriteHeader(status int) {
	if w.status == 0 && status >= 200 {
		w.status = status
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *actionResponse) Write(body []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(body)
}

func (w *actionResponse) Unwrap() http.ResponseWriter { return w.ResponseWriter }
