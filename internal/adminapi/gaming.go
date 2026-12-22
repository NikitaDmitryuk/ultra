package adminapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/NikitaDmitryuk/ultra/internal/db"
)

type gamingRouteView struct {
	LocationID            string          `json:"location_id"`
	ExitID                string          `json:"exit_id"`
	Name                  string          `json:"name"`
	OrdinaryApplied       bool            `json:"ordinary_applied"`
	GamingToggleSupported bool            `json:"gaming_toggle_supported"`
	Gaming                gamingStateView `json:"gaming"`
}

type gamingStateView struct {
	Generation        int64              `json:"generation"`
	AppliedGeneration int64              `json:"applied_generation"`
	DesiredEnabled    bool               `json:"desired_enabled"`
	State             db.GamingState     `json:"state"`
	Phase             db.GamingPhase     `json:"phase"`
	ErrorCode         db.GamingErrorCode `json:"error_code,omitempty"`
}

func gamingView(op db.GamingOperation, supported bool) gamingRouteView {
	return gamingRouteView{
		LocationID: op.LocationID, ExitID: op.ExitID, Name: op.Name,
		OrdinaryApplied: op.OrdinaryApplied, GamingToggleSupported: supported,
		Gaming: gamingStateView{
			Generation: op.Generation, AppliedGeneration: op.AppliedGeneration,
			DesiredEnabled: op.DesiredEnabled, State: op.State, Phase: op.Phase,
			ErrorCode: op.ErrorCode,
		},
	}
}

func (s *Server) cloudGamingRoutes() {
	s.mux.HandleFunc("GET /v1/cloud/locations", s.handleGamingLocations)
	s.mux.HandleFunc("GET /v1/cloud/locations/{locationID}/gaming", s.handleGamingLocation)
	s.mux.HandleFunc("POST /v1/cloud/locations/{locationID}/gaming", s.handleGamingLocationChange)
}

func (s *Server) handleGamingLocations(w http.ResponseWriter, r *http.Request) {
	if !s.requireCloud(w) {
		return
	}
	if s.GamingRoutes == nil {
		http.Error(w, "gaming unavailable", http.StatusServiceUnavailable)
		return
	}
	locations, err := s.GamingRoutes.GamingLocations(r.Context())
	if err != nil {
		http.Error(w, "gaming unavailable", http.StatusServiceUnavailable)
		return
	}
	views := make([]gamingRouteView, 0, len(locations))
	for _, location := range locations {
		views = append(views, gamingView(location, s.canToggleGaming(r.Context(), location)))
	}
	writeGamingJSON(w, http.StatusOK, map[string]any{"locations": views})
}

func (s *Server) handleGamingLocation(w http.ResponseWriter, r *http.Request) {
	if !s.requireCloud(w) {
		return
	}
	location, err := s.gamingLocation(r.Context(), r.PathValue("locationID"))
	if err != nil {
		writeGamingError(w, err)
		return
	}
	writeGamingJSON(w, http.StatusOK, gamingView(location, s.canToggleGaming(r.Context(), location)))
}

func (s *Server) gamingLocation(ctx context.Context, id string) (db.GamingOperation, error) {
	if s.GamingRoutes == nil {
		return db.GamingOperation{}, errGamingUnavailable
	}
	return s.GamingRoutes.GamingOperation(ctx, id)
}

func (s *Server) canToggleGaming(ctx context.Context, op db.GamingOperation) bool {
	return s.GamingToggleSupported != nil && s.GamingToggleSupported(ctx, op)
}

func (s *Server) handleGamingLocationChange(w http.ResponseWriter, r *http.Request) {
	if !s.requireCloud(w) {
		return
	}
	var body struct {
		Actor              int64  `json:"actor"`
		Enabled            *bool  `json:"enabled"`
		ExpectedGeneration *int64 `json:"expected_generation"`
	}
	if !s.decodeAdminJSON(w, r, &body) {
		return
	}
	if body.Actor <= 0 || body.Enabled == nil || body.ExpectedGeneration == nil || *body.ExpectedGeneration < 0 {
		http.Error(w, "invalid gaming request", http.StatusBadRequest)
		return
	}
	location, err := s.gamingLocation(r.Context(), r.PathValue("locationID"))
	if err != nil {
		writeGamingError(w, err)
		return
	}
	if !s.canToggleGaming(r.Context(), location) {
		writeGamingError(w, errGamingUnsupported)
		return
	}
	if s.Cloud.Store == nil {
		writeGamingError(w, errGamingUnavailable)
		return
	}
	release, err := s.LockTopologyMutation(r.Context())
	if err != nil {
		writeGamingError(w, errGamingUnavailable)
		return
	}
	defer release()
	releaseStore, err := s.Cloud.Store.Lock(r.Context())
	if err != nil {
		writeGamingError(w, errGamingUnavailable)
		return
	}
	defer releaseStore()
	location, err = s.gamingLocation(r.Context(), r.PathValue("locationID"))
	if err != nil {
		writeGamingError(w, err)
		return
	}
	if !s.canToggleGaming(r.Context(), location) {
		writeGamingError(w, errGamingUnsupported)
		return
	}
	action := "gaming_disable"
	if *body.Enabled {
		action = "gaming_enable"
	}
	if err := s.Cloud.Store.Audit(r.Context(), body.Actor, location.LocationID, action); err != nil {
		writeGamingError(w, errGamingUnavailable)
		return
	}
	operation, err := s.GamingRoutes.RequestGaming(r.Context(), location.LocationID, *body.ExpectedGeneration, *body.Enabled)
	if err != nil {
		writeGamingError(w, err)
		return
	}
	writeGamingJSON(w, http.StatusAccepted, gamingView(operation, true))
}

var (
	errGamingUnavailable = errors.New("gaming operation unavailable")
	errGamingUnsupported = errors.New("gaming operation unsupported")
)

func writeGamingError(w http.ResponseWriter, err error) {
	status, code := http.StatusServiceUnavailable, "gaming_unavailable"
	switch {
	case errors.Is(err, db.ErrGamingLocationUnavailable):
		status, code = http.StatusNotFound, "location_unavailable"
	case errors.Is(err, db.ErrGamingGenerationConflict):
		status, code = http.StatusConflict, "generation_conflict"
	case errors.Is(err, db.ErrGamingOperationState):
		status, code = http.StatusConflict, "operation_state_conflict"
	case errors.Is(err, errGamingUnsupported):
		status, code = http.StatusConflict, "gaming_not_supported"
	}
	writeGamingJSON(w, status, map[string]string{"code": code})
}

func writeGamingJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
