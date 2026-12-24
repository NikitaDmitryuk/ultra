package adminapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/NikitaDmitryuk/ultra/internal/cloud"
	"github.com/NikitaDmitryuk/ultra/internal/db"
)

func (s *Server) cloudRoutes() {
	s.cloudGamingRoutes()
	s.mux.HandleFunc("GET /v1/cloud/account", func(w http.ResponseWriter, r *http.Request) {
		if !s.requireCloud(w) {
			return
		}
		api, ok := s.Cloud.API.(interface {
			Account(context.Context) (cloud.Account, error)
		})
		if !ok {
			cloudResult(w, nil, cloud.ErrUnavailable)
			return
		}
		c, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		v, e := api.Account(c)
		cloudResult(w, v, e)
	})
	s.mux.HandleFunc("GET /v1/cloud/quotas", func(w http.ResponseWriter, r *http.Request) {
		if !s.requireMembers(w) {
			return
		}
		budgets, e := s.Members.Repo.Budgets(r.Context())
		if e != nil {
			memberJSON(w, nil, e)
			return
		}
		operations := s.CloudOperationHistory
		if operations == nil && s.Cloud != nil {
			operations = s.Cloud.Store
		}
		deleted := map[string]bool{}
		if operations != nil {
			ops, err := operations.List(r.Context())
			if err != nil {
				memberJSON(w, nil, err)
				return
			}
			deleted = deletedCloudExitIDs(ops)
			if len(deleted) > 0 {
				activeBudgets := budgets[:0]
				for _, budget := range budgets {
					if !deleted[budget.ID] {
						activeBudgets = append(activeBudgets, budget)
					}
				}
				budgets = activeBudgets
			}
		}
		type node struct {
			ID      string `json:"id"`
			Name    string `json:"name"`
			Enabled bool   `json:"enabled"`
			Ready   bool   `json:"ready"`
			Primary bool   `json:"primary"`
		}
		nodes := []node{}
		if s.exits != nil {
			for _, n := range s.exits.List() {
				if deleted[n.ID] {
					continue
				}
				name := n.DisplayName
				if name == "" {
					name = n.City
				}
				if name == "" {
					name = n.Name
				}
				v := node{ID: n.ID, Name: name, Enabled: n.Enabled}
				if s.selector != nil {
					v.Ready = s.selector.HealthSnapshot()[n.ID].InternetOK
				}
				for _, b := range budgets {
					if b.ID == n.ID {
						v.Primary = b.Fallback
					}
				}
				nodes = append(nodes, v)
			}
		}
		memberJSON(w, struct {
			Budgets []db.ExitBudget `json:"budgets"`
			Nodes   []node          `json:"nodes"`
		}{budgets, nodes}, nil)
	})
	s.mux.HandleFunc("GET /v1/cloud/replicas", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if s.ReplicationStatus == nil {
			http.Error(w, "replication unavailable", http.StatusServiceUnavailable)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		v, e := s.ReplicationStatus(ctx)
		cloudResult(w, v, e)
	})
	s.mux.HandleFunc("GET /v1/cloud/catalog", s.cloudCatalog)
	s.mux.HandleFunc("GET /v1/cloud/operations", s.cloudOperations)
	s.mux.HandleFunc("GET /v1/cloud/operations/{id}/events", func(w http.ResponseWriter, r *http.Request) {
		if !s.requireCloud(w) {
			return
		}
		v, e := s.Cloud.Store.Events(r.Context(), r.PathValue("id"))
		cloudResult(w, v, e)
	})
	s.mux.HandleFunc("POST /v1/cloud/offers", s.cloudOffer)
	s.mux.HandleFunc("POST /v1/cloud/offers/{id}/confirm", s.cloudConfirm)
	s.mux.HandleFunc("POST /v1/cloud/retirement", func(w http.ResponseWriter, r *http.Request) {
		if !s.requireCloud(w) {
			return
		}
		var body struct {
			Actor   int64                    `json:"actor"`
			Targets []cloud.RetirementTarget `json:"targets"`
		}
		if !s.decodeAdminJSON(w, r, &body) {
			return
		}
		started := time.Now()
		err := s.Cloud.RetireExits(r.Context(), body.Actor, body.Targets)
		s.logCloudRequest("retirement", started, err)
		cloudResult(w, map[string]bool{"completed": err == nil}, err)
	})

	s.mux.HandleFunc("POST /v1/cloud/operations/{id}/action", s.cloudAction)
}

func deletedCloudExitIDs(operations []cloud.Operation) map[string]bool {
	deleted := map[string]bool{}
	for _, operation := range operations {
		if operation.State == "deleted" && operation.ExitID != "" {
			deleted[operation.ExitID] = true
		}
	}
	return deleted
}

func (s *Server) deletedCloudExits(ctx context.Context) (map[string]bool, error) {
	history := s.CloudOperationHistory
	if history == nil && s.Cloud != nil {
		history = s.Cloud.Store
	}
	if history == nil {
		return map[string]bool{}, nil
	}
	operations, err := history.List(ctx)
	if err != nil {
		return nil, err
	}
	return deletedCloudExitIDs(operations), nil
}

func (s *Server) requireCloud(w http.ResponseWriter) bool {
	w.Header().Set("Cache-Control", "no-store")
	if s.Cloud == nil {
		http.Error(w, "Vultr automation unavailable", http.StatusServiceUnavailable)
		return false
	}
	return true
}
func cloudResult(w http.ResponseWriter, value any, e error) {
	if e != nil {
		status := 503
		switch {
		case errors.Is(e, cloud.ErrIngressInUse),
			errors.Is(e, cloud.ErrLimit),
			errors.Is(e, cloud.ErrConflict),
			errors.Is(e, cloud.ErrPriceChanged):
			status = 409
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(status)
		code := cloud.ErrorCode(e)
		_ = json.NewEncoder(w).Encode(map[string]string{"code": code, "message": cloud.ErrorMessage(code)})
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(value)
}
func (s *Server) cloudCatalog(w http.ResponseWriter, r *http.Request) {
	if !s.requireCloud(w) {
		return
	}
	started := time.Now()
	regions, plans, e := s.Cloud.Catalog(r.Context())
	s.logCloudRequest("catalog", started, e)
	cloudResult(
		w,
		map[string]any{
			"regions":          regions,
			"plans":            plans,
			"max_servers":      cloud.MaxServers,
			"max_monthly_cost": 5,
			"gaming_ready":     s.Cloud.GamingReady(),
		},
		e,
	)
}
func (s *Server) cloudOperations(w http.ResponseWriter, r *http.Request) {
	if !s.requireCloud(w) {
		return
	}
	ops, e := s.Cloud.Store.List(r.Context())
	for i := range ops {
		ops[i].ServesSubscriptionIngress = s.Cloud.IsIngress(ops[i])
	}
	cloudResult(w, ops, e)
}
func (s *Server) cloudOffer(w http.ResponseWriter, r *http.Request) {
	if !s.requireCloud(w) {
		return
	}
	var body struct {
		Actor         int64  `json:"actor"`
		Region        string `json:"region"`
		Plan          string `json:"plan"`
		ReplaceID     string `json:"replace_id"`
		GamingEnabled bool   `json:"gaming_enabled"`
	}
	if !s.decodeAdminJSON(w, r, &body) {
		return
	}
	started := time.Now()
	offer, e := s.Cloud.Quote(r.Context(), body.Actor, body.Region, body.Plan, body.ReplaceID, body.GamingEnabled)
	s.logCloudRequest("quote", started, e)
	cloudResult(w, offer, e)
}
func (s *Server) cloudConfirm(w http.ResponseWriter, r *http.Request) {
	if !s.requireCloud(w) {
		return
	}
	var body struct {
		Actor int64 `json:"actor"`
	}
	if !s.decodeAdminJSON(w, r, &body) {
		return
	}
	started := time.Now()
	op, e := s.Cloud.Confirm(r.Context(), body.Actor, r.PathValue("id"))
	s.logCloudRequest("confirm", started, e)
	cloudResult(w, op, e)
}
func (s *Server) cloudAction(w http.ResponseWriter, r *http.Request) {
	if !s.requireCloud(w) {
		return
	}
	var body struct {
		Action string `json:"action"`
		Actor  int64  `json:"actor"`
	}
	if !s.decodeAdminJSON(w, r, &body) {
		return
	}
	started := time.Now()
	e := s.Cloud.Action(r.Context(), body.Actor, r.PathValue("id"), body.Action)
	s.logCloudRequest("action", started, e)
	cloudResult(w, map[string]bool{"accepted": e == nil}, e)
}

// Request failures may precede an operation event, so retain only safe diagnostics in journald.
func (s *Server) logCloudRequest(phase string, started time.Time, err error) {
	fields := []any{"phase", phase, "duration_ms", time.Since(started).Milliseconds()}
	if err == nil {
		s.log.Info("cloud request completed", fields...)
		return
	}
	fields = append(fields, "error_code", cloud.ErrorCode(err))
	var failure cloud.APIError
	if errors.As(err, &failure) {
		fields = append(fields, "http_status", failure.Status)
	}
	s.log.Warn("cloud request failed", fields...)
}
