package adminapi

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/NikitaDmitryuk/ultra/internal/db"
	"github.com/NikitaDmitryuk/ultra/internal/subscriptionkey"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

type MemberService struct {
	Repo          *db.MemberRepo
	Subscriptions *db.SubscriptionRepo
	Wake          func()
}

func (m *MemberService) changed() {
	if m.Wake != nil {
		m.Wake()
	}
}

func (s *Server) memberRoutes() {
	s.mux.HandleFunc("GET /v1/enrollment/group", s.memberGroup)
	s.mux.HandleFunc("PUT /v1/enrollment/group", s.memberGroup)
	s.mux.HandleFunc("GET /v1/enrollment/invites", s.memberInvites)
	s.mux.HandleFunc("POST /v1/enrollment/invites", s.memberInvites)
	s.mux.HandleFunc("POST /v1/enrollment/invites/{id}/cancel", s.memberInvites)
	s.mux.HandleFunc("POST /v1/members/enroll", s.memberEnroll)
	s.mux.HandleFunc("GET /v1/members", s.memberRead)
	s.mux.HandleFunc("GET /v1/members/traffic", s.memberTraffic)
	s.mux.HandleFunc("GET /v1/members/{id}/traffic", s.memberTraffic)
	s.mux.HandleFunc("GET /v1/members/{id}", s.memberRead)
	s.mux.HandleFunc("POST /v1/members/{id}/action", s.memberAction)
	s.mux.HandleFunc("GET /v1/members/{id}/reissue", s.memberReissueStatus)
	s.mux.HandleFunc("GET /v1/member-reissues/cache-revocations", s.memberReissueCache)
	s.mux.HandleFunc("POST /v1/member-reissues/{operation}/cache-invalidated", s.memberReissueCache)
	s.mux.HandleFunc("POST /v1/members/{id}/subscription", s.memberSubscription)
}
func (s *Server) requireMembers(w http.ResponseWriter) bool {
	w.Header().Set("Cache-Control", "no-store")
	if s.Members == nil {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return false
	}
	return true
}
func memberJSON(w http.ResponseWriter, v any, e error) {
	if e != nil {
		if errors.Is(e, pgx.ErrNoRows) {
			http.Error(w, "not found", http.StatusNotFound)
		} else if errors.Is(e, db.ErrEnrollmentDenied) {
			http.Error(w, "enrollment denied", http.StatusForbidden)
		} else {
			http.Error(w, "operation unavailable; retry", http.StatusServiceUnavailable)
		}
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}
func (s *Server) memberGroup(w http.ResponseWriter, r *http.Request) {
	if !s.requireMembers(w) {
		return
	}
	if r.Method == "GET" {
		v, e := s.Members.Repo.Group(r.Context())
		memberJSON(w, v, e)
		return
	}
	var body struct {
		db.VPNGroup
		Actor int64 `json:"actor"`
	}
	if !s.decodeAdminJSON(w, r, &body) {
		return
	}
	v, e := s.Members.Repo.PutGroup(r.Context(), body.VPNGroup, body.Actor)
	memberJSON(w, v, e)
}
func (s *Server) memberInvites(w http.ResponseWriter, r *http.Request) {
	if !s.requireMembers(w) {
		return
	}
	if r.Method == "GET" {
		v, e := s.Members.Repo.Invites(r.Context())
		memberJSON(w, v, e)
		return
	}
	var body struct {
		RecipientName string `json:"recipient_name"`
		Recipient     int64  `json:"recipient"`
		Actor         int64  `json:"actor"`
	}
	if !s.decodeAdminJSON(w, r, &body) {
		return
	}
	if r.PathValue("id") != "" {
		id, e := strconv.ParseInt(r.PathValue("id"), 10, 64)
		if e != nil {
			http.Error(w, "bad id", http.StatusBadRequest)
			return
		}
		e = s.Members.Repo.CancelInvite(r.Context(), id, body.Actor)
		memberJSON(w, map[string]bool{"cancelled": e == nil}, e)
		return
	}
	token, e := s.Members.Repo.Invite(r.Context(), body.Recipient, body.Actor, body.RecipientName)
	memberJSON(w, map[string]string{"token": token}, e)
}
func (s *Server) memberEnroll(w http.ResponseWriter, r *http.Request) {
	if !s.requireMembers(w) {
		return
	}
	var b struct {
		ID     int64  `json:"telegram_id"`
		Name   string `json:"name"`
		Source string `json:"source"`
		Token  string `json:"token"`
		ChatID int64  `json:"chat_id"`
	}
	if !s.decodeAdminJSON(w, r, &b) {
		return
	}
	m := s.Members
	v, e := m.Repo.Enroll(r.Context(), b.ID, b.Name, b.Source, b.Token, b.ChatID)
	if e != nil {
		memberJSON(w, nil, e)
		return
	}
	m.changed()
	memberJSON(w, v, nil)
}
func (s *Server) memberRead(w http.ResponseWriter, r *http.Request) {
	if !s.requireMembers(w) {
		return
	}
	if r.PathValue("id") == "" {
		v, e := s.Members.Repo.List(r.Context())
		memberJSON(w, v, e)
		return
	}
	id, e := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if e != nil || id <= 0 {
		http.Error(w, "bad id", http.StatusBadRequest)
		return
	}
	v, e := s.Members.Repo.Get(r.Context(), id)
	memberJSON(w, v, e)
}
func (s *Server) memberAction(w http.ResponseWriter, r *http.Request) {
	if !s.requireMembers(w) {
		return
	}
	id, e := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if e != nil || id <= 0 {
		http.Error(w, "bad id", http.StatusBadRequest)
		return
	}
	var b struct {
		Action       string `json:"action"`
		Actor        int64  `json:"actor"`
		ExpectedUUID string `json:"expected_uuid"`
	}
	if !s.decodeAdminJSON(w, r, &b) {
		return
	}
	if b.Actor <= 0 {
		http.Error(w, "bad actor", http.StatusBadRequest)
		return
	}
	m := s.Members
	var digest string
	switch b.Action {
	case "enable", "disable":
		e = m.Repo.SetActive(r.Context(), id, b.Actor, b.Action == "enable")
	case "reset":
		if m.Subscriptions == nil || !m.Subscriptions.Ready() {
			http.Error(w, "subscription key unavailable", http.StatusServiceUnavailable)
			return
		}
		job, err := m.Repo.EnqueueReissue(r.Context(), id, b.Actor, b.ExpectedUUID)
		if err != nil {
			memberJSON(w, nil, err)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(job)
		return
	default:
		http.Error(w, "bad action", http.StatusBadRequest)
		return
	}
	if e != nil {
		memberJSON(w, nil, e)
		return
	}
	m.changed()
	v, e := m.Repo.Get(r.Context(), id)
	memberJSON(w, struct {
		db.Member
		RevokedDigest string `json:"revoked_digest,omitempty"`
	}{v, digest}, e)
}
func (s *Server) memberSubscription(w http.ResponseWriter, r *http.Request) {
	if !s.requireMembers(w) {
		return
	}
	id, e := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if e != nil {
		http.Error(w, "bad id", http.StatusBadRequest)
		return
	}
	if s.Members.Subscriptions == nil || !s.Members.Subscriptions.Ready() {
		s.logMemberSubscriptionFailure(subscriptionFailureReason(subscriptionkey.ErrUnavailable))
		http.Error(w, "operation unavailable; retry", http.StatusServiceUnavailable)
		return
	}
	m, e := s.Members.Repo.Get(r.Context(), id)
	if e != nil {
		s.logMemberSubscriptionFailure(subscriptionFailureReason(e))
		memberJSON(w, nil, e)
		return
	}
	if !m.Active || m.Pending {
		http.Error(w, "access unavailable", http.StatusConflict)
		return
	}
	token, rotated, e := s.Members.Subscriptions.GetOrReissue(db.WithPersonalNotificationSuppressed(r.Context()), m.UUID)
	if e != nil {
		s.logMemberSubscriptionFailure(subscriptionFailureReason(e))
	}
	memberJSON(w, map[string]any{"token": token, "rotated": rotated}, e)
}

// subscriptionFailureReason returns a fixed, non-sensitive category for logs.
func subscriptionFailureReason(err error) string {
	switch {
	case errors.Is(err, subscriptionkey.ErrUnavailable):
		return "key_unavailable"
	case errors.Is(err, db.ErrLegacySubscription):
		return "legacy_credential"
	case errors.Is(err, pgx.ErrNoRows):
		return "member_not_found_or_inactive"
	default:
		return "storage_or_issuance_failure"
	}
}

func (s *Server) logMemberSubscriptionFailure(reason string) {
	if s.log != nil {
		s.log.Warn("member subscription issuance failed", slog.String("reason", reason))
	}
}

func (s *Server) memberTraffic(w http.ResponseWriter, r *http.Request) {
	if !s.requireMembers(w) {
		return
	}
	var id int64
	if raw := r.PathValue("id"); raw != "" {
		var e error
		id, e = strconv.ParseInt(raw, 10, 64)
		if e != nil || id <= 0 {
			http.Error(w, "invalid member", 400)
			return
		}
		if _, e = s.Members.Repo.Get(r.Context(), id); e != nil {
			memberJSON(w, nil, e)
			return
		}
	}
	result, e := s.Members.Repo.Traffic(r.Context(), id, time.Now())
	memberJSON(w, result, e)
}

func (s *Server) memberReissueStatus(w http.ResponseWriter, r *http.Request) {
	if !s.requireMembers(w) {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "bad id", http.StatusBadRequest)
		return
	}
	job, err := s.Members.Repo.LatestReissue(r.Context(), id)
	if err != nil {
		memberJSON(w, nil, err)
		return
	}
	if job == nil {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	memberJSON(w, job, nil)
}

func (s *Server) memberReissueCache(w http.ResponseWriter, r *http.Request) {
	if !s.requireMembers(w) {
		return
	}
	if r.Method == http.MethodGet {
		out, err := s.Members.Repo.PendingReissueRevocations(r.Context())
		memberJSON(w, out, err)
		return
	}
	if _, err := uuid.Parse(r.PathValue("operation")); err != nil {
		http.Error(w, "bad operation", 400)
		return
	}
	if err := s.Members.Repo.AcknowledgeReissueCache(r.Context(), r.PathValue("operation")); err != nil {
		memberJSON(w, nil, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
