package bot

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/NikitaDmitryuk/ultra/internal/db"
)

type fakeLeakSummary struct {
	concurrent int
	unique     int
	signals    []db.LeakSignal
	errAt      string
	gotUUID    string
	windows    []time.Duration
	gotLimit   int
}

func (f *fakeLeakSummary) CountConcurrentIPs(_ context.Context, uuid string, window time.Duration) (int, error) {
	f.gotUUID = uuid
	f.windows = append(f.windows, window)
	if f.errAt == "concurrent" {
		return 0, errors.New("telemetry unavailable")
	}
	return f.concurrent, nil
}

func (f *fakeLeakSummary) CountUniqueIPs(_ context.Context, uuid string, window time.Duration) (int, error) {
	f.gotUUID = uuid
	f.windows = append(f.windows, window)
	if f.errAt == "unique" {
		return 0, errors.New("telemetry unavailable")
	}
	return f.unique, nil
}

func (f *fakeLeakSummary) RecentUserLeakSignals(_ context.Context, uuid string, limit int) ([]db.LeakSignal, error) {
	f.gotUUID = uuid
	f.gotLimit = limit
	if f.errAt == "signals" {
		return nil, errors.New("telemetry unavailable")
	}
	return f.signals, nil
}

func TestHandleUserLeakAdminSummaryAndUnavailableStates(t *testing.T) {
	const token = "test-token"
	newRequest := func(uuid, initData string) *http.Request {
		req := httptest.NewRequest(http.MethodGet, "/api/users/"+uuid+"/leak", nil)
		req.SetPathValue("uuid", uuid)
		if initData != "" {
			req.Header.Set(initDataHeader, initData)
		}
		return req
	}
	repo := &fakeLeakSummary{
		concurrent: 7,
		unique:     11,
		signals:    []db.LeakSignal{{Kind: "concurrent_ips", Score: 4}},
	}
	b := &Bot{botToken: token, adminRepo: &fakeAdminLister{}, leakRepo: repo}

	unauthorized := httptest.NewRecorder()
	b.handleUserLeak(unauthorized, newRequest("member-uuid", ""))
	if unauthorized.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated status=%d, want %d", unauthorized.Code, http.StatusUnauthorized)
	}

	response := httptest.NewRecorder()
	b.handleUserLeak(response, newRequest("member-uuid", signedInitData(t, token, 123)))
	if response.Code != http.StatusOK {
		t.Fatalf("status=%d body=%q, want 200", response.Code, response.Body.String())
	}
	var payload map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if payload["concurrent_ips"] != float64(7) || payload["unique_ips_24h"] != float64(11) || payload["suspicious"] != true {
		t.Fatalf("unexpected summary: %#v", payload)
	}
	if repo.gotUUID != "member-uuid" || repo.gotLimit != 10 || len(repo.windows) != 2 || repo.windows[0] != time.Minute ||
		repo.windows[1] != 24*time.Hour {
		t.Fatalf("unexpected telemetry query: %#v", repo)
	}

	for _, stage := range []string{"concurrent", "unique", "signals"} {
		repo.errAt = stage
		failed := httptest.NewRecorder()
		b.handleUserLeak(failed, newRequest("member-uuid", signedInitData(t, token, 123)))
		if failed.Code != http.StatusServiceUnavailable {
			t.Errorf("%s failure status=%d, want 503", stage, failed.Code)
		}
	}

	missingUUID := httptest.NewRecorder()
	b.handleUserLeak(missingUUID, newRequest("", signedInitData(t, token, 123)))
	if missingUUID.Code != http.StatusBadRequest {
		t.Fatalf("empty UUID status=%d, want 400", missingUUID.Code)
	}
}
