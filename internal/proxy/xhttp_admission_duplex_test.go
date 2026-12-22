package proxy

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
)

type noDuplexWriter struct{ *httptest.ResponseRecorder }

func (noDuplexWriter) SetReadDeadline(time.Time) error { return nil }

func TestXHTTPAdmissionUnsupportedFullDuplex(t *testing.T) {
	id := uuid.New()
	var called atomic.Bool
	a := NewXHTTPAdmission(
		"/connect",
		time.Second,
		2,
		http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called.Store(true) }),
		http.NotFoundHandler(),
	)
	a.ReplaceCredentials([]string{id.String()})
	session := admissionSessionID()
	server := httptest.NewServer(a)
	defer server.Close()
	getResult := make(chan int, 1)
	go func() {
		response, err := http.Get(server.URL + "/connect/" + session)
		if err != nil {
			getResult <- 0
			return
		}
		defer func() { _ = response.Body.Close() }()
		getResult <- response.StatusCode
	}()
	waitForAdmissionSession(t, a, session)
	r := httptest.NewRequest(http.MethodPost, "/connect/"+session, bytes.NewReader(append([]byte{0}, id[:]...)))
	w := noDuplexWriter{httptest.NewRecorder()}
	a.ServeHTTP(w, r)
	if called.Load() || w.Code != http.StatusServiceUnavailable {
		t.Fatalf("upstream called=%v status=%d", called.Load(), w.Code)
	}
	select {
	case status := <-getResult:
		if status != http.StatusNotFound || called.Load() {
			t.Fatalf("paired GET status=%d upstream called=%v", status, called.Load())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("paired GET did not finish")
	}
}
