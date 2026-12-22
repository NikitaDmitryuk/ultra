package proxy

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
)

type admissionBlockedWriter struct {
	header   http.Header
	started  chan struct{}
	released chan struct{}
	once     sync.Once
}

func (w *admissionBlockedWriter) Header() http.Header { return w.header }
func (w *admissionBlockedWriter) WriteHeader(int)     {}
func (w *admissionBlockedWriter) Write([]byte) (int, error) {
	close(w.started)
	<-w.released
	return 0, http.ErrHandlerTimeout
}
func (w *admissionBlockedWriter) SetReadDeadline(time.Time) error { return nil }
func (w *admissionBlockedWriter) EnableFullDuplex() error         { return nil }
func (w *admissionBlockedWriter) SetWriteDeadline(time.Time) error {
	w.once.Do(func() { close(w.released) })
	return nil
}

func TestXHTTPAdmissionRevocationInterruptsResponseWrite(t *testing.T) {
	credential := uuid.New()
	a := NewXHTTPAdmission(
		"/connect",
		time.Second,
		8,
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("response")) }),
		http.NotFoundHandler(),
	)
	a.ReplaceCredentials([]string{credential.String()})
	request := httptest.NewRequest(http.MethodPost, "/connect/"+admissionSessionID(), bytes.NewReader(append([]byte{0}, credential[:]...)))
	w := &admissionBlockedWriter{header: make(http.Header), started: make(chan struct{}), released: make(chan struct{})}
	done := make(chan struct{})
	go func() { defer close(done); a.ServeHTTP(w, request) }()
	select {
	case <-w.started:
	case <-time.After(5 * time.Second):
		t.Fatal("response write did not start")
	}
	a.ReplaceCredentials(nil)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("revocation did not interrupt response write")
	}
}

type admissionNoWriteDeadline struct {
	w         *admissionBlockedWriter
	attempted chan struct{}
}

func (w *admissionNoWriteDeadline) Header() http.Header             { return w.w.Header() }
func (w *admissionNoWriteDeadline) WriteHeader(code int)            { w.w.WriteHeader(code) }
func (w *admissionNoWriteDeadline) Write(p []byte) (int, error)     { return w.w.Write(p) }
func (w *admissionNoWriteDeadline) SetReadDeadline(time.Time) error { return nil }
func (w *admissionNoWriteDeadline) EnableFullDuplex() error         { return nil }
func (w *admissionNoWriteDeadline) SetWriteDeadline(time.Time) error {
	close(w.attempted)
	return http.ErrNotSupported
}

func TestXHTTPAdmissionUnsupportedWriteDeadline(t *testing.T) {
	credential := uuid.New()
	canceled := make(chan struct{})
	a := NewXHTTPAdmission("/connect", time.Second, 8, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		go func() { <-r.Context().Done(); close(canceled) }()
		_, _ = w.Write([]byte("response"))
	}), http.NotFoundHandler())
	a.ReplaceCredentials([]string{credential.String()})
	request := httptest.NewRequest(http.MethodPost, "/connect/"+admissionSessionID(), bytes.NewReader(append([]byte{0}, credential[:]...)))
	w := &admissionBlockedWriter{header: make(http.Header), started: make(chan struct{}), released: make(chan struct{})}
	unsupported := &admissionNoWriteDeadline{w: w, attempted: make(chan struct{})}
	t.Cleanup(func() { w.once.Do(func() { close(w.released) }) })
	done := make(chan struct{})
	go func() { defer close(done); a.ServeHTTP(unsupported, request) }()
	select {
	case <-w.started:
	case <-time.After(5 * time.Second):
		t.Fatal("response write did not start")
	}
	a.ReplaceCredentials(nil)
	select {
	case <-canceled:
	case <-time.After(5 * time.Second):
		t.Fatal("context not canceled")
	}
	select {
	case <-unsupported.attempted:
	case <-time.After(5 * time.Second):
		t.Fatal("write deadline not attempted")
	}
	select {
	case <-done:
		t.Fatal("unsupported deadline unexpectedly interrupted write")
	default:
	}
	w.once.Do(func() { close(w.released) })
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("handler did not finish after write released")
	}
}
