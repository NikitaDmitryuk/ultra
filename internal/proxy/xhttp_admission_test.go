package proxy

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestXHTTPAdmissionRejectsBeforeUpstream(t *testing.T) {
	var calls atomic.Int32
	site := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(404)
		_, _ = io.WriteString(w, "<p>Workbench</p>")
	})
	a := NewXHTTPAdmission("/connect", 100*time.Millisecond, 2, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1); w.WriteHeader(204) }), site)
	server := httptest.NewServer(a)
	defer server.Close()
	id := admissionSessionID()
	get := make(chan *http.Response, 1)
	go func() {
		r, err := http.Get(server.URL + "/connect/" + id)
		if err != nil {
			get <- nil
			return
		}
		get <- r
	}()
	payload := make([]byte, 17)
	unknown := uuid.New()
	copy(payload[1:], unknown[:])
	post, err := http.Post(server.URL+"/connect/"+id, "application/octet-stream", bytes.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	assertAdmissionSite(t, post)
	assertAdmissionSite(t, <-get)
	if calls.Load() != 0 {
		t.Fatal("unauthorized request reached upstream")
	}
	orphan, err := http.Get(server.URL + "/connect/" + admissionSessionID())
	if err != nil {
		t.Fatal(err)
	}
	assertAdmissionSite(t, orphan)
}

func assertAdmissionSite(t *testing.T, r *http.Response) {
	t.Helper()
	if r == nil {
		t.Fatal("missing response")
	}
	defer func() {
		if err := r.Body.Close(); err != nil {
			t.Errorf("close response body: %v", err)
		}
	}()
	b, err := io.ReadAll(r.Body)
	if err != nil || r.StatusCode != 404 || r.Header.Get("Content-Type") != "text/html" || string(b) != "<p>Workbench</p>" {
		t.Fatalf("unexpected fallback response: status=%d body=%q error=%v", r.StatusCode, b, err)
	}
	if r.Header.Get("Connection") != "" {
		t.Fatalf("fallback response added a transport-specific header: %v", r.Header)
	}
}

func TestXHTTPAdmissionPreservesAuthorizedPrefix(t *testing.T) {
	credential := uuid.New()
	payload := append([]byte{0}, credential[:]...)
	payload = append(payload, 1, 2, 3)
	var calls atomic.Int32
	a := NewXHTTPAdmission("/connect", time.Second, 2, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, e := io.ReadAll(r.Body)
		if e != nil || !bytes.Equal(b, payload) {
			t.Errorf("prefix lost: %v", e)
		}
		calls.Add(1)
		w.WriteHeader(204)
	}), http.NotFoundHandler())
	a.ReplaceCredentials([]string{credential.String()})
	server := httptest.NewServer(a)
	defer server.Close()
	r, e := http.Post(server.URL+"/connect/"+admissionSessionID(), "application/octet-stream", bytes.NewReader(payload))
	if e != nil {
		t.Fatal(e)
	}
	if err := r.Body.Close(); err != nil {
		t.Fatal(err)
	}
	if r.StatusCode != 204 || calls.Load() != 1 {
		t.Fatal("authorized request failed")
	}
}

// ResponseRecorder has no connection deadline support; this writer lets the
// admission tests exercise authenticated POSTs without opening a socket.
type admissionDeadlineRecorder struct {
	*httptest.ResponseRecorder
}

func (admissionDeadlineRecorder) SetReadDeadline(time.Time) error { return nil }

func TestXHTTPAdmissionRevokesActiveCredential(t *testing.T) {
	credential := uuid.New()
	entered := make(chan *http.Request, 2)
	finished := make(chan string, 2)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	a := NewXHTTPAdmission("/connect", time.Second, 2, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		entered <- r
		<-r.Context().Done()
	}), http.NotFoundHandler())
	a.ReplaceCredentials([]string{credential.String()})
	id := admissionSessionID()
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		go func() {
			payload := append([]byte{0}, credential[:]...)
			req := httptest.NewRequest(method, "/connect/"+id, bytes.NewReader(payload)).WithContext(ctx)
			a.ServeHTTP(admissionDeadlineRecorder{httptest.NewRecorder()}, req)
			finished <- method
		}()
	}
	var upstreamRequests []*http.Request
	for range 2 {
		select {
		case request := <-entered:
			upstreamRequests = append(upstreamRequests, request)
		case <-time.After(time.Second):
			t.Fatal("paired GET/POST did not reach upstream")
		}
	}
	// Retaining a credential must leave its active requests running.
	a.ReplaceCredentials([]string{credential.String(), uuid.NewString()})
	for _, request := range upstreamRequests {
		if err := request.Context().Err(); err != nil {
			t.Fatalf("retained credential canceled %s: %v", request.Method, err)
		}
	}
	a.ReplaceCredentials(nil)
	for range 2 {
		select {
		case <-finished:
		case <-time.After(time.Second):
			t.Fatal("credential removal did not cancel both upstream requests")
		}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.active) != 0 || len(a.sessions) != 0 {
		t.Fatalf("revoked handlers leaked: active=%d sessions=%d", len(a.active), len(a.sessions))
	}
}

func TestXHTTPAdmissionRevocationRacesRegistration(t *testing.T) {
	const requests = 100
	credential := uuid.New()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	a := NewXHTTPAdmission("/connect", time.Second, requests, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}), http.NotFoundHandler())
	a.ReplaceCredentials([]string{credential.String()})
	start := make(chan struct{})
	finished := make(chan struct{}, requests)
	for range requests {
		go func() {
			payload := append([]byte{0}, credential[:]...)
			req := httptest.NewRequest(http.MethodPost, "/connect/"+admissionSessionID(), bytes.NewReader(payload)).WithContext(ctx)
			<-start
			a.ServeHTTP(admissionDeadlineRecorder{httptest.NewRecorder()}, req)
			finished <- struct{}{}
		}()
	}
	replaced := make(chan struct{})
	go func() {
		<-start
		a.ReplaceCredentials(nil)
		close(replaced)
	}()
	close(start)
	<-replaced
	timeout := time.After(3 * time.Second)
	for range requests {
		select {
		case <-finished:
		case <-timeout:
			t.Fatal("request registered after revocation without being canceled")
		}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.active) != 0 || len(a.sessions) != 0 {
		t.Fatalf("concurrent revocation leaked: active=%d sessions=%d", len(a.active), len(a.sessions))
	}
}

func TestXHTTPAdmissionLimitsAndCleansPendingSessions(t *testing.T) {
	a := NewXHTTPAdmission("/connect", time.Second, 1, http.NotFoundHandler(), http.NotFoundHandler())
	ctx, cancel := context.WithCancel(context.Background())
	req := httptest.NewRequest("GET", "/connect/"+admissionSessionID(), nil).WithContext(ctx)
	finished := make(chan struct{})
	go func() { a.ServeHTTP(httptest.NewRecorder(), req); close(finished) }()
	deadline := time.Now().Add(time.Second)
	for {
		a.mu.Lock()
		pending := len(a.sessions)
		a.mu.Unlock()
		if pending == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("session did not start")
		}
		time.Sleep(time.Millisecond)
	}
	response := httptest.NewRecorder()
	a.ServeHTTP(response, httptest.NewRequest("GET", "/connect/"+admissionSessionID(), nil))
	if response.Code != 404 {
		t.Fatal("session limit did not use website")
	}
	cancel()
	select {
	case <-finished:
	case <-time.After(time.Second):
		t.Fatal("request cancellation leaked")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.sessions) != 0 {
		t.Fatal("pending session leaked")
	}
}

func TestXHTTPAdmissionRejectsStalledChunkedHTTP1Post(t *testing.T) {
	const timeout = 120 * time.Millisecond
	site := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, "<p>Workbench</p>")
	})
	a := NewXHTTPAdmission("/connect", timeout, 2, http.NotFoundHandler(), site)
	server := httptest.NewServer(a)
	t.Cleanup(server.Close)
	clientConn, err := net.Dial("tcp", server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := clientConn.Close(); err != nil {
			t.Errorf("close client connection: %v", err)
		}
	}()

	id := admissionSessionID()
	prefix := make([]byte, 17)
	unknown := uuid.New()
	copy(prefix[1:], unknown[:])
	request := "POST /connect/" + id + " HTTP/1.1\r\nHost: example.test\r\nTransfer-Encoding: chunked\r\nContent-Type: application/octet-stream\r\n\r\n11\r\n" + string(prefix) + "\r\n"
	started := time.Now()
	if _, err := io.WriteString(clientConn, request); err != nil {
		t.Fatal(err)
	}
	if err := clientConn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	response, err := io.ReadAll(clientConn)
	if err != nil {
		// A pipe can report a closed peer as EOF; the response bytes still carry
		// the evidence we need if a platform returns a close error instead.
		if len(response) == 0 {
			t.Fatalf("read fallback response: %v", err)
		}
	}
	if !bytes.Contains(response, []byte("404 Not Found")) || !bytes.Contains(response, []byte("<p>Workbench</p>")) {
		t.Fatalf("fallback response missing or incomplete: %q (read error %v)", response, err)
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("stalled HTTP/1 body held the handler for %s (read timeout %s)", elapsed, timeout)
	}
}

func TestXHTTPAdmissionBoundsStalledChunkedHTTP1GetBody(t *testing.T) {
	const timeout = 100 * time.Millisecond
	site := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, "<p>Workbench</p>")
	})
	server := httptest.NewServer(NewXHTTPAdmission("/connect", timeout, 2, http.NotFoundHandler(), site))
	defer server.Close()
	clientConn, err := net.Dial("tcp", server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := clientConn.Close(); err != nil {
			t.Errorf("close client connection: %v", err)
		}
	}()
	request := "GET /connect/" + admissionSessionID() + " HTTP/1.1\r\nHost: example.test\r\nTransfer-Encoding: chunked\r\n\r\n11\r\n" + strings.Repeat("x", 17) + "\r\n"
	started := time.Now()
	if _, err := io.WriteString(clientConn, request); err != nil {
		t.Fatal(err)
	}
	if err := clientConn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	response, err := io.ReadAll(clientConn)
	if err != nil && len(response) == 0 {
		t.Fatalf("read fallback response: %v", err)
	}
	if !bytes.Contains(response, []byte("404 Not Found")) || !bytes.Contains(response, []byte("<p>Workbench</p>")) {
		t.Fatalf("fallback response missing or incomplete: %q (read error %v)", response, err)
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("stalled HTTP/1 GET body held the handler for %s (read timeout %s)", elapsed, timeout)
	}
}

func TestXHTTPAdmissionUsesCanonicalWebsiteForRejectedPost(t *testing.T) {
	credential := uuid.New()
	payload := append([]byte{0}, credential[:]...)
	site := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/" {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "<p>Workbench</p>")
	})
	a := NewXHTTPAdmission("/connect", time.Second, 2, http.NotFoundHandler(), site)
	expected := httptest.NewRecorder()
	site.ServeHTTP(expected, httptest.NewRequest(http.MethodGet, "/", nil))
	r := httptest.NewRequest(http.MethodPost, "/connect/"+admissionSessionID(), bytes.NewReader(payload))
	w := admissionDeadlineRecorder{httptest.NewRecorder()}
	a.ServeHTTP(w, r)
	if w.Code != expected.Code || w.Body.String() != expected.Body.String() ||
		w.Header().Get("Content-Type") != expected.Header().Get("Content-Type") ||
		w.Header().Get("Cache-Control") != expected.Header().Get("Cache-Control") {
		t.Fatalf("rejected POST did not match root page: status=%d headers=%v body=%q, expected status=%d headers=%v body=%q", w.Code, w.Header(), w.Body.String(), expected.Code, expected.Header(), expected.Body.String())
	}
}

func admissionSessionID() string { return strings.ReplaceAll(uuid.NewString(), "-", "") }
