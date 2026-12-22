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
	a := NewXHTTPAdmission(
		"/connect",
		100*time.Millisecond,
		2,
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1); w.WriteHeader(204) }),
		site,
	)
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
	waitForAdmissionSession(t, a, id)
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

func TestXHTTPAdmissionAcceptsCanonicalUUIDSessionID(t *testing.T) {
	credential := uuid.New()
	id := uuid.NewString()
	if len(id) != 36 || !validAdmissionSessionID(id) {
		t.Fatalf("Xray canonical UUID session ID was rejected: %q", id)
	}
	payload := append([]byte{0}, credential[:]...)
	var calls atomic.Int32
	a := NewXHTTPAdmission("/connect", time.Second, 2, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}), http.NotFoundHandler())
	a.ReplaceCredentials([]string{credential.String()})
	server := httptest.NewServer(a)
	defer server.Close()

	response, err := http.Post(server.URL+"/connect/"+id, "application/octet-stream", bytes.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	if err := response.Body.Close(); err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusNoContent || calls.Load() != 1 {
		t.Fatalf("canonical UUID session was not forwarded: status=%d upstream calls=%d", response.StatusCode, calls.Load())
	}
}

func TestXHTTPAdmissionWaitsForPostBeyondBodyTimeout(t *testing.T) {
	credential := uuid.New()
	id := uuid.NewString()
	payload := append([]byte{0}, credential[:]...)
	var calls atomic.Int32
	a := NewXHTTPAdmission("/connect", 700*time.Millisecond, 2, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}), http.NotFoundHandler())
	a.ReplaceCredentials([]string{credential.String()})
	server := httptest.NewServer(a)
	defer server.Close()

	getResponse := make(chan *http.Response, 1)
	getError := make(chan error, 1)
	go func() {
		response, err := http.Get(server.URL + "/connect/" + id)
		if err != nil {
			getError <- err
			return
		}
		getResponse <- response
	}()

	waitForAdmissionSession(t, a, id)
	time.Sleep(800 * time.Millisecond)
	postResponse, err := http.Post(server.URL+"/connect/"+id, "application/octet-stream", bytes.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	if err := postResponse.Body.Close(); err != nil {
		t.Fatal(err)
	}
	if postResponse.StatusCode != http.StatusNoContent {
		t.Fatalf("delayed POST was rejected: status=%d", postResponse.StatusCode)
	}
	select {
	case err := <-getError:
		t.Fatal(err)
	case response := <-getResponse:
		if err := response.Body.Close(); err != nil {
			t.Fatal(err)
		}
		if response.StatusCode != http.StatusNoContent {
			t.Fatalf("GET did not complete after delayed POST: status=%d", response.StatusCode)
		}
	case <-time.After(time.Second):
		t.Fatal("GET remained pending after its matching POST")
	}
	if calls.Load() != 2 {
		t.Fatalf("expected GET and POST to reach upstream, got %d calls", calls.Load())
	}
}

func TestXHTTPAdmissionAcceptsPreambleAfter700ms(t *testing.T) {
	credential := uuid.New()
	id := uuid.NewString()
	payload := append([]byte{0}, credential[:]...)
	var calls atomic.Int32
	a := NewXHTTPAdmission("/connect", 700*time.Millisecond, 2, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil || !bytes.Equal(body, payload) {
			t.Errorf("unexpected authorized POST body: got %x, err=%v", body, err)
		}
		calls.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}), http.NotFoundHandler())
	a.ReplaceCredentials([]string{credential.String()})
	server := httptest.NewServer(a)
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
	request := "POST /connect/" + id + " HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\nContent-Type: application/octet-stream\r\nContent-Length: 17\r\n\r\n"
	if _, err := io.WriteString(clientConn, request); err != nil {
		t.Fatal(err)
	}
	if _, err := clientConn.Write(payload[:1]); err != nil {
		t.Fatal(err)
	}
	waitForAdmissionSession(t, a, id)
	time.Sleep(800 * time.Millisecond)
	if _, err := clientConn.Write(payload[1:]); err != nil {
		t.Fatal(err)
	}
	if err := clientConn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	response, err := io.ReadAll(clientConn)
	if err != nil {
		t.Fatalf("read authorized response after delayed preamble: %v", err)
	}
	if !bytes.Contains(response, []byte("204 No Content")) || calls.Load() != 1 {
		t.Fatalf("delayed preamble was not admitted: response=%q calls=%d", response, calls.Load())
	}
}

func TestXHTTPAdmissionStalledPostExitsWhenConnectionCloses(t *testing.T) {
	credential := uuid.New()
	id := uuid.NewString()
	var calls atomic.Int32
	a := NewXHTTPAdmission("/connect", 700*time.Millisecond, 2, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}), http.NotFoundHandler())
	a.ReplaceCredentials([]string{credential.String()})
	server := httptest.NewServer(a)
	defer server.Close()

	clientConn, err := net.Dial("tcp", server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	idle := false
	defer func() {
		if !idle {
			if err := clientConn.Close(); err != nil {
				t.Errorf("close client connection: %v", err)
			}
		}
	}()
	request := "POST /connect/" + id + " HTTP/1.1\r\nHost: example.test\r\nContent-Type: application/octet-stream\r\nContent-Length: 17\r\n\r\n"
	if _, err := io.WriteString(clientConn, request); err != nil {
		t.Fatal(err)
	}
	if _, err := clientConn.Write([]byte{0}); err != nil {
		t.Fatal(err)
	}
	waitForAdmissionSession(t, a, id)
	if err := clientConn.Close(); err != nil {
		t.Fatal(err)
	}
	idle = true
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		a.mu.Lock()
		_, exists := a.sessions[id]
		a.mu.Unlock()
		if !exists {
			if calls.Load() != 0 {
				t.Fatalf("stalled POST reached upstream: %d calls", calls.Load())
			}
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("disconnected stalled POST left a pending session")
}

func TestXHTTPAdmissionExpiresOrphanGetAndStalledPostAfterTenSeconds(t *testing.T) {
	if defaultAbandonedSessionTimeout != 10*time.Second {
		t.Fatalf("abandoned session timeout=%s, want 10s", defaultAbandonedSessionTimeout)
	}
	site := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, "<p>Workbench</p>")
	})
	a := NewXHTTPAdmission("/connect", 100*time.Millisecond, 2, http.NotFoundHandler(), site)
	server := httptest.NewServer(a)
	defer server.Close()

	started := time.Now()
	getID := uuid.NewString()
	getResult := make(chan *http.Response, 1)
	getError := make(chan error, 1)
	go func() {
		response, err := http.Get(server.URL + "/connect/" + getID)
		if err != nil {
			getError <- err
			return
		}
		getResult <- response
	}()
	waitForAdmissionSession(t, a, getID)

	postID := uuid.NewString()
	clientConn, err := net.Dial("tcp", server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := clientConn.Close(); err != nil {
			t.Errorf("close client connection: %v", err)
		}
	}()
	request := "POST /connect/" + postID + " HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\nContent-Type: application/octet-stream\r\nContent-Length: 17\r\n\r\n"
	if _, err := io.WriteString(clientConn, request); err != nil {
		t.Fatal(err)
	}
	if _, err := clientConn.Write([]byte{0}); err != nil {
		t.Fatal(err)
	}
	waitForAdmissionSession(t, a, postID)
	if err := clientConn.SetReadDeadline(time.Now().Add(12 * time.Second)); err != nil {
		t.Fatal(err)
	}

	select {
	case err := <-getError:
		t.Fatal(err)
	case response := <-getResult:
		body, err := io.ReadAll(response.Body)
		_ = response.Body.Close()
		if err != nil || response.StatusCode != http.StatusNotFound || !bytes.Contains(body, []byte("Workbench")) {
			t.Fatalf("orphan GET fallback: status=%d body=%q err=%v", response.StatusCode, body, err)
		}
	case <-time.After(12 * time.Second):
		t.Fatal("orphan GET did not expire after ten seconds")
	}
	postResponse, err := io.ReadAll(clientConn)
	if err != nil || !bytes.Contains(postResponse, []byte("404 Not Found")) || !bytes.Contains(postResponse, []byte("Workbench")) {
		t.Fatalf("stalled POST fallback: response=%q err=%v", postResponse, err)
	}
	if elapsed := time.Since(started); elapsed < 9*time.Second || elapsed > 12*time.Second {
		t.Fatalf("abandoned sessions expired after %s, want about 10s", elapsed)
	}
}

func TestXHTTPAdmissionStopsTimerAfterAuthentication(t *testing.T) {
	credential := uuid.New()
	payload := append([]byte{0}, credential[:]...)
	entered := make(chan struct{})
	release := make(chan struct{})
	a := newXHTTPAdmission("/connect", time.Second, 50*time.Millisecond, 2, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(entered)
		select {
		case <-r.Context().Done():
			t.Error("admission timeout canceled an established stream")
		case <-release:
			w.WriteHeader(http.StatusNoContent)
		}
	}), http.NotFoundHandler())
	a.ReplaceCredentials([]string{credential.String()})
	server := httptest.NewServer(a)
	defer server.Close()

	responseResult := make(chan *http.Response, 1)
	responseError := make(chan error, 1)
	go func() {
		response, err := http.Post(server.URL+"/connect/"+uuid.NewString(), "application/octet-stream", bytes.NewReader(payload))
		if err != nil {
			responseError <- err
			return
		}
		responseResult <- response
	}()
	select {
	case <-entered:
	case err := <-responseError:
		t.Fatal(err)
	case <-time.After(time.Second):
		t.Fatal("authenticated request did not reach upstream")
	}
	time.Sleep(100 * time.Millisecond)
	close(release)
	select {
	case err := <-responseError:
		t.Fatal(err)
	case response := <-responseResult:
		if err := response.Body.Close(); err != nil {
			t.Fatal(err)
		}
		if response.StatusCode != http.StatusNoContent {
			t.Fatalf("established request was canceled by stale-session timer: status=%d", response.StatusCode)
		}
	case <-time.After(time.Second):
		t.Fatal("established request did not finish")
	}
}

func TestXHTTPAdmissionOrphanGETExitsWhenRequestIsCanceled(t *testing.T) {
	a := NewXHTTPAdmission("/connect", 700*time.Millisecond, 2, http.NotFoundHandler(), http.NotFoundHandler())
	id := uuid.NewString()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req := httptest.NewRequest(http.MethodGet, "/connect/"+id, nil).WithContext(ctx)
	response := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		a.ServeHTTP(response, req)
		close(done)
	}()

	waitForAdmissionSession(t, a, id)
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("orphan GET handler did not exit after request cancellation")
	}
	a.mu.Lock()
	remaining := len(a.sessions)
	a.mu.Unlock()
	if remaining != 0 {
		t.Fatalf("canceled GET left %d pending admission sessions", remaining)
	}
}

func waitForAdmissionSession(t *testing.T, admission *XHTTPAdmission, id string) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		admission.mu.Lock()
		_, exists := admission.sessions[id]
		admission.mu.Unlock()
		if exists {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("admission session %q was not registered", id)
}

func TestXHTTPAdmissionRejectsMalformedSessionIDs(t *testing.T) {
	for _, id := range []string{
		"12345678_1234_1234_1234_123456789abc",
		"12345678-1234-1234-1234-123456789abg",
		"1234567-1234-1234-1234-123456789abc",
		"12345678-1234-1234-1234-123456789abc-extra",
		"123456789012345",
		"123456789012345678901234567890123",
	} {
		if validAdmissionSessionID(id) {
			t.Errorf("malformed session ID accepted: %q", id)
		}
	}
}

// ResponseRecorder has no connection deadline support; this writer lets the
// admission tests exercise authenticated POSTs without opening a socket.
type admissionDeadlineRecorder struct {
	*httptest.ResponseRecorder
}

func (admissionDeadlineRecorder) SetReadDeadline(time.Time) error { return nil }
func (admissionDeadlineRecorder) EnableFullDuplex() error         { return nil }

type admissionExpiredBody struct {
	cancel context.CancelFunc
}

func (body admissionExpiredBody) Read([]byte) (int, error) {
	body.cancel()
	return 0, context.DeadlineExceeded
}

func TestXHTTPAdmissionBodyDeadlineStillRendersWebsiteAfterContextCancellation(t *testing.T) {
	for _, method := range []string{http.MethodPost, http.MethodGet} {
		t.Run(method, func(t *testing.T) {
			site := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "text/html")
				w.WriteHeader(http.StatusNotFound)
				_, _ = io.WriteString(w, "<p>Workbench</p>")
			})
			a := NewXHTTPAdmission("/connect", time.Second, 2, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				t.Fatal("expired body reached upstream")
			}), site)
			// Simulate net/http canceling the request context as its body read
			// deadline expires. Both cancellation and rejection are ready before
			// the admission wait; repeated requests exercise either select case.
			for range 64 {
				ctx, cancel := context.WithCancel(context.Background())
				request := httptest.NewRequest(method, "/connect/"+uuid.NewString(), nil).WithContext(ctx)
				request.Body = io.NopCloser(admissionExpiredBody{cancel: cancel})
				request.ContentLength = 17
				recorder := admissionDeadlineRecorder{httptest.NewRecorder()}
				a.ServeHTTP(recorder, request)
				cancel()
				assertAdmissionSite(t, recorder.Result())
			}
			a.mu.Lock()
			remaining := len(a.sessions)
			a.mu.Unlock()
			if remaining != 0 {
				t.Fatalf("expired bodies left %d pending admission sessions", remaining)
			}
		})
	}
}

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
	request := "POST /connect/" + id + " HTTP/1.1\r\nHost: example.test\r\nTransfer-Encoding: chunked\r\nContent-Type: application/octet-stream\r\n\r\n11\r\n" + string(
		prefix,
	) + "\r\n"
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

func TestXHTTPAdmissionOrphanChunkedHTTP1GetWaitsForDisconnect(t *testing.T) {
	const timeout = 100 * time.Millisecond
	site := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, "<p>Workbench</p>")
	})
	admission := NewXHTTPAdmission("/connect", timeout, 2, http.NotFoundHandler(), site)
	server := httptest.NewServer(admission)
	defer server.Close()
	clientConn, err := net.Dial("tcp", server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	closed := false
	defer func() {
		if !closed {
			if err := clientConn.Close(); err != nil {
				t.Errorf("close client connection: %v", err)
			}
		}
	}()
	id := admissionSessionID()
	request := "GET /connect/" + id + " HTTP/1.1\r\nHost: example.test\r\nTransfer-Encoding: chunked\r\n\r\n11\r\n" + strings.Repeat(
		"x",
		17,
	) + "\r\n"
	if _, err := io.WriteString(clientConn, request); err != nil {
		t.Fatal(err)
	}
	waitForAdmissionSession(t, admission, id)
	if err := clientConn.SetReadDeadline(time.Now().Add(200 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	response := make([]byte, 512)
	n, err := clientConn.Read(response)
	if n != 0 || err == nil {
		t.Fatalf("orphan GET received a response before its peer disconnected: bytes=%q err=%v", response[:n], err)
	}
	if err := clientConn.Close(); err != nil {
		t.Fatal(err)
	}
	closed = true
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		admission.mu.Lock()
		_, exists := admission.sessions[id]
		admission.mu.Unlock()
		if !exists {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("disconnected orphan GET left a pending session")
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
		t.Fatalf(
			"rejected POST did not match root page: status=%d headers=%v body=%q, expected status=%d headers=%v body=%q",
			w.Code,
			w.Header(),
			w.Body.String(),
			expected.Code,
			expected.Header(),
			expected.Body.String(),
		)
	}
}

func admissionSessionID() string { return strings.ReplaceAll(uuid.NewString(), "-", "") }
