package bot

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type diagnosticAdmins struct{ fakeAdminLister }

func (diagnosticAdmins) IsAdmin(_ context.Context, id int64) (bool, error) {
	return id == 123, nil
}

func TestDiagnosticSendPrivateAndConcurrent(t *testing.T) {
	const token = "test-token"
	const id = "20d1c521-6231-4636-808b-b201456a8077"
	entered, release := make(chan struct{}), make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer relay-token" {
			t.Error("missing relay authentication")
		}
		w.Header().Set("Content-Disposition", `attachment; filename="relay.trace"`)
		w.Header().Set("Content-Length", "4")
		_, _ = io.WriteString(w, "data")
	}))
	defer upstream.Close()
	b := &Bot{botToken: token, adminRepo: &diagnosticAdmins{}, adminAPIURL: upstream.URL, adminAPIToken: "relay-token"}
	b.api = &http.Client{Transport: reliabilityRoundTrip(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host != "api.telegram.org" || !strings.HasSuffix(r.URL.Path, "/sendDocument") {
			t.Error("unexpected Telegram endpoint")
		}
		if err := r.ParseMultipartForm(1 << 20); err != nil {
			t.Error(err)
		}
		if r.FormValue("chat_id") != "123" {
			t.Error("wrong recipient")
		}
		f, h, err := r.FormFile("document")
		if err != nil {
			t.Error(err)
		} else {
			data, _ := io.ReadAll(f)
			_ = f.Close()
			if h.Filename != "relay.trace" || string(data) != "data" {
				t.Error("wrong artifact")
			}
		}
		close(entered)
		<-release
		return telegramTestResponse(`{"ok":true,"result":{}}`), nil
	})}
	handler := b.Handler()
	request := func(auth string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("POST", "/api/diagnostics/captures/"+id+"/send", nil)
		r.Header.Set(initDataHeader, auth)
		handler.ServeHTTP(w, r)
		return w
	}
	if w := request(""); w.Code != http.StatusUnauthorized {
		t.Fatal(w.Code)
	}
	if w := request(signedInitData(t, token, 456)); w.Code != http.StatusForbidden {
		t.Fatal(w.Code)
	}
	auth := signedInitData(t, token, 123)
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- request(auth) }()
	<-entered
	if w := request(auth); w.Code != http.StatusTooManyRequests {
		t.Fatal(w.Code)
	}
	close(release)
	if w := <-done; w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"sent":true`) {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
}

func TestDiagnosticSendExpiredAndDeliveryFailure(t *testing.T) {
	const id = "20d1c521-6231-4636-808b-b201456a8077"
	status := http.StatusNotFound
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if status != http.StatusOK {
			w.WriteHeader(status)
			return
		}
		w.Header().Set("Content-Disposition", `attachment; filename="relay.trace"`)
		_, _ = io.WriteString(w, "data")
	}))
	defer upstream.Close()
	b := &Bot{botToken: "test-token", adminRepo: &diagnosticAdmins{}, adminAPIURL: upstream.URL,
		api: &http.Client{Transport: reliabilityRoundTrip(func(*http.Request) (*http.Response, error) {
			return telegramTestResponse(`{"ok":false,"error_code":403}`), nil
		})}}
	request := func() *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("POST", "/api/diagnostics/captures/"+id+"/send", nil)
		r.Header.Set(initDataHeader, signedInitData(t, "test-token", 123))
		b.Handler().ServeHTTP(w, r)
		return w
	}
	if w := request(); w.Code != 404 || !strings.Contains(w.Body.String(), "capture_not_found") {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	status = http.StatusOK
	if w := request(); w.Code != 502 || !strings.Contains(w.Body.String(), "delivery_failed") {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
}

func TestDiagnosticSendStreamsAndUsesDiagnosticTimeout(t *testing.T) {
	const id = "20d1c521-6231-4636-808b-b201456a8077"
	const size = 1 << 20
	firstRead := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Disposition", `attachment; filename="relay.trace"`)
		w.Header().Set("Content-Length", fmt.Sprint(size))
		_, _ = io.WriteString(w, strings.Repeat("a", 4096))
		w.(http.Flusher).Flush()
		select {
		case <-firstRead:
		case <-r.Context().Done():
			return
		case <-time.After(3 * time.Second):
			t.Error("Telegram did not receive partial artifact")
			return
		}
		_, _ = io.WriteString(w, strings.Repeat("b", size-4096))
	}))
	defer upstream.Close()
	b := &Bot{botToken: "test-token", adminRepo: &diagnosticAdmins{}, adminAPIURL: upstream.URL}
	b.api = &http.Client{Timeout: time.Millisecond, Transport: reliabilityRoundTrip(func(r *http.Request) (*http.Response, error) {
		reader, err := r.MultipartReader()
		if err != nil {
			return nil, err
		}
		_, err = reader.NextPart()
		if err != nil {
			return nil, err
		}
		part, err := reader.NextPart()
		if err != nil {
			return nil, err
		}
		buf := make([]byte, 1024)
		if _, err = io.ReadFull(part, buf); err != nil {
			return nil, err
		}
		close(firstRead)
		time.Sleep(20 * time.Millisecond)
		if _, err = io.Copy(io.Discard, part); err != nil {
			return nil, err
		}
		_, err = reader.NextPart()
		if err != io.EOF {
			return nil, fmt.Errorf("multipart trailer: %v", err)
		}
		return telegramTestResponse(`{"ok":true}`), nil
	})}
	w := httptest.NewRecorder()
	r := httptest.NewRequest("POST", "/api/diagnostics/captures/"+id+"/send", nil)
	r.Header.Set(initDataHeader, signedInitData(t, "test-token", 123))
	b.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
}

func TestDiagnosticSendCancelClosesUpstreamAndReleasesSlot(t *testing.T) {
	const id = "20d1c521-6231-4636-808b-b201456a8077"
	started, closed := make(chan struct{}), make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Disposition", `attachment; filename="relay.trace"`)
		w.Header().Set("Content-Length", "10000")
		_, _ = io.WriteString(w, "a")
		w.(http.Flusher).Flush()
		<-r.Context().Done()
		close(closed)
	}))
	defer upstream.Close()
	b := &Bot{botToken: "test-token", adminRepo: &diagnosticAdmins{}, adminAPIURL: upstream.URL}
	b.api = &http.Client{Transport: reliabilityRoundTrip(func(r *http.Request) (*http.Response, error) {
		close(started)
		_, err := io.Copy(io.Discard, r.Body)
		return nil, err
	})}
	ctx, cancel := context.WithCancel(context.Background())
	r := httptest.NewRequest("POST", "/api/diagnostics/captures/"+id+"/send", nil).WithContext(ctx)
	r.Header.Set(initDataHeader, signedInitData(t, "test-token", 123))
	done := make(chan struct{})
	go func() { b.Handler().ServeHTTP(httptest.NewRecorder(), r); close(done) }()
	<-started
	cancel()
	for _, ch := range []<-chan struct{}{done, closed} {
		select {
		case <-ch:
		case <-time.After(3 * time.Second):
			t.Fatal("cancellation did not finish")
		}
	}
	b.diagnosticSends.Lock()
	defer b.diagnosticSends.Unlock()
	if len(b.diagnosticSends.active) != 0 {
		t.Fatal("send slot leaked")
	}
}

func TestDiagnosticSendRejectsTruncatedArtifact(t *testing.T) {
	const id = "20d1c521-6231-4636-808b-b201456a8077"
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Disposition", `attachment; filename="relay.trace"`)
		w.Header().Set("Content-Length", "10")
		_, _ = io.WriteString(w, "short")
	}))
	defer upstream.Close()
	b := &Bot{botToken: "test-token", adminRepo: &diagnosticAdmins{}, adminAPIURL: upstream.URL}
	b.api = &http.Client{Transport: reliabilityRoundTrip(func(r *http.Request) (*http.Response, error) {
		_, err := io.Copy(io.Discard, r.Body)
		if err == nil {
			t.Error("truncated artifact accepted")
		}
		return nil, err
	})}
	w := httptest.NewRecorder()
	r := httptest.NewRequest("POST", "/api/diagnostics/captures/"+id+"/send", nil)
	r.Header.Set(initDataHeader, signedInitData(t, "test-token", 123))
	b.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusBadGateway {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
}

func TestDiagnosticSendEarlyTelegramResponseClosesUpstream(t *testing.T) {
	const id = "20d1c521-6231-4636-808b-b201456a8077"
	closed := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Disposition", `attachment; filename="relay.trace"`)
		w.Header().Set("Content-Length", "10000")
		_, _ = io.WriteString(w, "a")
		w.(http.Flusher).Flush()
		<-r.Context().Done()
		close(closed)
	}))
	defer upstream.Close()
	b := &Bot{botToken: "test-token", adminRepo: &diagnosticAdmins{}, adminAPIURL: upstream.URL,
		api: &http.Client{Transport: reliabilityRoundTrip(func(*http.Request) (*http.Response, error) {
			return telegramTestResponse(`{"ok":true}`), nil
		})}}
	w := httptest.NewRecorder()
	r := httptest.NewRequest("POST", "/api/diagnostics/captures/"+id+"/send", nil)
	r.Header.Set(initDataHeader, signedInitData(t, "test-token", 123))
	b.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusBadGateway {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	select {
	case <-closed:
	case <-time.After(3 * time.Second):
		t.Fatal("upstream was not closed")
	}
}

func TestDiagnosticProxyAuthenticatesAndStreamsAttachment(t *testing.T) {
	const token = "test-token"
	const id = "20d1c521-6231-4636-808b-b201456a8077"
	const capPath = "/api/diagnostics/captures/" + id + "/artifact"
	const filename = "attachment; filename=relay-" + id + ".trace"
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer private-relay-token" ||
			r.Header.Get(initDataHeader) != "" ||
			r.URL.Path != "/v1/diagnostics/captures/"+id+"/artifact" ||
			r.URL.RawQuery != "" {
			t.Errorf("unexpected upstream route or credentials")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", filename)
		w.Header().Set("Content-Length", "4")
		_, _ = fmt.Fprint(w, "data")
	}))
	t.Cleanup(upstream.Close)
	b := &Bot{
		botToken: token, adminRepo: &diagnosticAdmins{},
		adminAPIURL: upstream.URL, adminAPIToken: "private-relay-token",
	}
	handler := b.Handler()
	check := func(initData string, status int) *httptest.ResponseRecorder {
		t.Helper()
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, capPath+"?ignored=true", strings.NewReader(""))
		r.Header.Set(initDataHeader, initData)
		handler.ServeHTTP(w, r)
		if w.Code != status || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("status=%d header=%v body=%q; want %d no-store", w.Code, w.Header(), w.Body, status)
		}
		return w
	}
	check("", http.StatusUnauthorized)
	check(signedInitData(t, token, 456), http.StatusForbidden)
	w := check(signedInitData(t, token, 123), http.StatusOK)
	if w.Header().Get("Content-Disposition") != filename || w.Header().Get("X-Accel-Buffering") != "no" ||
		w.Body.String() != "data" {
		t.Fatalf("unexpected attachment headers or body: %v, %q", w.Header(), w.Body.String())
	}
}
