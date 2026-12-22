package proxy

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
)

type admissionWriteSignalConn struct {
	net.Conn
	started chan struct{}
}

func (c *admissionWriteSignalConn) Write(p []byte) (int, error) {
	select {
	case <-c.started:
	default:
		close(c.started)
	}
	return c.Conn.Write(p)
}

func TestAdmissionClientCloseInterruptsBlockedUpstreamWrite(t *testing.T) {
	started := make(chan struct{})
	peer := make(chan net.Conn, 1)
	transport := &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) {
		left, right := net.Pipe()
		peer <- right
		return &admissionWriteSignalConn{Conn: left, started: started}, nil
	}}
	defer transport.CloseIdleConnections()
	target, _ := url.Parse("http://example.invalid")
	upstream := httputil.NewSingleHostReverseProxy(target)
	upstream.Transport = transport
	admission := NewXHTTPAdmission("/connect", time.Second, 8, upstream, http.NotFoundHandler())
	credential := uuid.New()
	admission.ReplaceCredentials([]string{credential.String()})
	finished := make(chan struct{})
	server := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { defer close(finished); admission.ServeHTTP(w, r) }),
	)
	defer server.Close()
	conn, err := net.Dial("tcp", server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	prefix := append([]byte{0}, credential[:]...)
	_, err = fmt.Fprintf(
		conn,
		"POST /connect/%s HTTP/1.1\r\nHost: example.com\r\nContent-Length: %d\r\n\r\n%s",
		admissionSessionID(),
		len(prefix),
		prefix,
	)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("upstream write did not start")
	}
	p := <-peer
	defer func() { _ = p.Close() }()
	_ = conn.Close()
	select {
	case <-finished:
	case <-time.After(5 * time.Second):
		t.Fatal("client close did not end handler")
	}
	_ = p.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := p.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("upstream connection not closed: %v", err)
	}
}

func TestAdmissionPipelinedRequestsAreIndependentlyAuthorized(t *testing.T) {
	var calls atomic.Int32
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer backend.Close()
	target, _ := url.Parse(backend.URL)
	admission := NewXHTTPAdmission("/connect", time.Second, 8, httputil.NewSingleHostReverseProxy(target), http.NotFoundHandler())
	credential := uuid.New()
	admission.ReplaceCredentials([]string{credential.String()})
	server := httptest.NewServer(admission)
	defer server.Close()
	conn, err := net.Dial("tcp", server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	good := append([]byte{0}, credential[:]...)
	badID := uuid.New()
	bad := append([]byte{0}, badID[:]...)
	var requests bytes.Buffer
	fmt.Fprintf(
		&requests,
		"POST /connect/%s HTTP/1.1\r\nHost: example.com\r\nContent-Length: %d\r\n\r\n%s",
		admissionSessionID(),
		len(good),
		good,
	)
	fmt.Fprintf(
		&requests,
		"POST /connect/%s HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\nContent-Length: %d\r\n\r\n%s",
		admissionSessionID(),
		len(bad),
		bad,
	)
	if _, err := conn.Write(requests.Bytes()); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(conn)
	for i, want := range []int{http.StatusNoContent, http.StatusNotFound} {
		response, err := http.ReadResponse(reader, nil)
		if err != nil {
			t.Fatalf("response %d: %v", i, err)
		}
		_, err = io.Copy(io.Discard, response.Body)
		_ = response.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		if response.StatusCode != want {
			t.Fatalf("response %d status %d, want %d", i, response.StatusCode, want)
		}
	}
	if _, err := reader.ReadByte(); err != io.EOF {
		t.Fatalf("connection did not close: %v", err)
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("upstream received %d requests", got)
	}
}
