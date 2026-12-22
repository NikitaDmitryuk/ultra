package proxy

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
)

// spliceBackend is a raw TCP "Xray" listener: it reads the request head with
// the standard library parser and streams the rest of the connection.
type spliceBackend struct {
	listener net.Listener
	conns    atomic.Int64
}

func newSpliceBackend(t *testing.T) *spliceBackend {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	backend := &spliceBackend{listener: listener}
	t.Cleanup(func() { _ = listener.Close() })
	return backend
}

func (b *spliceBackend) dial(ctx context.Context) (net.Conn, error) {
	var dialer net.Dialer
	return dialer.DialContext(ctx, "tcp", b.listener.Addr().String())
}

// serve accepts one connection at a time; onAccept reads the request head,
// checks it, and returns a reader positioned at the start of the body plus
// the connection to write the response to.
func (b *spliceBackend) serve(t *testing.T, onAccept func(head *http.Request, conn net.Conn, body *bufio.Reader) error) {
	t.Helper()
	go func() {
		for {
			conn, err := b.listener.Accept()
			if err != nil {
				return
			}
			b.conns.Add(1)
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				reader := bufio.NewReader(conn)
				head, err := http.ReadRequest(reader)
				if err != nil {
					return
				}
				if err := onAccept(head, conn, reader); err != nil {
					t.Error(err)
				}
			}(conn)
		}
	}()
}

func newSpliceAdmission(t *testing.T, backend *spliceBackend, upstream http.Handler) (*XHTTPAdmission, *httptest.Server) {
	t.Helper()
	if upstream == nil {
		upstream = http.NotFoundHandler()
	}
	admission := NewXHTTPAdmission("/connect", 700*time.Millisecond, 4096, upstream, http.NotFoundHandler())
	admission.SetSpliceDial(backend.dial)
	server := httptest.NewServer(admission)
	t.Cleanup(server.Close)
	return admission, server
}

func spliceCredential(t *testing.T, admission *XHTTPAdmission) (uuid.UUID, []byte) {
	t.Helper()
	credential := uuid.New()
	admission.ReplaceCredentials([]string{credential.String()})
	return credential, append([]byte{0}, credential[:]...)
}

func TestSplicePostHeadBodyAndResponse(t *testing.T) {
	var credentialBytes atomic.Value
	backend := newSpliceBackend(t)
	payload := []byte("streaming payload after the VLESS prefix")
	backend.serve(t, func(head *http.Request, conn net.Conn, body *bufio.Reader) error {
		if head.Method != http.MethodPost {
			return errSplicef("method %q", head.Method)
		}
		if !strings.HasPrefix(head.URL.Path, "/connect/") {
			return errSplicef("path %q", head.URL.Path)
		}
		if got := head.Header.Get("X-Ultra-Proxy"); got != "1" {
			return errSplicef("X-Ultra-Proxy %q", got)
		}
		if got := head.Header.Get("X-Forwarded-For"); got != "198.51.100.7" {
			return errSplicef("X-Forwarded-For %q", got)
		}
		if head.ContentLength <= 0 {
			return errSplicef("Content-Length must stay %d", head.ContentLength)
		}
		requestBody := make([]byte, head.ContentLength)
		if _, err := io.ReadFull(body, requestBody); err != nil {
			return err
		}
		if requestBody[0] != 0 || string(requestBody[1:17]) != string(credentialBytes.Load().([]byte)) {
			return errSplicef("body does not start with the 17-byte VLESS prefix")
		}
		if string(requestBody[17:]) != string(payload) {
			return errSplicef("payload mismatch")
		}
		_, err := conn.Write([]byte("HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n"))
		return err
	})
	admission, server := newSpliceAdmission(t, backend, nil)
	credential, prefix := spliceCredential(t, admission)
	credentialBytes.Store(credential[:])

	post, err := http.NewRequest(http.MethodPost, server.URL+"/connect/"+strings.ReplaceAll(uuid.NewString(), "-", ""),
		io.NopCloser(io.MultiReader(strings.NewReader(string(prefix)), strings.NewReader(string(payload)))))
	if err != nil {
		t.Fatal(err)
	}
	post.ContentLength = int64(len(prefix) + len(payload))
	post.Header.Set("X-Ultra-Proxy", "1")
	post.Header.Set("X-Forwarded-For", "198.51.100.7")
	resp, err := server.Client().Do(post)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("status %d", resp.StatusCode)
	}
}

func TestSpliceGetResponseStreams(t *testing.T) {
	backend := newSpliceBackend(t)
	chunks := []string{"first ", "second ", "third"}
	backend.serve(t, func(head *http.Request, conn net.Conn, body *bufio.Reader) error {
		if head.Method == http.MethodGet {
			// The down-link: stream a chunked response and hang up.
			if _, err := conn.Write([]byte("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")); err != nil {
				return err
			}
			for _, chunk := range chunks {
				if _, err := fmt.Fprintf(conn, "%x\r\n%s\r\n", len(chunk), chunk); err != nil {
					return err
				}
			}
			_, err := conn.Write([]byte("0\r\n\r\n"))
			return err
		}
		// The up-link POST just drains its declared body.
		_, err := io.Copy(io.Discard, io.LimitReader(body, head.ContentLength))
		if err != nil {
			return err
		}
		_, err = conn.Write([]byte("HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n"))
		return err
	})
	admission, server := newSpliceAdmission(t, backend, nil)
	credential, prefix := spliceCredential(t, admission)
	id := strings.ReplaceAll(credential.String(), "-", "")
	path := "/connect/" + id

	getDone := make(chan error, 1)
	go func() {
		resp, err := server.Client().Get(server.URL + path)
		if err != nil {
			getDone <- err
			return
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusOK {
			getDone <- errSplicef("GET status %d", resp.StatusCode)
			return
		}
		body, err := io.ReadAll(resp.Body)
		if err == nil && string(body) != strings.Join(chunks, "") {
			err = errSplicef("GET body %q", body)
		}
		getDone <- err
	}()

	waitForAdmissionSession(t, admission, id)
	resp, err := server.Client().Post(server.URL+path, "application/octet-stream",
		strings.NewReader(string(prefix)))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("POST status %d", resp.StatusCode)
	}
	if err := <-getDone; err != nil {
		t.Fatal(err)
	}
}

func TestSpliceFallbackWithoutDialer(t *testing.T) {
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTeapot)
	})
	admission := NewXHTTPAdmission("/connect", 700*time.Millisecond, 4096, upstream, http.NotFoundHandler())
	server := httptest.NewServer(admission)
	t.Cleanup(server.Close)
	credential, prefix := spliceCredential(t, admission)

	resp, err := server.Client().Post(server.URL+"/connect/"+strings.ReplaceAll(credential.String(), "-", ""),
		"application/octet-stream", io.NopCloser(strings.NewReader(string(prefix))))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusTeapot {
		t.Fatalf("status %d", resp.StatusCode)
	}
}

func TestSpliceRevocationClosesConns(t *testing.T) {
	backend := newSpliceBackend(t)
	backend.serve(t, func(head *http.Request, conn net.Conn, body *bufio.Reader) error {
		_, err := conn.Write([]byte("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"))
		if err != nil {
			return err
		}
		_, err = io.Copy(io.Discard, body)
		return err
	})
	admission, server := newSpliceAdmission(t, backend, nil)
	credential, prefix := spliceCredential(t, admission)
	_ = credential

	done := make(chan error, 1)
	go func() {
		resp, err := server.Client().Post(server.URL+"/connect/"+strings.ReplaceAll(uuid.NewString(), "-", ""),
			"application/octet-stream", strings.NewReader(string(prefix)))
		if err != nil {
			done <- err
			return
		}
		defer func() { _ = resp.Body.Close() }()
		_, err = io.Copy(io.Discard, resp.Body)
		done <- err
	}()

	waitFor := time.After(5 * time.Second)
	for backend.conns.Load() == 0 {
		select {
		case <-waitFor:
			t.Fatal("upstream connection never opened")
		default:
			time.Sleep(time.Millisecond)
		}
	}
	// Revocation of the active credential must close the spliced conns.
	admission.ReplaceCredentials([]string{uuid.NewString()})
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("client copy should end with an error after revocation")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("revocation never closed the spliced connection")
	}
}

func errSplicef(format string, args ...any) error {
	return fmt.Errorf("splice backend: "+format, args...)
}

// BenchmarkSpliceUpload measures the h1 admission front with the splice fast
// path active; compare with the proxy-only-h1 sub-benchmark.
func BenchmarkSpliceUpload(b *testing.B) {
	for _, size := range []int{1 << 10, 1 << 20} {
		b.Run("size="+strconv.Itoa(size), func(b *testing.B) {
			benchmarkSpliceAtSize(b, size)
		})
	}
}

func benchmarkSpliceAtSize(b *testing.B, payloadSize int) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				reader := bufio.NewReader(conn)
				head, err := http.ReadRequest(reader)
				if err != nil {
					return
				}
				if _, err := io.Copy(io.Discard, io.LimitReader(reader, head.ContentLength)); err != nil {
					b.Error(err)
				}
				_, _ = conn.Write([]byte("HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n"))
			}(conn)
		}
	}()
	upstream := http.NotFoundHandler() // splice should serve every request
	admission := NewXHTTPAdmission("/connect", 700*time.Millisecond, 4096, upstream, http.NotFoundHandler())
	admission.SetSpliceDial(func(ctx context.Context) (net.Conn, error) {
		var dialer net.Dialer
		return dialer.DialContext(ctx, "tcp", listener.Addr().String())
	})
	credential := uuid.New()
	admission.ReplaceCredentials([]string{credential.String()})
	front := httptest.NewUnstartedServer(admission)
	front.Config.Protocols = admissionBenchH1()
	front.Start()
	b.Cleanup(front.Close)
	benchAdmissionUpload(b, front.URL, "/connect", credential, payloadSize, false, true)
}
