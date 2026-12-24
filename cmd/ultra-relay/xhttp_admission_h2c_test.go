package main

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/NikitaDmitryuk/ultra/internal/proxy"
	"github.com/google/uuid"
)

func h2cAdmissionFixture(t *testing.T, handler http.Handler) (*proxy.XHTTPAdmission, *httptest.Server, uuid.UUID, <-chan struct{}) {
	t.Helper()
	backend := httptest.NewUnstartedServer(handler)
	protocols := new(http.Protocols)
	protocols.SetUnencryptedHTTP2(true)
	backend.Config.Protocols = protocols
	backend.Start()
	t.Cleanup(backend.Close)
	target, err := url.Parse(backend.URL)
	if err != nil {
		t.Fatal(err)
	}
	upstream := proxy.NewXHTTPAdmissionUpstream(target)
	t.Cleanup(upstream.Transport.(*http.Transport).CloseIdleConnections)
	a := proxy.NewXHTTPAdmission("/connect", time.Second, 16, upstream, http.NotFoundHandler())
	id := uuid.New()
	a.ReplaceCredentials([]string{id.String()})
	finished := make(chan struct{}, 4)
	front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() { finished <- struct{}{} }()
		a.ServeHTTP(w, r)
	}))
	t.Cleanup(front.Close)
	return a, front, id, finished
}

func h2cWait(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
	}
}

func h2cPost(t *testing.T, front *httptest.Server, id uuid.UUID, session string) net.Conn {
	t.Helper()
	conn, err := net.Dial("tcp", front.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	prefix := append([]byte{0}, id[:]...)
	_, err = fmt.Fprintf(conn, "POST /connect/%s HTTP/1.1\r\nHost: example.com\r\nContent-Length: 1000\r\n\r\n%s", session, prefix)
	if err != nil {
		t.Fatal(err)
	}
	return conn
}

func TestXHTTPAdmissionH2CPostStreamingCancellation(t *testing.T) {
	for _, mode := range []string{"disconnect", "revoke"} {
		t.Run(mode, func(t *testing.T) {
			received := make(chan struct{})
			exited := make(chan struct{})
			errs := make(chan error, 1)
			var id uuid.UUID
			a, front, credential, finished := h2cAdmissionFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				defer close(exited)
				if r.ProtoMajor != 2 {
					errs <- fmt.Errorf("backend protocol %s", r.Proto)
					return
				}
				prefix := make([]byte, 17)
				if _, err := io.ReadFull(r.Body, prefix); err != nil {
					errs <- err
					return
				}
				if !bytes.Equal(prefix, append([]byte{0}, id[:]...)) {
					errs <- fmt.Errorf("bad prefix")
					return
				}
				close(received)
				_, err := io.Copy(io.Discard, r.Body)
				if err == nil {
					errs <- fmt.Errorf("unfinished stream ended without cancellation")
				}
			}))
			id = credential
			conn := h2cPost(t, front, id, strings.ReplaceAll(uuid.NewString(), "-", ""))
			h2cWait(t, received, "POST prefix before body completion")
			if mode == "disconnect" {
				_ = conn.Close()
			} else {
				a.ReplaceCredentials(nil)
			}
			h2cWait(t, exited, "upstream stream cancellation")
			h2cWait(t, finished, "admission handler completion")
			select {
			case err := <-errs:
				t.Fatal(err)
			default:
			}
		})
	}
}

func TestXHTTPAdmissionH2CGetStreaming(t *testing.T) {
	postStarted := make(chan struct{})
	release := make(chan struct{})
	t.Cleanup(func() {
		select {
		case <-release:
		default:
			close(release)
		}
	})
	errs := make(chan error, 2)
	_, front, id, _ := h2cAdmissionFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 {
			errs <- fmt.Errorf("backend protocol %s", r.Proto)
			return
		}
		if r.Method == http.MethodPost {
			p := make([]byte, 17)
			if _, err := io.ReadFull(r.Body, p); err != nil {
				errs <- err
				return
			}
			close(postStarted)
			<-r.Context().Done()
			return
		}
		_, _ = io.WriteString(w, "first")
		w.(http.Flusher).Flush()
		<-release
		_, _ = io.WriteString(w, "second")
	}))
	session := strings.ReplaceAll(uuid.NewString(), "-", "")
	get, err := net.Dial("tcp", front.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = get.Close() }()
	_ = get.SetDeadline(time.Now().Add(5 * time.Second))
	_, err = fmt.Fprintf(get, "GET /connect/%s HTTP/1.1\r\nHost: example.com\r\n\r\n", session)
	if err != nil {
		t.Fatal(err)
	}
	post := h2cPost(t, front, id, session)
	defer func() { _ = post.Close() }()
	h2cWait(t, postStarted, "POST prefix")
	resp, err := http.ReadResponse(bufio.NewReader(get), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	first := make([]byte, 5)
	if _, err := io.ReadFull(resp.Body, first); err != nil || string(first) != "first" {
		t.Fatalf("first response %q: %v", first, err)
	}
	close(release)
	second, err := io.ReadAll(resp.Body)
	if err != nil || string(second) != "second" {
		t.Fatalf("second response %q: %v", second, err)
	}
	select {
	case err := <-errs:
		t.Fatal(err)
	default:
	}
}
