package main

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/NikitaDmitryuk/ultra/internal/proxy"
	"github.com/google/uuid"
)

func BenchmarkXHTTPAdmissionDownlink(b *testing.B) {
	const size = 4 << 20
	for _, scenario := range []struct {
		name      string
		chunkSize int
		pooled    bool
	}{
		{"baseline/2KiB", 2 << 10, false},
		{"pooled/2KiB", 2 << 10, true},
		{"baseline/16KiB", 16 << 10, false},
		{"pooled/16KiB", 16 << 10, true},
	} {
		b.Run(scenario.name, func(b *testing.B) {
			chunkSize := scenario.chunkSize
			chunk := make([]byte, chunkSize)
			backend := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodPost {
					_, _ = io.Copy(io.Discard, r.Body)
					w.WriteHeader(http.StatusNoContent)
					return
				}
				controller := http.NewResponseController(w)
				for range size / chunkSize {
					if _, err := w.Write(chunk); err != nil {
						return
					}
					if err := controller.Flush(); err != nil {
						return
					}
				}
			}))
			backend.Config.Protocols = new(http.Protocols)
			backend.Config.Protocols.SetUnencryptedHTTP2(true)
			backend.Start()
			defer backend.Close()
			target, err := url.Parse(backend.URL)
			if err != nil {
				b.Fatal(err)
			}
			upstream := proxy.NewXHTTPAdmissionUpstream(target)
			if !scenario.pooled {
				upstream.BufferPool = nil
			}
			defer upstream.Transport.(*http.Transport).CloseIdleConnections()
			id := uuid.New()
			prefix := append([]byte{0}, id[:]...)
			admission := proxy.NewXHTTPAdmission("/connect", time.Second, 16, upstream, http.NotFoundHandler())
			admission.ReplaceCredentials([]string{id.String()})
			front := httptest.NewUnstartedServer(admission)
			listener := &downlinkWriteListener{Listener: front.Listener}
			front.Listener = listener
			front.Start()
			defer front.Close()
			client := front.Client()
			client.Timeout = 5 * time.Second
			postDone := make(chan error)
			type upload struct {
				url  string
				body io.Reader
			}
			posts := make(chan upload)
			go func() {
				for post := range posts {
					resp, err := client.Post(post.url, "application/octet-stream", post.body)
					if err == nil {
						_ = resp.Body.Close()
						err = downlinkStatus(resp, http.StatusNoContent)
					}
					postDone <- err
				}
			}()
			defer close(posts)
			b.SetBytes(size)
			b.ReportAllocs()
			for b.Loop() {
				target := front.URL + "/connect/" + uuid.NewString()
				reader, writer := io.Pipe()
				posts <- upload{target, io.MultiReader(bytes.NewReader(prefix), reader)}
				resp, err := client.Get(target)
				var n int64
				if err == nil {
					n, err = io.Copy(io.Discard, resp.Body)
					_ = resp.Body.Close()
				}
				_ = writer.Close()
				postErr := <-postDone
				_ = reader.Close()
				if err != nil {
					b.Fatal(err)
				}
				if postErr != nil {
					b.Fatal(postErr)
				}
				if n != size {
					b.Fatalf("GET: %d bytes, want %d", n, size)
				}
				if err := downlinkStatus(resp, http.StatusOK); err != nil {
					b.Fatal(err)
				}
			}
			b.ReportMetric(float64(listener.writes.Load())/float64(b.N)/(size>>20), "writes/MiB")
		})
	}
}

func downlinkStatus(resp *http.Response, want int) error {
	if resp.StatusCode != want {
		return fmt.Errorf("%s: status %d, want %d", resp.Request.Method, resp.StatusCode, want)
	}
	return nil
}

type downlinkWriteListener struct {
	net.Listener
	writes atomic.Int64
}

func (l *downlinkWriteListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &downlinkWriteConn{Conn: conn, writes: &l.writes}, nil
}

type downlinkWriteConn struct {
	net.Conn
	writes *atomic.Int64
}

func (c *downlinkWriteConn) Write(p []byte) (int, error) {
	c.writes.Add(1)
	return c.Conn.Write(p)
}
