package config

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/NikitaDmitryuk/ultra/internal/auth"
	"github.com/NikitaDmitryuk/ultra/internal/proxy"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf"
)

// Exercise the rendered bridge outbound, including Xray's uTLS and HTTP/2
// transports. Counting logical XMUX clients alone misses redundant physical
// dials while a TLS handshake is pending (T038).
func TestTunnelXmuxPhysicalConnections(t *testing.T) {
	for _, cap := range []int{1, 2} {
		t.Run(fmt.Sprintf("completed_TLS_cap_%d", cap), func(t *testing.T) {
			const streams = 16
			arrived := make(chan string, 2*streams)
			release := make(chan struct{})
			var releaseOnce sync.Once
			unblock := func() { releaseOnce.Do(func() { close(release) }) }
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.ProtoMajor != 2 || r.TLS == nil || r.TLS.NegotiatedProtocol != "h2" {
					t.Errorf("tunnel negotiated %s, want TLS HTTP/2", r.Proto)
				}
				switch r.Method {
				case http.MethodPost:
					// Consume a byte of the actual VLESS upload before counting it.
					if _, err := io.ReadFull(r.Body, make([]byte, 1)); err != nil {
						return
					}
					arrived <- r.Method
					_, _ = io.Copy(io.Discard, r.Body)
				case http.MethodGet:
					arrived <- r.Method
					select {
					case <-release:
						// Minimal VLESS response header (version 0, no addons),
						// followed by data that must survive Xray's outbound.
						_, _ = w.Write([]byte{0, 0, 'o', 'k'})
					case <-r.Context().Done():
					}
				default:
					t.Errorf("unexpected stream-up HTTP method %q", r.Method)
					w.WriteHeader(http.StatusMethodNotAllowed)
				}
			}))
			server.EnableHTTP2 = true
			var sockets atomic.Int32
			server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
				if state == http.StateNew {
					sockets.Add(1)
				}
			}
			server.StartTLS()
			defer server.Close()
			defer server.CloseClientConnections()
			defer unblock()
			pin := sha256.Sum256(server.Certificate().Raw)
			runner := startXMuxBridgeOutbound(t, server.Listener.Addr(), hex.EncodeToString(pin[:]), cap)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			results := startXMuxStreams(ctx, runner, streams, nil)
			methods := map[string]int{}
			for range 2 * streams {
				select {
				case method := <-arrived:
					methods[method]++
				case err := <-results:
					t.Fatalf("stream ended before all parallel requests arrived: %v", err)
				case <-ctx.Done():
					t.Fatalf("parallel requests did not arrive: %v (methods=%v sockets=%d)", ctx.Err(), methods, sockets.Load())
				}
			}
			if methods[http.MethodGet] != streams || methods[http.MethodPost] != streams {
				t.Fatalf("stream-up requests = %v, want %d GET and POST", methods, streams)
			}
			if got := sockets.Load(); got < 1 || got > int32(cap) {
				t.Fatalf("%d simultaneous proxy streams opened %d physical TCP connections, cap=%d", streams, got, cap)
			}
			unblock()
			for range streams {
				select {
				case err := <-results:
					if err != nil {
						t.Fatal(err)
					}
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				}
			}
			if got := sockets.Load(); got > int32(cap) {
				t.Fatalf("physical socket cap exceeded during response delivery: got %d, cap=%d", got, cap)
			}
			t.Logf(
				"%d concurrent stream-up sessions (%d HTTP/2 requests) reused %d TCP sockets; cap=%d",
				streams,
				2*streams,
				sockets.Load(),
				cap,
			)
		})
		t.Run(fmt.Sprintf("stalled_TLS_cap_%d", cap), func(t *testing.T) {
			const streams = 16
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			var sockets atomic.Int32
			var hellos atomic.Int32
			var connections sync.WaitGroup
			stop := make(chan struct{})
			acceptDone := make(chan struct{})
			go func() {
				defer close(acceptDone)
				for {
					conn, err := listener.Accept()
					if err != nil {
						return
					}
					sockets.Add(1)
					connections.Add(1)
					go func() {
						defer connections.Done()
						defer func() { _ = conn.Close() }()
						_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
						var header [6]byte
						if _, err := io.ReadFull(conn, header[:]); err == nil && header[0] == 22 && header[5] == 1 {
							hellos.Add(1)
						}
						// Deliberately never send a ServerHello or close the socket.
						<-stop
					}()
				}
			}()
			defer func() {
				_ = listener.Close()
				<-acceptDone
				close(stop)
				connections.Wait()
			}()
			// Pin is syntactically valid; no certificate is sent by this endpoint.
			runner := startXMuxBridgeOutbound(t, listener.Addr(), fmt.Sprintf("%064x", 1), cap)
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			started := make(chan struct{}, streams)
			results := startXMuxStreams(ctx, runner, streams, started)
			for range streams {
				select {
				case <-started:
				case <-ctx.Done():
					t.Fatal("not all proxy streams started before deadline")
				}
			}
			completionDeadline := time.NewTimer(5 * time.Second)
			defer completionDeadline.Stop()
			// Hold the TLS handshake for the entire request lifetime, including
			// cancellation. Every logical stream must have started its write.
			for range streams {
				select {
				case err := <-results:
					if err == nil {
						t.Error("stalled TLS stream unexpectedly succeeded")
					}
				case <-completionDeadline.C:
					t.Fatal("stalled stream did not stop after cancellation")
				}
			}
			if got := sockets.Load(); got < 1 || got > int32(cap) {
				t.Fatalf("%d proxy streams with pending TLS opened %d physical TCP connections, cap=%d", streams, got, cap)
			}
			if hellos.Load() != sockets.Load() {
				t.Fatalf("ClientHello observed on %d of %d sockets", hellos.Load(), sockets.Load())
			}
			t.Logf("%d pending stream-up sessions opened %d TCP sockets with stalled TLS; cap=%d", streams, sockets.Load(), cap)
		})
	}
}

func startXMuxBridgeOutbound(t *testing.T, address net.Addr, pin string, cap int) *proxy.Runner {
	t.Helper()
	spec := bridgeSpecForAntiCensorTest()
	spec.Exit.Address = address.(*net.TCPAddr).IP.String()
	spec.Exit.Port = address.(*net.TCPAddr).Port
	spec.Exit.PinnedPeerCertSHA256 = pin
	spec.SplitHTTPTLS.ServerName = "example.com"
	spec.tunnelXMux = &conf.XmuxConfig{MaxConnections: conf.Int32Range{Left: int32(cap), Right: int32(cap)}}
	raw, err := BuildBridgeXRayJSON(spec, []auth.User{{UUID: "2784871e-d8a9-4e1f-b831-3d86aa8653ee", IsActive: true}}, nil, "", "error")
	if err != nil {
		t.Fatal(err)
	}
	// Use the bridge renderer's outbound unchanged; omit its unrelated public
	// listeners and routing so every core.Dial exercises this tunnel directly.
	raw, err = tunnelOutboundJSONWithXMux(raw)
	if err != nil {
		t.Fatal(err)
	}
	runner := &proxy.Runner{}
	if err := runner.StartJSON(raw); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = runner.Close() })
	return runner
}

func startXMuxStreams(ctx context.Context, runner *proxy.Runner, count int, started chan<- struct{}) <-chan error {
	results := make(chan error, count)
	gate := make(chan struct{})
	for range count {
		go func() {
			<-gate
			// The synthetic destination is serialized into VLESS only. It is
			// never resolved or dialed by our loopback XHTTP endpoint.
			conn, err := core.Dial(ctx, runner.Instance(), xnet.TCPDestination(xnet.LocalHostIP, xnet.Port(80)))
			if err != nil {
				results <- err
				return
			}
			defer func() { _ = conn.Close() }()
			stopClose := context.AfterFunc(ctx, func() { _ = conn.Close() })
			defer stopClose()
			_, err = conn.Write([]byte("probe"))
			if started != nil {
				started <- struct{}{}
			}
			if err == nil {
				var response [2]byte
				_, err = io.ReadFull(conn, response[:])
				if err == nil && string(response[:]) != "ok" {
					err = fmt.Errorf("unexpected VLESS response payload %q", response)
				}
			}
			results <- err
		}()
	}
	close(gate)
	return results
}
