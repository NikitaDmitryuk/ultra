package config

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/NikitaDmitryuk/ultra/internal/auth"
	"github.com/NikitaDmitryuk/ultra/internal/proxy"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
	_ "github.com/xtls/xray-core/main/distro/all"
)

func freePort(t *testing.T) int {
	t.Helper()
	l, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	p := l.Addr().(*net.TCPAddr).Port
	_ = l.Close()
	return p
}
func testCertificate(t *testing.T) (string, string) {
	t.Helper()
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	c := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "example.com"},
		DNSNames:              []string{"example.com"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, e := x509.CreateCertificate(rand.Reader, c, c, &key.PublicKey, key)
	if e != nil {
		t.Fatal(e)
	}
	raw, e := x509.MarshalECPrivateKey(key)
	if e != nil {
		t.Fatal(e)
	}
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	if e = os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: raw}), 0600); e != nil {
		t.Fatal(e)
	}
	return certFile, keyFile
}

// Xray 26.9.30 blocks private destinations by default for VLESS. Only these local
// fixtures permit loopback; production configs keep the upstream protection.
func localFreedomSettings(redirect string) map[string]any {
	settings := map[string]any{"finalRules": []any{map[string]any{"action": "allow", "ip": []string{"127.0.0.0/8"}}}}
	if redirect != "" {
		settings["redirect"] = redirect
	}
	return settings
}

func TestPublishedProfilesLocalTransfer(t *testing.T) {
	destination := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/stream" {
			for {
				select {
				case <-r.Context().Done():
					return
				case <-time.After(time.Millisecond):
					if _, e := w.Write([]byte(strings.Repeat("x", 1024))); e != nil {
						return
					}
					w.(http.Flusher).Flush()
				}
			}
		}
		_, _ = w.Write([]byte(strings.Repeat("x", 65536)))
	}))
	// Inner TLS 1.3 exercises Vision's switch to direct copy; plain HTTP does not.
	destination.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	destination.StartTLS()
	// A different endpoint for the same SNI makes destination rewriting observable.
	decoy := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "wrong destination")
	}))
	_ = decoy.Listener.Close()
	var err error
	decoy.Listener, err = net.Listen("tcp6", net.JoinHostPort("::1", strconv.Itoa(destination.Listener.Addr().(*net.TCPAddr).Port)))
	if err != nil {
		t.Fatal(err)
	}
	decoy.TLS = destination.TLS.Clone()
	decoy.StartTLS()
	defer decoy.Close()
	roots := x509.NewCertPool()
	roots.AddCert(destination.Certificate())
	alternate := httptest.NewUnstartedServer(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(strings.Repeat("y", 65536))) }),
	)
	alternate.TLS = destination.TLS.Clone()
	alternate.StartTLS()
	defer alternate.Close()
	defer destination.Close()
	certFile, keyFile := testCertificate(t)
	s := bridgeSpecForAntiCensorTest()
	s.DevMode = false
	s.SplitRouting = BoolPtr(false)
	s.PublicHost = "127.0.0.1"
	s.ListenAddress = "127.0.0.1"
	s.VLESSPort = freePort(t)
	s.AntiCensor = nil
	s.PublicXHTTPTLS = &PublicXHTTPTLSSpec{
		Port:            freePort(t),
		ServerName:      "example.com",
		CertificateFile: certFile,
		KeyFile:         keyFile,
		Path:            "/test",
	}
	user := auth.User{UUID: "2784871e-d8a9-4e1f-b831-3d86aa8653ee", Name: "test", IsActive: true, Kind: "vless"}

	data, e := BuildBridgeXRayJSON(s, []auth.User{user}, nil, "", "error")
	if e != nil {
		t.Fatal(e)
	}
	if _, err := core.LoadConfig("json", bytes.NewReader(data)); err != nil {
		t.Fatal(err)
	}
	var server map[string]any
	if e = json.Unmarshal(data, &server); e != nil {
		t.Fatal(e)
	}
	// Exercise the public transport independently of the separately tested exit selector.
	freedom := localFreedomSettings("")
	freedom["domainStrategy"] = "UseIP"
	freedom["finalRules"] = []any{map[string]any{"action": "allow", "ip": []string{"127.0.0.0/8", "::1/128"}}}
	server["outbounds"] = []any{map[string]any{"protocol": "freedom", "tag": "egress", "settings": freedom}}
	delete(server, "routing")
	server["dns"] = map[string]any{"hosts": map[string]any{"example.com": "::1"}}
	data, _ = json.Marshal(server)
	var relay proxy.Runner
	if e = relay.StartJSON(data); e != nil {
		t.Fatal(e)
	}
	defer func() { _ = relay.Close() }()
	for _, port := range []int{s.PublicXHTTPTLS.Port} {
		deadline := time.Now().Add(time.Second)
		for {
			c, e := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 50*time.Millisecond)
			if e == nil {
				_ = c.Close()
				break
			}
			if time.Now().After(deadline) {
				t.Fatal(e)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	profiles, e := BuildClientProfiles(s, user)
	if e != nil {
		t.Fatal(e)
	}
	if len(profiles) != 1 || profiles[0].ID != "primary_xhttp_tls" {
		t.Fatalf("profiles = %#v, want the published XHTTP TLS profile only", profiles)
	}
	for _, profile := range profiles {
		t.Run(profile.ID, func(t *testing.T) {
			outbound := profile.XRayOutboundJSON
			if profile.ID == "primary_xhttp_tls" {
				settings := outbound["streamSettings"].(map[string]any)["tlsSettings"].(map[string]any)
				settings["certificates"] = []any{map[string]any{"certificateFile": certFile, "usage": "verify"}}
			}
			roundTrip := func(outbound map[string]any) error {
				clientJSON, _ := json.Marshal(map[string]any{"log": map[string]any{"loglevel": "error"}, "outbounds": []any{outbound}})
				var client proxy.Runner
				if e := client.StartJSON(clientJSON); e != nil {
					return e
				}
				defer func() { _ = client.Close() }()
				tr := &http.Transport{
					TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "example.com", MinVersion: tls.VersionTLS13},
					DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
						d, e := xnet.ParseDestination(network + ":" + addr)
						if e != nil {
							return nil, e
						}
						return core.Dial(ctx, client.Instance(), d)
					},
				}
				defer tr.CloseIdleConnections()
				hc := &http.Client{Transport: tr, Timeout: 3 * time.Second}
				resp, e := hc.Get(destination.URL)
				if e != nil {
					return fmt.Errorf("initial GET: %w", e)
				}
				defer func() { _ = resp.Body.Close() }()
				body, e := io.ReadAll(resp.Body)
				if e != nil {
					return fmt.Errorf("initial response body: %w", e)
				}
				if len(body) != 65536 {
					t.Fatalf("short body: %d", len(body))
				}
				// Keep this client and an open stream across two server route changes.
				stream, e := hc.Get(destination.URL + "/stream")
				if e != nil {
					return fmt.Errorf("stream GET: %w", e)
				}
				defer func() { _ = stream.Body.Close() }()
				if _, e = io.ReadFull(stream.Body, make([]byte, 1024)); e != nil {
					return fmt.Errorf("initial stream read: %w", e)
				}
				server["outbounds"] = []any{
					map[string]any{
						"protocol": "freedom",
						"tag":      "egress",
						"settings": localFreedomSettings(alternate.Listener.Addr().String()),
					},
				}
				next, _ := json.Marshal(server)
				if e = relay.Reload(next); e != nil {
					return fmt.Errorf("reload alternate route: %w", e)
				}
				// EOF/error must arrive before the HTTP client's timeout; data is not
				// allowed to continue on a stream from the closed server instance.
				stopped := time.Now()
				_, _ = io.Copy(io.Discard, stream.Body) // EOF and read errors both terminate the old stream.
				if time.Since(stopped) > 2*time.Second {
					t.Fatal("old transport survived reload until client timeout")
				}
				for _, want := range []byte{'y', 'x'} {
					if want == 'x' {
						if e = relay.Reload(data); e != nil {
							return fmt.Errorf("restore original route: %w", e)
						}
					}
					response, e := hc.Get(destination.URL)
					if e != nil {
						return fmt.Errorf("post-reload GET (want %q): %w", want, e)
					}
					payload, e := io.ReadAll(response.Body)
					_ = response.Body.Close()
					if e != nil {
						return fmt.Errorf("post-reload response body (want %q): %w", want, e)
					}
					if len(payload) != 65536 || payload[0] != want {
						t.Fatalf("unchanged client used old route: length=%d", len(payload))
					}
				}
				return nil
			}
			if e := roundTrip(outbound); e != nil {
				t.Fatal(e)
			}
			if profile.ID == "primary_xhttp_tls" {
				outbound["streamSettings"].(map[string]any)["tlsSettings"].(map[string]any)["serverName"] = "wrong.example.com"
				if e := roundTrip(outbound); e == nil {
					t.Fatal("wrong certificate name accepted")
				}
			}
		})
	}
}
func TestProfilesRequirePublishedXHTTPIngress(t *testing.T) {
	s := bridgeSpecForAntiCensorTest()
	s.DevMode = false
	u := auth.User{UUID: "2784871e-d8a9-4e1f-b831-3d86aa8653ee", Name: "old"}
	if _, e := BuildClientExport(s, u); e == nil || !strings.Contains(e.Error(), "no published XHTTP/TLS ingress") {
		t.Fatalf("export error = %v", e)
	}
	if _, e := BuildClientProfiles(s, u); e == nil || !strings.Contains(e.Error(), "no published XHTTP/TLS ingress") {
		t.Fatalf("profiles error = %v", e)
	}
}
