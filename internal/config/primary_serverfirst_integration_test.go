package config

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/NikitaDmitryuk/ultra/internal/auth"
	"github.com/NikitaDmitryuk/ultra/internal/proxy"
	"github.com/NikitaDmitryuk/ultra/internal/runtimestate"
	"github.com/google/uuid"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
)

// Exercise the actual loopback primary backend and its durable meter behind
// TLS/H2 -> H2C streaming. Nginx itself is intentionally outside this core test.
func TestPrimaryXHTTPServerFirstInteractiveSmallPayload(t *testing.T) {
	primaryInteractiveFixture(t, false)
}
func TestActualNginxPrimaryXHTTPServerFirstInteractiveSmallPayload(t *testing.T) {
	if os.Getenv("ULTRA_TEST_NGINX_IMAGE") == "" {
		t.Skip("explicit isolated Nginx image not provided")
	}
	primaryInteractiveFixture(t, true)
}
func primaryInteractiveFixture(t *testing.T, nginx bool) {
	spec := bridgeSpecForAntiCensorTest()
	spec.DevMode = false
	spec.SplitRouting = BoolPtr(false)
	spec.GatewayVLESSPort = 0
	spec.PrimaryXHTTP = &PrimaryXHTTPIngress{
		Host:               "127.0.0.1",
		BackendPort:        freePort(t),
		PublicXHTTPTLSSpec: PublicXHTTPTLSSpec{Port: freePort(t), ServerName: "example.com", Path: "/interactive"},
	}
	user := auth.User{UUID: uuid.NewString(), AccountID: uuid.NewString(), Kind: "vless", IsActive: true}

	raw, err := BuildBridgeXRayJSON(spec, []auth.User{user}, nil, "", "error")
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	if err = json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	inbounds := []any{}
	for _, v := range cfg["inbounds"].([]any) {
		if strings.HasSuffix(v.(map[string]any)["tag"].(string), "-primary-xhttp") {
			inbounds = append(inbounds, v)
		}
	}
	cfg["inbounds"] = inbounds
	cfg["outbounds"] = []any{
		map[string]any{
			"protocol": "freedom",
			"tag":      "to-exit-fixture",
			"settings": map[string]any{
				"domainStrategy": "UseIP",
				"finalRules":     []any{map[string]any{"action": "allow", "ip": []string{"127.0.0.0/8"}}},
			},
		},
	}
	delete(cfg, "routing")
	delete(cfg, "dns")
	raw, _ = json.Marshal(cfg)
	state, err := runtimestate.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = state.Close() }()
	now := time.Now().UTC()
	limits := []runtimestate.QuotaLimit{
		{AccountID: user.AccountID, ExitID: "fixture", Period: now.Format("2006-01"), LimitBytes: 1 << 20, ExpiresAt: now.Add(time.Hour)},
		{ExitID: "fixture", Period: now.Format("2006-01"), LimitBytes: 1 << 20, ExpiresAt: now.Add(time.Hour)},
	}
	if err = state.SaveSnapshot(runtimestate.Snapshot{ConfirmedAt: now, Payload: []byte(`{}`)}, limits); err != nil {
		t.Fatal(err)
	}
	relay := &proxy.Runner{}
	if err = relay.ConfigureAccounting(state, []auth.User{user}); err != nil {
		t.Fatal(err)
	}
	if err = relay.StartJSON(raw); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = relay.Close() }()
	cert, key := testCertificate(t)
	if nginx {
		startInteractiveAdmission(t, spec.PrimaryXHTTP, user.UUID)
		spec.PrimaryXHTTP.Port = nginxInteractiveFrontend(t, spec.PrimaryXHTTP, cert, key)
		assertNginxWebsiteResponse(t, spec.PrimaryXHTTP.Port, http.MethodGet, "/", "", http.StatusOK)
		assertNginxWebsiteResponse(t, spec.PrimaryXHTTP.Port, http.MethodHead, "/", "", http.StatusOK)
		assertNginxWebsiteResponse(
			t,
			spec.PrimaryXHTTP.Port,
			http.MethodHead,
			"/interactive/?x_padding="+strings.Repeat("x", 100),
			"",
			http.StatusOK,
		)
		assertNginxWebsiteResponse(t, spec.PrimaryXHTTP.Port, http.MethodGet, "/missing-page", "", http.StatusOK)
		assertNginxWebsiteResponse(
			t,
			spec.PrimaryXHTTP.Port,
			http.MethodPut,
			"/interactive/?x_padding="+strings.Repeat("x", 100),
			"invalid probe",
			http.StatusOK,
		)
		assertNginxWebsiteResponse(t, spec.PrimaryXHTTP.Port, http.MethodOptions, "/interactive/", "", http.StatusOK)
	} else {
		backend, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", spec.PrimaryXHTTP.BackendPort))
		reverse := httputil.NewSingleHostReverseProxy(backend)
		reverse.FlushInterval = -1
		protocols := new(http.Protocols)
		protocols.SetUnencryptedHTTP2(true)
		transport := &http.Transport{Protocols: protocols}
		defer transport.CloseIdleConnections()
		reverse.Transport = transport
		front := httptest.NewUnstartedServer(reverse)
		front.EnableHTTP2 = true
		pair, e := tls.LoadX509KeyPair(cert, key)
		if e != nil {
			t.Fatal(e)
		}
		front.TLS = &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12}
		front.StartTLS()
		defer front.Close()
		spec.PrimaryXHTTP.Port = front.Listener.Addr().(*net.TCPAddr).Port
	}
	export, err := BuildSubscriptionExport(spec, user, "")
	if err != nil {
		t.Fatal(err)
	}
	export.XRayOutboundJSON["streamSettings"].(map[string]any)["tlsSettings"].(map[string]any)["certificates"] = []any{
		map[string]any{"certificateFile": cert, "usage": "verify"},
	}
	raw, _ = json.Marshal(map[string]any{"log": map[string]any{"loglevel": "error"}, "outbounds": []any{export.XRayOutboundJSON}})
	client := &proxy.Runner{}
	if err = client.StartJSON(raw); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = client.Close() }()
	const banner = "SSH-2.0-ultra-interactive-fixture\r\n"
	for attempt := range 5 {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		finished := make(chan error, 1)
		go func() {
			conn, e := listener.Accept()
			if e != nil {
				finished <- e
				return
			}
			defer func() { _ = conn.Close() }()
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
			if _, e = io.WriteString(conn, banner); e != nil {
				finished <- e
				return
			}
			for round := range 3 {
				want := strings.Repeat(string(rune('a'+round)), 20+round*30)
				buf := make([]byte, len(want))
				if _, e = io.ReadFull(conn, buf); e != nil {
					finished <- e
					return
				}
				if string(buf) != want {
					finished <- fmt.Errorf("interactive payload mismatch")
					return
				}
				if _, e = conn.Write(buf); e != nil {
					finished <- e
					return
				}
			}
			finished <- nil
		}()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		dest, _ := xnet.ParseDestination("tcp:" + listener.Addr().String())
		conn, e := core.Dial(ctx, client.Instance(), dest)
		if e == nil {
			_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
			got := make([]byte, len(banner))
			_, e = io.ReadFull(conn, got)
			if e == nil && string(got) != banner {
				e = fmt.Errorf("server-first banner mismatch")
			}
			for round := 0; e == nil && round < 3; round++ {
				want := strings.Repeat(string(rune('a'+round)), 20+round*30)
				_, e = io.WriteString(conn, want)
				if e == nil {
					got = make([]byte, len(want))
					_, e = io.ReadFull(conn, got)
					if e == nil && string(got) != want {
						e = fmt.Errorf("small response mismatch")
					}
				}
			}
			_ = conn.Close()
		}
		cancel()
		_ = listener.Close()
		if e != nil {
			t.Fatalf("primary interactive attempt%d: %v", attempt, e)
		}
		if e = <-finished; e != nil {
			t.Fatal(e)
		}
	}
	traffic := relay.DrainAccountTraffic()[user.AccountID]["to-exit-fixture"]
	if traffic[0] != 750 || traffic[1] != int64(750+5*len(banner)) {
		t.Fatalf("small streams were not accounted: %v", traffic)
	}
}

func startInteractiveAdmission(t *testing.T, primary *PrimaryXHTTPIngress, credential string) {
	t.Helper()
	backend := fmt.Sprintf("127.0.0.1:%d", primary.BackendPort)
	upstreamURL, err := url.Parse("http://" + backend)
	if err != nil {
		t.Fatal(err)
	}
	website := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Server", "nginx")
		_, _ = io.WriteString(w, LandingHTML())
	})
	protocols := new(http.Protocols)
	protocols.SetUnencryptedHTTP2(true)
	transport := &http.Transport{Protocols: protocols}
	t.Cleanup(transport.CloseIdleConnections)
	upstream := &httputil.ReverseProxy{Transport: transport, FlushInterval: -1, Rewrite: func(req *httputil.ProxyRequest) {
		req.SetURL(upstreamURL)
		req.Out.Host = req.In.Host
	}}
	admission := proxy.NewXHTTPAdmission(primary.Path, 700*time.Millisecond, 4096, upstream, website)
	admission.ReplaceCredentials([]string{credential})
	admission.SetSpliceDial(func(ctx context.Context) (net.Conn, error) {
		return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "tcp", backend)
	})
	listener, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", primary.BackendPort+1))
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: admission, ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close() })
}

func nginxInteractiveFrontend(t *testing.T, primary *PrimaryXHTTPIngress, cert, key string) int {
	t.Helper()
	image := os.Getenv("ULTRA_TEST_NGINX_IMAGE")
	if !strings.HasPrefix(image, "nginx:") {
		t.Fatal("official Nginx image required")
	}
	fixture := t.TempDir()
	siteListener, e := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", primary.BackendPort+2))
	if e != nil {
		t.Fatal(e)
	}
	siteServer := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Server", "nginx")
		_, _ = io.WriteString(w, LandingHTML())
	})}
	go func() { _ = siteServer.Serve(siteListener) }()
	t.Cleanup(func() { _ = siteServer.Close() })
	if e := os.Mkdir(filepath.Join(fixture, "site"), 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(fixture, "site", "index.html"),
		[]byte("<!doctype html><meta charset=\"utf-8\"><title>Service</title><p>Service available.</p>\n"), 0600); e != nil {
		t.Fatal(e)
	}
	for _, file := range []struct{ source, target string }{{cert, "cert.pem"}, {key, "key.pem"}} {
		data, e := os.ReadFile(file.source)
		if e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(filepath.Join(fixture, file.target), data, 0600); e != nil {
			t.Fatal(e)
		}
	}
	data, e := os.ReadFile("../../deploy/ansible/roles/ingress/templates/primary.conf.j2")
	if e != nil {
		t.Fatal(e)
	}
	data = []byte(
		strings.NewReplacer("{{ ultra_ingress.domain }}", "example.com", "{{ ultra_ingress.path }}", "/interactive", "{{ ultra_ingress.backend_port }}", fmt.Sprint(primary.BackendPort), "{{ (ultra_ingress.backend_port | int) + 1 }}", fmt.Sprint(primary.BackendPort+1), "{{ (ultra_ingress.backend_port | int) + 2 }}", fmt.Sprint(primary.BackendPort+2), "{{ ingress_public_port }}", fmt.Sprint(primary.Port), "/var/www/ultra-site", "/fixtures/site").
			Replace(string(data)),
	)
	conf := string(data)
	conf = strings.ReplaceAll(conf, "listen 80;", fmt.Sprintf("listen 127.0.0.1:%d;", freePort(t)))
	conf = strings.ReplaceAll(
		conf,
		fmt.Sprintf("listen %d ssl http2;", primary.Port),
		fmt.Sprintf("listen 127.0.0.1:%d ssl http2;", primary.Port),
	)
	conf = strings.ReplaceAll(conf, "/etc/letsencrypt/live/example.com/fullchain.pem", "/fixtures/cert.pem")
	conf = strings.ReplaceAll(conf, "/etc/letsencrypt/live/example.com/privkey.pem", "/fixtures/key.pem")
	conf = strings.ReplaceAll(conf, "/var/log/nginx/ultra-vpn-error.log crit", "stderr warn")
	conf = "worker_processes 1; error_log stderr warn; pid /tmp/nginx.pid; events {} http { client_body_temp_path /tmp/body; proxy_temp_path /tmp/proxy; fastcgi_temp_path /tmp/fastcgi; uwsgi_temp_path /tmp/uwsgi; scgi_temp_path /tmp/scgi;\n" + conf + "\n}\n"
	if e = os.WriteFile(filepath.Join(fixture, "nginx.conf"), []byte(conf), 0600); e != nil {
		t.Fatal(e)
	}
	name := "ultra-nginx-interactive-" + uuid.NewString()
	output, e := exec.Command("docker", "run", "--detach", "--rm", "--name", name, "--network", "host", "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--user", fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid()), "--tmpfs", "/tmp:rw,noexec,nosuid,size=16m", "--mount", "type=bind,src="+fixture+",dst=/fixtures,readonly", "--entrypoint", "nginx", image, "-c", "/fixtures/nginx.conf", "-g", "daemon off;").
		CombinedOutput()
	if e != nil {
		t.Fatalf("isolated Nginx start: %v %s", e, output)
	}
	t.Cleanup(func() {
		if t.Failed() {
			logs, _ := exec.Command("docker", "logs", name).CombinedOutput()
			t.Logf("isolated Nginx logs: %s", logs)
		}
		_ = exec.Command("docker", "rm", "--force", name).Run()
	})
	deadline := time.Now().Add(5 * time.Second)
	for {
		conn, e := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", primary.Port), 50*time.Millisecond)
		if e == nil {
			_ = conn.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("isolated Nginx did not listen")
		}
		time.Sleep(20 * time.Millisecond)
	}
	return primary.Port
}

func assertNginxWebsiteResponse(t *testing.T, port int, method, path, body string, wantStatus int) {
	t.Helper()
	transport := &http.Transport{
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true}, // isolated test certificate
		ForceAttemptHTTP2: true,
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 2 * time.Second}
	request, err := http.NewRequest(method, fmt.Sprintf("https://127.0.0.1:%d%s", port, path), strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	request.Host = "example.com"
	if method == http.MethodOptions {
		request.Header.Set("Origin", "https://probe.example")
		request.Header.Set("Access-Control-Request-Method", http.MethodPost)
		request.Header.Set("Access-Control-Request-Headers", "content-type,x-padding")
	} else {
		request.Header.Set("Content-Type", "application/grpc")
	}
	response, err := client.Do(request)
	if err != nil {
		t.Fatalf("Nginx probe %s %s: %v", method, path, err)
	}
	defer func() {
		if err := response.Body.Close(); err != nil {
			t.Errorf("close Nginx response body: %v", err)
		}
	}()
	responseBody, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != wantStatus ||
		(method != http.MethodHead && !strings.Contains(string(responseBody), "Access is restricted")) ||
		!strings.Contains(response.Header.Get("Content-Type"), "text/html") {
		t.Fatalf("Nginx probe %s %s: status=%d headers=%v body=%q",
			method, path, response.StatusCode, response.Header, responseBody)
	}
	if method == http.MethodOptions &&
		(response.Header.Get("Access-Control-Allow-Origin") != "" || response.Header.Get("X-Padding") != "") {
		t.Fatalf("Nginx OPTIONS fallback leaked XHTTP headers: %v", response.Header)
	}
}
