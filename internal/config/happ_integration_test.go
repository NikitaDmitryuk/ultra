package config

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/NikitaDmitryuk/ultra/internal/auth"
	"github.com/NikitaDmitryuk/ultra/internal/proxy"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
)

func TestHappBridgeFailoverLocalTransfer(t *testing.T) {
	testHappBridgeTransfer(t, 2)
}

func TestHappSingleBridgeFirstRequest(t *testing.T) {
	testHappBridgeTransfer(t, 1)
}

func testHappBridgeTransfer(t *testing.T, bridgeCount int) {
	t.Helper()
	var directRequests atomic.Int64
	directTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		directRequests.Add(1)
		_, _ = io.WriteString(w, "direct")
	}))
	defer directTarget.Close()
	resp, err := http.Get(directTarget.URL + "/data")
	if err != nil {
		t.Fatal("fail-closed target is not independently reachable", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 200 || directRequests.Load() != 1 {
		t.Fatal("fail-closed target did not record the direct control request")
	}
	directRequests.Store(0)
	user := auth.User{UUID: "2784871e-d8a9-4e1f-b831-3d86aa8653ee", Kind: "vless", IsActive: true}
	spec := &Spec{}
	var tlsCertificates []string
	var servers [2]proxy.Runner
	var configs [2][]byte
	for i := range bridgeCount {
		label := fmt.Sprintf("bridge-%d", i)
		destination := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/generate_204" {
				w.WriteHeader(204)
				return
			}
			_, _ = io.WriteString(w, label)
		}))
		defer destination.Close()
		bridge := bridgeSpecForAntiCensorTest()
		bridge.DevMode = false
		bridge.PublicHost, bridge.ListenAddress = "127.0.0.1", "127.0.0.1"
		bridge.VLESSPort = freePort(t)
		cert, key := testCertificate(t)
		port := freePort(t)
		bridge.PublicXHTTPTLS = &PublicXHTTPTLSSpec{
			Port:            port,
			ServerName:      "example.com",
			Path:            "/connect",
			CertificateFile: cert,
			KeyFile:         key,
		}
		count := 1
		endpoint := SubscriptionBridge{
			ID:         fmt.Sprint(i),
			Host:       "127.0.0.1",
			Port:       port,
			ServerName: "example.com",
			Path:       "/connect",
		}
		tlsCertificates = append(tlsCertificates, cert)
		data, err := BuildBridgeXRayJSON(bridge, []auth.User{user}, nil, "", "error")
		if err != nil {
			t.Fatal(err)
		}
		var cfg map[string]any
		if err = json.Unmarshal(data, &cfg); err != nil {
			t.Fatal(err)
		}
		// Only the fixture's server egress redirects to a local destination.
		cfg["inbounds"] = cfg["inbounds"].([]any)[:count]
		cfg["outbounds"] = []any{
			map[string]any{"protocol": "freedom", "settings": localFreedomSettings(destination.Listener.Addr().String())},
		}
		delete(cfg, "routing")
		delete(cfg, "dns")
		configs[i], err = json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if err = servers[i].StartJSON(configs[i]); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = servers[i].Close() }()
		spec.SubscriptionBridges = append(spec.SubscriptionBridges, endpoint)
	}
	profile, err := BuildHappProfile(spec, user, "Автоматически")
	if err != nil {
		t.Fatal(err)
	}
	if len(tlsCertificates) > 0 {
		trusted := make([]any, 0, len(tlsCertificates))
		for _, certificate := range tlsCertificates {
			trusted = append(trusted, map[string]any{"certificateFile": certificate, "usage": "verify"})
		}
		for _, raw := range profile["outbounds"].([]any) {
			out := raw.(map[string]any)
			if !strings.HasPrefix(out["tag"].(string), "bridge-") {
				continue
			}
			out["streamSettings"].(map[string]any)["tlsSettings"].(map[string]any)["certificates"] = trusted
		}
	}
	profile["inbounds"].([]any)[0].(map[string]any)["port"] = freePort(t)
	// A local HTTP probe avoids an external dependency; cadence and strategy stay unchanged.
	if observer, ok := profile["burstObservatory"].(map[string]any); ok {
		observer["pingConfig"].(map[string]any)["destination"] = directTarget.URL + "/generate_204"
	}
	data, err := json.Marshal(profile)
	if err != nil {
		t.Fatal(err)
	}
	var client proxy.Runner
	if err = client.StartJSON(data); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = client.Close() }()
	tr := &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		d, err := xnet.ParseDestination(network + ":" + addr)
		if err != nil {
			return nil, err
		}
		return core.Dial(ctx, client.Instance(), d)
	}}
	defer tr.CloseIdleConnections()
	hc := &http.Client{Transport: tr, Timeout: time.Second}
	request := func() string {
		resp, err := hc.Get(directTarget.URL + "/data")
		if err != nil {
			return ""
		}
		defer func() { _ = resp.Body.Close() }()
		body, err := io.ReadAll(resp.Body)
		if err != nil || resp.StatusCode != 200 {
			return ""
		}
		return string(body)
	}
	if bridgeCount == 1 {
		if got := request(); got != "bridge-0" {
			t.Fatalf("first request did not pass through the bridge: %q", got)
		}
		if err = servers[0].Close(); err != nil {
			t.Fatal(err)
		}
		if got := request(); got != "" || directRequests.Load() != 0 {
			t.Fatalf("request bypassed the unavailable bridge: %q", got)
		}
		return
	}
	wait := func(want string) string {
		t.Helper()
		deadline := time.Now().Add(60 * time.Second)
		for time.Now().Before(deadline) {
			got := request()
			if got != "" && (want == "" || got == want) {
				return got
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatalf("no working route to %q within 60 seconds", want)
		return ""
	}
	first := wait("")
	failed := 0
	if first == "bridge-1" {
		failed = 1
	}
	if err = servers[failed].Close(); err != nil {
		t.Fatal(err)
	}
	wait(fmt.Sprintf("bridge-%d", 1-failed))
	if err = servers[failed].StartJSON(configs[failed]); err != nil {
		t.Fatal(err)
	}
	if err = servers[1-failed].Close(); err != nil {
		t.Fatal(err)
	}
	wait(fmt.Sprintf("bridge-%d", failed))
	if err = servers[failed].Close(); err != nil {
		t.Fatal(err)
	}
	if got := request(); got != "" {
		t.Fatal("traffic escaped after both bridges stopped", got)
	}
	if directRequests.Load() != 0 {
		t.Fatal("client bypassed bridges to reach the available target directly")
	}
	if client.Status().Count != 1 {
		t.Fatal("client was reloaded during failover")
	}
}
