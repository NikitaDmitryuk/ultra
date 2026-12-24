package config

import (
	"encoding/json"
	"testing"

	"github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/transport/internet/splithttp"

	"github.com/NikitaDmitryuk/ultra/internal/auth"
	"github.com/NikitaDmitryuk/ultra/internal/proxy"
)

func bridgeSpecForAntiCensorTest() *Spec {
	return &Spec{
		SchemaVersion: 1,
		Role:          RoleBridge,
		ListenAddress: "0.0.0.0",
		VLESSPort:     443,
		PublicHost:    "1.2.3.4",
		Exit: ExitTunnelSpec{
			Address:    "5.6.7.8",
			Port:       51001,
			TunnelUUID: "00000000-0000-0000-0000-000000000001",
		},
		SplithttpPath:      "/api/v1/data",
		TunnelTLSProvision: TunnelTLSSelfSigned,
		SplitHTTPTLS: SplitHTTPTLSSpec{
			ServerName: "store.steampowered.com",
		},
		GeoAssetsDir: "/tmp/geo",
		DevMode:      true, // skip geo file check
	}
}

func TestAntiCensorDefaults(t *testing.T) {
	spec := bridgeSpecForAntiCensorTest()
	spec.DevMode = true

	users := []auth.User{{Name: "alice", UUID: "aaaaaaaa-0000-0000-0000-000000000001"}}

	b, err := BuildBridgeXRayJSON(spec, users, nil, "", "info")
	if err != nil {
		t.Fatal(err)
	}

	var cfg map[string]any
	if err := json.Unmarshal(b, &cfg); err != nil {
		t.Fatal(err)
	}

	outbounds := cfg["outbounds"].([]any)
	exitOB := outbounds[0].(map[string]any)
	stream := exitOB["streamSettings"].(map[string]any)

	if _, ok := stream["sockopt"]; ok {
		t.Fatal("fragmentation must be opt-in")
	}
	sph := stream["splithttpSettings"].(map[string]any)
	if sph["xPaddingBytes"] != "100-1000" {
		t.Fatalf("unexpected padding: %v", sph)
	}

}

func TestRetiredAntiCensorWireFieldsRejected(t *testing.T) {
	for _, field := range []string{"profile", "fragment", "splithttp_padding", "splithttp_max_chunk_kb"} {
		raw := []byte(`{"schema_version":1,"role":"bridge","anti_censor":{"` + field + `":true}}`)
		var spec Spec
		if err := json.Unmarshal(raw, &spec); err == nil {
			t.Fatalf("retired anti_censor field %q accepted", field)
		}
	}
}

func TestBridgePaddingFixed(t *testing.T) {
	spec := bridgeSpecForAntiCensorTest()
	spec.DevMode = true

	b, _ := BuildBridgeXRayJSON(spec, nil, nil, "", "info")
	var cfg map[string]any
	if err := json.Unmarshal(b, &cfg); err != nil {
		t.Fatal(err)
	}

	outbounds := cfg["outbounds"].([]any)
	exitOB := outbounds[0].(map[string]any)
	stream := exitOB["streamSettings"].(map[string]any)
	sph := stream["splithttpSettings"].(map[string]any)
	if sph["xPaddingBytes"] != "100-1000" {
		t.Errorf("xPaddingBytes must use the fixed application value, got %v", sph["xPaddingBytes"])
	}
}

func TestExitPaddingFixed(t *testing.T) {
	spec := &Spec{
		SchemaVersion: 1,
		Role:          RoleExit,
		VLESSPort:     51001,
		ListenAddress: "0.0.0.0",
		Exit:          ExitTunnelSpec{TunnelUUID: "aaaaaaaa-0000-0000-0000-000000000001"},
		SplithttpPath: "/api/v1",
		SplitHTTPTLS:  SplitHTTPTLSSpec{ServerName: "store.steampowered.com"},
		ExitCertPaths: CertPaths{CertFile: "/tmp/cert.pem", KeyFile: "/tmp/key.pem"},
	}

	b, err := BuildExitXRayJSON(spec, "info")
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(b, &cfg); err != nil {
		t.Fatal(err)
	}
	inbounds := cfg["inbounds"].([]any)
	in := inbounds[0].(map[string]any)
	stream := in["streamSettings"].(map[string]any)
	sph := stream["splithttpSettings"].(map[string]any)
	if sph["xPaddingBytes"] != "100-1000" {
		t.Errorf("exit xPaddingBytes must use the fixed application value, got %v", sph["xPaddingBytes"])
	}
}

func TestDoHInBridgeConfig(t *testing.T) {
	spec := bridgeSpecForAntiCensorTest()
	spec.DevMode = false

	b, err := BuildBridgeXRayJSON(spec, nil, nil, "", "info")
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(b, &cfg); err != nil {
		t.Fatal(err)
	}

	dns, ok := cfg["dns"].(map[string]any)
	if !ok {
		t.Fatal("dns section missing from bridge config")
	}
	servers := dns["servers"].([]any)
	if len(servers) == 0 {
		t.Fatal("dns.servers is empty")
	}
	// First server should be Yandex DoH for Russian domains
	first := servers[0].(map[string]any)
	if addr, _ := first["address"].(string); addr == "" {
		t.Error("first DNS server has no address")
	} else {
		t.Log("bridge primary DNS server:", addr)
	}
}

func TestWARPExitConfig(t *testing.T) {
	spec := &Spec{
		SchemaVersion: 1,
		Role:          RoleExit,
		VLESSPort:     51001,
		ListenAddress: "0.0.0.0",
		Exit:          ExitTunnelSpec{TunnelUUID: "aaaaaaaa-0000-0000-0000-000000000001"},
		SplithttpPath: "/api/v1",
		SplitHTTPTLS:  SplitHTTPTLSSpec{ServerName: "store.steampowered.com"},
		ExitCertPaths: CertPaths{CertFile: "/tmp/cert.pem", KeyFile: "/tmp/key.pem"},
		AntiCensor: &AntiCensorSpec{
			WARPProxy:     true,
			WARPProxyPort: 40000,
		},
	}

	b, err := BuildExitXRayJSON(spec, "info")
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(b, &cfg); err != nil {
		t.Fatal(err)
	}

	outbounds := cfg["outbounds"].([]any)
	direct := outbounds[0].(map[string]any)
	if direct["protocol"] != "socks" {
		t.Errorf("exit direct outbound protocol = %v, want socks (WARP)", direct["protocol"])
	}
	settings := direct["settings"].(map[string]any)
	if settings["address"] != "127.0.0.1" || settings["port"].(float64) != 40000 {
		t.Errorf("WARP socks server = %v:%v, want 127.0.0.1:40000", settings["address"], settings["port"])
	}
	validationJSON, err := json.Marshal(map[string]any{"outbounds": []any{direct}})
	if err != nil {
		t.Fatal(err)
	}
	var runner proxy.Runner
	if err := runner.ValidateJSON(validationJSON); err != nil {
		t.Fatalf("ValidateJSON rejected generated WARP exit config: %v", err)
	}
	t.Log("WARP outbound correct:", direct["protocol"], settings["address"], settings["port"])
}

func TestPaddingFixedToCompatibilityDefault(t *testing.T) {
	spec := bridgeSpecForAntiCensorTest()
	raw, err := json.Marshal(splithttpExtraSettings(spec))
	if err != nil {
		t.Fatal(err)
	}
	var c conf.SplitHTTPConfig
	if err = json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	built, err := c.Build()
	if err != nil {
		t.Fatal(err)
	}
	p := built.(*splithttp.Config).XPaddingBytes
	if p == nil || p.From != 100 || p.To != 1000 {
		t.Fatalf("padding=%v, want fixed 100-1000", p)
	}
}
