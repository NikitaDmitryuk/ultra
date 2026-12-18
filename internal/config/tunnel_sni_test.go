package config

import (
	"encoding/json"
	"testing"

	"github.com/NikitaDmitryuk/ultra/internal/exits"
)

func TestTunnelSNIAutomaticPerPinnedPeer(t *testing.T) {
	const validPin = "abababababababababababababababababababababababababababababababab"
	spec := bridgeSpecForAntiCensorTest()
	spec.TunnelTLSProvision = TunnelTLSACME
	nodes := []exits.Node{
		{ID: "pinned", Address: "192.0.2.1", Port: 443, Enabled: true, PinnedPeerCertSHA256: validPin},
		{ID: "domain", Address: "other.example.com", Port: 443, Enabled: true, PinnedPeerCertSHA256: validPin},
	}
	data, err := BuildBridgeXRayJSON(spec, nil, nodes, "pinned", "none")
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	if err = json.Unmarshal(data, &cfg); err != nil {
		t.Fatal(err)
	}
	for _, item := range cfg["outbounds"].([]any) {
		out := item.(map[string]any)
		stream, ok := out["streamSettings"].(map[string]any)
		if !ok {
			continue
		}
		tls := stream["tlsSettings"].(map[string]any)
		peer := out["settings"].(map[string]any)["vnext"].([]any)[0].(map[string]any)["address"]
		omitted := peer == "192.0.2.1"
		if (tls["serverName"] == "") != omitted {
			t.Fatalf("%s SNI omission does not follow pin policy", out["tag"])
		}
		if omitted && tls["pinnedPeerCertSha256"] != validPin {
			t.Fatal("certificate authentication lost")
		}
		if tls["allowInsecure"] == true {
			t.Fatal("TLS verification disabled")
		}
	}
	if spec.SplitHTTPTLS.OmitSNI {
		t.Fatal("shared server configuration mutated")
	}
}

func TestRetiredTunnelSNIPolicyRejected(t *testing.T) {
	for _, key := range []string{"sni_mode", "omit_sni"} {
		raw := []byte(`{"schema_version":1,"role":"bridge","splithttp_tls":{"server_name":"example.com","` + key + `":true}}`)
		var spec Spec
		if err := json.Unmarshal(raw, &spec); err == nil {
			t.Fatalf("retired SNI policy %q accepted", key)
		}
	}
}
