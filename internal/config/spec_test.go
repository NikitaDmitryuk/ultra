package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestLoadSpecRequiresGeoDatFiles(t *testing.T) {
	root := t.TempDir()
	geoDir := filepath.Join(root, "geo")
	if err := os.MkdirAll(geoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"geoip.dat", "geosite.dat"} {
		if err := os.WriteFile(filepath.Join(geoDir, name), []byte("stub"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	absGeo, _ := filepath.Abs(geoDir)
	geoJ, _ := json.Marshal(absGeo)
	specPath := filepath.Join(root, "spec.json")
	specJSON := `{
  "schema_version": 1,
  "role": "bridge",
  "dev_mode": true,
  "listen_address": "127.0.0.1",
  "vless_port": 443,
  "public_host": "127.0.0.1",
  "exit": {"address":"10.0.0.2","port":443,"tunnel_uuid":"11111111-2222-3333-4444-555555555555"},
  "splithttp_path": "/p",
  "splithttp_tls": {"server_name":"x"},
  "exit_cert": {},
  "geo_assets_dir": ` + string(geoJ) + `
}`
	if err := os.WriteFile(specPath, []byte(specJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSpec(specPath); err != nil {
		t.Fatal(err)
	}
}

func TestLoadSpecMissingGeoFileFails(t *testing.T) {
	root := t.TempDir()
	geoDir := filepath.Join(root, "geo")
	if err := os.MkdirAll(geoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(geoDir, "geoip.dat"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	absGeo2, _ := filepath.Abs(geoDir)
	geoJ2, _ := json.Marshal(absGeo2)
	specPath := filepath.Join(root, "spec.json")
	specJSON := `{
  "schema_version": 1,
  "role": "bridge",
  "dev_mode": true,
  "listen_address": "127.0.0.1",
  "vless_port": 443,
  "public_host": "127.0.0.1",
  "reality": {},
  "exit": {"address":"10.0.0.2","port":443,"tunnel_uuid":"11111111-2222-3333-4444-555555555555"},
  "splithttp_path": "/p",
  "splithttp_tls": {"server_name":"x"},
  "exit_cert": {},
  "geo_assets_dir": ` + string(geoJ2) + `
}`
	if err := os.WriteFile(specPath, []byte(specJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSpec(specPath); err == nil {
		t.Fatal("expected error when geosite.dat is missing")
	}
}

func TestSpecJSONRejectsRetiredFields(t *testing.T) {
	for _, raw := range []string{
		`{"schema_version":1,"role":"bridge","mimic_preset":"apijson"}`,
		`{"xray_wire":{"splithttp_mode":"stream-one"}}`,
		`{"xray_wire":null}`,
		`{"tunnel_transport":"splithttp"}`,
		`{"tunnel_transport":"xhttp"}`,
		`{"tunnel_xmux":{}}`,
		`{"primary_xhttp":{"mode":"stream-up"}}`,
		`{"primary_xhttp":{"fingerprint":"firefox"}}`,
		`{"primary_xhttp":{"xmux":{}}}`,
		`{"public_xhttp_tls":{"mode":"packet-up"}}`,
		`{"splithttp_tls":{"alpn":["h3"]}}`,
		`{"splithttp_tls":{"fingerprint":"chrome"}}`,
		`{"subscription_bridges":[{"security":"tls"}]}`,
		`{"subscription_bridges":[{"transport":"xhttp"}]}`,
		`{"subscription_bridges":[{"fingerprint":"firefox"}]}`,
		`{"schema_version":1,"role":"bridge","reality":{}}`,
		`{"schema_version":1,"role":"bridge","Reality":{}}`,
		`{"schema_version":1,"role":"bridge","anti_censor":{"public_xhttp_port":443}}`,
		`{"schema_version":1,"role":"bridge","anti_censor":{"grpc_initial_window_size":65536}}`,
		`{"schema_version":1,"role":"bridge","public_entries":[{"xhttp_reality_port":8443}]}`,
	} {
		var spec Spec
		if err := json.Unmarshal([]byte(raw), &spec); err == nil {
			t.Fatalf("expected retired field to fail closed: %s", raw)
		}
	}
}

func TestSpecJSONPreservesUnownedExtensionFields(t *testing.T) {
	var spec Spec
	if err := json.Unmarshal([]byte(`{"schema_version":1,"role":"bridge","future_top_level":{"value":true},"anti_censor":{"future_nested":"kept-by-owner"}}`), &spec); err != nil {
		t.Fatalf("future extension fields should remain forward-compatible: %v", err)
	}
}

func TestSpecRejectsGRPCTransport(t *testing.T) {
	raw := `{"schema_version":1,"role":"bridge","listen_address":"127.0.0.1","vless_port":443,"public_host":"bridge.example.net","split_routing":false,"exit":{"address":"exit.example.net","port":443,"tunnel_uuid":"fixture"},"tunnel_transport":"grpc"}`
	var spec Spec
	if err := json.Unmarshal([]byte(raw), &spec); err == nil {
		t.Fatal("expected gRPC tunnel transport to be rejected")
	}
}
