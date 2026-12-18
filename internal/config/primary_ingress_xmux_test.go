package config

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/NikitaDmitryuk/ultra/internal/auth"
	"github.com/NikitaDmitryuk/ultra/internal/proxy"
)

// Primary XHTTP ingress must carry an explicit xmux policy. Without it the
// client export silently falls back to the core default (maxConnections=3),
// which sits on the boundary of the TSPU parallel-session threshold
// (>3 parallel TLS sessions to one SNI within 60s). specs/001 US1.
func TestPrimaryIngressXmuxPinned(t *testing.T) {
	s := bridgeSpecForAntiCensorTest()
	s.PrimaryXHTTP = &PrimaryXHTTPIngress{
		Host:        "bridge.example",
		BackendPort: 18080,
		Published:   BoolPtr(true),
		PublicXHTTPTLSSpec: PublicXHTTPTLSSpec{
			Port: 443, ServerName: "site.example", Path: "/connect",
		},
	}
	u := auth.User{UUID: "2784871e-d8a9-4e1f-b831-3d86aa8653ee", IsActive: true}
	profiles, err := BuildClientProfiles(s, u)
	if err != nil {
		t.Fatal(err)
	}
	if len(profiles) != 1 || profiles[0].ID != "primary_xhttp_tls" {
		t.Fatalf("unexpected standard issued profiles: %+v", profiles)
	}
	exp := &ClientExport{XRayOutboundJSON: profiles[0].XRayOutboundJSON, VLESSURI: profiles[0].VLESSURI}
	out, _ := exp.XRayOutboundJSON["streamSettings"].(map[string]any)
	if out == nil {
		t.Fatal("no streamSettings in export")
	}
	httpS, _ := out["xhttpSettings"].(map[string]any)
	raw, _ := json.Marshal(httpS["xmux"])
	if len(raw) == 0 || string(raw) == "null" {
		t.Fatal("client export lost pinned xmux")
	}
	var xm map[string]any
	if err := json.Unmarshal(raw, &xm); err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(xm["maxConnections"]) != "2" {
		t.Fatal("xmux maxConnections not pinned to 2:", xm)
	}
	if httpS["sessionIDTable"] != "Base62" || httpS["sessionIDLength"] != "16-32" {
		t.Fatalf("client session IDs must avoid canonical UUID form: %v", httpS)
	}
	if httpS["mode"] != "stream-up" || out["network"] != "xhttp" || out["security"] != "tls" {
		t.Fatalf("standard XHTTP profile changed: stream=%v xhttp=%v", out, httpS)
	}
	tlsSettings, _ := out["tlsSettings"].(map[string]any)
	if tlsSettings["fingerprint"] != "firefox" {
		t.Fatalf("standard XHTTP fingerprint changed: %v", tlsSettings["fingerprint"])
	}
	full, err := base64.StdEncoding.DecodeString(profiles[0].FullConfigBase64)
	if err != nil {
		t.Fatal(err)
	}
	var runner proxy.Runner
	if err := runner.ValidateJSON(full); err != nil {
		t.Fatalf("ValidateJSON rejected standard issued profile with pinned Xray: %v", err)
	}
}
