package cloud

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestEnsureSSHKeyReusesKeyWithDifferentComment(t *testing.T) {
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ssh.NewPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	material := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
	posts := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			posts++
			http.Error(w, "duplicate SSH key", http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).
			Encode(map[string]any{"ssh_keys": []map[string]string{{"id": "existing", "ssh_key": material + " original-host"}}, "meta": map[string]any{"links": map[string]string{"next": ""}}})
	}))
	defer server.Close()
	api := NewVultr("test")
	api.BaseURL = server.URL
	id, err := api.EnsureSSHKey(context.Background(), "new-name", material+" replacement-host\n")
	if err != nil || id != "existing" || posts != 0 {
		t.Fatalf("same key with a different comment was registered again: id=%q posts=%d err=%v", id, posts, err)
	}
}

func TestSameSSHKeyDoesNotMatchDifferentMaterialOrMultipleKeys(t *testing.T) {
	keys := make([]string, 2)
	for i := range keys {
		public, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		key, err := ssh.NewPublicKey(public)
		if err != nil {
			t.Fatal(err)
		}
		keys[i] = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
	}
	if sameSSHKey(keys[0]+" same-comment", keys[1]+" same-comment") {
		t.Fatal("matched different cryptographic keys")
	}
	if sameSSHKey(keys[0], keys[0]+"\n"+keys[1]) {
		t.Fatal("matched an input containing multiple keys")
	}
	if !sameSSHKey("  ssh-test public\n", "ssh-test public") {
		t.Fatal("literal malformed fixture equality changed")
	}
	if sameSSHKey("ssh-test public first", "ssh-test public second") {
		t.Fatal("normalized malformed keys instead of preserving provider validation")
	}
}

func TestPaginationAndCreateDoesNotRetry(t *testing.T) {
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-key" {
			t.Error("missing authorization")
		}
		if r.Method == "POST" {
			calls++
			http.Error(w, "upstream failure", 500)
			return
		}
		if r.URL.Query().Get("cursor") == "next" {
			_, _ = fmt.Fprint(w, `{"instances":[{"id":"b","default_password":"must-not-be-retained"}],"meta":{"links":{"next":""}}}`)
		} else {
			_, _ = fmt.Fprint(w, `{"instances":[{"id":"a","firewall_group_id":"fw-a"}],"meta":{"links":{"next":"next"}}}`)
		}
	}))
	defer server.Close()
	v := NewVultr("test-key")
	v.BaseURL = server.URL
	list, e := v.Instances(context.Background())
	if e != nil || len(list) != 2 || list[0].FirewallID != "fw-a" {
		t.Fatal("pagination failed", e)
	}
	if _, e = v.Create(context.Background(), CreateRequest{}); !errors.Is(e, ErrUnknownCreation) || calls != 1 {
		t.Fatal("unsafe create retry", calls, e)
	}
}
func TestRedirectDoesNotForwardCredentials(t *testing.T) {
	destinationCalls := 0
	destination := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { destinationCalls++ }))
	defer destination.Close()
	source := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, destination.URL, http.StatusFound) }),
	)
	defer source.Close()
	v := NewVultr("test-key")
	v.BaseURL = source.URL
	if _, e := v.Instances(context.Background()); e == nil || destinationCalls != 0 {
		t.Fatal("followed redirect")
	}
}

func TestSetGamingFirewallReconcilesOnlyBridgeScopedUDP(t *testing.T) {
	type rule struct {
		ID       int    `json:"id"`
		IPType   string `json:"ip_type"`
		Protocol string `json:"protocol"`
		Subnet   string `json:"subnet"`
		Size     int    `json:"subnet_size"`
		Port     string `json:"port"`
		Source   string `json:"source,omitempty"`
	}
	rules := []rule{
		{ID: 1, IPType: "v4", Protocol: "tcp", Subnet: "192.0.2.10", Size: 32, Port: "443"},
		{ID: 2, IPType: "v4", Protocol: "udp", Subnet: "198.51.100.7", Size: 32, Port: "8443"},
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/firewalls/fw/rules" && !strings.HasPrefix(r.URL.Path, "/firewalls/fw/rules/") {
			http.NotFound(w, r)
			return
		}
		switch r.Method {
		case http.MethodGet:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"firewall_rules": rules,
				"meta":           map[string]any{"links": map[string]string{"next": ""}},
			})
		case http.MethodPost:
			var added rule
			if err := json.NewDecoder(r.Body).Decode(&added); err != nil {
				t.Error(err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if added.ID != 0 {
				t.Errorf("create request included server-assigned id %d", added.ID)
			}
			added.ID = 3
			added.Source = added.Subnet + "/32"
			rules = append(rules, added)
			w.WriteHeader(http.StatusNoContent)
		case http.MethodDelete:
			id := strings.TrimPrefix(r.URL.Path, "/firewalls/fw/rules/")
			filtered := rules[:0]
			for _, current := range rules {
				if fmt.Sprint(current.ID) != id {
					filtered = append(filtered, current)
				}
			}
			rules = filtered
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer server.Close()

	api := NewVultr("test-key")
	api.BaseURL = server.URL
	ctx := context.Background()
	if err := api.SetGamingFirewall(ctx, "fw", "192.0.2.10", 443, true); err != nil {
		t.Fatal("enable gaming rule:", err)
	}
	if len(rules) != 3 || rules[2].Protocol != "udp" || rules[2].Subnet != "192.0.2.10" || rules[2].Port != "443" {
		t.Fatalf("enabled rules = %#v", rules)
	}
	if err := api.CheckGamingFirewall(ctx, "fw", "192.0.2.10", 443); err != nil {
		t.Fatal("check normalized gaming rule:", err)
	}
	if err := api.SetGamingFirewall(ctx, "fw", "192.0.2.10", 443, true); err != nil || len(rules) != 3 {
		t.Fatalf("idempotent enable: rules=%#v err=%v", rules, err)
	}
	if err := api.SetGamingFirewall(ctx, "fw", "192.0.2.10", 443, false); err != nil {
		t.Fatal("disable gaming rule:", err)
	}
	if len(rules) != 2 || rules[0].Protocol != "tcp" || rules[1].Subnet != "198.51.100.7" {
		t.Fatalf("disabled unrelated rules: %#v", rules)
	}
	if err := api.SetGamingFirewall(ctx, "fw", "192.0.2.10", 443, false); err != nil {
		t.Fatal("idempotent disable:", err)
	}
}

func TestSetGamingFirewallRejectsBroaderRulesWithoutEditingThem(t *testing.T) {
	for name, unsafe := range map[string]vultrGamingFirewallRule{
		"IPv4 subnet":     {IPType: "v4", Protocol: "udp", Subnet: "192.0.2.0", Size: 24, Port: "443"},
		"IPv6 any":        {IPType: "v6", Protocol: "udp", Subnet: "::", Size: 0, Port: "443"},
		"IPv4 range":      {IPType: "v4", Protocol: "udp", Subnet: "0.0.0.0", Size: 0, Port: "400:500"},
		"other IPv4 host": {IPType: "v4", Protocol: "udp", Subnet: "198.51.100.7", Size: 32, Port: "443"},
		"omitted port":    {IPType: "v4", Protocol: "udp", Subnet: "0.0.0.0", Size: 0},
		"provider source": {IPType: "v4", Protocol: "udp", Subnet: "192.0.2.10", Size: 32, Port: "443", Source: "cloudflare"},
		"mismatched CIDR": {IPType: "v4", Protocol: "udp", Subnet: "192.0.2.10", Size: 32, Port: "443", Source: "192.0.2.0/24"},
	} {
		t.Run(name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet {
					t.Errorf("unexpected firewall mutation %s", r.Method)
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"firewall_rules": []vultrGamingFirewallRule{
						{ID: 1, IPType: "v4", Protocol: "udp", Subnet: "192.0.2.10", Size: 32, Port: "443"}, unsafe,
					},
					"meta": map[string]any{"links": map[string]string{"next": ""}},
				})
			}))
			defer server.Close()
			api := NewVultr("test-key")
			api.BaseURL = server.URL
			if err := api.CheckGamingFirewall(t.Context(), "fw", "192.0.2.10", 443); !errors.Is(err, ErrConflict) {
				t.Fatalf("preflight returned %v", err)
			}
			if err := api.SetGamingFirewall(t.Context(), "fw", "192.0.2.10", 443, true); !errors.Is(err, ErrConflict) {
				t.Fatalf("enable returned %v", err)
			}
		})
	}
}
