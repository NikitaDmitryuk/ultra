package adminapi

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/NikitaDmitryuk/ultra/internal/auth"
	"github.com/NikitaDmitryuk/ultra/internal/config"
	"github.com/NikitaDmitryuk/ultra/internal/exits"
)

type fakeUserManager struct {
	users       map[string]auth.User
	renameCalls int
	enableCalls int
	rotateCalls int
	lastRename  struct {
		id   string
		name string
	}
}

func newFakeUserManager() *fakeUserManager {
	return &fakeUserManager{
		users: map[string]auth.User{
			"u1": {UUID: "u1", Name: "Alice", IsActive: true, Kind: "vless"},
			"u2": {UUID: "u2", Name: "Bob", IsActive: false, Kind: "vless"},
		},
	}
}

func (m *fakeUserManager) AddUser(kind, name string) (auth.User, error) {
	if kind == "" {
		kind = "vless"
	}
	return auth.User{UUID: "new", Name: name, Kind: kind, IsActive: true}, nil
}
func (m *fakeUserManager) RenameUser(id, name string) (auth.User, error) {
	m.renameCalls++
	m.lastRename.id = id
	m.lastRename.name = name
	u, ok := m.users[id]
	if !ok {
		return auth.User{}, auth.ErrUserNotFound
	}
	u.Name = name
	m.users[id] = u
	return u, nil
}
func (m *fakeUserManager) RemoveUser(id string) error { return nil }
func (m *fakeUserManager) PurgeUser(id string) error {
	if _, ok := m.users[id]; !ok {
		return auth.ErrUserNotFound
	}
	delete(m.users, id)
	return nil
}
func (m *fakeUserManager) EnableUser(id string) error {
	m.enableCalls++
	u, ok := m.users[id]
	if !ok {
		return auth.ErrUserNotFound
	}
	u.IsActive = true
	m.users[id] = u
	return nil
}
func (m *fakeUserManager) SetPreferredExit(id string, exitID *string) (auth.User, error) {
	u, ok := m.users[id]
	if !ok {
		return auth.User{}, auth.ErrUserNotFound
	}
	u.PreferredExitID = exitID
	m.users[id] = u
	return u, nil
}
func (m *fakeUserManager) RotateUUID(id string) (string, error) {
	m.rotateCalls++
	u, ok := m.users[id]
	if !ok {
		return "", auth.ErrUserNotFound
	}
	if u.Kind == "socks5" {
		return "", auth.ErrUnsupportedForKind
	}
	delete(m.users, id)
	newID := id + "-rotated"
	u.UUID = newID
	m.users[newID] = u
	return newID, nil
}

func (m *fakeUserManager) List() []auth.User {
	var out []auth.User
	for _, u := range m.users {
		if u.IsActive {
			out = append(out, u)
		}
	}
	return out
}
func (m *fakeUserManager) ListAll() []auth.User {
	var out []auth.User
	for _, u := range m.users {
		out = append(out, u)
	}
	return out
}
func (m *fakeUserManager) Lookup(id string) (auth.User, bool) {
	u, ok := m.users[id]
	return u, ok
}
func (m *fakeUserManager) Close() {}

func newHTTPTestServer(t *testing.T, users auth.UserManager, spec *config.Spec) *httptest.Server {
	t.Helper()
	s, err := NewServer("127.0.0.1:0", "secret", users, nil, spec, nil, nil, nil, slog.Default(), nil)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	return httptest.NewServer(s.authMiddleware(s.mux))
}

func TestMutationRequiresAuthenticationWithoutSideEffects(t *testing.T) {
	mgr := newFakeUserManager()
	ts := newHTTPTestServer(t, mgr, nil)
	defer ts.Close()
	req, err := http.NewRequest(http.MethodPatch, ts.URL+"/v1/users/u1", bytes.NewBufferString(`{"name":"Changed"}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := resp.Body.Close(); err != nil {
			t.Errorf("close response body: %v", err)
		}
	}()
	if resp.StatusCode != http.StatusUnauthorized || mgr.renameCalls != 0 || mgr.users["u1"].Name != "Alice" {
		t.Fatalf("status=%d rename calls=%d name=%q", resp.StatusCode, mgr.renameCalls, mgr.users["u1"].Name)
	}
}

func doAuthedJSON(
	t *testing.T,
	client *http.Client,
	method, url string,
	body any,
) (*http.Response, []byte) {
	t.Helper()
	var r io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}
		r = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, url, r)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Authorization", "Bearer secret")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("do request: %v", err)
	}
	respBody, err := io.ReadAll(resp.Body)
	if cerr := resp.Body.Close(); cerr != nil {
		t.Fatalf("close body: %v", cerr)
	}
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return resp, respBody
}

func TestPatchUserRequiresName(t *testing.T) {
	mgr := newFakeUserManager()
	spec := &config.Spec{Exit: config.ExitTunnelSpec{Address: "127.0.0.1", Port: 65535}}
	ts := newHTTPTestServer(t, mgr, spec)
	defer ts.Close()

	resp, body := doAuthedJSON(t, ts.Client(), http.MethodPatch, ts.URL+"/v1/users/u1", map[string]any{})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status: got %d, body=%s", resp.StatusCode, string(body))
	}
	if mgr.renameCalls != 0 {
		t.Fatalf("expected renameCalls=0, got %d", mgr.renameCalls)
	}
}

func TestEnableAndRotateEndpoints(t *testing.T) {
	mgr := newFakeUserManager()
	spec := &config.Spec{Exit: config.ExitTunnelSpec{Address: "127.0.0.1", Port: 65535}}
	ts := newHTTPTestServer(t, mgr, spec)
	defer ts.Close()

	resp, body := doAuthedJSON(t, ts.Client(), http.MethodPost, ts.URL+"/v1/users/u2/enable", map[string]any{})
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("enable status: got %d, body=%s", resp.StatusCode, string(body))
	}
	if mgr.enableCalls != 1 {
		t.Fatalf("expected enableCalls=1, got %d", mgr.enableCalls)
	}

	resp, body = doAuthedJSON(t, ts.Client(), http.MethodPost, ts.URL+"/v1/users/u2/rotate", map[string]any{})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("rotate status: got %d, body=%s", resp.StatusCode, string(body))
	}
	var out map[string]string
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("decode rotate response: %v", err)
	}
	if out["uuid"] == "" {
		t.Fatalf("expected non-empty uuid in rotate response")
	}
	if mgr.rotateCalls != 1 {
		t.Fatalf("expected rotateCalls=1, got %d", mgr.rotateCalls)
	}
}

func TestPatchLegacySocksUserIsProtected(t *testing.T) {
	mgr := newFakeUserManager()
	spec := &config.Spec{
		PublicHost: "vpn.example",
		Exit:       config.ExitTunnelSpec{Address: "127.0.0.1", Port: 65535},
	}
	ts := newHTTPTestServer(t, mgr, spec)
	defer ts.Close()

	resp, body := doAuthedJSON(t, ts.Client(), http.MethodPatch, ts.URL+"/v1/users/"+auth.LegacySocksUserUUID, map[string]any{"name": "x"})
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("status: got %d, body=%s", resp.StatusCode, string(body))
	}
}

func TestHealthEndpointRespondsJSON(t *testing.T) {
	mgr := newFakeUserManager()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	spec := &config.Spec{Exit: config.ExitTunnelSpec{Address: "127.0.0.1", Port: port}}
	ts := newHTTPTestServer(t, mgr, spec)
	defer ts.Close()

	resp, body := doAuthedJSON(t, ts.Client(), http.MethodGet, ts.URL+"/v1/health", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status: got %d, body=%s", resp.StatusCode, string(body))
	}
	var out map[string]any
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("decode health: %v", err)
	}
	bridge, ok := out["bridge"].(map[string]any)
	if !ok {
		t.Fatalf("expected bridge object, got %#v", out["bridge"])
	}
	if _, ok := bridge["reachable"]; !ok {
		t.Fatalf("expected bridge.reachable field")
	}
	exit, ok := out["exit"].(map[string]any)
	if !ok {
		t.Fatalf("expected exit object, got %#v", out["exit"])
	}
	if _, ok := exit["reachable"]; !ok {
		t.Fatalf("expected exit.reachable field")
	}
}

func TestHealthEndpointIncludesExitCountryWithoutCity(t *testing.T) {
	mgr := newFakeUserManager()
	nodes := []exits.Node{{
		ID: "exit-pl", Name: "Warsaw exit", Enabled: true, Priority: 1,
		CountryCode: "PL", CountryName: "Poland", City: "Warsaw",
	}}
	exitMgr, err := exits.NewManager(selectionExitRepo{nodes: nodes}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	selector := exits.NewSelector(func(_ context.Context, n exits.Node) exits.Health {
		return exits.Health{Reachable: true, InternetOK: true, Eligible: true}
	})
	selector.ProbeAndSelect(context.Background(), nodes)
	s, err := NewServer("127.0.0.1:0", "secret", mgr, nil, &config.Spec{}, exitMgr, selector, nil, slog.Default(), nil)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	req := httptest.NewRequest(http.MethodGet, "/v1/health", nil)
	req.Header.Set("Authorization", "Bearer secret")
	rec := httptest.NewRecorder()
	s.authMiddleware(s.mux).ServeHTTP(rec, req)
	body := rec.Body.Bytes()
	if rec.Code != http.StatusOK {
		t.Fatalf("status: got %d, body=%s", rec.Code, string(body))
	}
	var out map[string]any
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("decode health: %v", err)
	}
	assertCountry := func(label string, value any) {
		t.Helper()
		item, ok := value.(map[string]any)
		if !ok {
			t.Fatalf("expected %s object, got %#v", label, value)
		}
		if item["country_code"] != "PL" || item["country_name"] != "Poland" {
			t.Errorf("%s country fields = %#v", label, item)
		}
		if _, ok := item["city"]; ok {
			t.Errorf("%s unexpectedly exposes city: %#v", label, item["city"])
		}
	}
	assertCountry("exit", out["exit"])
	allExits, ok := out["exits"].([]any)
	if !ok || len(allExits) != 1 {
		t.Fatalf("expected one exit, got %#v", out["exits"])
	}
	assertCountry("exits[0]", allExits[0])
}

func TestGetClientIncludesCurrentFieldsAndXHTTPProfiles(t *testing.T) {
	mgr := newFakeUserManager()
	spec := &config.Spec{
		Role:       config.RoleBridge,
		VLESSPort:  443,
		PublicHost: "edge.example.com",
		PrimaryXHTTP: &config.PrimaryXHTTPIngress{
			Host:        "edge.example.com",
			BackendPort: 18080,
			Published:   config.BoolPtr(true),
			PublicXHTTPTLSSpec: config.PublicXHTTPTLSSpec{
				Port: 443, ServerName: "edge.example.com", Path: "/connect",
			},
		},
		// A second retired TLS endpoint must not be published as a fallback.
		PublicXHTTPTLS: &config.PublicXHTTPTLSSpec{
			Port: 8443, ServerName: "old.example.com", Path: "/old",
		},
		Exit: config.ExitTunnelSpec{Address: "127.0.0.1", Port: 65535, TunnelUUID: "tun"},
	}
	ts := newHTTPTestServer(t, mgr, spec)
	defer ts.Close()

	resp, body := doAuthedJSON(t, ts.Client(), http.MethodGet, ts.URL+"/v1/users/u1/client", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status: got %d, body=%s", resp.StatusCode, string(body))
	}
	var out map[string]any
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if out["vless_uri"] == "" || out["full_xray_config_base64"] == "" || out["xray_client_json"] == nil {
		t.Fatalf("legacy client fields missing: %#v", out)
	}
	profiles, ok := out["profiles"].([]any)
	if !ok || len(profiles) != 1 {
		t.Fatalf("profiles = %#v, want only the primary XHTTP/TLS entry", out["profiles"])
	}
	first := profiles[0].(map[string]any)
	if first["id"] != "primary_xhttp_tls" {
		t.Fatalf("first profile = %#v", first)
	}
	for _, entry := range []map[string]any{out, first} {
		if _, ok := entry["xray_client_json"].(map[string]any); !ok {
			t.Fatal("outbound JSON is not an object")
		}
		encoded, ok := entry["full_xray_config_base64"].(string)
		if !ok {
			t.Fatal("full profile is not a string")
		}
		decoded, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil || !json.Valid(decoded) {
			t.Fatal("full profile must be base64 encoded JSON")
		}
	}
}

func TestRemovedAdminUIKeepsAPIProtected(t *testing.T) {
	ts := newHTTPTestServer(t, newFakeUserManager(), &config.Spec{})
	defer ts.Close()
	for _, path := range []string{"/admin", "/admin/", "/admin/index.html", "/administrator", "/v1/users"} {
		resp, err := ts.Client().Get(ts.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		if err := resp.Body.Close(); err != nil {
			t.Error(err)
		}
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("%s without token: %d", path, resp.StatusCode)
		}
	}
	for _, path := range []string{"/admin", "/admin/", "/admin/index.html"} {
		resp, _ := doAuthedJSON(t, ts.Client(), http.MethodGet, ts.URL+path, nil)
		if resp.StatusCode != http.StatusNotFound {
			t.Errorf("%s with token: %d", path, resp.StatusCode)
		}
	}
	resp, _ := doAuthedJSON(t, ts.Client(), http.MethodGet, ts.URL+"/v1/users", nil)
	if resp.StatusCode != http.StatusOK {
		t.Errorf("users with token: %d", resp.StatusCode)
	}
}

func TestRemovedSOCKSAPI(t *testing.T) {
	mgr := newFakeUserManager()
	mgr.users["archived"] = auth.User{UUID: "archived", Kind: "socks5", IsActive: false}
	ts := newHTTPTestServer(t, mgr, &config.Spec{Exit: config.ExitTunnelSpec{Address: "127.0.0.1", Port: 65535}})
	defer ts.Close()
	for _, test := range []struct {
		method, path string
		body         any
		status       int
	}{
		{http.MethodPost, "/v1/users", map[string]any{"name": "removed", "kind": "socks5"}, http.StatusBadRequest},
		{http.MethodPost, "/v1/users/archived/enable", nil, http.StatusConflict},
		{http.MethodGet, "/v1/users/archived/client", nil, http.StatusConflict},
		{http.MethodPost, "/v1/users/archived/rotate", nil, http.StatusConflict},
		{http.MethodPost, "/v1/users", map[string]any{"name": "supported"}, http.StatusOK},
	} {
		response, _ := doAuthedJSON(t, ts.Client(), test.method, ts.URL+test.path, test.body)
		if response.StatusCode != test.status {
			t.Fatalf("%s %s: got %d want %d", test.method, test.path, response.StatusCode, test.status)
		}
	}
	if mgr.enableCalls != 0 || mgr.rotateCalls != 0 {
		t.Fatal("archived credentials changed")
	}
}
