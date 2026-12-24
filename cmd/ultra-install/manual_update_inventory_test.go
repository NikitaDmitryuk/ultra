package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/NikitaDmitryuk/ultra/internal/installplan"
	"github.com/NikitaDmitryuk/ultra/internal/operatorssh"
)

func TestManualUpdateInventoryIncludesEveryManagedVultrExit(t *testing.T) {
	static := replacementPingRoute{
		ID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", Address: "192.0.2.20", Port: 443,
		TunnelUUID: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
	}
	managed := replacementPingRoute{
		ID: "cccccccc-cccc-4ccc-8ccc-cccccccccccc", Address: "192.0.2.21", Port: 443,
		TunnelUUID:  "dddddddd-dddd-4ddd-8ddd-dddddddddddd",
		OperationID: "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee", InstanceID: "fixture",
		State: "ready", Pin: strings.Repeat("a", 64),
	}
	managedAdditional := replacementPingRoute{
		ID: "ffffffff-ffff-4fff-8fff-ffffffffffff", Address: "192.0.2.22", Port: 443,
		TunnelUUID:  "11111111-1111-4111-8111-111111111111",
		OperationID: "22222222-2222-4222-8222-222222222222", InstanceID: "fixture-additional",
		State: "ready", Pin: strings.Repeat("b", 64),
	}
	plan := &installplan.InstallPlan{
		Bridge:   installplan.BridgeConfig{SSHHost: "192.0.2.1"},
		SSH:      installplan.SSHConfig{Identity: "/keys/operator"},
		Database: installplan.DatabaseConfig{PrimaryHost: "192.0.2.10"},
		Exits: []installplan.ExitNode{
			{SSHHost: static.Address, Port: static.Port, TunnelUUID: static.TunnelUUID},
		},
	}
	observed := replacementPrimary{PingRoutes: []replacementPingRoute{static, managed, managedAdditional}}
	nodes, err := manualUpdateExitInventory(plan, observed)
	if err != nil || len(nodes) != 3 || nodes[0].Retained || !nodes[1].Retained || !nodes[2].Retained {
		t.Fatalf("unexpected inventory: %#v, %v", nodes, err)
	}
	hosts, err := manualUpdateHosts(plan, nodes)
	if err != nil || len(hosts) != 4 || hosts[1].operationID != managed.OperationID ||
		hosts[2].operationID != managedAdditional.OperationID ||
		hosts[3].role != "bridge" {
		t.Fatalf("update hosts omitted a managed exit: %#v, %v", hosts, err)
	}
	if _, err := manualUpdateExitInventory(plan, replacementPrimary{PingRoutes: []replacementPingRoute{managed, managedAdditional}}); err == nil {
		t.Fatal("accepted a snapshot missing the configured static exit")
	}
	disabled := false
	plan.Exits[0].Enabled = &disabled
	if _, err := manualUpdateExitInventory(plan, observed); err == nil {
		t.Fatal("accepted a disabled static exit that is enabled in the live registry")
	}
	plan.Exits[0].Enabled = nil
	observed.PingRoutes[1].State = "pending"
	if _, err := manualUpdateExitInventory(plan, observed); err == nil {
		t.Fatal("accepted a managed exit with an unfinished cloud operation")
	}
}

func TestManualUpdateSchemaAuditErrorSanitizesDiagnostics(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want string
	}{
		{fmt.Errorf("wrapped secret: %w", &operatorssh.Error{Kind: "permanent", Reason: "host_key"}), "permanent, host_key"},
		{&operatorssh.Error{Kind: "transport_exhausted", Reason: "timeout"}, "retries exhausted (timeout)"},
		{&operatorssh.Error{Kind: "secret-kind", Reason: "secret-reason"}, "program_failure, unknown"},
		{errors.New("secret stderr address config key"), "unknown failure"},
	} {
		got := manualUpdateSchemaAuditError("secret-role", 1, tc.err).Error()
		if !strings.Contains(got, tc.want) || strings.Contains(got, "secret") {
			t.Errorf("unsafe or incorrect diagnostic: %q", got)
		}
	}
}

func TestManagedAuditResponse(t *testing.T) {
	for _, tc := range []struct{ raw, want, failure string }{
		{`["ok","` + base64.StdEncoding.EncodeToString([]byte("audit")) + `"]`, "audit", ""},
		{`["managed_preflight_failed"]`, "", "managed_preflight_failed"},
		{`["managed_key_trust_failed"]`, "", "managed_key_trust_failed"},
		{`["managed_pins_trust_failed"]`, "", "managed_pins_trust_failed"},
		{`["managed_exact_pins_failed"]`, "", "managed_exact_pins_failed"},
		{`["managed_ssh_or_command_failed"]`, "", "managed_ssh_or_command_failed"},
		{`["ok","bad!"]`, "", "invalid managed audit response"},
		{`["managed_preflight_failed","secret"]`, "", "invalid managed audit response"},
		{`["ok","YQ=="] {}`, "", "invalid managed audit response"},
		{`{"status":"secret"}`, "", "invalid managed audit response"},
	} {
		got, err := parseManagedAuditResponse([]byte(tc.raw))
		if string(got) != tc.want || (tc.failure == "" && err != nil) || (tc.failure != "" && (err == nil || err.Error() != tc.failure)) {
			t.Errorf("response %q: output=%q error=%v", tc.raw, got, err)
		}
		if err != nil && strings.Contains(manualUpdateSchemaAuditError("managed exit", 1, err).Error(), "secret") {
			t.Fatal("diagnostic leaked response")
		}
	}
}

func TestManagedAuditWrapperOffline(t *testing.T) {
	for _, mode := range []string{"success", "success_pins", "key", "pins_exists", "pins_trust", "exact_pins", "exact_fallback", "bad_pins", "fallback_nonzero", "second_error", "second_exception", "empty", "fallback_empty", "malformed", "wrong_host", "fallback_malformed", "other", "preflight", "ssh_failure", "oversize"} {
		t.Run(mode, func(t *testing.T) {
			fixture := `import sys,subprocess,pwd,stat,types,io
from pathlib import Path
mode=sys.argv[1]
sys.argv=['wrapper','192.0.2.1','aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa','command','pins']
def getpwnam(name):
 if mode=='preflight':raise ValueError('secret')
 return types.SimpleNamespace(pw_uid=100)
pwd.getpwnam=getpwnam
def lstat(self):
 if mode=='key' and self.name=='id_ed25519' or mode=='pins_trust' and self.name=='known_hosts':raise ValueError('secret')
 return types.SimpleNamespace(st_mode=(stat.S_IFREG|0o600 if self.name in ('id_ed25519','known_hosts') else stat.S_IFDIR|0o700),st_uid=0)
Path.lstat=lstat
def exists(self):
 if mode=='pins_exists':raise ValueError('secret')
 return mode in ('pins_trust','exact_pins','success_pins','bad_pins','second_error','second_exception','empty','malformed','wrong_host','other')
Path.exists=exists
Path.is_symlink=lambda self:False
original_read_text=Path.read_text
def read_text(self):
 if self.name=='known_hosts':return '192.0.2.1 ssh-ed25519 key\n[192.0.2.1]:22 ssh-ed25519 key\n'
 return original_read_text(self)
Path.read_text=read_text
lookups={}
def run(argv,**kw):
 if argv[0]=='ssh-keygen':
  if argv[1]=='-l':return types.SimpleNamespace(returncode=0)
  host=argv[2]
  lookups[host]=lookups.get(host,0)+1
  if lookups[host]==2:
   if mode in ('empty','fallback_empty'):return types.SimpleNamespace(returncode=1,stdout='',stderr='')
   return types.SimpleNamespace(returncode=0,stdout=host+' ssh-ed25519 key\n',stderr='')
  if mode in ('exact_pins','exact_fallback'):raise ValueError('secret exact pins')
  if argv[2].startswith('[') and mode=='second_exception':raise ValueError('secret')
  if argv[2].startswith('[') and mode=='second_error':return types.SimpleNamespace(returncode=1,stdout='',stderr='secret')
  if mode in ('bad_pins','fallback_nonzero'):return types.SimpleNamespace(returncode=2,stdout='secret')
  if mode in ('empty','fallback_empty'):return types.SimpleNamespace(returncode=1,stdout='# secret\n',stderr='')
  if mode in ('malformed','fallback_malformed'):return types.SimpleNamespace(returncode=0,stdout='secret wrong\n')
  if mode=='wrong_host':return types.SimpleNamespace(returncode=0,stdout='wrong ssh-ed25519 secret\n')
  if mode=='other':return types.SimpleNamespace(returncode=0,stdout=None)
  return types.SimpleNamespace(returncode=0,stdout=argv[2]+' ssh-ed25519 key\n')
subprocess.run=run
class Process:
 def __init__(self,*args,**kwargs):self.stdout=io.BytesIO(b'a' * 65537 if mode=='oversize' else b'audit');self.done=False
 def wait(self):self.done=True;return 255 if mode=='ssh_failure' else 0
 def poll(self):return 0 if self.done else None
 def kill(self):self.done=True
subprocess.Popen=Process
`
			cmd := exec.Command("python3", "-c", fixture+manualUpdateManagedAuditProgram(), mode)
			output, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("wrapper failed: %v: %s", err, output)
			}
			data, parseErr := parseManagedAuditResponse(output)
			want := map[string]string{"preflight": "managed_preflight_failed", "key": "managed_key_trust_failed", "pins_exists": "managed_pins_trust_failed", "pins_trust": "managed_pins_trust_failed", "exact_pins": "managed_operation_pins_keygen_exception", "exact_fallback": "managed_fallback_pins_keygen_exception", "bad_pins": "managed_operation_pins_keygen_nonzero", "fallback_nonzero": "managed_fallback_pins_keygen_nonzero", "second_error": "managed_operation_pins_keygen_nonzero", "second_exception": "managed_operation_pins_keygen_exception", "empty": "managed_operation_pins_empty", "fallback_empty": "managed_fallback_pins_empty", "malformed": "managed_operation_pins_entry_rejected", "wrong_host": "managed_operation_pins_entry_rejected", "fallback_malformed": "managed_fallback_pins_entry_rejected", "other": "managed_operation_pins_other_failed", "ssh_failure": "managed_ssh_or_command_failed", "oversize": "managed_ssh_or_command_failed"}[mode]
			if want == "" && (parseErr != nil || string(data) != "audit") || want != "" && (parseErr == nil || parseErr.Error() != want) {
				t.Fatalf("unexpected response %q: %v", output, parseErr)
			}
			if strings.Contains(string(output), "secret") || strings.Contains(string(output), "192.0.2.1") {
				t.Fatal("wrapper disclosed fixture data")
			}
			if parseErr != nil && !strings.Contains(manualUpdateSchemaAuditError("managed exit", 1, parseErr).Error(), want) {
				t.Fatal("diagnostic lost category")
			}
		})
	}
}

func TestManualUpdateExactPinsRealKeygen(t *testing.T) {
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen unavailable")
	}
	dir := t.TempDir()
	key := filepath.Join(dir, "key")
	if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key).CombinedOutput(); err != nil {
		t.Fatalf("key generation: %v: %s", err, out)
	}
	pub, err := os.ReadFile(key + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	fields := strings.Fields(string(pub))
	public := fields[0] + " " + fields[1]
	start := strings.Index(manualUpdateManagedSSH, "def exact_pins(path):")
	end := strings.Index(manualUpdateManagedSSH, "\ntrusted_file(key)")
	program := "import subprocess,sys,tempfile\nfrom pathlib import Path\n" + sshPinProbeProgram + "\naddress='192.0.2.1'\n" + manualUpdateManagedSSH[start:end] + "\nprint(exact_pins(sys.argv[1]),end='')\n"
	for _, tc := range []struct {
		name, content string
		hash, ok      bool
	}{
		{"bare", "192.0.2.1 " + public + "\n", false, true},
		{"bracket", "[192.0.2.1]:22 " + public + "\n", false, true},
		{"hashed_bare", "192.0.2.1 " + public + "\n", true, true},
		{"hashed_bracket", "[192.0.2.1]:22 " + public + "\n", true, true},
		{"both", "192.0.2.1 " + public + "\n[192.0.2.1]:22 " + public + "\n", false, true},
		{"absent", "192.0.2.2 " + public + "\n", false, false},
		{"ambiguous", "192.0.2.1 " + public + "\n[192.0.2.1]:22 ssh-ed25519 different\n", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "known_hosts")
			if err := os.WriteFile(path, []byte(tc.content), 0600); err != nil {
				t.Fatal(err)
			}
			if tc.hash {
				if out, err := exec.Command("ssh-keygen", "-H", "-f", path).CombinedOutput(); err != nil {
					t.Fatalf("hash: %v: %s", err, out)
				}
			}
			out, err := exec.Command("python3", "-c", program, path).CombinedOutput()
			if (err == nil) != tc.ok {
				t.Fatalf("lookup: %v: %s", err, out)
			}
			if tc.ok && string(out) != "192.0.2.1 "+public+"\n" {
				t.Fatalf("unexpected pins: %s", out)
			}
		})
	}
}

func TestManualUpdateInventoryRequiresVerifiedHelperForDirectSSH(t *testing.T) {
	plan := directSSHTestPlan()
	if err := admitManualUpdateInventorySSH(plan, nil, nil); err == nil {
		t.Fatal("direct inventory SSH bypassed the candidate helper checksum")
	}
	plan.SSH.ManualUpdateDirectInterface = ""
	if err := admitManualUpdateInventorySSH(plan, nil, nil); err != nil {
		t.Fatalf("default inventory SSH changed without direct mode: %v", err)
	}
}

func TestManualUpdateSchemaAuditReportsNamesAndEnumsWithoutValues(t *testing.T) {
	path := filepath.Join(t.TempDir(), "spec.json")
	raw := []byte(
		`{"role":"bridge","schema_version":1,"tunnel_transport":"grpc","public_host":"secret.example","splithttp_path":"/private-path","exit":{"address":"192.0.2.3","tunnel_uuid":"private-uuid"},"reality":{"private_key":"private-key"},"mimic_preset":"steamlike","splithttp_tls":{"server_name":"tls.example","fingerprint":"secret-fingerprint"}}`,
	)
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	output, err := exec.Command("python3", "-c", manualUpdateSchemaAuditProgram, path).Output()
	if err != nil {
		t.Fatal(err)
	}
	var audit manualUpdateSchemaAudit
	if err := json.Unmarshal(output, &audit); err != nil {
		t.Fatal(err)
	}
	if audit.Role != "bridge" || audit.SchemaVersion != 1 || audit.TunnelCategory != "grpc" ||
		!safeSchemaAuditFields(audit.RetiredFields) || !safeSchemaAuditFields(audit.IdentityFields) {
		t.Fatalf("invalid sanitized audit result: %#v", audit)
	}
	for _, required := range []string{"reality", "mimic_preset", "tunnel_transport", "splithttp_tls.fingerprint"} {
		if !strings.Contains(strings.Join(audit.RetiredFields, ","), required) {
			t.Errorf("retired field %q absent from audit: %#v", required, audit.RetiredFields)
		}
	}
	for _, required := range []string{"public_host", "splithttp_path", "exit.address", "exit.tunnel_uuid", "splithttp_tls.server_name"} {
		if !strings.Contains(strings.Join(audit.IdentityFields, ","), required) {
			t.Errorf("identity field %q absent from audit: %#v", required, audit.IdentityFields)
		}
	}
	for _, secret := range []string{"secret.example", "/private-path", "private-uuid", "private-key", "secret-fingerprint"} {
		if strings.Contains(string(output), secret) {
			t.Errorf("schema audit disclosed a value: %q", secret)
		}
	}
}
