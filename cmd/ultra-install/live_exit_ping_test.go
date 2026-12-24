package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/NikitaDmitryuk/ultra/internal/installplan"
	"github.com/google/uuid"
)

func TestLivePingWorkspaceRecoveryAndPinnedStage(t *testing.T) {
	config, raw := lifecycleCLIFixture(t) // referenced release and operator pins do not exist
	raw = append(
		raw,
		[]byte(
			"EXIT_PING_ENABLE=false\nHAPP_EXIT_PING_ENABLE=false\nHAPP_PROVIDER_ID=fixture\nULTRA_MANUAL_UPDATE_SSH_INTERFACE=fixture0\n",
		)...)
	if err := os.WriteFile(config, raw, 0600); err != nil {
		t.Fatal(err)
	}
	b := strings.Repeat("a", 64)
	dir := filepath.Join(t.TempDir(), "workspace")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	static := replacementPingRoute{
		ID: "a0000000-0000-0000-0000-000000000000", Address: "192.0.2.2", Port: 24443,
		TunnelUUID: "b0000000-0000-0000-0000-000000000000",
	}
	managed := static
	managed.ID, managed.Address, managed.Pin = "a1000000-0000-0000-0000-000000000000", "192.0.2.3", b
	managed.OperationID, managed.InstanceID, managed.State = "a2000000-0000-0000-0000-000000000000", "managed", "ready"
	pins, helper := []byte("fixture operator pins"), []byte("fixture helper")
	j := livePingJournal{
		Version: 2, Config: config, ConfigSHA: digestSHA256(raw), Binding: b, Phase: "preflight",
		HelperSHA: digestSHA256(helper), PinsSHA: digestSHA256(pins), ManifestSHA: b,
		Primary: replacementPrimary{PingRoutes: []replacementPingRoute{static, managed}},
		Hosts: []livePingHost{
			{Role: "bridge", Address: "192.0.2.1", Binding: b, Spec: b, Binary: b, Provider: "fixture", Bot: true,
				LeaseID:   uuid.NewSHA1(uuid.NameSpaceOID, []byte(b)).String(),
				Installer: filepath.Join(managedControllerDirectory("v2.3.1"), "ultra-install"), InstallerSHA: b},
			{Role: "exit", Address: static.Address, Binding: b, Spec: b, Binary: b, TunnelUUID: static.TunnelUUID, Port: static.Port},
			{Role: "exit", Address: managed.Address, Binding: b, Spec: b, Binary: b, TunnelUUID: managed.TunnelUUID, Port: managed.Port,
				Pin: managed.Pin, KnownHosts: "old managed pin", TOFU: true},
		},
	}
	write := func(name string, data []byte) {
		t.Helper()
		if err := replaceUpgradeMetadata(filepath.Join(dir, name), data); err != nil {
			t.Fatal(err)
		}
	}
	write("config.original", raw)
	write("known_hosts", pins)
	write("ssh-direct-socket.py", helper)
	write("journal.json", mustReplacementJSON(j))
	var calls []string
	leaseState := "released"
	rotated := true
	exclusive := false
	remote := func(_ context.Context, i int, h livePingHost, program string, args []string, mutate bool) ([]byte, error) {
		if program == livePingCloudPinProgram {
			t.Fatal("stage attempted to reacquire the preflight pin")
		}
		calls = append(calls, args[0])
		switch args[0] {
		case "observe-host":
			if mutate {
				t.Fatal("stage mutated before verifying pins")
			}
			if i == 2 {
				if h.KnownHosts != "old managed pin" {
					t.Fatal("stage did not use the preflight pin")
				}
				if rotated {
					return nil, errors.New("strict SSH refused rotated host key")
				}
			}
			return mustReplacementJSON(livePingObserved{Spec: b, Binary: b}), nil
		case "lease-status":
			if i != 0 || mutate {
				t.Fatal("release outcome should be read only on bridge")
			}
			return mustReplacementJSON(livePingResult{Binding: b, State: leaseState}), nil
		case "exclusive-admission":
			if mutate || i != 0 {
				t.Fatal("capability query must be read only")
			}
			if !exclusive {
				return nil, errors.New("unsupported action")
			}
			return mustReplacementJSON(livePingResult{Binding: b, State: "exclusive-admission-v2"}), nil
		case "cancel", "status":
			return mustReplacementJSON(livePingResult{Binding: b, State: "absent", Fenced: true}), nil
		case "retry":
			return mustReplacementJSON(livePingResult{Binding: b, State: "absent"}), nil
		case "submit":
			if args[2] != "release" || i != 0 || !mutate {
				t.Fatal("unexpected recovery mutation")
			}
			leaseState = "released"
			return nil, errors.New("release reply lost")
		default:
			t.Fatalf("unexpected remote call: %v", args)
			return nil, nil
		}
	}
	run := func(mode string, primary func(context.Context) (replacementPrimary, error)) error {
		return runLiveExitPingWithTransport([]string{"--config", config, "--state-dir", dir, "--mode", mode}, io.Discard, remote, primary)
	}
	if err := run("stage", func(context.Context) (replacementPrimary, error) { return j.Primary, nil }); err == nil ||
		!strings.Contains(err.Error(), "preflight_binding_changed: node=2") {
		t.Fatalf("stage accepted rotated key or did not verify it: %v", err)
	}
	if !reflect.DeepEqual(calls, []string{"observe-host", "observe-host", "observe-host"}) {
		t.Fatalf("unexpected stage calls: %v", calls)
	}
	rotated = false
	leaseState = "unowned" // old broker would accept the previous status API
	calls = nil
	if err := run("stage", func(context.Context) (replacementPrimary, error) { return j.Primary, nil }); err == nil ||
		!strings.Contains(err.Error(), "legacy_dispatch_exclusion_unverified") {
		t.Fatalf("old broker admitted: %v", err)
	}
	if !reflect.DeepEqual(calls, []string{"observe-host", "observe-host", "observe-host", "exclusive-admission"}) {
		t.Fatalf("unexpected old broker calls: %v", calls)
	}
	j.Phase = "commit"
	write("journal.json", mustReplacementJSON(j))
	// A subsequent operator legitimately changed the canonical configuration.
	changed := []byte("# new topology policy\n")
	if err := os.WriteFile(config, changed, 0600); err != nil {
		t.Fatal(err)
	}
	calls = nil
	unreachable := func(context.Context) (replacementPrimary, error) {
		t.Fatal("recovery must not attempt to reach primary")
		return replacementPrimary{}, errors.New("primary unavailable")
	}
	if err := run("recover", unreachable); err == nil || !strings.Contains(err.Error(), "legacy_dispatch_exclusion_unverified") ||
		!reflect.DeepEqual(calls, []string{"exclusive-admission"}) {
		t.Fatalf("unsafe recovery admitted: %v calls=%v", err, calls)
	}
	if data, err := os.ReadFile(config); err != nil || string(data) != string(changed) {
		t.Fatal("blocked recovery changed configuration")
	}
	exclusive = true // hypothetical future enforcing broker, solely for recovery unit tests
	leaseState = "released"
	calls = nil
	if err := run("recover", unreachable); err != nil || !reflect.DeepEqual(calls, []string{"exclusive-admission", "lease-status"}) {
		t.Fatalf("recovery without primary, release or external pins: %v, calls=%v", err, calls)
	}
	state, err := os.ReadFile(filepath.Join(dir, "journal.json"))
	if err != nil || json.Unmarshal(state, &j) != nil || j.Phase != "completed" {
		t.Fatal("completion not persisted")
	}
	if data, err := os.ReadFile(config); err != nil || string(data) != string(changed) {
		t.Fatal("completion clobbered new configuration")
	}
	// Recover a pre-commit acquisition failure without consulting primary or
	// loading the absent release: fence acquire, then release only our lease.
	if err := os.WriteFile(config, raw, 0600); err != nil {
		t.Fatal(err)
	}
	j.Phase = "planned"
	write("journal.json", mustReplacementJSON(j))
	leaseState = "owned"
	calls = nil
	if err := run("recover", unreachable); err != nil || leaseState != "released" ||
		!reflect.DeepEqual(
			calls,
			[]string{
				"exclusive-admission",
				"cancel",
				"status",
				"lease-status",
				"lease-status",
				"retry",
				"submit",
				"status",
				"lease-status",
			},
		) {
		t.Fatalf("precommit recovery without primary/release: %v calls=%v", err, calls)
	}
	write("ssh-direct-socket.py", []byte("tampered"))
	calls = nil
	if err := run("recover", unreachable); err == nil || len(calls) != 0 {
		t.Fatalf("tampered workspace accepted: %v", err)
	}
}

func TestLivePingRolloutAndRecovery(t *testing.T) {
	for _, scenario := range []string{"success", "lost-submit", "probe-fails", "acquire-lost", "publish-fails", "restore-fails", "release-lost"} {
		t.Run(scenario, func(t *testing.T) {
			b := strings.Repeat("a", 64)
			dir := t.TempDir()
			config := filepath.Join(dir, "install.config")
			old := []byte("# comment\nEXIT_PING_ENABLE=false\nHAPP_EXIT_PING_ENABLE=false\nOTHER=unchanged\n")
			candidate, err := livePingConfig(old)
			if err != nil {
				t.Fatal(err)
			}
			if err = os.WriteFile(config, old, 0600); err != nil {
				t.Fatal(err)
			}
			static := replacementPingRoute{
				ID:         "a0000000-0000-0000-0000-000000000000",
				Address:    "192.0.2.2",
				Port:       443,
				TunnelUUID: "b0000000-0000-0000-0000-000000000000",
			}
			managed := static
			managed.ID = "a1000000-0000-0000-0000-000000000000"
			managed.Address = "192.0.2.3"
			managed.Pin = b
			managed.OperationID = "a2000000-0000-0000-0000-000000000000"
			managed.InstanceID = "managed"
			managed.State = "ready"
			j := livePingJournal{
				Binding: b,
				Phase:   "planned",
				Hosts:   make([]livePingHost, 3),
				Primary: replacementPrimary{PingRoutes: []replacementPingRoute{managed, static}},
			}
			p := &installplan.InstallPlan{
				Bridge: installplan.BridgeConfig{SSHHost: "192.0.2.1"},
				Exits:  []installplan.ExitNode{{SSHHost: static.Address, Port: 443}},
			}
			p.Database.PrimaryHost = "192.0.2.4"
			tx := livePingRollout{
				plan:           p,
				j:              &j,
				dir:            dir,
				config:         config,
				original:       old,
				candidate:      candidate,
				out:            io.Discard,
				observePrimary: func(context.Context) (replacementPrimary, error) { return j.Primary, nil },
			}
			var events []string
			states := map[string]string{}
			fences := map[string]bool{}
			probes := 0
			lease, disconnected, topologyChanged := "unowned", false, false
			tx.remoteCall = func(_ context.Context, i int, _ livePingHost, program string, args []string, _ bool) ([]byte, error) {
				if program == livePingProbeProgram {
					probes++
					events = append(events, "probe:"+args[2])
					if (scenario == "probe-fails" || scenario == "restore-fails") && probes == 2 {
						return nil, errors.New("probe failed")
					}
					return []byte(`{"verified":true,"count":1,"mode":"isolated"}`), nil
				}
				mode, action := args[0], args[2]
				key := fmt.Sprintf("%d:%s", i, action)
				events = append(events, mode+":"+key)
				state := states[key]
				if state == "" {
					state = "absent"
				}
				switch mode {
				case "lease-status":
					if disconnected {
						return nil, errors.New("lost lease observation")
					}
					state = lease
				case "cancel":
					fences[key] = true
				case "verify-stage", "verify-published":
					if topologyChanged {
						return nil, errors.New("topology changed after admission opened")
					}
					state = "succeeded"
				case "submit":
					states[key] = "succeeded"
					if action == "acquire" {
						lease = "owned"
					}
					if action == "release" {
						lease = "released"
					}
					if scenario == "lost-submit" && key == "1:stage" {
						return nil, errors.New("lost SSH response")
					}
					if scenario == "acquire-lost" && action == "acquire" {
						states[key] = "applying"
						return nil, errors.New("lost SSH response")
					}
					if (scenario == "publish-fails" && action == "publish") || (scenario == "restore-fails" && key == "1:restore") {
						states[key] = "failed"
					}
					if scenario == "release-lost" && action == "release" {
						disconnected = true
						return nil, errors.New("lost release response")
					}
					state = "submitted"
				case "status":
					if disconnected && action == "release" {
						return nil, errors.New("lost release observation")
					}
				}
				return mustReplacementJSON(livePingResult{Binding: b, State: state, Fenced: fences[key]}), nil
			}
			stageErr := tx.stage(context.Background())
			switch scenario {
			case "acquire-lost", "probe-fails", "restore-fails":
				if stageErr == nil {
					t.Fatal("stage failure accepted")
				}
			default:
				if stageErr != nil || j.Phase != "staged" || probes != 2 {
					t.Fatalf("stage=%v phase=%s probes=%d", stageErr, j.Phase, probes)
				}
				if strings.Contains(strings.Join(events, ","), "submit:0:publish") {
					t.Fatal("published during stage")
				}
				before, _ := os.ReadFile(config)
				if string(before) != string(old) {
					t.Fatal("canonical config changed in stage")
				}
				publishErr := tx.publish(context.Background())
				if (publishErr != nil) != (scenario == "publish-fails" || scenario == "release-lost") {
					t.Fatalf("publish=%v", publishErr)
				}
			}
			wantPhase := "completed"
			switch scenario {
			case "acquire-lost", "probe-fails", "publish-fails":
				wantPhase = "rolled-back"
			case "restore-fails":
				wantPhase = "staging"
			case "release-lost":
				wantPhase = "commit"
			}
			if j.Phase != wantPhase {
				t.Fatalf("phase=%s want=%s events=%v", j.Phase, wantPhase, events)
			}
			want := old
			if wantPhase == "commit" || wantPhase == "completed" {
				want = candidate
			}
			actual, _ := os.ReadFile(config)
			if string(actual) != string(want) {
				t.Fatal("canonical config has wrong generation")
			}
			if info, err := os.Stat(config); err != nil || info.Mode().Perm() != 0600 {
				t.Fatal("canonical config is not 0600")
			}
			joined := strings.Join(events, ",")
			if scenario == "restore-fails" &&
				(strings.Contains(joined, "submit:0:release") || !strings.Contains(joined, "submit:2:restore")) {
				t.Fatal("uncertain rollback either reopened lease or skipped other exit")
			}
			if scenario == "release-lost" && strings.Contains(joined, "restore") {
				t.Fatal("unknown release triggered rollback after commit")
			}
			if scenario == "release-lost" {
				disconnected, topologyChanged = false, true
				tx.observePrimary = func(context.Context) (replacementPrimary, error) {
					t.Fatal("commit recovery consulted primary after release")
					return replacementPrimary{}, nil
				}
				// An open gate without our receipt cannot prove successful release.
				lease = "unowned"
				if err := tx.commit(context.Background()); err == nil || j.Phase != "commit" {
					t.Fatalf("foreign release accepted: %v phase=%s", err, j.Phase)
				}
				lease = "released"
				events = nil
				if err := tx.commit(context.Background()); err != nil || j.Phase != "completed" ||
					!reflect.DeepEqual(events, []string{"lease-status:0:release"}) {
					t.Fatalf("lost release recovery: err=%v phase=%s events=%v", err, j.Phase, events)
				}
			}
			if scenario == "acquire-lost" && !strings.Contains(joined, "cancel:0:acquire,status:0:acquire,lease-status:0:release") {
				t.Fatal("missing acquisition fence before release")
			}
			if scenario == "probe-fails" || scenario == "publish-fails" {
				var restored []string
				for _, event := range events {
					if strings.HasSuffix(event, ":restore") && strings.HasPrefix(event, "submit:") {
						restored = append(restored, event)
					}
				}
				if !reflect.DeepEqual(restored, []string{"submit:0:restore", "submit:1:restore", "submit:2:restore"}) {
					t.Fatalf("bad restore order %v", restored)
				}
			}
		})
	}
}

func TestLivePingWorkerSpecAndRollback(t *testing.T) {
	fixture := `import sys,json,os,tempfile,pathlib,hashlib,ast
source=sys.stdin.read();ast.parse(source,feature_version=(3,9))
if hasattr(hashlib,'file_digest'):del hashlib.file_digest
ns={'__name__':'fixture'};exec(source,ns)
atomic=ns['atomic'];ns['atomic']=lambda p,data,*meta:atomic(p,data,os.getuid(),os.getgid())
with tempfile.TemporaryDirectory() as tmp:
 d=pathlib.Path(tmp);old=b'{"role":"bridge","happ_provider_id":"fixture","exit_ping":false,"other":[1,2,3]}'
 blob=bytes(range(256))*520+b'partial-tail';p=d/'binary';p.write_bytes(blob)
 assert ns['sha_file'](p)==hashlib.sha256(blob).hexdigest()
 live=[old];meta=[os.getuid(),os.getgid(),0o600];writes=[]
 r={'role':'bridge','spec':ns['sha'](old),'provider':'fixture','installer':'fixture','installer_sha':'fixture','lease_id':'fixture'}
 ns['exclusive_admission']=lambda r:'exclusive-admission-v2'
 ns['verify_current_installer']=lambda *a:None;ns['running']=lambda *a:1;ns['assert_relay_command']=lambda:None
 lease=d/'lease';lease.write_text('{"id":"fixture","phase":"applying"}')
 ns['private']=lambda p,*a:lease if str(p).endswith('/lifecycle.json') else p
 ns['live']=lambda r:(live[0],json.loads(live[0]),meta,'digest')
 def ready(r,data,attrs,publish):
  writes.append(publish);live[0]=data
 ns['ready_spec']=ready
 op=ns['operation'];op(d,r,'stage')
 assert json.loads(live[0])=={'role':'bridge','happ_provider_id':'fixture','exit_ping':True,'happ_exit_ping':False,'other':[1,2,3]}
 op(d,r,'publish');assert json.loads(live[0])['happ_exit_ping']
 saved=(d/'prior-spec').read_bytes();(d/'prior-spec').write_bytes(b'tampered')
 try:op(d,r,'restore');raise AssertionError('accepted tampered backup')
 except ValueError:pass
 (d/'prior-spec').write_bytes(saved);published=live[0];live[0]=published+b'\n'
 try:op(d,r,'restore');raise AssertionError('overwrote foreign config')
 except ValueError:pass
 live[0]=published;op(d,r,'restore');assert live[0]==old and writes==[False,True,False]
`
	cmd := exec.Command("python3", "-c", fixture)
	cmd.Stdin = strings.NewReader(livePingPolicyProgram)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("worker fixture: %v: %s", err, out)
	}
}

func TestLivePingWorkerRejectsLegacyStatusProtocol(t *testing.T) {
	fixture := `import sys,json,io,socket,struct,uuid
ns={'__name__':'fixture'};exec(sys.stdin.read(),ns)
b='a'*64;r={'role':'bridge','binding':b,'lease_id':str(uuid.uuid5(uuid.NAMESPACE_OID,b))}
ns['host']=lambda r:None
calls=[]
class LegacyBroker:
 def __enter__(self):return self
 def __exit__(self,*args):pass
 def settimeout(self,*args):pass
 def connect(self,*args):pass
 def getsockopt(self,*args):return struct.pack('3i',1,0,0)
 def sendall(self,raw):
  action=json.loads(raw)['action'];calls.append(action)
  self.reply={'state':'unowned'} if action=='live-ping-release-status' else {'code':'unsupported_action'}
 def makefile(self,*args):return io.BytesIO(json.dumps(self.reply).encode()+b'\n')
ns['socket'].socket=lambda *args:LegacyBroker()
assert ns['lease_release'](r)=='unowned'
try:ns['exclusive_admission'](r);raise AssertionError('legacy broker accepted')
except ValueError as e:assert 'legacy_dispatch_exclusion_unverified' in str(e)
assert calls==['live-ping-release-status','live-ping-exclusive-admission-v2']
`
	cmd := exec.Command("python3", "-c", fixture)
	cmd.Stdin = strings.NewReader(livePingPolicyProgram)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("legacy broker fixture: %v: %s", err, out)
	}
}

func TestLivePingWorkerRejectsLateOrSupersededGeneration(t *testing.T) {
	fixture := `import sys,json,os,tempfile,pathlib,types
ns={'__name__':'fixture'};exec(sys.stdin.read(),ns)
with tempfile.TemporaryDirectory() as tmp:
 root=pathlib.Path(tmp);binding='a'*64;d=root/binding;d.mkdir();ns['BASE']=root
 ns['os']=types.SimpleNamespace(**dict(vars(os),geteuid=lambda:0));ns['private']=lambda p,*a:p
 atomic=ns['atomic'];ns['atomic']=lambda p,data,*meta:atomic(p,data,os.getuid(),os.getgid())
 (d/'request.json').write_text(json.dumps({'binding':binding}));(d/'intent-stage').write_text('current')
 called=[];ns['operation']=lambda *a:called.append('mutated')
 for generation,cancelled in [('old',False),('current',True),('current',False)]:
  marker=d/'cancel-stage'
  if cancelled:marker.touch()
  elif marker.exists():marker.unlink()
  sys.argv=['worker.py','worker',binding,'stage',generation]
  try:ns['main']()
  except ValueError:
   assert generation=='old' or cancelled
   assert not called and not (d/'result-stage').exists()
  finally:
   # Python CLI normally closes the worker descriptor on process exit.
   for p in pathlib.Path('/proc/self/fd').iterdir():
    try:
     if p.readlink()==d/'worker.lock':os.close(int(p.name))
    except FileNotFoundError:pass
 assert called==['mutated'] and json.loads((d/'result-stage').read_bytes())['state']=='succeeded'
`
	cmd := exec.Command("python3", "-c", fixture)
	cmd.Stdin = strings.NewReader(livePingPolicyProgram)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("worker generation fixture: %v: %s", err, out)
	}
}

func TestLivePingDelayedWorkerMutationAdmission(t *testing.T) {
	fixture := `import sys,json,os,tempfile,pathlib,types
ns={'__name__':'fixture'};exec(sys.stdin.read(),ns)
with tempfile.TemporaryDirectory() as tmp:
 root=pathlib.Path(tmp);ns['BASE']=root
 ns['os']=types.SimpleNamespace(**dict(vars(os),geteuid=lambda:0));ns['private']=lambda p,*a:p
 atomic=ns['atomic'];ns['atomic']=lambda p,data,*meta:atomic(p,data,os.getuid(),os.getgid())
 def forbidden(*args):raise AssertionError('mutation or spec access before runtime admission')
 for name in ('live','ready_spec','install_spec','run','restart','lease_release','verify_current_installer'):
  ns[name]=forbidden
 calls=[]
 def denied(r):
  calls.append(r['binding']);raise ValueError('live_ping_legacy_dispatch_exclusion_unverified')
 ns['exclusive_admission']=denied
 for i,(role,action) in enumerate((role,action) for role in ('bridge','exit') for action in ('stage','publish','restore')):
  binding='%064x'%i;d=root/binding;d.mkdir()
  (d/'request.json').write_text(json.dumps({'binding':binding,'role':role}))
  (d/('intent-'+action)).write_text('previously-submitted')
  # Preserve synthetic state, including rollback data; no spec or service access is permitted.
  for name in ('prior-spec','prior.json','staged.json'):(d/name).write_bytes(b'unchanged')
  before={p.name:p.read_bytes() for p in d.iterdir()}
  sys.argv=['worker.py','worker',binding,action,'previously-submitted']
  try:ns['main']();raise AssertionError('delayed worker admitted')
  except ValueError as e:assert 'dispatch_exclusion_unverified' in str(e)
  finally:
   for p in pathlib.Path('/proc/self/fd').iterdir():
    try:
     if p.readlink()==d/'worker.lock':os.close(int(p.name))
    except FileNotFoundError:pass
  assert json.loads((d/('result-'+action)).read_bytes())=={'binding':binding,'state':'failed'}
  assert all((d/name).read_bytes()==raw for name,raw in before.items())
  assert set(p.name for p in d.iterdir())==set(before)|{'worker.lock','result-'+action}
 assert calls==['%064x'%i for i in range(3)]
`
	cmd := exec.Command("python3", "-c", fixture)
	cmd.Stdin = strings.NewReader(livePingPolicyProgram)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("delayed worker fixture: %v: %s", err, out)
	}
}

func TestLivePingConfigRejectsAmbiguity(t *testing.T) {
	for _, raw := range []string{"EXIT_PING_ENABLE=false\n", "EXIT_PING_ENABLE=false\nHAPP_EXIT_PING_ENABLE=false\nHAPP_EXIT_PING_ENABLE=false\n", "EXIT_PING_ENABLE=true\nHAPP_EXIT_PING_ENABLE=false\n"} {
		if _, err := livePingConfig([]byte(raw)); err == nil {
			t.Fatalf("accepted %q", raw)
		}
	}
}
