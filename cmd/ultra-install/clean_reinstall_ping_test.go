package main

import (
	"os/exec"
	"strings"
	"testing"
)

func TestCleanReinstallPingExistingPolicyAdmission(t *testing.T) {
	// Exercise the existing worker's admission and staged-record checks in
	// isolation; no systemd, network, or real host files are touched.
	fixture := `import sys,json,tempfile,pathlib
ns={'__name__':'fixture'};exec(sys.stdin.read(),ns)
def forbidden(*args):raise AssertionError('access before admission')
ns['exclusive_admission']=forbidden
ns['live']=forbidden
with tempfile.TemporaryDirectory() as tmp:
 d=pathlib.Path(tmp)
 for action in ('stage','publish','restore'):
  try:ns['operation'](d,{'role':'exit'},action);raise AssertionError('exit admitted')
  except ValueError as e:assert str(e)=='live_ping_exit_dispatch_exclusion_unverified'
 ns['exclusive_admission']=lambda r:None
 ns['verify_current_installer']=lambda *args:None
 old=b'{"role":"bridge","exit_ping":true,"happ_exit_ping":false}'
 meta=[0,0,0o600]
 ns['live']=lambda r:(old,json.loads(old),meta,'binary')
 ns['private']=lambda p,*args:p
 ns['ready_spec']=forbidden
 r={'role':'bridge','spec':ns['sha'](old),'installer':'fixture','installer_sha':'fixture','lease_id':'fixture'}
 lease=d/'lease';lease.write_text('{"id":"fixture","phase":"applying"}')
 private=ns['private'];ns['private']=lambda p,*args:lease if str(p).endswith('/lifecycle.json') else private(p,*args)
 (d/'prior-spec').write_bytes(old)
 (d/'prior.json').write_bytes(ns['encode']({'original':ns['sha'](old),'stage':ns['sha'](old),'attrs':meta}))
 (d/'staged.json').write_bytes(ns['encode']({'spec':'changed'}))
 try:ns['operation'](d,r,'publish');raise AssertionError('changed stage accepted')
 except ValueError as e:assert str(e)=='publication_stage_changed'
`
	cmd := exec.Command("python3", "-c", fixture)
	cmd.Stdin = strings.NewReader(livePingPolicyProgram)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("isolated policy fixture: %v: %s", err, out)
	}
}

func TestCleanReinstallPingPendingProofs(t *testing.T) {
	for _, scenario := range []string{
		"static route failure", "managed route failure", "fallback invalid",
		"host or route changed", "unknown completion", "managed identity untouched",
		"no publication before all route proofs", "publish retry after lost response",
		"no provider recreation",
	} {
		t.Run(scenario, func(t *testing.T) {
			t.Skip("clean-reinstall ping implementation and its per-route proof/reconciliation contract are not yet available (T035-T036)")
		})
	}
}
