package main

import (
	"encoding/json"
	"os/exec"
	"testing"
)

// Run the real dispatch, stop observation and scoped release programs against a
// synthetic installer. Systemd is absent; acquisition runs in a real child so
// these tests cover the interval before a worker unit can exist.
func TestReplacementPingStageLeaseCleanup(t *testing.T) {
	programs, _ := json.Marshal(map[string]string{
		"bridge":  replacementPingBridgeProgram,
		"status":  replacementPingUnitStatusProgram,
		"release": replacementPingReleaseProgram,
	})
	for _, scenario := range []string{"persisted-failure", "stop-during-acquire", "dispatcher-killed", "stop-before-dispatch", "stop-before-publish"} {
		t.Run(scenario, func(t *testing.T) {
			command := exec.Command("python3", "-c", replacementPingStageLeaseFixture, string(programs), t.TempDir(), scenario)
			if out, err := command.CombinedOutput(); err != nil {
				t.Fatalf("lease cleanup: %v: %s", err, out)
			}
		})
	}
}

const replacementPingStageLeaseFixture = `import os,sys,json,hashlib,subprocess,types,time
from pathlib import Path
programs=json.loads(sys.argv[1]);root=Path(sys.argv[2]);scenario=sys.argv[3];binding='a'*64
base=root/'state';base.mkdir(mode=0o700);d=base/binding;d.mkdir(mode=0o700)
prefix=root/'releases';installer=prefix/'managed-fixture'/'ultra-install';installer.parent.mkdir(parents=True,mode=0o700)
installer.write_text('''#!/usr/bin/python3
import sys,time
from pathlib import Path
root=Path(__file__).parents[2]
assert sys.argv[1:3]==['replacement-exit-ping-lease','a'*64]
lease=root/'lease';action=sys.argv[3]
if action=='release':
 assert lease.read_text()=='a'*64
 lease.unlink();sys.exit(0)
assert action=='acquire'
lease.write_text('a'*64)
(root/'acquiring').write_text('started')
if (root/'block').exists():
 deadline=time.monotonic()+10
 while not (root/'continue').exists():
  assert time.monotonic()<deadline
  time.sleep(.01)
if (root/'fail').exists():sys.exit(1)
''');installer.chmod(0o700)
sha=hashlib.sha256(installer.read_bytes()).hexdigest()
spec=root/'spec.json';spec.write_text(json.dumps({'role':'bridge','exit_ping':True,'happ_exit_ping':False}));spec.chmod(0o600)
binary=root/'relay';binary.write_bytes(b'fixture-relay');binary.chmod(0o700)
r={'binding':binding,'bot_enabled':False,'binary_sha256':hashlib.sha256(binary.read_bytes()).hexdigest(),'installer':str(installer),'installer_sha256':sha,'nodes':[{}]}
def adapt(source):
 return source.replace('/var/lib/ultra-replacement-ping',str(base)).replace('/opt/ultra-ansible/releases/',str(prefix)+'/').replace('/etc/ultra-relay/spec.json',str(spec)).replace('/usr/local/bin/ultra-relay',str(binary)).replace('os.geteuid()==0','True').replace('os.geteuid()!=0','False').replace('uid=0,gid=0','uid='+str(os.getuid())+',gid='+str(os.getgid())).replace('st_uid==0','st_uid=='+str(os.geteuid())).replace('for parent in [p,*p.parents]:','for parent in [p]:').replace('for p in [d,*d.parents]:','for p in [d]:').replace('for a in [base]+list(base.parents):','for a in [base]:').replace('for a in [p]+list(p.parents):','for a in [p]:')
status=adapt(programs['status']);bridge=adapt(programs['bridge']);release=adapt(programs['release'])
# Only systemd interactions are synthetic; actual installer execution, file
# fsyncs, lock ownership/inheritance and request validation remain unchanged.
runner='''import subprocess,types
real_run=subprocess.run
def run(args,**kwargs):
 if args[0]=='systemctl':return types.SimpleNamespace(returncode=0,stdout='LoadState=not-found\\nActiveState=inactive\\n')
 if args[0]=='systemd-run':raise AssertionError('late worker dispatch')
 return real_run(args,**kwargs)
subprocess.run=run
'''
driver=root/'driver.py';driver.write_text(runner+'\nstatus_program='+repr(status)+'\npublication="fixture"\n'+bridge)
ns={'__name__':'fixture'};exec(status,ns)
ns['subprocess']=types.SimpleNamespace(run=lambda *a,**k:types.SimpleNamespace(returncode=0,stdout='LoadState=not-found\nActiveState=inactive\n'))
def stop():ns['stop_worker']('publication','stage',binding)
def observe():return ns['observe']('publication','stop-stage',binding,1)
def start(mode='stage'):return subprocess.Popen([sys.executable,str(driver),json.dumps(r),mode,'0'],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
def wait_file(p):
 deadline=time.monotonic()+5
 while not p.exists():
  assert time.monotonic()<deadline,'fixture timed out: '+str(p)
  time.sleep(.01)
def finish(p,reason='exit_ping_stage_cancelled'):
 out,err=p.communicate(timeout=5);assert p.returncode!=0 and reason.encode() in err,(out,err)
def cleanup():
 request=json.loads((d/'publication-stage.json').read_text());assert request['binding']==binding and request['installer']==str(installer) and request['installer_sha256']==sha
 assert observe()['verified'] and (root/'lease').read_text()==binding
 # Cleanup still rejects a mismatched operation or installer artifact.
 for field,value in [('binding','b'*64),('installer_sha256','0'*64)]:
  changed=dict(request);changed[field]=value;(d/'publication-stage.json').write_text(json.dumps(changed))
  q=subprocess.run([sys.executable,'-c',release,binding],capture_output=True,text=True)
  assert q.returncode!=0 and (root/'lease').read_text()==binding
 (d/'publication-stage.json').write_text(json.dumps(request))
 q=subprocess.run([sys.executable,'-c',release,binding],capture_output=True,text=True)
 assert q.returncode==0,(q.stdout,q.stderr)
 assert json.loads(q.stdout)=={'verified':True} and not (root/'lease').exists()
if scenario=='persisted-failure':
 (root/'fail').touch();p=start();finish(p,'exit_ping_topology_lease_failed');assert (root/'lease').exists();stop();cleanup()
elif scenario=='stop-before-dispatch':
 stop();assert observe()['verified'];p=start();finish(p);assert not (root/'acquiring').exists() and not (root/'lease').exists()
elif scenario=='stop-before-publish':
 ns['stop_worker']('publication','publish',binding);assert ns['observe']('publication','stop-publish',binding,1)['verified']
 p=start('publish');finish(p,'exit_ping_publish_cancelled');assert not (d/'publication-publish.json').exists()
else:
 (root/'block').touch();p=start()
 try:
  wait_file(root/'acquiring');stop();assert observe()['state']=='running'
  if scenario=='dispatcher-killed':
   p.kill();assert p.wait(timeout=5)!=0
   # The acquire subprocess must retain the dispatch lock after SSH death.
   assert observe()['state']=='running'
  (root/'continue').touch()
  if scenario!='dispatcher-killed':finish(p)
  deadline=time.monotonic()+5
  while observe()['state']=='running':
   assert time.monotonic()<deadline
   time.sleep(.01)
  cleanup()
 finally:
  (root/'continue').touch()
  if p.poll() is None:p.kill()
  p.communicate(timeout=5)
`
