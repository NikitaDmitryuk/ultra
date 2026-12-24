package main

import (
	"os/exec"
	"strings"
	"testing"
)

func TestReplacementFenceSnapshotEvidence(t *testing.T) {
	program := `import os,subprocess,re,stat,tempfile
from pathlib import Path
` + replacementFenceSnapshotDefinitions + `
name='ultra-relay.service'
base={k:'' for k in fence_fields}
base.update(LoadState='loaded',ActiveState='inactive',SubState='dead',MainPID='0',ControlPID='0',KillMode='control-group')
class Result:
 returncode=0
 stdout='\n'.join(k+'='+v for k,v in base.items())+'\n'
subprocess.run=lambda *a,**k:Result()
assert fence_systemd_snapshot(name)==base
def reject(fn):
 try:fn()
 except ValueError:return
 raise AssertionError('accepted invalid evidence')
Result.stdout+='Job=\n'
reject(lambda:fence_systemd_snapshot(name))
Result.stdout='\n'.join(k+'='+v for k,v in base.items())+'\n'
with tempfile.TemporaryDirectory() as tmp:
 root=Path(tmp)/'cg'; group=root/'system.slice'/name;group.mkdir(parents=True)
 mount=Path(tmp)/'mountinfo';mount.write_text('1 0 0:1 / '+str(root)+' rw - cgroup2 cgroup rw\n')
 events=group/'cgroup.events';events.write_text('populated 0\nfrozen 0\n')
 assert fence_cgroup_empty(name,str(root),str(mount))==[]
 events.write_text('populated 1\n');reject(lambda:fence_cgroup_empty(name,str(root),str(mount)))
 events.write_text('populated 0\npopulated 0\n');reject(lambda:fence_cgroup_empty(name,str(root),str(mount)))
 events.unlink();reject(lambda:fence_cgroup_empty(name,str(root),str(mount)))
 group.rmdir()
 assert fence_cgroup_empty(name,str(root),str(mount),allow_absent=True)==[]
 reject(lambda:fence_cgroup_empty(name,str(root),str(mount)))
 mount.write_text('1 0 0:1 /other '+str(root)+' rw - cgroup2 cgroup rw\n')
 reject(lambda:fence_cgroup_empty(name,str(root),str(mount)))
snapshots=[base,base]
fence_systemd_snapshot=lambda n:snapshots.pop(0)
fence_cgroup_empty=lambda n,**kw:[]
assert fence_snapshot_admit(name,{name})==base
snapshots=[base,dict(base,Job='12')]
fence_systemd_snapshot=lambda n:snapshots.pop(0)
fence_cgroup_empty=lambda n,**kw:[]
reject(lambda:fence_snapshot_admit(name,{name}))
snapshots=[base,base];calls=[]
def changed(n,**kw):
 calls.append(n)
 if len(calls)==2:raise ValueError('changed')
 return []
fence_cgroup_empty=changed
reject(lambda:fence_snapshot_admit(name,{name}))
`
	cmd := exec.Command("python3", "-c", program)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("snapshot evidence: %v: %s", err, strings.TrimSpace(string(out)))
	}
}
