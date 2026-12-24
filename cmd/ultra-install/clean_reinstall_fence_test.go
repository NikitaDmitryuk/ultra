package main

import (
	"os/exec"
	"testing"
)

// These exercise the disconnected unit-fence primitive, not a clean-reinstall barrier.
func TestCleanReinstallFencePrimitive(t *testing.T) {
	program := `import os,re,stat,fcntl,hashlib,tempfile,json,subprocess
from pathlib import Path
` + replacementUnitFenceDefinitions + `
name='ultra-relay.service'; old=b'old'; new=b'new'; digest=hashlib.sha256(old).hexdigest()
def reject(fn):
 try: fn()
 except (ValueError,OSError): return
 raise AssertionError('unsafe input accepted')
with tempfile.TemporaryDirectory() as tmp:
 u=Path(tmp)/'units'; w=Path(tmp)/'work'; u.mkdir(); w.mkdir(); p=u/name
 p.write_bytes(old)
 def snapshot(n, managed):
  return {'LoadState':'masked' if p.is_symlink() else 'loaded','FragmentPath':str(p),'DropInPaths':''}
 fence_snapshot_admit=snapshot
 subprocess.run=lambda *a,**k:None
 def open_f(n=name,managed=None,owner=None):
  return UnitFence(str(u),str(w),n,'a'*64,digest,{name} if managed is None else managed,os.getuid() if owner is None else owner)
 reject(lambda:open_f('ultra-unknown.service'))
 for protected in ('ultra-db-tunnel.service','ultra-postgres-replica.service'):
  reject(lambda:open_f(protected,{protected}))
 reject(lambda:open_f(owner=os.getuid()+1))
 p.unlink(); p.symlink_to(Path(tmp)/'outside')
 f=open_f(); reject(f.install_mask); f.close(); p.unlink()
 p.write_bytes(old); alias=Path(tmp)/'alias'; os.link(p,alias)
 f=open_f(); reject(f.install_mask); f.close()
 assert p.read_bytes()==old and alias.read_bytes()==old
 alias.unlink()
 f=open_f(); f.install_mask(); f.install_mask()
 assert p.is_symlink() and os.readlink(p)=='/dev/null'
 f.handoff(new); f.handoff(new)
 assert p.read_bytes()==new
 reject(lambda:f.handoff(old)); assert p.read_bytes()==new
 f.close()
`
	cmd := exec.Command("python3", "-c", program)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("disconnected unit-fence primitive: %v\n%s", err, out)
	}
}

func TestCleanReinstallFenceUnimplementedScenarios(t *testing.T) {
	for _, scenario := range []string{
		"role-specific unknown units and timer socket path activation",
		"real queued jobs cgroup descendants and stop barrier",
		"detached external workers and unknown sources",
		"barrier repeat and reboot persistence",
		"cleanup ownership and protected paths",
		"cleanup symlink hardlink and bind mount aliases",
		"old versus new runtime after candidate handoff",
	} {
		t.Run(scenario, func(t *testing.T) {
			t.Skip(
				"clean-reinstall host-local fence and cleanup are not implemented; disconnected unit primitive does not establish this property",
			)
		})
	}
}
