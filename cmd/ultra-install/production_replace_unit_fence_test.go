package main

import (
	"os/exec"
	"testing"
)

func TestReplacementUnitFenceDurable(t *testing.T) {
	program := `import os,re,stat,fcntl,hashlib,tempfile,json,subprocess
from pathlib import Path
` + replacementUnitFenceDefinitions + `
name='ultra-relay.service';binding='a'*64;old=b'old';new=b'new';digest=hashlib.sha256(old).hexdigest()
def reject(fn):
 try:fn()
 except (ValueError,OSError,subprocess.SubprocessError):return
 raise AssertionError('accepted')
class Crash(Exception):pass
for phase,point,occurrence in [('mask','mask-stage',1),('mask','record-file',1),('mask','record-directory',1),('mask','mask-rename',1),('mask','reload',1),('mask','record-file',2),('mask','record-directory',2),('handoff','reload',1),('handoff','new-stage',1),('handoff','record-file',1),('handoff','record-directory',1),('handoff','reload',2),('handoff','new-rename',1),('handoff','reload',3),('handoff','record-file',2),('handoff','record-directory',2)]:
 with tempfile.TemporaryDirectory() as tmp:
  u=Path(tmp)/'units';w=Path(tmp)/'work';u.mkdir();w.mkdir();path=u/name;path.write_bytes(old)
  calls=[];mock={'active':False,'job':False,'populated':False,'wrong':False}
  def snapshot(n,managed):
   if mock['active'] or mock['job'] or mock['populated']:raise ValueError('not idle')
   return {'LoadState':('loaded' if mock['wrong'] else 'masked') if path.is_symlink() else 'loaded','FragmentPath':str(path),'DropInPaths':''}
  fence_snapshot_admit=snapshot
  subprocess.run=lambda *args,**kwargs:None
  def open_f(cp=lambda x:None):return UnitFence(str(u),str(w),name,binding,digest,{name},os.getuid(),cp)
  f=open_f()
  if phase=='handoff':f.install_mask()
  def crash(label):
   calls.append(label)
   if label==point and calls.count(label)==occurrence:raise Crash()
  f.checkpoint=crash
  try:
   (f.install_mask if phase=='mask' else lambda:f.handoff(new))()
   raise AssertionError(('checkpoint not reached',phase,point,occurrence,calls))
  except Crash:pass
  f.close()
  f=open_f()
  try:
   # An orphan before a committed intent deliberately requires manual recovery.
   try:
    if phase=='mask':f.install_mask()
    else:f.handoff(new)
   except (ValueError,OSError):
    assert (u/('.'+name+'.mask')).exists() or (u/('.'+name+'.mask')).is_symlink() or (u/('.'+name+'.new')).exists() or (w/('.'+name+'.json.tmp')).exists()
   else:
    if phase=='mask':assert path.is_symlink() and f.load()['phase']=='masked'
    else:assert path.read_bytes()==new and f.load()['phase']=='installed'
  finally:f.close()
with tempfile.TemporaryDirectory() as tmp:
 u=Path(tmp)/'u';w=Path(tmp)/'w';u.mkdir();w.mkdir();path=u/name;path.write_bytes(old)
 state={'active':False,'job':False,'populated':False,'wrong':False}
 def snapshot(n,m):
  if state['active'] or state['job'] or state['populated']:raise ValueError('not idle')
  return {'LoadState':('loaded' if state['wrong'] else 'masked') if path.is_symlink() else 'loaded','FragmentPath':str(path),'DropInPaths':''}
 fence_snapshot_admit=snapshot
 def reload(*a,**k):state['job']=True
 subprocess.run=reload
 f=UnitFence(str(u),str(w),name,binding,digest,{name},os.getuid())
 reject(f.install_mask);assert path.is_symlink() and f.load()['phase']=='prepared'
 state['job']=False;subprocess.run=lambda *a,**k:None
 f.install_mask()
 state['wrong']=True;reject(lambda:f.handoff(new));assert path.is_symlink()
 state['wrong']=False
 f.handoff(new);f.close()
 # Replacing an installed unit with equal bytes does not pass inode binding.
 path.unlink();path.write_bytes(new)
 f=UnitFence(str(u),str(w),name,binding,digest,{name},os.getuid())
 reject(lambda:f.handoff(new));f.close()
for problem in ('active','job','populated','wrong'):
 with tempfile.TemporaryDirectory() as tmp:
  u=Path(tmp)/'u';w=Path(tmp)/'w';u.mkdir();w.mkdir();path=u/name;path.write_bytes(old)
  broken={'value':False}
  def snapshot(n,m):
   if broken['value']:
    if problem!='wrong':raise ValueError(problem)
    return {'LoadState':'loaded','FragmentPath':str(path),'DropInPaths':''}
   return {'LoadState':'masked' if path.is_symlink() else 'loaded','FragmentPath':str(path),'DropInPaths':''}
  fence_snapshot_admit=snapshot
  def reload(*a,**k):broken['value']=True
  subprocess.run=reload
  f=UnitFence(str(u),str(w),name,binding,digest,{name},os.getuid())
  reject(f.install_mask);assert path.is_symlink() and f.load()['phase']=='prepared'
  f.close()
`
	cmd := exec.Command("python3", "-c", program)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("unit fence: %v\n%s", err, out)
	}
}
