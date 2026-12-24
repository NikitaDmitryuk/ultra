package main

// This component is not connected to replacement or bootstrap. Callers must
// establish exclusive operator control, authenticated ownership and scope,
// trustworthy directories, and protected-path isolation before using it.
const replacementUnitFenceDefinitions = replacementFenceSnapshotDefinitions + `
class UnitFence:
 def __init__(self,units,work,name,binding,old_digest,managed,owner=0,checkpoint=lambda label:None):
  if not re.fullmatch(r'ultra-[A-Za-z0-9_.@-]+\.(?:service|socket|timer|path)',name) or name not in managed or name in ('ultra-db-tunnel.service','ultra-postgres-replica.service'):raise ValueError('fence_scope_invalid')
  if not re.fullmatch(r'[a-f0-9]{64}',binding) or not re.fullmatch(r'[a-f0-9]{64}',old_digest):raise ValueError('fence_scope_invalid')
  self.name=name;self.binding=binding;self.old_digest=old_digest;self.managed=managed;self.owner=owner;self.checkpoint=checkpoint;self.unitpath=os.path.join(units,name)
  if not os.path.isabs(units) or os.path.normpath(units)!=units:raise ValueError('fence_directory_invalid')
  self.u=os.open(units,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
  try:
   self.w=os.open(work,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
   for fd in (self.u,self.w):
    s=os.fstat(fd)
    if s.st_uid!=owner or s.st_mode&0o022:raise ValueError('fence_directory_invalid')
   fcntl.flock(self.w,fcntl.LOCK_EX|fcntl.LOCK_NB)
  except BaseException:
   if hasattr(self,'w'):os.close(self.w)
   os.close(self.u);raise
  self.record=name+'.json';self.mask='.'+name+'.mask';self.new='.'+name+'.new'
 def close(self):os.close(self.w);os.close(self.u)
 def identity(self,fd,name):
  try:s=os.stat(name,dir_fd=fd,follow_symlinks=False)
  except FileNotFoundError:return None
  return [s.st_dev,s.st_ino]
 def verify_file(self,fd,name,identity,digest):
  f=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=fd)
  try:
   s=os.fstat(f)
   if [s.st_dev,s.st_ino]!=identity or not stat.S_ISREG(s.st_mode) or s.st_uid!=self.owner or s.st_mode&0o022 or s.st_nlink!=1 or s.st_size>1048576:raise ValueError('fence_file_changed')
   with os.fdopen(f,'rb') as file:
    f=None
    if hashlib.sha256(file.read(1048577)).hexdigest()!=digest:raise ValueError('fence_file_changed')
  finally:
   if f is not None:os.close(f)
 def verify_mask(self,fd,name,identity):
  s=os.stat(name,dir_fd=fd,follow_symlinks=False)
  if [s.st_dev,s.st_ino]!=identity or not stat.S_ISLNK(s.st_mode) or s.st_uid!=self.owner or os.readlink(name,dir_fd=fd)!='/dev/null':raise ValueError('fence_mask_changed')
 def save(self,r):
  tmp='.'+self.record+'.tmp'
  data=json.dumps(r,sort_keys=True,separators=(',',':')).encode()
  fd=os.open(tmp,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=self.w)
  with os.fdopen(fd,'wb') as f:f.write(data);f.flush();os.fsync(f.fileno())
  self.checkpoint('record-file')
  os.replace(tmp,self.record,src_dir_fd=self.w,dst_dir_fd=self.w);os.fsync(self.w)
  self.checkpoint('record-directory')
 def load(self):
  try:fd=os.open(self.record,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=self.w)
  except FileNotFoundError:return None
  with os.fdopen(fd,'rb') as f:
   s=os.fstat(f.fileno())
   if not stat.S_ISREG(s.st_mode) or s.st_uid!=self.owner or stat.S_IMODE(s.st_mode)!=0o600 or s.st_nlink!=1 or s.st_size>8192:raise ValueError('fence_record_invalid')
   try:r=json.load(f)
   except (ValueError,UnicodeError):raise ValueError('fence_record_invalid') from None
  if not isinstance(r,dict) or set(r)!={'binding','name','old_digest','old','mask','phase','new','new_digest'} or r['binding']!=self.binding or r['name']!=self.name or r['old_digest']!=self.old_digest or r['phase'] not in ('prepared','masked','handoff','installed'):raise ValueError('fence_record_invalid')
  def ident(x):return isinstance(x,list) and len(x)==2 and all(type(i)==int and i>0 for i in x)
  if not ident(r['old']) or not ident(r['mask']) or (r['phase'] in ('prepared','masked') and (r['new'] is not None or r['new_digest'] is not None)) or (r['phase'] in ('handoff','installed') and (not ident(r['new']) or not isinstance(r['new_digest'],str) or not re.fullmatch(r'[a-f0-9]{64}',r['new_digest']))):raise ValueError('fence_record_invalid')
  return r
 def reload(self):
  subprocess.run(['systemctl','daemon-reload'],check=True,capture_output=True,timeout=30)
  self.checkpoint('reload')
 def effective(self,masked):
  s=fence_snapshot_admit(self.name,self.managed)
  if s['FragmentPath']!=self.unitpath or s['DropInPaths']:raise ValueError('fence_effective_fragment_invalid')
  if masked and s['LoadState']!='masked':raise ValueError('fence_mask_not_effective')
  if not masked and s['LoadState']!='loaded':raise ValueError('fence_new_unit_not_effective')
 def install_mask(self):
  r=self.load()
  if r is None:
   if self.identity(self.u,self.mask) is not None or self.identity(self.w,'.'+self.record+'.tmp') is not None:raise ValueError('fence_orphan')
   self.effective(False)
   old=self.identity(self.u,self.name)
   if old is None:raise ValueError('fence_old_unit_missing')
   self.verify_file(self.u,self.name,old,self.old_digest)
   os.symlink('/dev/null',self.mask,dir_fd=self.u);os.fsync(self.u)
   self.checkpoint('mask-stage')
   r={'binding':self.binding,'name':self.name,'old_digest':self.old_digest,'old':old,'mask':self.identity(self.u,self.mask),'phase':'prepared','new':None,'new_digest':None}
   self.save(r)
  if r['phase'] not in ('prepared','masked'):raise ValueError('fence_phase_invalid')
  current=self.identity(self.u,self.name)
  if current==r['old'] and r['phase']=='prepared':
   self.verify_file(self.u,self.name,r['old'],self.old_digest)
   self.verify_mask(self.u,self.mask,r['mask'])
   self.effective(False)
   os.replace(self.mask,self.name,src_dir_fd=self.u,dst_dir_fd=self.u);os.fsync(self.u)
   self.checkpoint('mask-rename')
  self.verify_mask(self.u,self.name,r['mask'])
  self.reload();self.effective(True);self.verify_mask(self.u,self.name,r['mask'])
  if r['phase']=='prepared':r['phase']='masked';self.save(r)
  return r
 def handoff(self,content):
  if not isinstance(content,bytes) or not content or len(content)>1048576:raise ValueError('fence_new_unit_invalid')
  digest=hashlib.sha256(content).hexdigest();r=self.load()
  if r is None or r['phase'] not in ('masked','handoff','installed'):raise ValueError('fence_phase_invalid')
  if r['phase']=='masked':
   self.verify_mask(self.u,self.name,r['mask']);self.reload();self.effective(True)
   if self.identity(self.u,self.new) is not None:raise ValueError('fence_orphan')
   fd=os.open(self.new,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o644,dir_fd=self.u)
   with os.fdopen(fd,'wb') as f:os.fchmod(f.fileno(),0o644);f.write(content);f.flush();os.fsync(f.fileno())
   os.fsync(self.u);self.checkpoint('new-stage')
   r.update(phase='handoff',new=self.identity(self.u,self.new),new_digest=digest);self.save(r)
  if r['new_digest']!=digest:raise ValueError('fence_new_unit_changed')
  current=self.identity(self.u,self.name)
  if current==r['mask'] and r['phase']=='handoff':
   self.verify_mask(self.u,self.name,r['mask']);self.verify_file(self.u,self.new,r['new'],digest)
   self.reload();self.effective(True);self.verify_mask(self.u,self.name,r['mask'])
   os.replace(self.new,self.name,src_dir_fd=self.u,dst_dir_fd=self.u);os.fsync(self.u);self.checkpoint('new-rename')
  self.verify_file(self.u,self.name,r['new'],digest)
  self.reload();self.effective(False);self.verify_file(self.u,self.name,r['new'],digest)
  if r['phase']=='handoff':r['phase']='installed';self.save(r)
  return r
`
