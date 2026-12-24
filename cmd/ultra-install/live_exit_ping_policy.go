package main

// The installed artifacts already implement exit-ping. This worker changes
// only the spec, never an executable, unit, certificate or database file.
const livePingPolicyProgram = replacementPingInstallerDefinitions + `import os,sys,json,stat,hashlib,subprocess,fcntl,tempfile,ipaddress,time,pwd,re,uuid,socket,struct
from pathlib import Path
def need(ok,code):
 if not ok:raise ValueError(code)
def sha(data):return hashlib.sha256(data).hexdigest()
def sha_file(p):
 h=hashlib.sha256()
 with p.open('rb') as f:
  for chunk in iter(lambda:f.read(65536),b''):h.update(chunk)
 return h.hexdigest()
def run(args,timeout=5,data=None):
 q=subprocess.run(args,input=data,capture_output=True,timeout=timeout)
 need(q.returncode==0,'command_failed');return q.stdout
def rootpath(p):
 p=Path(p)
 for a in [p,*p.parents]:
  s=a.lstat();need(s.st_uid==0 and not stat.S_ISLNK(s.st_mode) and not s.st_mode&0o022,'untrusted_path')
 return p
def private(p,directory=False):
 p=rootpath(p);s=p.stat()
 need((stat.S_ISDIR if directory else stat.S_ISREG)(s.st_mode) and not s.st_mode&0o077,'untrusted_private_path');return p
def syncdir(p):
 fd=os.open(p,os.O_RDONLY|os.O_DIRECTORY);os.fsync(fd);os.close(fd)
def atomic(p,data,uid=0,gid=0,mode=0o600):
 fd,name=tempfile.mkstemp(prefix='.ultra-live-ping-',dir=p.parent)
 try:
  with os.fdopen(fd,'wb') as f:
   os.fchown(f.fileno(),uid,gid);os.fchmod(f.fileno(),mode);f.write(data);f.flush();os.fsync(f.fileno())
  os.replace(name,p);syncdir(p.parent)
 finally:
  if os.path.lexists(name):os.unlink(name)
def fsync_path(p):
 with p.open('rb') as f:os.fsync(f.fileno())
def encode(v):return json.dumps(v,sort_keys=True,separators=(',',':')).encode()
SPEC=Path('/etc/ultra-relay/spec.json');BIN=Path('/usr/local/bin/ultra-relay')
BASE=Path('/var/lib/ultra-live-exit-ping');UNIT='ultra-relay.service'
def props(unit,*keys):
 raw=run(['systemctl','show',*[x for k in keys for x in ('-p',k)],unit]).decode()
 return dict(line.split('=',1) for line in raw.splitlines() if '=' in line)
def running(binary,unit=UNIT):
 s=props(unit,'MainPID','ActiveState','SubState','Job');pid=int(s.get('MainPID','0'))
 need(pid>1 and s.get('ActiveState')=='active' and s.get('SubState')=='running' and not s.get('Job'),'service_not_ready')
 p=Path('/proc')/str(pid);need((p/'exe').samefile(binary),'running_artifact_changed')
 if unit==UNIT:
  argv=(p/'cmdline').read_bytes().split(b'\0')[:-1]
  b=os.fsencode(binary);spec=os.fsencode(SPEC)
  need(argv in ([b,b'-spec',spec],[b,b'-require-provider-pool-quota',b'-spec',spec]),'relay_command_changed')
 return pid
def assert_relay_command():
 s=props(UNIT,'ExecStart','FragmentPath');entry=s.get('ExecStart','')
 plain=str(BIN)+' -spec '+str(SPEC);managed=str(BIN)+' -require-provider-pool-quota -spec '+str(SPEC)
 need(s.get('FragmentPath')=='/etc/systemd/system/ultra-relay.service' and entry.count('argv[]=')==1 and ('argv[]='+plain+' ;' in entry or 'argv[]='+managed+' ;' in entry),'relay_unit_changed')
def host(r):
 addresses=json.loads(run(['ip','-j','address','show']))
 need(ipaddress.ip_address(r['address']) in {ipaddress.ip_address(a['local']) for i in addresses for a in i.get('addr_info',[])},'host_address_changed')
def live(r):
 host(r)
 owner=pwd.getpwnam('ultra-relay');rootpath(SPEC.parent.parent)
 for p,test in ((SPEC.parent,stat.S_ISDIR),(SPEC,stat.S_ISREG)):
  s=p.lstat();need(test(s.st_mode) and s.st_uid in (0,owner.pw_uid) and not s.st_mode&0o077,'spec_path_untrusted')
 f=os.open(SPEC,os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW)
 with os.fdopen(f,'rb') as stream:
  s=os.fstat(stream.fileno());need(stat.S_ISREG(s.st_mode) and s.st_uid in (0,owner.pw_uid) and s.st_nlink==1 and s.st_size<=1048576 and not s.st_mode&0o077,'spec_file_untrusted');raw=stream.read(1048577)
 j=json.loads(raw);need(j.get('role')==r['role'],'spec_role_changed')
 if r['role']=='exit':
  need(j.get('exit',{}).get('tunnel_uuid')==r['tunnel_uuid'] and j.get('vless_port')==r['port'],'exit_identity_changed')
  if r['pin']:
   path=j.get('exit_cert',{}).get('cert_file');need(path=='/etc/ultra-relay/fullchain.pem','exit_certificate_path_changed')
   need(sha(run(['openssl','x509','-in',path,'-outform','DER']))==r['pin'],'exit_certificate_changed')
 else:need(j.get('happ_provider_id')==r['provider'],'provider_changed')
 p=rootpath(BIN);need(p.is_file(),'relay_binary_untrusted')
 actual=sha_file(p)
 if r.get('binary'):need(actual==r['binary'],'relay_binary_changed')
 return raw,j,[s.st_uid,s.st_gid,stat.S_IMODE(s.st_mode)],actual
def policy(j):return (j.get('exit_ping',False),j.get('happ_exit_ping',False))
def observe_host(r):
 raw,j,meta,binary=live(r);assert_relay_command();running(BIN)
 if r['role']=='bridge':
  verify_current_installer(r['installer'],r['installer_sha'])
  if r['bot']:running(rootpath('/usr/local/bin/ultra-bot'),'ultra-bot.service')
 return {'spec':sha(raw),'binary':binary,'exit_ping':policy(j)[0],'happ_exit_ping':policy(j)[1]}
def install_spec(data,meta):
 atomic(SPEC,data,*meta)
def restart(unit):
 # Timing out systemctl does not cancel an accepted manager job. A later
 # rollback submits its own ordered restart and verifies the new PID.
 run(['systemctl','restart',unit],195)
def settled(r,expected):
 if r['role']!='bridge':return
 started=time.time_ns()
 if r['bot']:
  restart('ultra-bot.service')
  p=Path('/var/lib/ultra-bot/subscriptions.json')
 deadline=time.monotonic()+65
 while time.monotonic()<deadline:
  try:
   run([r['installer'],'replacement-exit-ping-lease',r['binding'],'ready'],29)
   if not r['bot']:return
   s=p.lstat();need(stat.S_ISREG(s.st_mode) and (s.st_uid==0 or s.st_uid==pwd.getpwnam('ultra-bot').pw_uid) and not s.st_mode&0o077 and s.st_size<32*1024*1024,'cache_untrusted')
   if s.st_mtime_ns>=started:
    with os.fdopen(os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'rb') as f:
     observed=os.fstat(f.fileno());need(observed.st_ino==s.st_ino and observed.st_dev==s.st_dev and observed.st_size==s.st_size,'cache_replaced');cache=json.load(f)
    keys=('providerid','ping-type','check-url-via-proxy')
    want=(r['provider'],'proxy-head','http://192.0.2.254/generate_204') if expected else ('','','')
    entries=cache.get('entries',{})
    if cache.get('version')==1 and cache.get('happ_exit_ping',False) is expected and (entries or not expected) and all(tuple(entry.get('headers',{}).get(k,'') for k in keys)==want for entry in entries.values()):
     running(rootpath('/usr/local/bin/ultra-bot'),'ultra-bot.service');return
  except (ValueError,OSError,KeyError,subprocess.TimeoutExpired):pass
  time.sleep(.5)
 raise ValueError('bridge_or_cache_not_ready')
def ready_spec(r,data,meta,expected):
 assert_relay_command()
 check=Path(tempfile.mkdtemp(prefix='ultra-live-ping-check-',dir='/run'))
 try:
  path=check/'spec.json';atomic(path,data);run([str(BIN),'-spec',str(path),'-check'],30)
 finally:
  if os.path.lexists(check/'spec.json'):(check/'spec.json').unlink()
  check.rmdir()
 # Stop synchronously before swapping bytes. A pending restart never races
 # a spec rename; rollback repeats the same stop even if a reply was lost.
 mutation_admission(r)
 run(['systemctl','stop',UNIT],100)
 s=props(UNIT,'ActiveState','MainPID','Job');need(s.get('ActiveState') in ('inactive','failed') and s.get('MainPID')=='0' and not s.get('Job'),'relay_stop_unverified')
 install_spec(data,meta);run(['systemctl','start',UNIT],100);running(BIN);settled(r,expected)
 actual,_,attrs,_=live(r);need(actual==data and attrs==meta,'live_spec_mismatch')
def lease_release(r,mutate=False):
 need(r['role']=='bridge' and str(uuid.uuid5(uuid.NAMESPACE_OID,r['binding']))==r['lease_id'],'lease_binding_changed');host(r)
 with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as s:
  s.settimeout(12);s.connect('/run/ultra-ansible/controller.sock')
  need(struct.unpack('3i',s.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))[1]==0,'lease_peer_untrusted')
  action='live-ping-release' if mutate else 'live-ping-release-status'
  s.sendall(encode({'action':action,'id':r['lease_id']})+b'\n')
  with s.makefile('rb') as f:reply=json.loads(f.readline(65536))
 state=reply.get('state');need(not reply.get('code') and state in ('owned','pending','released','unowned'),'lease_outcome_unavailable')
 return state
def exclusive_admission(r):
 need(r['role']=='bridge' and str(uuid.uuid5(uuid.NAMESPACE_OID,r['binding']))==r['lease_id'],'lease_binding_changed');host(r)
 with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as s:
  s.settimeout(12);s.connect('/run/ultra-ansible/controller.sock')
  need(struct.unpack('3i',s.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))[1]==0,'lease_peer_untrusted')
  s.sendall(encode({'action':'live-ping-exclusive-admission-v2','id':r['lease_id']})+b'\n')
  with s.makefile('rb') as f:reply=json.loads(f.readline(65536))
 need(not reply.get('code') and reply.get('state')=='exclusive-admission-v2','live_ping_legacy_dispatch_exclusion_unverified')
 return reply['state']
def mutation_admission(r):
 # Exits have no authenticated local source of the bridge admission contract.
 # Do not infer authorization from a frozen request or an earlier CLI check.
 need(r['role']=='bridge','live_ping_exit_dispatch_exclusion_unverified')
 exclusive_admission(r)
def operation(d,r,action):
 # Recheck in the actual worker, under worker.lock after generation fencing.
 # A submission-time check cannot authorize a delayed systemd invocation.
 mutation_admission(r)
 if action in ('acquire','release'):
  if action=='release':
   need(lease_release(r,True)=='released','lease_release_unverified');return
  need(r['role']=='bridge','lease_wrong_host');host(r)
  installer=r['installer'];verify_current_installer(installer,r['installer_sha'])
  run([installer,'replacement-exit-ping-lease',r['binding'],action],30)
  if action=='acquire':need(json.loads(private('/var/lib/ultra-ansible/lifecycle.json').read_bytes())=={'id':r['lease_id'],'phase':'applying'},'lease_not_owned')
  return
 raw,j,meta,_=live(r);backup=d/'prior-spec';record=d/'prior.json';staged=d/'staged.json'
 if action=='restore' and not os.path.lexists(record):
  need(sha(raw)==r['spec'],'original_spec_unverified');running(BIN);return
 if r['role']=='bridge':
  verify_current_installer(r['installer'],r['installer_sha'])
  p=private('/var/lib/ultra-ansible/lifecycle.json')
  need(json.loads(p.read_bytes())=={'id':r['lease_id'],'phase':'applying'},'lease_not_owned')
 if action=='stage':
  assert_relay_command();running(BIN);need(sha(raw)==r['spec'] and not policy(j)[1],'stage_baseline_changed')
  if r['role']=='bridge':need(policy(j)==(False,False),'unexpected_bridge_baseline')
  # Persist backup and expected candidate before touching the live spec.
  candidate=raw if policy(j)==(True,False) else encode(dict(j,exit_ping=True,happ_exit_ping=False))
  need(not os.path.lexists(record) and not os.path.lexists(backup),'stage_backup_exists')
  atomic(backup,raw);atomic(record,encode({'original':sha(raw),'stage':sha(candidate),'attrs':meta}))
  if candidate!=raw:ready_spec(r,candidate,meta,False)
  else:running(BIN)
  atomic(staged,encode({'spec':sha(candidate)}));return
 prior=json.loads(private(record).read_bytes());old=private(backup).read_bytes()
 need(sha(old)==prior['original']==r['spec'] and prior['attrs']==meta,'backup_changed')
 baseline=json.loads(old);candidate=old if policy(baseline)==(True,False) else encode(dict(baseline,exit_ping=True,happ_exit_ping=False))
 need(sha(candidate)==prior['stage'],'stage_record_changed')
 published=encode(dict(json.loads(candidate),happ_exit_ping=True))
 if action=='publish':
  need(r['role']=='bridge' and sha(raw)==prior['stage'] and json.loads(private(staged).read_bytes())=={'spec':sha(raw)},'publication_stage_changed')
  ready_spec(r,published,meta,True);atomic(d/'published.json',encode({'spec':sha(published)}));return
 need(action=='restore' and sha(raw) in ({sha(old),sha(candidate),sha(published)} if r['role']=='bridge' else {sha(old),sha(candidate)}),'restore_would_clobber_foreign_spec')
 # Even exact old bytes do not prove that systemd loaded them.
 if candidate!=old or raw!=old:ready_spec(r,old,meta,False)
 else:running(BIN)
def main():
 need(os.geteuid()==0,'root_required')
 mode,binding,action=sys.argv[1:4];need(re.fullmatch('[a-f0-9]{64}',binding),'invalid_binding')
 need(action in ('acquire','stage','publish','restore','release'),'invalid_action')
 d=BASE/binding;unit='ultra-live-exit-ping-'+action+'-'+binding+'.service'
 if mode=='observe-host':
  r=json.load(sys.stdin);print(json.dumps(observe_host(r)));return
 if mode=='lease-status':
  r=json.load(sys.stdin);need(r['binding']==binding,'binding_changed')
  print(json.dumps({'binding':binding,'state':lease_release(r)}));return
 if mode=='exclusive-admission':
  r=json.load(sys.stdin);need(r['binding']==binding,'binding_changed')
  print(json.dumps({'binding':binding,'state':exclusive_admission(r)}));return
 if mode in ('verify-stage','verify-published'):
  r=json.load(sys.stdin);need(r['binding']==binding,'binding_changed');private(d,True)
  need(private(d/'request.json').read_bytes()==encode(r),'request_changed')
  a=observe_host(r)
  expected=mode=='verify-published';record='published.json' if expected else 'staged.json'
  need(a['exit_ping'] is True and a['happ_exit_ping'] is expected and json.loads(private(d/record).read_bytes())=={'spec':a['spec']},'staged_spec_changed')
  print(json.dumps({'binding':binding,'state':'succeeded'}));return
 if mode=='submit':
  r=json.load(sys.stdin);need(r['binding']==binding,'binding_changed')
  mutation_admission(r)
  rootpath(BASE.parent);BASE.mkdir(mode=0o700,exist_ok=True);private(BASE,True)
  d.mkdir(mode=0o700,exist_ok=True);private(d,True);syncdir(BASE.parent);syncdir(BASE)
  # The SSH front end may be lost before or during systemd-run. Status and
  # cancellation share its lock; every future submit checks its tombstone.
  fd=lock(d,action);fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
  need(not os.path.lexists(d/('cancel-'+action)),'submission_cancelled')
  request=d/'request.json';worker=d/'worker.py';intent=d/('intent-'+action)
  if os.path.lexists(request):need(private(request).read_bytes()==encode(r),'request_changed')
  else:atomic(request,encode(r))
  if not os.path.lexists(worker):atomic(worker,worker_source)
  else:need(private(worker).read_bytes()==worker_source,'worker_changed')
  need(not os.path.lexists(intent),'submission_already_attempted')
  fsync_path(worker);fsync_path(request);syncdir(d)
  generation=uuid.uuid4().hex;atomic(intent,generation.encode())
  subprocess.run(['systemd-run','--quiet','--collect','--unit='+unit,'--property=Type=exec','--property=RuntimeMaxSec=420','--property=TimeoutStopSec=10','--property=KillMode=control-group','/usr/bin/python3',str(worker),'worker',binding,action,generation],capture_output=True,timeout=20,pass_fds=(fd,),check=True)
  print(json.dumps({'binding':binding,'state':'submitted'}));return
 if mode in ('cancel','status','retry'):
  if mode=='cancel':
   rootpath(BASE.parent);BASE.mkdir(mode=0o700,exist_ok=True);private(BASE,True);d.mkdir(mode=0o700,exist_ok=True);private(d,True);syncdir(BASE.parent);syncdir(BASE);atomic(d/('cancel-'+action),b'1')
  elif not os.path.lexists(d):print(json.dumps({'binding':binding,'state':'absent'}));return
  private(d,True)
  if mode!='status' or os.path.lexists(d/('submit-'+action+'.lock')):
   fd=lock(d,action,create=mode!='status')
   try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
   except BlockingIOError:print(json.dumps({'binding':binding,'state':'running'}));return
  q=subprocess.run(['systemctl','show','-p','LoadState','-p','ActiveState','-p','Job',unit],capture_output=True,timeout=5)
  s=dict(line.split('=',1) for line in q.stdout.decode().splitlines() if '=' in line)
  need(s.get('LoadState') in ('loaded','not-found'),'unit_state_unknown')
  if s.get('Job') or s.get('ActiveState') in ('active','activating','deactivating','reloading'):
   print(json.dumps({'binding':binding,'state':'running'}));return
  need(s.get('ActiveState') in ('inactive','failed'),'unit_state_unknown')
  p=d/('result-'+action);result=json.loads(private(p).read_bytes()) if os.path.lexists(p) else {'binding':binding,'state':'absent'}
  if mode=='retry':
   need(action in ('restore','release'),'retry_not_permitted')
   fd2=worker_lock(d)
   try:fcntl.flock(fd2,fcntl.LOCK_EX|fcntl.LOCK_NB)
   except BlockingIOError:print(json.dumps({'binding':binding,'state':'running'}));return
   if result['state']!='succeeded':
    for entry in (p,d/('intent-'+action)):
     if os.path.lexists(entry):private(entry).unlink()
    syncdir(d)
  result['fenced']=os.path.lexists(d/('cancel-'+action));print(json.dumps(result));return
 need(mode=='worker','invalid_mode');private(d,True)
 r=json.loads(private(d/'request.json').read_bytes());need(r['binding']==binding,'binding_changed')
 fd=worker_lock(d);fcntl.flock(fd,fcntl.LOCK_EX)
 need(private(d/('intent-'+action)).read_text()==sys.argv[4] and not os.path.lexists(d/('cancel-'+action)),'submission_cancelled_or_superseded')
 p=d/('result-'+action);need(not os.path.lexists(p),'worker_already_started')
 atomic(p,encode({'binding':binding,'state':'applying'}))
 try:
  need(not os.path.lexists(d/('cancel-'+action)),'submission_cancelled');operation(d,r,action)
  atomic(p,encode({'binding':binding,'state':'succeeded'}))
 except Exception:
  atomic(p,encode({'binding':binding,'state':'failed'}));raise
def lock(d,action,create=True):
 return os.open(d/('submit-'+action+'.lock'),(os.O_CREAT if create else 0)|os.O_RDWR|os.O_NOFOLLOW,0o600)
def worker_lock(d):
 return os.open(d/'worker.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
if __name__=='__main__':
 try:main()
 except BaseException:
  print('live_exit_ping_remote_failed',file=sys.stderr);sys.exit(1)
`
