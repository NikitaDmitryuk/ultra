package main

// The connection is new and non-multiplexed. Only its own ancestry/session and
// the independently resolved dedicated tunnel UID and known OS daemons are exempt.
// Unknown sessions are never signalled by this read-only gate.
const replacementSessionCensusDefinitions = `import os,sys,json,pwd,subprocess,re,time,stat
from pathlib import Path
def gate_error(code,pid=None,row=None):
 error=ValueError(code)
 if row is not None:
  def name(arg):
   value=os.path.basename(arg)
   return value if re.fullmatch(r'[A-Za-z0-9_.()+-]{1,64}',value) else '[redacted]'
  command=row['argv'][0].split()[0].rstrip(':') if row['argv'] else ''
  scripts=[name(arg) for arg in row['argv'][1:] if arg.startswith('/') and arg.endswith(('.py','.sh'))]
  groups=[group if re.fullmatch(r'/(?:system\.slice/[A-Za-z][A-Za-z0-9_-]*\.(?:service|scope)|user\.slice/user-[0-9]+\.slice/(?:user@[0-9]+\.service/init\.scope|session-[0-9]+\.scope))',group) else '[redacted]' for group in row.get('cgroups',[])[:8]]
  error.offender={'pid':pid,'ppid':row['ppid'],'sid':row['sid'],'comm':name(row['comm']),'argv_basenames':[name(command)]+scripts[:7],'cgroups':groups}
 raise error
def is_ssh(row):
 return row['comm'].startswith('sshd') or any(os.path.basename(x).startswith('sshd') for x in row['argv'])
def shared_ssh_listener(row):
 return row['comm']=='sshd' and row['ppid']==1 and any('[listener]' in x or ': listener' in x for x in row['argv'])
def preauth_ssh(pid,row,rows):
 if row['comm']!='sshd-session' or row['argv']!=['sshd-session: unknown [priv]'] or row.get('loginuid')==0 or row.get('login_scope',False):return False
 children=[child for child in rows.values() if child['ppid']==pid]
 return bool(children) and all(child['comm']=='sshd-auth' and child['uids'] and 0 not in child['uids'] and child['argv']==['sshd-auth: unknown [net]'] for child in children)
def trusted_ssh_executable(pid,role):
 # Titles and comm are mutable: prove the kernel executable is the installed,
 # root-owned OpenSSH binary. Missing/unknown metadata never earns exemption.
 paths={'sshd':('/usr/sbin/sshd','/usr/bin/sshd'),
  'sshd-session':('/usr/lib/openssh/sshd-session','/usr/libexec/openssh/sshd-session','/usr/libexec/sshd-session','/usr/lib/ssh/sshd-session'),
  'sshd-auth':('/usr/lib/openssh/sshd-auth','/usr/libexec/openssh/sshd-auth','/usr/libexec/sshd-auth','/usr/lib/ssh/sshd-auth')}
 try:
  target=os.readlink('/proc/'+str(pid)+'/exe')
  if target not in paths.get(role,()):return False
  path=Path(target)
  for part in (path,)+tuple(path.parents):
   st=part.lstat()
   if stat.S_ISLNK(st.st_mode) or st.st_uid!=0 or st.st_mode&0o022:return False
  st=path.stat();actual=os.stat('/proc/'+str(pid)+'/exe')
  return stat.S_ISREG(st.st_mode) and bool(st.st_mode&0o111) and (st.st_dev,st.st_ino)==(actual.st_dev,actual.st_ino)
 except (OSError,ValueError):return False

def modern_preauth_processes(rows):
 # OpenSSH 10 sets accepted before banner exchange and session-auth before
 # dropping privileges. Neither title is an authenticated session. Admit only
 # the complete verified preauth tree; never a named user's persistent [priv].
 allowed=set()
 def clean(row,group):
  return row.get('loginuid')==4294967295 and row.get('login_scope') is False and row.get('cgroups')==[group]
 for pid,row in rows.items():
  if row['comm']!='sshd-session' or row['argv']!=['sshd-session: [accepted]'] or row['uids']!=[0]*4 or row.get('ssh_executable') is not True or row['sid']!=pid:continue
  parent=rows.get(row['ppid'])
  if not parent or not shared_ssh_listener(parent) or parent['uids']!=[0]*4 or parent.get('ssh_executable') is not True:continue
  groups=parent.get('cgroups',[])
  if len(groups)!=1 or groups[0] not in ('/system.slice/ssh.service','/system.slice/sshd.service'):continue
  group=groups[0]
  if not clean(row,group):continue
  tree={pid};valid=True
  for _ in range(len(rows)+1):
   added=False
   for child,candidate in rows.items():
    if child in tree or (candidate['ppid'] not in tree and candidate['sid']!=pid):continue
    # The auth binary is the only permitted descendant, directly under monitor.
    if candidate['ppid']!=pid or candidate['comm']!='sshd-auth' or candidate['argv'] not in (['sshd-auth: [session-auth]'],['sshd-auth: [session-auth early]']) or candidate.get('ssh_executable') is not True or not clean(candidate,group) or candidate['sid']!=pid:valid=False;break
    tree.add(child);added=True
   if not valid or not added:break
  if valid:allowed.update(tree)
 return allowed
def os_service(row):
 # Match the complete observed command, never a basename or cgroup alone.
 groups=row.get('cgroups',[])
 if '/system.slice/chrony.service' in groups and row['comm']=='chronyd-starter' and row['argv']==['/bin/sh','/usr/lib/systemd/scripts/chronyd-starter.sh','-n','-F','1']:return True
 if '/system.slice/networkd-dispatcher.service' in groups and row['comm']=='networkd-dispat' and row['argv']==['/usr/bin/python3','/usr/bin/networkd-dispatcher','--run-startup-triggers']:return True
 if '/user.slice/user-0.slice/user@0.service/init.scope' in groups:
  return (row['comm']=='systemd' and row['argv']==['/usr/lib/systemd/systemd','--user']) or (row['comm']=='(sd-pam)' and row['argv']==['(sd-pam)'])
 return False
def root_helper(row):
 for arg in row['argv']:
  name=os.path.basename(arg)
  if name in ('sh','bash','dash','zsh','ksh','fish','perl','ruby','node','nodejs','busybox','ansible-playbook','ansible.cli.playbook','ultra-install','manual-deploy.py') or name.startswith(('python','ultra-install-linux-','AnsiballZ_')):return True
 return False
def session_blockers(rows,self_pid,tunnel_uid=None,ssh_only=False):
 if self_pid not in rows:gate_error('replacement_session_census_unavailable')
 ancestors=set();pid=self_pid
 while pid:
  if pid in ancestors or pid not in rows:gate_error('replacement_session_census_unavailable')
  ancestors.add(pid);pid=rows[pid]['ppid']
 sid=rows[self_pid]['sid']
 if sid<=1 or sid not in ancestors or sid not in rows:gate_error('replacement_helper_session_unisolated')
 # An sshd session child may lead this command's SID. A shared listener is
 # not a per-connection boundary and cannot exempt all sibling connections.
 leader=' '.join(rows[sid]['argv'])
 if is_ssh(rows[sid]) and ('[listener]' in leader or ': listener' in leader):gate_error('replacement_helper_session_unisolated')
 allowed=set(ancestors)|modern_preauth_processes(rows)
 if tunnel_uid is not None:
  if tunnel_uid<=0:gate_error('replacement_tunnel_uid_unavailable')
  for pid,row in rows.items():
   # Use actual kernel UIDs, never the displayed SSH username or argv text.
   if row['uids'] and all(uid==tunnel_uid for uid in row['uids']):
    allowed.add(pid);parent=row['ppid'];chain=set()
    while parent and parent not in ancestors:
     if parent in chain or parent not in rows:break
     chain.add(parent)
     if not is_ssh(rows[parent]):break
     allowed.add(parent);parent=rows[parent]['ppid']
 blockers=[]
 for pid,row in rows.items():
  if pid in allowed or row['sid']==sid or 0 not in row['uids']:continue
  if shared_ssh_listener(row) or preauth_ssh(pid,row,rows) or os_service(row):continue
  if is_ssh(row) or row.get('loginuid')==0 or row.get('login_scope',False):blockers.append(('replacement_other_root_ssh_session',pid,row))
  elif not ssh_only and root_helper(row):blockers.append(('replacement_unknown_root_helper',pid,row))
 return blockers
def validate_sessions(rows,self_pid,tunnel_uid=None):
 for code,pid,row in session_blockers(rows,self_pid,tunnel_uid):gate_error(code,pid,row)
 return True
def read_sessions():
 rows={}
 try:
  for d in Path('/proc').iterdir():
   if not d.name.isdigit():continue
   try:
    raw=(d/'stat').read_text();_,rest=raw.rsplit(') ',1);fields=rest.split()
    uid=next(x for x in (d/'status').read_text().splitlines() if x.startswith('Uid:'))
    argv=[x.decode(errors='replace') for x in (d/'cmdline').read_bytes().split(b'\0') if x]
    loginuid=int((d/'loginuid').read_text().strip())
    cgroups=[line.split(':',2)[2] for line in (d/'cgroup').read_text().splitlines()]
    login_scope=any(re.search(r'/session-[^/\n]+\.scope(?:/|$)',group) for group in cgroups)
    comm=raw.split('(',1)[1].rsplit(') ',1)[0]
    executable=trusted_ssh_executable(int(d.name),comm) if comm in ('sshd','sshd-session','sshd-auth') else False
    rows[int(d.name)]={'ssh_executable':executable,'ppid':int(fields[1]),'start':fields[19],'sid':int(fields[3]),'uids':[int(x) for x in uid.split()[1:]],'comm':raw.split('(',1)[1].rsplit(') ',1)[0],'argv':argv,'loginuid':loginuid,'login_scope':login_scope,'cgroups':cgroups}
   except (FileNotFoundError,ProcessLookupError):continue
 except Exception:gate_error('replacement_session_census_unavailable')
 return rows
def require_sessions_quiescent(self_pid,tunnel_uid=None,ssh_only=False):
 # Waiting never authorizes a session, changes configuration or signals it.
 # One deadline covers PAM scopes, old/new OpenSSH layouts and PID churn.
 deadline=time.monotonic()+40
 tracked={};sids=set();scopes=set();latest=None
 def identity(pid,row):return row.get('start',str(pid))
 def remember(rows,seed=None):
  if seed is not None:
   # Climb only per-connection SSH ancestors, never the shared listener.
   pid=seed
   while pid in rows:
    parent=rows[pid]['ppid']
    if parent in own_ancestry or parent not in rows or not is_ssh(rows[parent]) or shared_ssh_listener(rows[parent]):break
    pid=parent
   tracked[pid]=identity(pid,rows[pid])
  for _ in range(len(rows)+1):
   added=False
   alive={pid for pid,value in tracked.items()if pid in rows and identity(pid,rows[pid])==value}
   for pid,row in rows.items():
    session_scopes={cg for cg in row.get('cgroups',[])if re.search(r'/session-[^/]+\.scope(?:/|$)',cg)}
    if pid in alive or row['ppid'] in alive or row['sid'] in sids or session_scopes&scopes:
     if pid not in tracked or tracked[pid]!=identity(pid,row):tracked[pid]=identity(pid,row);added=True
     if row['sid']==pid:sids.add(pid)
     scopes.update(session_scopes)
   if not added:break
 while True:
  rows=read_sessions()
  own_ancestry=set();ancestor=self_pid
  while ancestor in rows and ancestor not in own_ancestry:
   own_ancestry.add(ancestor);ancestor=rows[ancestor]['ppid']
  # Classify once, using exactly the snapshot validator's exemptions. Seed
  # every SSH tree before any parent can disappear between polls.
  blockers=session_blockers(rows,self_pid,tunnel_uid,ssh_only)
  for code,pid,row in blockers:
   if code=='replacement_other_root_ssh_session':remember(rows,pid)
  remember(rows)
  try:
   for code,pid,row in blockers:gate_error(code,pid,row)
   for pid,value in tracked.items():
    if pid in rows and identity(pid,rows[pid])==value:gate_error('replacement_other_root_ssh_session',pid,rows[pid])
   return True
  except ValueError as error:
   if str(error)!='replacement_other_root_ssh_session':raise
   pid=getattr(error,'offender',{}).get('pid')
   if pid not in rows:raise
   remember(rows,pid);latest=error
  remaining=deadline-time.monotonic()
  if remaining<=0:raise latest
  time.sleep(min(.25,remaining))
  if time.monotonic()>=deadline:raise latest

def require_primary_idle(database):
 query="""BEGIN READ ONLY;
 SELECT count(*) FROM pg_stat_activity WHERE backend_type='client backend'
 AND pid<>pg_backend_pid() AND
 (state='active' OR state LIKE 'idle in transaction%' OR xact_start IS NOT NULL);
 ROLLBACK;"""
 try:
  r=subprocess.run(['runuser','-u','postgres','--','psql','--no-psqlrc','-qAt','-v','ON_ERROR_STOP=1','-d',database],input=query,capture_output=True,text=True,timeout=20,env=dict(os.environ,PGOPTIONS='-c default_transaction_read_only=on -c statement_timeout=5000'))
  if r.returncode or not r.stdout.strip().isdigit():gate_error('replacement_primary_activity_unavailable')
  if int(r.stdout.strip())!=0:gate_error('replacement_primary_client_transactions_active')
 except ValueError:raise
 except Exception:gate_error('replacement_primary_activity_unavailable')
`

const replacementQuiescenceProgram = replacementSessionCensusDefinitions + `
try:
 if os.geteuid()!=0:gate_error('replacement_session_census_unavailable')
 primary=sys.argv[1] in ('primary','primary-sessions')
 sessions_only=sys.argv[1].endswith('-sessions')
 tunnel_uid=None
 if primary:
  try:tunnel_uid=pwd.getpwnam('ultra-db-tunnel').pw_uid
  except KeyError:gate_error('replacement_tunnel_uid_unavailable')
 require_sessions_quiescent(os.getpid(),tunnel_uid,ssh_only=sessions_only)
 if sys.argv[1]=='primary':require_primary_idle(sys.argv[2])
 print(json.dumps({'quiescent':True,'code':''}))
except Exception as error:
 code=str(error)
 if not code.startswith('replacement_'):code='replacement_session_census_unavailable'
 result={'quiescent':False,'code':code}
 if hasattr(error,'offender'):result['offender']=error.offender
 print(json.dumps(result))
`

const replacementPrimaryProgram = `import subprocess,json,sys,os
q="""BEGIN READ ONLY;
SELECT json_build_object('system_identifier',(SELECT system_identifier::text FROM pg_control_system()),
 'database',current_database(),'database_oid',(SELECT oid::bigint FROM pg_database WHERE datname=current_database()),
 'primary',NOT pg_is_in_recovery(),
 'migrations',(SELECT COALESCE(string_agg(version::text,',' ORDER BY version),'') FROM public.schema_migrations),
 'routes',(SELECT COALESCE(json_agg(r ORDER BY r.name,r.address,r.port),'[]'::json) FROM
 (SELECT name,address,port,tunnel_uuid,COALESCE(pinned_peer_cert_sha256,'') AS pinned_peer_cert_sha256,priority,enabled FROM public.exit_nodes) r),
 'ping_routes',(SELECT COALESCE(json_agg(r ORDER BY r.id,r.operation_id),'[]'::json) FROM
 (SELECT e.id::text,e.address,e.port,e.tunnel_uuid,COALESCE(e.pinned_peer_cert_sha256,'') AS pin,
 COALESCE(o.id::text,'') AS operation_id,COALESCE(o.body->>'instance_id','') AS instance_id,
 COALESCE(o.state,'') AS state FROM public.exit_nodes e LEFT JOIN public.cloud_operations o
 ON o.body->>'exit_id'=e.id::text AND o.state NOT IN ('deleted','retired','cancelled') WHERE e.enabled) r));
ROLLBACK;"""
r=subprocess.run(['runuser','-u','postgres','--','psql','--no-psqlrc','-qAt','-v','ON_ERROR_STOP=1','-d',sys.argv[1]],input=q,capture_output=True,text=True,timeout=20,env=dict(os.environ,PGOPTIONS='-c default_transaction_read_only=on'))
if r.returncode:raise ValueError('replacement_primary_read_failed')
j=json.loads(r.stdout)
if not j.pop('primary'):raise ValueError('replacement_database_not_primary')
print(json.dumps(j))
`

const replacementMountDefinitions = `
def require_no_mounts(path, mountinfo='/proc/self/mountinfo'):
 try:
  target=os.path.normpath(os.fsencode(path))
  if not os.path.isabs(target):raise ValueError()
  with open(mountinfo,'rb') as f:
   data=f.read()
  if not data or not data.endswith(b'\n'):raise ValueError()
  lines=data[:-1].split(b'\n')
  ids=set();has_root=False
  for line in lines:
   fields=line.split(b' ')
   if any(not field for field in fields) or len(fields)<10 or b'-' not in fields[6:] or not fields[0].isdigit() or not fields[1].isdigit() or not re.fullmatch(rb'[0-9]+:[0-9]+',fields[2]):raise ValueError()
   separator=fields.index(b'-',6)
   if len(fields)!=separator+4 or int(fields[0])<=0 or int(fields[0]) in ids:raise ValueError()
   ids.add(int(fields[0]))
   encoded=fields[4]
   if re.search(rb'\\(?!040|011|012|134)',encoded):raise ValueError()
   mount=re.sub(rb'\\(040|011|012|134)',lambda m:bytes([int(m.group(1),8)]),encoded)
   if not mount.startswith(b'/') or os.path.normpath(mount)!=mount:raise ValueError()
   if mount==b'/':has_root=True
   if mount==target or mount.startswith(target.rstrip(b'/')+b'/'):raise ValueError('replacement_cleanup_mount_present')
  if not has_root:raise ValueError()
 except ValueError as e:
  if str(e)=='replacement_cleanup_mount_present':raise
  raise ValueError('replacement_mountinfo_unavailable') from None
 except (OSError,UnicodeError):raise ValueError('replacement_mountinfo_unavailable') from None
`

const replacementDropinDefinitions = `
def validate_dropins(base,names):
 allowed={'ultra-relay.service':{'automation.conf','subscription.conf'},
  'ultra-bot.service':{'zz-domain-public-origin.conf'}}
 for name in names:
  path=Path(base)/(name+'.d')
  try:s=path.lstat()
  except FileNotFoundError:continue
  if not stat.S_ISDIR(s.st_mode) or stat.S_ISLNK(s.st_mode):raise ValueError('replacement_unknown_unit_dropin')
  require_no_mounts(path)
  for entry in path.iterdir():
   if entry.name not in allowed.get(name,set()) or not stat.S_ISREG(entry.lstat().st_mode):raise ValueError('replacement_unknown_unit_dropin')
`

// Pure admission model; not a substitute for a systemd snapshot or fence.
const replacementFenceAdmissionDefinitions = `
def fence_admit_unit(name,properties,cgroup_pids,managed):
 required=('LoadState','ActiveState','SubState','MainPID','ControlPID','ControlGroup','Job',
  'ExecStop','ExecStopPost','KillMode','Requires','Requisite','BindsTo','PartOf',
  'Conflicts','RequiredBy','RequisiteOf','BoundBy','ConsistsOf','ConflictedBy',
  'TriggeredBy','Triggers')
 if not isinstance(properties,dict) or any(k not in properties or not isinstance(properties[k],str) for k in required):raise ValueError('replacement_fence_properties_unavailable')
 p=properties
 if p['LoadState'] not in ('loaded','not-found','masked'):raise ValueError('replacement_fence_unit_load_unsupported')
 if p['ExecStop'] or p['ExecStopPost']:raise ValueError('replacement_fence_stop_hook_forbidden')
 if p['LoadState']=='loaded' and p['KillMode']!='control-group':raise ValueError('replacement_fence_kill_mode_unsupported')
 # Reverse dependencies matter: stopping a required unit can stop its dependents.
 # Even managed peers are refused here until transaction ordering is proven.
 for key in ('Requires','Requisite','BindsTo','PartOf','Conflicts','RequiredBy','RequisiteOf','BoundBy','ConsistsOf','ConflictedBy','TriggeredBy','Triggers'):
  if p[key].strip():raise ValueError('replacement_fence_dependencies_unsupported')
 if p['Job'].strip():raise ValueError('replacement_fence_job_pending')
 if p['ActiveState'] not in ('inactive','failed') or p['SubState'] not in ('dead','failed') or p['MainPID']!='0' or p['ControlPID']!='0':raise ValueError('replacement_fence_unit_not_idle')
 cg=p['ControlGroup']
 if cg not in ('','/system.slice/'+name):raise ValueError('replacement_fence_cgroup_unsupported')
 if not isinstance(cgroup_pids,(list,tuple)) or any(type(pid)!=int or pid<=0 for pid in cgroup_pids):raise ValueError('replacement_fence_cgroup_unavailable')
 if cgroup_pids:raise ValueError('replacement_fence_cgroup_not_empty')
 if name not in managed:raise ValueError('replacement_fence_unit_unknown')
 return True
`

// Read-only evidence for a future fence. Two matching observations do not
// prevent a later start; callers must not treat this as a durable fence.
const replacementFenceSnapshotDefinitions = replacementFenceAdmissionDefinitions + `
fence_fields=('LoadState','ActiveState','SubState','MainPID','ControlPID','ControlGroup','Job',
 'ExecStop','ExecStopPost','KillMode','Requires','Requisite','BindsTo','PartOf',
 'Conflicts','RequiredBy','RequisiteOf','BoundBy','ConsistsOf','ConflictedBy','TriggeredBy','Triggers','FragmentPath','DropInPaths')
def fence_systemd_snapshot(name):
 try:
  result=subprocess.run(['systemctl','show',name,'--all','--property='+','.join(fence_fields)],capture_output=True,text=True,timeout=15)
  if result.returncode not in (0,1):raise ValueError()
  rows=result.stdout.splitlines();properties={}
  for row in rows:
   key,sep,value=row.partition('=')
   if not sep or key not in fence_fields or key in properties:raise ValueError()
   properties[key]=value
  if set(properties)!=set(fence_fields) or (result.returncode and properties['LoadState'] not in ('not-found','masked')):raise ValueError()
  return properties
 except (OSError,subprocess.SubprocessError,ValueError):raise ValueError('replacement_fence_properties_unavailable') from None

def fence_cgroup_empty(name,root='/sys/fs/cgroup',mountinfo='/proc/self/mountinfo',allow_absent=False):
 # Only the unified hierarchy mounted at its root can prove the expected path.
 try:
  with open(mountinfo,'r') as f:lines=f.read().splitlines()
  matches=[]
  for line in lines:
   fields=line.split();i=fields.index('-')
   if len(fields)<i+4:raise ValueError()
   if fields[4]==root:matches.append((fields[3],fields[i+1]))
   elif fields[4].startswith(root.rstrip('/')+'/'):raise ValueError()
  if matches!=[('/','cgroup2')]:raise ValueError()
  if not re.fullmatch(r'ultra-[A-Za-z0-9_.@-]+\.(?:service|socket|timer|path)',name):raise ValueError()
  base=Path(root)
  for p in (base,base/'system.slice'):
   s=p.lstat()
   if not stat.S_ISDIR(s.st_mode) or stat.S_ISLNK(s.st_mode):raise ValueError()
  group=base/'system.slice'/name
  try:s=group.lstat()
  except FileNotFoundError:
   if allow_absent:return []
   raise ValueError() from None
  if not stat.S_ISDIR(s.st_mode) or stat.S_ISLNK(s.st_mode):raise ValueError()
  events=(group/'cgroup.events').read_text().splitlines()
  values={}
  for line in events:
   fields=line.split()
   if len(fields)!=2 or fields[0] in values or not fields[1].isdigit():raise ValueError()
   values[fields[0]]=fields[1]
  if values.get('populated')!='0':raise ValueError()
  return []
 except (OSError,ValueError,IndexError):raise ValueError('replacement_fence_cgroup_unavailable') from None

def fence_snapshot_admit(name,managed):
 before=fence_systemd_snapshot(name)
 pids=fence_cgroup_empty(name,allow_absent=before['ControlGroup']=='')
 fence_admit_unit(name,before,pids,managed)
 after=fence_systemd_snapshot(name)
 if before!=after:raise ValueError('replacement_fence_snapshot_changed')
 fence_cgroup_empty(name,allow_absent=after['ControlGroup']=='')
 return before
`

// Runs over the same pinned root SSH transport as the read-only discovery.
// No PostgreSQL paths, services, binaries or processes enter this allowlist.
const replacementHostProgram = `import os,sys,json,re,stat,subprocess,signal,time,shutil,hashlib,ipaddress,fcntl,pwd,tempfile,ctypes
from pathlib import Path
` + replacementMountDefinitions + replacementDropinDefinitions + replacementFenceSnapshotDefinitions + `
mode,role,binding,primary,routes,retained_bridge=sys.argv[1:]
def need(value,code):
 if not value:raise ValueError(code)
def report_error(kind,error,trace):
 if isinstance(error,ValueError) and re.fullmatch(r'replacement_bridge_[a-z_]+',str(error)):
  print(json.dumps({'code':str(error)}));return
 sys.__excepthook__(kind,error,trace)
sys.excepthook=report_error
need(mode in ('discover','fence','clean') and re.fullmatch('[a-f0-9]{64}',binding) and retained_bridge in ('true','false'),'replacement_request_invalid')
need(role=='bridge' or re.fullmatch('(exit|former)-[0-9]+',role),'replacement_role_invalid')
need(os.geteuid()==0,'replacement_remote_root_required')
need(mode=='discover','replacement_ownership_boundary_unverified')
addresses=json.loads(subprocess.run(['ip','-j','address','show'],check=True,capture_output=True,text=True,timeout=10).stdout)
need(all(ipaddress.ip_address(a['local'])!=ipaddress.ip_address(primary) for row in addresses for a in row.get('addr_info',[])),'replacement_primary_host_forbidden')
if role.startswith('exit-'):
 local={ipaddress.ip_address(a['local']) for row in addresses for a in row.get('addr_info',[])}
 matches=[r for r in json.loads(routes) if ipaddress.ip_address(r['address']) in local]
 need(len(matches)==1,'replacement_exit_authoritative_identity_unresolved')
 for path in ('/etc/ultra-relay/fullchain.pem','/etc/ultra-relay/privkey.pem'):
  p=Path(path);need(p.is_file() and not p.is_symlink(),'replacement_exit_tls_escrow_required')
 if matches[0].get('pinned_peer_cert_sha256'):
  cert=subprocess.run(['openssl','x509','-in','/etc/ultra-relay/fullchain.pem','-outform','DER'],check=True,capture_output=True,timeout=10).stdout
  need(hashlib.sha256(cert).hexdigest()==matches[0]['pinned_peer_cert_sha256'],'replacement_exit_tls_pin_mismatch')
fixed={'ultra-relay.service','ultra-bot.service','ultra-ansible-controller.service','ultra-ansible-controller.socket',
 'ultra-recovery-backup.service','ultra-recovery-backup.timer','ultra-recovery-reconcile.service','ultra-recovery-reconcile.timer','ultra-auto-upgrade.service','ultra-auto-upgrade.timer'}
# These two units carry the retained primary data path across non-DB replacement.
unit_re=re.compile(r'ultra-[A-Za-z0-9_.@-]+\.(?:service|socket|timer|path)\Z')
def owned_unit(name):
 if not unit_re.fullmatch(name) or name in ('ultra-postgres-replica.service','ultra-db-tunnel.service'):return False
 need(name in fixed or re.fullmatch(r'ultra-deploy-[a-f0-9]{64}\.service',name),'replacement_unknown_ultra_unit')
 return True
def run(args,ok=True):
 r=subprocess.run(args,capture_output=True,text=True,timeout=15)
 need(not ok or r.returncode==0,'replacement_systemctl_failed')
 return r
def units():
 result=set(fixed)
 for args in (['systemctl','list-units','--all','--plain','--no-legend','--no-pager','ultra-*'],['systemctl','list-unit-files','--no-legend','--no-pager','ultra-*']):
  r=subprocess.run(args,capture_output=True,text=True,timeout=15)
  # systemctl returns 1 (without diagnostics) when a unit-file pattern has no matches.
  # The fixed inventory above still covers Ultra units which are absent from disk.
  if r.returncode and not (args[1]=='list-unit-files' and r.returncode==1 and not r.stdout and not r.stderr):
   raise ValueError('replacement_systemctl_failed')
  for line in r.stdout.splitlines():
   fields=line.split()
   if fields and fields[0]=='●':fields=fields[1:]
   if fields and owned_unit(fields[0]):result.add(fields[0])
 return sorted(result)
def workers():
 for d in Path('/proc').iterdir():
  if not d.name.isdigit() or int(d.name)==os.getpid():continue
  try:
   argv=[x.decode(errors='replace') for x in (d/'cmdline').read_bytes().split(b'\0') if x]
   names=[os.path.basename(x) for x in argv]
   direct=any(x in ('ultra-install','manual-deploy.py') or x.startswith('ultra-install-linux-') for x in names)
   ansible=any(x in ('ansible-playbook','ansible.cli.playbook','controller.py','reconcile.py','recovery.py') for x in names)
   # No argv spelling proves process ownership. Never signal a discovered
   # worker; even a known-looking command must be stopped by its operator.
   if direct or ansible:raise ValueError('replacement_worker_requires_shutdown')
  except (FileNotFoundError,ProcessLookupError):continue
 return []
def state(name,properties='LoadState,ActiveState,MainPID,ControlPID,ControlGroup,Job'):
 r=run(['systemctl','show',name,'--all','--property='+properties],False)
 need(r.returncode in (0,1),'replacement_unit_state_unavailable')
 result=dict(x.split('=',1) for x in r.stdout.splitlines() if '=' in x)
 need(not r.returncode or result.get('LoadState') in ('not-found','masked'),'replacement_unit_state_unavailable')
 return result
def verify_stopped(names):
 for name in names:
  s=state(name)
  need(s.get('ActiveState') in ('inactive','failed') and s.get('MainPID')=='0' and s.get('ControlPID')=='0' and s.get('Job')=='','replacement_unit_not_stopped')
  cg=s.get('ControlGroup','')
  if cg:verify_cgroup_empty(cg)
 need(not workers(),'replacement_worker_survived')
def verify_cgroup_empty(cg):
 need(cg.startswith('/') and '..' not in Path(cg).parts,'replacement_cgroup_invalid')
 root=Path('/sys/fs/cgroup')/cg.lstrip('/')
 if root.exists():
  for p in root.rglob('cgroup.procs'):need(not p.read_text().strip(),'replacement_cgroup_not_empty')
relay='ultra-relay.service'
relay_cgroup='/system.slice/'+relay
unit_dir=Path('/etc/systemd/system')
mask_path=unit_dir/relay
stop_record=unit_dir/'.ultra-replacement-bridge.json'
bridge_binary=Path('/usr/local/bin/ultra-relay')
bridge_spec=Path('/etc/ultra-relay/spec.json')
bridge_journal=Path('/var/lib/ultra-relay/runtime.db')
checkpoint_message='ultra-relay: final bridge checkpoint complete (manual-update-v1)'
inv_fields=('InvocationID','ExecMainPID','ExecMainStartTimestampMonotonic')
bridge_fields='LoadState,ActiveState,SubState,MainPID,ControlPID,ControlGroup,Job,Result,ExecMainCode,ExecMainStatus,ExecMainExitTimestampMonotonic,KillMode,KillSignal,ExecStop,ExecStopPost,StandardOutput,StandardError,'+','.join(inv_fields)
def locked_directory():
 fd=os.open(unit_dir,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
 s=os.fstat(fd)
 need(s.st_uid==0 and not s.st_mode&0o022,'replacement_bridge_fence_directory_invalid')
 try:fcntl.flock(fd,(fcntl.LOCK_SH if mode=='discover' else fcntl.LOCK_EX)|fcntl.LOCK_NB)
 except BlockingIOError:raise ValueError('replacement_bridge_fence_busy') from None
 return fd
def identity(s):return [s.st_dev,s.st_ino,s.st_ctime_ns]
def mask_identity():
 if mask_path.is_symlink() and os.readlink(mask_path)=='/dev/null':return identity(mask_path.lstat())
def mask(name):
 path=unit_dir/name
 if path.is_symlink() and os.readlink(path)=='/dev/null':return
 need(not path.is_dir() or path.is_symlink(),'replacement_unit_path_invalid')
 require_no_mounts(path)
 # rename replaces the old fragment atomically, without an unmasked gap.
 with tempfile.TemporaryDirectory(prefix='.ultra-mask-',dir=unit_dir) as tmp:
  staged=Path(tmp)/name;staged.symlink_to('/dev/null');os.replace(staged,path)
  os.fsync(directory)
def read_stop_record():
 try:fd=os.open(stop_record,os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW)
 except FileNotFoundError:return None
 except OSError:raise ValueError('replacement_bridge_stop_record_invalid') from None
 with os.fdopen(fd,'rb') as f:
  s=os.fstat(f.fileno())
  need(stat.S_ISREG(s.st_mode) and s.st_uid==0 and stat.S_IMODE(s.st_mode)==0o600 and s.st_size<=4096,'replacement_bridge_stop_record_invalid')
  try:r=json.loads(f.read(4097))
  except (ValueError,UnicodeError):raise ValueError('replacement_bridge_stop_record_invalid') from None
  def stamp(x):return isinstance(x,list) and len(x)==3 and all(type(v)==int and v>0 for v in x)
  need(isinstance(r,dict) and set(r)=={'phase','boot','invocation','after','mask','journal'} and r['phase'] in ('pending','verified') and
   isinstance(r['boot'],str) and re.fullmatch('[a-f0-9]{32}',r['boot']) and type(r['after'])==int and r['after']>0 and stamp(r['mask']) and stamp(r['journal']) and
   isinstance(r['invocation'],dict) and set(r['invocation'])==set(inv_fields) and invocation_id(r['invocation']),'replacement_bridge_stop_record_invalid')
  return r
def write_stop_record(record):
 require_no_mounts(stop_record)
 with tempfile.TemporaryDirectory(prefix='.ultra-checkpoint-',dir=unit_dir) as tmp:
  p=Path(tmp)/'receipt'
  fd=os.open(p,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
  with os.fdopen(fd,'w') as f:json.dump(record,f);f.flush();os.fsync(f.fileno())
  os.replace(p,stop_record);os.fsync(directory)
def boot_id():
 value=Path('/proc/sys/kernel/random/boot_id').read_text().strip().replace('-','')
 need(re.fullmatch('[a-f0-9]{32}',value),'replacement_bridge_boot_unavailable')
 return value
def invocation_id(s):
 return all(isinstance(s.get(k),str) for k in inv_fields) and s['InvocationID']!='0'*32 and re.fullmatch('[a-f0-9]{32}',s['InvocationID']) and all(re.fullmatch('[1-9][0-9]*',s[k]) for k in inv_fields[1:]) and int(s['ExecMainPID'])>1
def invocation(s):return {k:s.get(k) for k in inv_fields}
def pin_relay_unit():
 # A masked inactive unit can be garbage-collected immediately. Keep its
 # manager-side execution status alive until the verified record is durable.
 bus=ctypes.c_void_p()
 try:
  lib=ctypes.CDLL('libsystemd.so.0')
  lib.sd_bus_call_method.argtypes=[ctypes.c_void_p,ctypes.c_char_p,ctypes.c_char_p,ctypes.c_char_p,ctypes.c_char_p,ctypes.c_void_p,ctypes.c_void_p,ctypes.c_char_p]
  need(lib.sd_bus_open_system(ctypes.byref(bus))>=0 and lib.sd_bus_call_method(bus,b'org.freedesktop.systemd1',b'/org/freedesktop/systemd1',b'org.freedesktop.systemd1.Manager',b'RefUnit',None,None,b's',ctypes.c_char_p(relay.encode()))>=0,'replacement_bridge_unit_pin_unavailable')
 except (OSError,AttributeError):raise ValueError('replacement_bridge_unit_pin_unavailable') from None
 return lib,bus
def stopped(s):
 return s.get('ActiveState')=='inactive' and s.get('SubState')=='dead' and s.get('MainPID')=='0' and s.get('ControlPID')=='0' and s.get('Job')==''
def file_identity(p):
 try:s=p.lstat()
 except FileNotFoundError:return None
 need(stat.S_ISREG(s.st_mode),'replacement_bridge_layout_unsupported')
 return identity(s)
def journal_offline():
 # bbolt uses flock; file presence or a free lock alone says nothing about checkpoint success.
 fd=os.open(bridge_journal,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
 try:
  s=os.fstat(fd)
  need(stat.S_ISREG(s.st_mode) and s.st_size>=4096,'replacement_bridge_journal_unavailable')
  try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
  except BlockingIOError:raise ValueError('replacement_bridge_journal_busy') from None
  need(identity(s)==file_identity(bridge_journal),'replacement_bridge_journal_changed')
  return identity(s)
 finally:os.close(fd)
def installed_role():
 if file_identity(bridge_spec) is None:return None
 try:
  with bridge_spec.open('rb') as f:raw=f.read(4194305)
  need(len(raw)<=4194304,'replacement_bridge_layout_unsupported')
  spec=json.loads(raw)
  need(isinstance(spec,dict) and spec.get('role') in ('bridge','exit'),'replacement_bridge_layout_unsupported')
  return spec['role']
 except (OSError,ValueError):raise ValueError('replacement_bridge_layout_unsupported') from None
def require_relay_processes(expected):
 for p in Path('/proc').iterdir():
  if not p.name.isdigit() or p.name==expected:continue
  try:
   exe=os.readlink(p/'exe');exe=exe[:-10] if exe.endswith(' (deleted)') else exe
   need(os.path.basename(exe)!='ultra-relay' and not os.path.basename(exe).startswith('ultra-relay-linux-'),'replacement_bridge_unmanaged_relay')
  except (FileNotFoundError,ProcessLookupError):continue
def running_bridge(s):
 need(s.get('LoadState') in ('loaded','masked') and s.get('ActiveState')=='active' and s.get('SubState')=='running' and invocation_id(s) and s.get('MainPID')==s['ExecMainPID'] and s.get('ControlPID')=='0' and s.get('Job')=='' and s.get('ControlGroup')==relay_cgroup,'replacement_bridge_invocation_unverified')
 need(s.get('KillMode')=='control-group' and s.get('KillSignal') in ('15','SIGTERM') and s.get('ExecStop')==s.get('ExecStopPost')=='' and
  (s.get('StandardError')=='journal' or (s.get('StandardError')=='inherit' and s.get('StandardOutput')=='journal')),'replacement_bridge_stop_unit_unsupported')
 pid=s['MainPID'];p=Path('/proc')/pid
 require_relay_processes(pid)
 try:
  user=pwd.getpwnam('ultra-relay')
  args=(p/'cmdline').read_bytes().split(b'\0')
  exe=p/'exe'
  binary=os.stat(bridge_binary,follow_symlinks=False)
  actual=exe.stat()
  uids=next((line.split()[1:] for line in (p/'status').read_text().splitlines() if line.startswith('Uid:')),[])
  need(user.pw_uid>0 and uids==[str(user.pw_uid)]*4 and stat.S_ISREG(binary.st_mode) and binary.st_uid==0 and not binary.st_mode&0o022 and
   (binary.st_dev,binary.st_ino)==(actual.st_dev,actual.st_ino) and
   args in ([os.fsencode(bridge_binary),b'-spec',os.fsencode(bridge_spec),b''],[os.fsencode(bridge_binary),b'-require-provider-pool-quota',b'-spec',os.fsencode(bridge_spec),b'']),'replacement_bridge_layout_unsupported')
  fd=os.open(exe,os.O_RDONLY)
  try:
   pinned=os.fstat(fd)
   need((pinned.st_dev,pinned.st_ino)==(actual.st_dev,actual.st_ino),'replacement_bridge_invocation_changed')
   response=subprocess.run(['/proc/self/fd/'+str(fd),'-capabilities'],pass_fds=(fd,),user=user.pw_uid,group=user.pw_gid,extra_groups=[],env={'PATH':'/usr/bin:/bin'},capture_output=True,text=True,check=True,timeout=5)
  finally:os.close(fd)
  caps=json.loads(response.stdout)
 except (OSError,KeyError,subprocess.SubprocessError,json.JSONDecodeError):raise ValueError('replacement_bridge_checkpoint_unsupported') from None
 need(isinstance(caps,list) and 'manual-update-checkpoint-v1' in caps,'replacement_bridge_checkpoint_unsupported')
 need(hasattr(os,'pidfd_open') and hasattr(signal,'pidfd_send_signal'),'replacement_bridge_pidfd_unavailable')
 need(state(relay,bridge_fields)==s,'replacement_bridge_invocation_changed')
def bridge_admission():
 s=state(relay,bridge_fields);r=read_stop_record();journal=file_identity(bridge_journal);installed=installed_role()
 if r and r['phase']=='pending':
  need(r['boot']==boot_id() and r['mask']==mask_identity() and journal is not None and r['journal'][:2]==journal[:2] and invocation(s)==r['invocation'],'replacement_bridge_pending_unresolved')
  if s.get('ActiveState')=='active':running_bridge(s)
  return 'pending',s,r
 if r and r['phase']=='verified' and r['mask']==mask_identity():
  need(stopped(s) and s.get('LoadState')=='masked','replacement_bridge_fence_lost')
  require_relay_processes(None)
  verify_cgroup_empty(relay_cgroup)
  need(journal_offline()==r['journal'],'replacement_bridge_journal_changed')
  return 'verified',s,r
 if not r and retained_bridge=='false' and role!='bridge' and journal is None and installed!='bridge':
  # A former/exit target may actually still carry a bridge from an older plan.
  # Canonical exits have no journal. Ambiguous live installs must be inspected.
  need(installed=='exit' or (s.get('LoadState') in ('not-found','masked') and stopped(s)),'replacement_bridge_layout_unsupported')
  if installed is None:require_relay_processes(None)
  return 'not-required',s,None
 if not r and journal is None and installed is None and not file_identity(bridge_binary) and s.get('LoadState') in ('not-found','masked') and stopped(s):
  require_relay_processes(None)
  return 'empty',s,None
 need(installed=='bridge' and journal is not None,'replacement_bridge_layout_unsupported')
 running_bridge(s)
 return 'running',s,None
def confirm_checkpoint(record):
 expected=record['invocation'];after=record['after'];boot=record['boot']
 deadline=time.monotonic()+32
 while True:
  s=state(relay,bridge_fields)
  need(boot==boot_id() and record['mask']==mask_identity() and s.get('LoadState')=='masked' and invocation(s)==expected,'replacement_bridge_invocation_changed')
  if stopped(s):break
  need(s.get('ActiveState') in ('active','deactivating') and time.monotonic()<deadline,'replacement_bridge_stop_unverified')
  time.sleep(.2)
 need(s.get('Result')=='success' and s.get('ExecMainCode')=='1' and s.get('ExecMainStatus')=='0' and
  int(s.get('ExecMainExitTimestampMonotonic','0'))>=after,'replacement_bridge_stop_unverified')
 deadline=time.monotonic()+3
 match={'_BOOT_ID':boot,'_SYSTEMD_UNIT':relay,'_SYSTEMD_INVOCATION_ID':expected['InvocationID'],'_PID':expected['ExecMainPID'],'_TRANSPORT':'stdout','MESSAGE':checkpoint_message}
 while True:
  try:
   lines=subprocess.run(['journalctl','--boot','--no-pager','--quiet','--output=json','--lines=2','--output-fields='+','.join(match),*[k+'='+v for k,v in match.items()]],check=True,capture_output=True,text=True,timeout=5).stdout.splitlines()
  except (OSError,subprocess.SubprocessError):raise ValueError('replacement_bridge_checkpoint_unverified') from None
  if lines or time.monotonic()>=deadline:break
  time.sleep(.1)
 need(len(lines)==1,'replacement_bridge_checkpoint_unverified')
 try:
  entry=json.loads(lines[0]);timestamp=int(entry['__MONOTONIC_TIMESTAMP'])
 except (ValueError,KeyError,TypeError):raise ValueError('replacement_bridge_checkpoint_unverified') from None
 need(isinstance(entry,dict) and all(entry.get(k)==v for k,v in match.items()) and after<=timestamp<=time.monotonic_ns()//1000,'replacement_bridge_checkpoint_unverified')
 require_relay_processes(None)
 verify_cgroup_empty(relay_cgroup)
 journal=journal_offline()
 need(journal[:2]==record['journal'][:2] and state(relay,bridge_fields)==s and mask_identity()==record['mask'],'replacement_bridge_invocation_changed')
 write_stop_record(dict(record,phase='verified',journal=journal))

def signal_bridge(current,record):
 # A systemctl stop job could escalate to KILL at TimeoutStopSec. Signal
 # only the recorded main process, after the durable mask is in effect.
 pid=current.get('MainPID')
 need(pid==record['invocation']['ExecMainPID'] and current.get('Job')=='','replacement_bridge_invocation_changed')
 try:
  fd=os.pidfd_open(int(pid))
  try:
   need(state(relay,bridge_fields)==current,'replacement_bridge_invocation_changed')
   signal.pidfd_send_signal(fd,signal.SIGTERM)
  finally:os.close(fd)
 except ProcessLookupError:pass # still require a matching clean exit and receipt
 except OSError:raise ValueError('replacement_bridge_signal_failed') from None

directory=locked_directory()
names=units()
old_workers=workers()
for name in names:
 # Removing an /etc mask must not expose an unknown vendor unit later.
 if not re.fullmatch(r'ultra-deploy-[a-f0-9]{64}\.service',name):
  need(not any((Path(base)/name).exists() for base in ('/usr/lib/systemd/system','/lib/systemd/system','/run/systemd/generator','/run/systemd/generator.early','/run/systemd/generator.late')),'replacement_vendor_unit_fallback_forbidden')
for base in ('/etc/systemd/system','/run/systemd/system'):
 validate_dropins(base,names)
if mode=='discover':
 # Discovery does not interpret disposable legacy accounting state. This is
 # not a stop or cleanup admission; both remain behind the ownership gate.
 checkpoint,s,record='unassessed',None,None
else:
 checkpoint,s,record=bridge_admission()
if mode=='fence':
 if checkpoint in ('running','pending'):
  unit_reference=pin_relay_unit()
  need(state(relay,bridge_fields)==s,'replacement_bridge_invocation_changed')
 # /etc masks take precedence over transient /run units and survive a reboot.
 if checkpoint=='running':
  mask(relay)
  record={'phase':'pending','boot':boot_id(),'invocation':invocation(s),'after':time.monotonic_ns()//1000,'mask':mask_identity(),'journal':file_identity(bridge_journal)}
  need(record['mask'] and record['journal'],'replacement_bridge_pending_unresolved')
  write_stop_record(record)
  checkpoint='pending'
 for name in names:
  mask(name)
 run(['systemctl','daemon-reload'])
 if checkpoint=='pending':
  current=state(relay,bridge_fields)
  need(current.get('LoadState')=='masked' and invocation(current)==record['invocation'],'replacement_bridge_invocation_changed')
  if current.get('ActiveState')=='active':
   signal_bridge(current,record)
  confirm_checkpoint(record)
  checkpoint='verified'
 if checkpoint!='not-required':
  need(mask_identity() and state(relay,bridge_fields).get('LoadState')=='masked','replacement_bridge_fence_lost')
 for name in names:
  if name==relay and checkpoint!='not-required':continue
  run(['systemctl','kill','--kill-whom=all','--signal=KILL',name],False)
  run(['systemctl','stop','--no-block',name],False)
 for attempt in range(50):
  if not workers() and all(state(n).get('ActiveState') in ('inactive','failed') or state(n).get('LoadState')=='not-found' for n in names):break
  time.sleep(.1)
 verify_stopped(names)
elif mode=='clean':
 need(checkpoint in ('verified','empty','not-required'),'replacement_bridge_checkpoint_unverified')
 if checkpoint!='not-required':need(mask_identity() and s.get('LoadState')=='masked','replacement_bridge_fence_lost')
 verify_stopped(names)
 def remove(path):
  p=Path(path)
  # Never traverse a symlink supplied by the old disposable runtime.
  for parent in p.parents:
   need(not parent.is_symlink(),'replacement_cleanup_parent_symlink')
  require_no_mounts(p)
  if p.is_symlink() or p.is_file():p.unlink()
  elif p.exists():shutil.rmtree(p)
 for path in ('/var/lib/ultra-ansible','/opt/ultra-ansible','/opt/ultra-recovery','/var/lib/ultra-relay/vultr',
  '/etc/ultra-relay/spec.json','/etc/ultra-relay/environment','/etc/ultra-relay/bot.env',
  '/usr/local/bin/ultra-relay','/usr/local/bin/ultra-bot','/usr/local/bin/ultra-install','/usr/local/bin/ultra-client'):
  remove(path)
 for name in names:
  if not re.fullmatch(r'ultra-deploy-[a-f0-9]{64}\.service',name):
   # Remove exact enabled links before removing the stopped old unit mask.
   # All old executables are gone; vendor fallbacks were excluded above.
   for base in ('/etc/systemd/system','/run/systemd/system'):
    for parent in Path(base).glob('*.wants'):
     need(not parent.is_symlink(),'replacement_wants_directory_symlink')
     link=parent/name
     if link.is_symlink():require_no_mounts(link);link.unlink()
    for parent in Path(base).glob('*.requires'):
     need(not parent.is_symlink(),'replacement_requires_directory_symlink')
     link=parent/name
     if link.is_symlink():require_no_mounts(link);link.unlink()
   if name!=relay or checkpoint=='not-required':remove('/etc/systemd/system/'+name)
   remove('/run/systemd/system/'+name)
  remove('/etc/systemd/system/'+name+'.d')
  remove('/run/systemd/transient/'+name)
  if name!=relay or checkpoint=='not-required':run(['systemctl','reset-failed',name],False)
 # Retain the preexisting exit certificate/key and application DB tunnel key.
 if role=='bridge':
  target=Path('/etc/ultra-relay/exit_nodes.bootstrap.json')
  need(target.parent.is_dir() and not target.parent.is_symlink(),'replacement_bridge_config_directory_invalid')
  require_no_mounts(target)
  same=target.is_file() and not target.is_symlink() and target.read_bytes()==routes.encode()
  if not same:
   if target.exists() or target.is_symlink():target.unlink()
   fd=os.open(target,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
   with os.fdopen(fd,'w') as f:f.write(routes);f.flush();os.fsync(f.fileno())
 run(['systemctl','daemon-reload'])
 for name in names:
  if name==relay and checkpoint!='not-required':
   need(mask_identity() and state(name).get('LoadState')=='masked','replacement_bridge_fence_lost');continue
  if not re.fullmatch(r'ultra-deploy-[a-f0-9]{64}\.service',name):need(state(name).get('LoadState')=='not-found','replacement_removed_unit_still_loadable')
 need(not workers(),'replacement_worker_restarted_during_cleanup')
print(json.dumps({'state':mode,'binding':binding,'units':names,'workers':len(old_workers),'bridge_checkpoint':checkpoint}))
`
