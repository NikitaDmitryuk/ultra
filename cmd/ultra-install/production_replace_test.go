package main

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/NikitaDmitryuk/ultra/internal/exits"
	"github.com/NikitaDmitryuk/ultra/internal/installplan"
)

func TestReplacementIncludesFormerConfiguredHosts(t *testing.T) {
	current := &installplan.InstallPlan{
		SSH:      installplan.SSHConfig{Identity: "/keys/current"},
		Bridge:   installplan.BridgeConfig{SSHHost: "203.0.113.10"},
		Exits:    []installplan.ExitNode{{Name: "current", SSHHost: "203.0.113.11"}},
		Database: installplan.DatabaseConfig{PrimaryHost: "203.0.113.20"},
	}
	previous := &installplan.InstallPlan{
		SSH:      installplan.SSHConfig{Identity: "/keys/previous"},
		Bridge:   installplan.BridgeConfig{SSHHost: "203.0.113.12"},
		Exits:    []installplan.ExitNode{{Name: "former", SSHHost: "203.0.113.11"}, {Name: "removed", SSHHost: "203.0.113.13"}},
		Database: installplan.DatabaseConfig{PrimaryHost: "203.0.113.20"},
	}
	targets, err := replacementTargets(current)
	if err != nil {
		t.Fatal(err)
	}
	targets, err = unionReplacementPreviousTargets(current, previous, targets)
	if err != nil {
		t.Fatal(err)
	}
	if len(targets) != 4 || targets[2].Address != "203.0.113.12" || targets[2].Role != "former-2" ||
		targets[3].Address != "203.0.113.13" || targets[3].Role != "former-3" {
		t.Fatalf("replacement omitted former hosts or duplicated current hosts: %#v", targets)
	}
	previous.Database.PrimaryHost = "203.0.113.21"
	if _, err := unionReplacementPreviousTargets(current, previous, targets); err == nil ||
		err.Error() != "replacement_previous_primary_changed" {
		t.Fatalf("changed database primary was accepted: %v", err)
	}
}

func TestReplacementRejectsEquivalentIPv6Targets(t *testing.T) {
	p := &installplan.InstallPlan{
		SSH:      installplan.SSHConfig{Identity: "/keys/current"},
		Bridge:   installplan.BridgeConfig{SSHHost: "2001:db8::1"},
		Exits:    []installplan.ExitNode{{SSHHost: "2001:0db8:0:0:0:0:0:1"}},
		Database: installplan.DatabaseConfig{PrimaryHost: "2001:db8::2"},
	}
	if _, err := replacementTargets(p); err == nil || err.Error() != "replacement_duplicate_target" {
		t.Fatalf("equivalent IPv6 targets accepted: %v", err)
	}
	p.Exits[0].SSHHost = "2001:0db8:0:0:0:0:0:2"
	if _, err := replacementTargets(p); err == nil || err.Error() != "replacement_primary_in_destructive_inventory" {
		t.Fatalf("equivalent IPv6 primary accepted: %v", err)
	}
}

func TestProductionReplacementRequiresPinnedInputsAndRejectsLegacyGates(t *testing.T) {
	if err := runProductionReplacement(nil, io.Discard); err == nil || err.Error() != "replacement_absolute_paths_required" {
		t.Fatalf("missing pinned inputs: %v", err)
	}
	if err := runProductionReplacement([]string{"--acknowledge", "force"}, io.Discard); err == nil {
		t.Fatal("legacy acknowledgement flag is still supported")
	}
	if err := runProductionReplacement([]string{"--primary-backup", "/tmp/dump"}, io.Discard); err == nil {
		t.Fatal("routine replacement still requires a database backup")
	}
}

func TestProductionReplacementJournalRemovalIsOptionalAndDurable(t *testing.T) {
	directory := t.TempDir()
	journal := filepath.Join(directory, "operation.json")
	if err := removeProductionReplacementJournal(journal); err != nil {
		t.Fatalf("absent obsolete journal blocked replacement: %v", err)
	}
	if err := os.WriteFile(journal, []byte("obsolete"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := removeProductionReplacementJournal(journal); err != nil {
		t.Fatalf("remove obsolete journal: %v", err)
	}
	if _, err := os.Stat(journal); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("journal remains after removal: %v", err)
	}
}

func TestProductionReplacementHelpIsReadOnly(t *testing.T) {
	var out strings.Builder
	if err := runProductionReplacement([]string{"--help"}, &out); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "primary-backup") || strings.Contains(out.String(), "acknowledge") ||
		!strings.Contains(out.String(), "previous-config") {
		t.Fatal("obsolete recovery gates remain in the replacement interface")
	}
}

func TestProductionReplacementBootstrapPassesOperatorExecutionState(t *testing.T) {
	got := productionReplacementBootstrapArgs("config", "/home/operator/.local/state/ultra-ansible")
	want := []string{
		"bootstrap",
		"--config",
		"config",
		"--preserve-primary",
		"--operator-state-dir",
		"/home/operator/.local/state/ultra-ansible",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("bootstrap args: %#v", got)
	}
}

func TestProductionReplacementOrderAndFailClosedJournalRetirement(t *testing.T) {
	ctx := context.Background()
	targets := []replacementTarget{{Role: "bridge"}, {Role: "exit-0"}}
	primary := replacementPrimary{SystemIdentifier: "123", Database: "fixture", DatabaseOID: 42, Migrations: "1,2"}
	for _, failure := range []string{"", "discover-exit-0", "prepare-ssh-primary", "prepare-ssh-exit-0", "sessions-before-fence-bridge", "sessions-before-fence-exit-0", "sessions-before-fence-primary", "fence-exit-0", "clean-exit-0", "bootstrap", "changed-schema", "quiescence-before-cleanup-exit-0", "quiescence-before-cleanup-primary", "quiescence-before-clean-exit-0-primary", "quiescence-after-cleanup-bridge", "quiescence-before-journal-primary"} {
		t.Run(failure, func(t *testing.T) {
			var events []string
			retired := false
			stage := ""
			steps := replacementSteps{
				PreparePrimarySSH: func(context.Context) error {
					if stage == failure {
						return errors.New("fixture")
					}
					return nil
				},
				PrepareSSH: func(context.Context, replacementTarget) error {
					if stage == failure {
						return errors.New("fixture")
					}
					return nil
				},
				Checkpoint: func(s string) error { stage = s; events = append(events, s); return nil },
				Observe: func(context.Context) (replacementPrimary, error) {
					v := primary
					if failure == "changed-schema" {
						v.Migrations = "1,2,3"
					}
					return v, nil
				},
				Discover: func(context.Context, replacementTarget) error {
					if failure == stage {
						return errors.New("fixture")
					}
					return nil
				},
				Fence: func(context.Context, replacementTarget) error {
					if failure == stage {
						return errors.New("fixture")
					}
					return nil
				},
				Quiescent: func(context.Context, replacementTarget) error {
					if failure == stage {
						return errors.New("unknown session")
					}
					return nil
				},
				Sessions: func(context.Context, replacementTarget) error {
					if failure == stage {
						return errors.New("foreign session")
					}
					return nil
				},
				PrimarySessions: func(context.Context) error {
					if failure == stage {
						return errors.New("foreign session")
					}
					return nil
				},
				PrimaryQuiescent: func(context.Context) error {
					if failure == stage {
						return errors.New("active transaction")
					}
					return nil
				},
				Clean: func(context.Context, replacementTarget, []exits.BootstrapEntry) error {
					if failure == stage {
						return errors.New("fixture")
					}
					return nil
				},
				RetireJournal: func() error { retired = true; return nil },
				Bootstrap: func(context.Context) error {
					if failure == stage {
						return errors.New("fixture")
					}
					return nil
				},
			}
			err := executeProductionReplacement(ctx, targets, primary, steps)
			if failure == "" {
				want := []string{
					"discover-bridge",
					"discover-exit-0",
					"primary-before-fence",
					"prepare-ssh-primary", "prepare-ssh-bridge", "prepare-ssh-exit-0",
					"sessions-before-fence-bridge", "sessions-before-fence-exit-0", "sessions-before-fence-primary",
					"fence-bridge",
					"fence-exit-0",
					"quiescence-before-cleanup-bridge",
					"quiescence-before-cleanup-exit-0",
					"quiescence-before-cleanup-primary",
					"quiescence-before-clean-bridge-bridge",
					"quiescence-before-clean-bridge-exit-0",
					"quiescence-before-clean-bridge-primary",
					"clean-bridge",
					"quiescence-before-clean-exit-0-bridge",
					"quiescence-before-clean-exit-0-exit-0",
					"quiescence-before-clean-exit-0-primary",
					"clean-exit-0",
					"quiescence-after-cleanup-bridge",
					"quiescence-after-cleanup-exit-0",
					"quiescence-after-cleanup-primary",
					"quiescence-before-journal-bridge",
					"quiescence-before-journal-exit-0",
					"quiescence-before-journal-primary",
					"retire-local-journal",
					"bootstrap",
					"primary-after-bootstrap",
					"completed",
				}
				if err != nil || !reflect.DeepEqual(events, want) {
					t.Fatalf("order: %v %v", events, err)
				}
			} else if err == nil {
				t.Fatal("failed stage was accepted")
			}
			if failure != "" && failure != "bootstrap" && retired {
				t.Fatal("journal retired before all target fences and cleanup succeeded")
			}
			if strings.HasPrefix(failure, "prepare-ssh-") || strings.HasPrefix(failure, "sessions-before-fence-") {
				for _, event := range events {
					if strings.HasPrefix(event, "fence-") {
						t.Fatal("application teardown before fleet SSH verification")
					}
				}
			}
			if strings.HasPrefix(failure, "quiescence-before-cleanup") {
				for _, event := range events {
					if strings.HasPrefix(event, "clean-") {
						t.Fatal("cleanup preceded verified session/transaction census")
					}
				}
			}
			if failure == "quiescence-before-clean-exit-0-primary" {
				for _, event := range events {
					if event == "clean-exit-0" {
						t.Fatal("second cleanup followed failed renewed primary census")
					}
				}
			}
		})
	}
}

func TestProductionReplacementSessionCensusAndPrimaryTransactions(t *testing.T) {
	program := `import copy,types
exec(sys.stdin.read(),globals())
def row(ppid,sid,uid,comm,*argv):return {'ppid':ppid,'sid':sid,'uids':[uid]*4,'comm':comm,'argv':list(argv)}
base={1:row(0,1,0,'systemd','/sbin/init'),2:row(1,2,0,'sshd','sshd: listener'),90:row(2,2,0,'sshd','sshd: root@notty'),100:row(90,100,0,'python3','python3','-')}
assert validate_sessions(base,100)
sshd_session=copy.deepcopy(base);sshd_session[90]['sid']=90;sshd_session[100]['sid']=90
assert validate_sessions(sshd_session,100)
# A subprocess in this one fresh SSH session is the current probe, not an old worker.
own=copy.deepcopy(base);own[101]=row(100,100,0,'sh','/bin/sh','-c','probe')
assert validate_sessions(own,100)
daemons=copy.deepcopy(base)
def daemon(pid,comm,group,*argv):
 daemons[pid]=row(1,pid,0,comm,*argv);daemons[pid].update(cgroups=[group],loginuid=0)
daemon(996,'chronyd-starter','/system.slice/chrony.service','/bin/sh','/usr/lib/systemd/scripts/chronyd-starter.sh','-n','-F','1')
daemon(1003,'networkd-dispat','/system.slice/networkd-dispatcher.service','/usr/bin/python3','/usr/bin/networkd-dispatcher','--run-startup-triggers')
daemon(1004,'systemd','/user.slice/user-0.slice/user@0.service/init.scope','/usr/lib/systemd/systemd','--user')
daemon(1005,'(sd-pam)','/user.slice/user-0.slice/user@0.service/init.scope','(sd-pam)')
# A second shared root listener is not an authenticated foreign connection.
daemon(1006,'sshd','/system.slice/ssh.service','sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups')
assert validate_sessions(daemons,100)
def rejected(rows,code,uid=None):
 try:validate_sessions(rows,100,uid)
 except ValueError as error:assert str(error)==code,(error,code)
 else:raise AssertionError('unsafe session was accepted')
for pid in (996,1003,1004,1005):
 for mutate in ('path','extra','cgroup','comm'):
  foreign=copy.deepcopy(daemons);candidate=foreign[pid]
  if mutate=='path':candidate['argv'][0]='/tmp/'+os.path.basename(candidate['argv'][0])
  elif mutate=='extra':candidate['argv'].append('/tmp/foreign-hook')
  elif mutate=='cgroup':candidate['cgroups']=['/system.slice/foreign.service']
  else:candidate['comm']='foreign'
  assert not os_service(candidate),(pid,mutate)
  rejected(foreign,'replacement_other_root_ssh_session')
for pid in (996,1003):
 foreign=copy.deepcopy(daemons);candidate=foreign[pid];candidate['argv'][1]='/tmp/'+os.path.basename(candidate['argv'][1]);candidate['loginuid']=4294967295
 assert not os_service(candidate)
 rejected(foreign,'replacement_unknown_root_helper')
foreign=copy.deepcopy(base);foreign[200]=row(2,200,0,'sshd','sshd: root@notty');foreign[201]=row(200,201,0,'python3','/usr/bin/python3','/tmp/ansible/AnsiballZ_command.py')
rejected(foreign,'replacement_other_root_ssh_session')
accepted=copy.deepcopy(base);accepted[32609]=row(2,32609,0,'sshd-session','sshd-session: [accepted]')
rejected(accepted,'replacement_other_root_ssh_session')
preauth=copy.deepcopy(daemons);preauth[33326]=row(2,33326,0,'sshd-session','sshd-session: unknown [priv]');preauth[33327]=row(33326,33326,983,'sshd-auth','sshd-auth: unknown [net]')
assert validate_sessions(preauth,100)
preauth[33329]=row(33326,33329,0,'sh','/bin/sh')
rejected(preauth,'replacement_other_root_ssh_session')
del preauth[33329];preauth[33326]['argv']=['sshd-session: root [priv]']
rejected(preauth,'replacement_other_root_ssh_session')
for pid in (996,1003):
 worker=copy.deepcopy(daemons);worker[pid]['argv'].append('/tmp/ansible/AnsiballZ_command.py')
 worker[pid]['loginuid']=4294967295
 rejected(worker,'replacement_unknown_root_helper')
foreign_manager=copy.deepcopy(daemons);foreign_manager[1007]=row(1004,1007,0,'python3','python3','unknown.py');foreign_manager[1007].update(cgroups=['/user.slice/user-0.slice/user@0.service/init.scope'],loginuid=0)
rejected(foreign_manager,'replacement_other_root_ssh_session')
module=copy.deepcopy(base);module[300]=row(1,300,0,'python3','/usr/bin/python3','/tmp/ansible/AnsiballZ_command.py')
rejected(module,'replacement_unknown_root_helper')
module[300]['argv']+=['--token','secret-value','https://192.0.2.1/private']
module[300]['cgroups']=['/system.slice/ultra-deploy-fixture.service','/system.slice/192.0.2.1.service']
try:validate_sessions(module,100)
except ValueError as error:
 assert str(error)=='replacement_unknown_root_helper'
 assert error.offender=={'pid':300,'ppid':1,'sid':300,'comm':'python3','argv_basenames':['python3','AnsiballZ_command.py'],'cgroups':['/system.slice/ultra-deploy-fixture.service','[redacted]']}
 assert 'secret-value' not in json.dumps(error.offender) and '192.0.2.1' not in json.dumps(error.offender)
else:raise AssertionError('helper was accepted')
orphan=copy.deepcopy(base);orphan[301]=row(1,301,0,'unknown-binary','/tmp/unknown-binary');orphan[301]['loginuid']=0
rejected(orphan,'replacement_other_root_ssh_session')
orphan[301]['loginuid']=1000;orphan[301]['login_scope']=True
rejected(orphan,'replacement_other_root_ssh_session')
tunnel=copy.deepcopy(base);tunnel[400]=row(2,2,0,'sshd-session','sshd-session: ultra-db-tunnel [priv]');tunnel[401]=row(400,401,991,'sshd-session','sshd-session: ultra-db-tunnel@notty')
assert validate_sessions(tunnel,100,991)
# Displayed usernames and a shared tunnel SID never exempt arbitrary root code.
spoof=copy.deepcopy(base);spoof[500]=row(2,500,0,'sshd','sshd: ultra-db-tunnel@notty')
rejected(spoof,'replacement_other_root_ssh_session',991)
tunnel[402]=row(400,401,0,'python3','python3','unknown-helper.py')
rejected(tunnel,'replacement_unknown_root_helper',991)
unisolated=copy.deepcopy(base);unisolated[100]['sid']=2
rejected(unisolated,'replacement_helper_session_unisolated')
# Run the real SQL-producing gate; emulate pg_stat_activity rows locally.
backends=[]
def sql(args,**kw):
 query=kw['input']
 assert 'BEGIN READ ONLY' in query and 'pid<>pg_backend_pid()' in query and "backend_type='client backend'" in query
 assert "state='active'" in query and "state LIKE 'idle in transaction%'" in query and 'xact_start IS NOT NULL' in query
 assert kw['env']['PGOPTIONS'].startswith('-c default_transaction_read_only=on')
 count=sum(1 for b in backends if b['pid']!=900 and b['backend']=='client backend' and (b['state']=='active' or b['state'].startswith('idle in transaction') or b['xact']))
 return types.SimpleNamespace(returncode=0,stdout=str(count))
subprocess.run=sql
backends=[{'pid':900,'backend':'client backend','state':'active','xact':True},{'pid':901,'backend':'walsender','state':'active','xact':True},{'pid':902,'backend':'client backend','state':'idle','xact':False}]
require_primary_idle('fixture')
for state in ('active','idle in transaction','idle in transaction (aborted)'):
 backends.append({'pid':903,'backend':'client backend','state':state,'xact':False})
 try:require_primary_idle('fixture')
 except ValueError as error:assert str(error)=='replacement_primary_client_transactions_active'
 else:raise AssertionError('active client transaction was accepted')
 backends.pop()
`
	cmd := exec.Command("python3", "-c", "import sys\n"+program)
	cmd.Stdin = strings.NewReader(replacementSessionCensusDefinitions)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("quiescence fixture: %v\n%s", err, out)
	}
}

func TestProductionReplacementTransientSSHSessionConfirmation(t *testing.T) {
	program := `import copy,sys
exec(sys.stdin.read(),globals())
def row(ppid,sid,uid,comm,*argv):
 return {'ppid':ppid,'sid':sid,'uids':[uid]*4,'comm':comm,'argv':list(argv)}
base={1:row(0,1,0,'systemd','/sbin/init'),2:row(1,2,0,'sshd','sshd: listener'),90:row(2,90,0,'sshd-session','sshd-session: root@notty'),100:row(90,90,0,'python3','python3','-')}
tail=copy.deepcopy(base)
tail[200]=row(2,200,0,'sshd-session','sshd-session: root@notty')
tail[200]['cgroups']=['/system.slice/ssh.service']
def check(first,following,code=None,pid=None,wait=True,uid=None,elapsed=None):
 global read_sessions
 snapshots=[copy.deepcopy(first)]+[copy.deepcopy(value) for value in following]
 sleeps=[];clock=[0.0];reads=[0]
 def read():
  reads[0]+=1
  if len(snapshots)>1:return snapshots.pop(0)
  return snapshots[0]
 def sleep(seconds):
  assert 0<seconds<=.25,seconds
  sleeps.append(seconds);clock[0]+=seconds
 read_sessions=read
 time.sleep=sleep
 time.monotonic=lambda:clock[0]
 try:
  assert require_sessions_quiescent(100,uid)
 except ValueError as error:
  assert str(error)==code,(str(error),code)
  if pid is not None:assert error.offender['pid']==pid,error.offender
 else:assert code is None,'unsafe session was accepted'
 assert bool(sleeps)==wait,sleeps
 if elapsed is not None:assert clock[0]==elapsed,(clock,elapsed)
 assert reads[0]==(len(sleeps) if clock[0]==40 else len(sleeps)+1),reads
# Idle hosts return immediately; a vanished tail returns at the first clean poll.
check(base,[],wait=False,elapsed=0)
check(tail,[base],elapsed=.25)
# Persistent sessions stop at one absolute deadline and preserve diagnostics.
check(tail,[tail],'replacement_other_root_ssh_session',200,elapsed=40)
# Even a leader transitioning to an otherwise accepted preauth shape must vanish.
preauth=copy.deepcopy(tail);preauth[200]['argv']=['sshd-session: unknown [priv]']
preauth[201]=row(200,200,983,'sshd-auth','sshd-auth: unknown [net]')
assert validate_sessions(preauth,100)
check(tail,[preauth],'replacement_other_root_ssh_session',200,elapsed=40)
# Remember every observed descendant across setsid, UID change and reparenting.
detached=copy.deepcopy(tail)
detached[201]=row(200,201,991,'unknown-binary','/tmp/unknown-binary')
reparented=copy.deepcopy(base);reparented[201]=copy.deepcopy(detached[201]);reparented[201]['ppid']=1
check(detached,[reparented],'replacement_other_root_ssh_session',201,elapsed=40)
check(detached,[reparented,base],elapsed=.5)
# Every blocked tree must be seeded, including a child of the second tree.
# Both SSH parents disappear in the same poll; UID/SID and PPID exemptions
# must not discard the already observed surviving descendant.
multi=copy.deepcopy(tail)
multi[300]=row(2,300,0,'sshd-session','sshd-session: root@notty')
multi[301]=row(300,301,991,'unknown-binary','/tmp/unknown-binary')
remaining=copy.deepcopy(base);remaining[301]=copy.deepcopy(multi[301]);remaining[301]['ppid']=1
check(multi,[remaining],'replacement_other_root_ssh_session',301,elapsed=40)
check(multi,[remaining,base],elapsed=.5)
# New trees observed on later snapshots must also be remembered in full.
check(tail,[multi,remaining],'replacement_other_root_ssh_session',301,elapsed=40)
# PAM scopes retain descendants whose parent vanished between observations.
pam=copy.deepcopy(tail);pam[200]['cgroups']=['/user.slice/user-0.slice/session-42.scope']
late=copy.deepcopy(base);late[202]=row(1,202,991,'unknown-binary','/tmp/unknown-binary');late[202]['cgroups']=pam[200]['cgroups']
check(pam,[late],'replacement_other_root_ssh_session',202,elapsed=40)
# A vanished leader cannot hide surviving/new children, even otherwise unknown
# processes or non-root children which the ordinary root census ignores.
for uid in (0,991):
 child=copy.deepcopy(base)
 child[201]=row(1,200,uid,'unknown-binary','/tmp/unknown-binary')
 check(tail,[child],'replacement_other_root_ssh_session',201,elapsed=40)
child=copy.deepcopy(base);child[201]=row(1,200,0,'sh','/bin/sh')
check(tail,[child],'replacement_unknown_root_helper',201,elapsed=.25)
# Full validation also catches an unrelated blocker arriving during the wait.
new=copy.deepcopy(base);new[300]=row(1,300,0,'python3','python3','/tmp/helper.py')
check(tail,[new],'replacement_unknown_root_helper',300,elapsed=.25)
broken=copy.deepcopy(base);del broken[90]
check(tail,[broken],'replacement_session_census_unavailable',elapsed=.25)
# A replacement transient may disappear, but PID churn never renews the budget.
next_tail=copy.deepcopy(base);next_tail[300]=copy.deepcopy(tail[200]);next_tail[300]['sid']=300
check(tail,[next_tail,base],elapsed=.5)
check(tail,[tail]*158+[next_tail],'replacement_other_root_ssh_session',300,elapsed=40)
# Other root SSH layouts are also waited for, without being accepted.
foreign=copy.deepcopy(next_tail);foreign[300]['cgroups']=['/system.slice/other.service']
check(tail,[foreign],'replacement_other_root_ssh_session',300,elapsed=40)
# Dedicated-tunnel handling remains in effect during the second census.
tunnel=copy.deepcopy(base);tunnel[400]=row(2,400,0,'sshd-session','sshd-session: ultra-db-tunnel [priv]');tunnel[401]=row(400,401,991,'sshd-session','sshd-session: ultra-db-tunnel@notty')
check(tail,[tunnel],uid=991,elapsed=.25)
# All SSH layouts use the same deadline; they are never exempted.
for mutation in ('comm','cgroup','sid'):
 other=copy.deepcopy(tail)
 if mutation=='comm':other[200]['comm']='sshd'
 elif mutation=='cgroup':other[200]['cgroups']=['/system.slice/other.service']
 else:other[200]['sid']=201
 check(other,[base],elapsed=.25)
`
	cmd := exec.Command("python3", "-c", program)
	cmd.Stdin = strings.NewReader(replacementSessionCensusDefinitions)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("transient SSH session fixture: %v\n%s", err, out)
	}
}
func TestProductionReplacementQuiescenceDiagnostics(t *testing.T) {
	raw := []byte(
		`{"quiescent":false,"code":"replacement_unknown_root_helper","offender":{"pid":300,"ppid":1,"sid":300,"comm":"python3","argv_basenames":["python3","AnsiballZ_command.py"],"cgroups":["/system.slice/ultra-deploy-fixture.service"]}}`,
	)
	err := replacementQuiescenceResult(raw)
	if err == nil || !strings.Contains(err.Error(), `replacement_unknown_root_helper: offender={"pid":300`) ||
		!strings.Contains(err.Error(), "AnsiballZ_command.py") {
		t.Fatalf("missing offender: %v", err)
	}
	if err := replacementQuiescenceResult([]byte(`{"quiescent":false,"code":"unknown","offender":{"pid":300}}`)); err == nil ||
		err.Error() != "replacement_quiescence_not_verified" {
		t.Fatalf("unknown code exposed: %v", err)
	}
}

func TestProductionReplacementRemoteFencingAndCleanupIdempotence(t *testing.T) {
	program := `import tempfile,pathlib,os,sys,subprocess,types,shutil,json,signal,pwd,time,fcntl,ctypes
root=pathlib.Path(tempfile.mkdtemp(prefix='replacement-fixture-'))
try:
 for p in ('etc/systemd/system','etc/systemd/system/multi-user.target.wants','etc/ultra-relay','etc/ultra-db-tunnel','proc','sys/fs/cgroup','run/systemd/transient','opt','var/lib/ultra-relay','usr/local/bin'):(root/p).mkdir(parents=True,exist_ok=True)
 journal=root/'var/lib/ultra-relay/runtime.db';journal.write_bytes(b'fixture-accounting-journal'.ljust(4096,b'x'))
 (root/'etc/ultra-relay/fullchain.pem').write_text('fixture-certificate')
 (root/'etc/ultra-relay/privkey.pem').write_text('fixture-key')
 (root/'etc/ultra-db-tunnel/id_ed25519').write_text('fixture-tunnel-key')
 replica_unit=root/'etc/systemd/system/ultra-postgres-replica.service';replica_unit.write_text('fixture-retained-replica-unit')
 (root/'usr/local/bin/ultra-client').write_text('obsolete-client')
 (root/'etc/systemd/system/multi-user.target.wants/ultra-relay.service').symlink_to('../ultra-relay.service')
 replica_link=root/'etc/systemd/system/multi-user.target.wants/ultra-postgres-replica.service';replica_link.symlink_to('../ultra-postgres-replica.service')
 worker=root/'proc/200';worker.mkdir();(worker/'cmdline').write_bytes(b'/usr/local/bin/ultra-install\0operator-upgrade\0');(worker/'stat').write_text('200 (ultra-install) S '+'0 '*18+'123')
 active=True;relay='ultra-relay.service';unit_dir=root/'etc/systemd/system'
 (unit_dir/relay).write_text('fixture-relay-unit')
 (root/'etc/ultra-relay/spec.json').write_text('{"role":"bridge"}')
 binary=root/'usr/local/bin/ultra-relay';binary.write_bytes(b'fixture-binary')
 proc=root/'proc/300';proc.mkdir();(proc/'exe').symlink_to(binary)
 (proc/'status').write_text('Uid: 900 900 900 900\n')
 (proc/'cmdline').write_bytes(os.fsencode(binary)+b'\0-spec\0'+os.fsencode(root/'etc/ultra-relay/spec.json')+b'\0')
 boot=root/'proc/sys/kernel/random/boot_id';boot.parent.mkdir(parents=True);boot.write_text('1'*32)
 read_stat=os.stat;read_fstat=os.fstat
 def as_root(st):
  return types.SimpleNamespace(**{k:getattr(st,k) for k in dir(st) if k.startswith('st_') and k!='st_uid'},st_uid=0)
 os.stat=lambda p,*a,**kw: as_root(read_stat(p,*a,**kw))
 os.fstat=lambda fd: as_root(read_fstat(fd))
 pwd.getpwnam=lambda name:types.SimpleNamespace(pw_uid=900,pw_gid=900)
 timer=[1000000000]
 time.monotonic_ns=lambda:timer[0]
 time.monotonic=lambda:timer[0]/1000000000
 time.sleep=lambda seconds:timer.__setitem__(0,timer[0]+int(seconds*1000000000))
 os.pidfd_open=lambda pid:os.open(proc/'status',os.O_RDONLY)
 behavior='unsupported';fence_calls=[];foreign_unit=False
 def terminate(fd,sig):
  global active
  assert sig==signal.SIGTERM and (unit_dir/relay).is_symlink()
  assert json.loads((unit_dir/'.ultra-replacement-bridge.json').read_text())['phase']=='pending'
  fence_calls.append('term');active=False;shutil.rmtree(proc)
  if behavior=='interrupted':raise KeyboardInterrupt
 signal.pidfd_send_signal=terminate
 def pin(*args):return 0
 ctypes.CDLL=lambda _:types.SimpleNamespace(sd_bus_open_system=pin,sd_bus_call_method=pin)
 def run(args,**kw):
  global active
  rc=0
  if args[0]=='ip':out='[{"addr_info":[{"local":"192.0.2.10"}]}]'
  elif '/fd/' in args[0]:out=json.dumps([] if behavior=='unsupported' else ['manual-update-checkpoint-v1'])
  elif args[0]=='journalctl':
   assert '--boot' in args and '_TRANSPORT=stdout' in args
   match=dict(x.split('=',1) for x in args if x.startswith(('_','MESSAGE=')))
   match['__MONOTONIC_TIMESTAMP']=str(timer[0]//1000)
   if behavior=='wrong-invocation':match['_SYSTEMD_INVOCATION_ID']='5'*32
   out=json.dumps(match) if behavior!='missing' else ''
  elif args[1]=='list-units':out='ultra-deploy-'+('a'*64)+'.service loaded active running fixture\nultra-postgres-replica.service loaded active running fixture\n'+('ultra-foreign.service loaded active running fixture\n' if foreign_unit else '')
  elif args[1]=='list-unit-files':out='';rc=1
  elif args[1]=='show':
   name=args[2];is_relay=name==relay;path=unit_dir/name;running=is_relay and active
   props=dict(LoadState='masked' if path.is_symlink() else 'loaded' if path.exists() else 'not-found',ActiveState='active' if running else 'inactive',SubState='running' if running else 'dead',MainPID='300' if running else '0',ControlPID='0',ControlGroup='/system.slice/'+relay if running else '',Job='')
   if is_relay:props.update(InvocationID='2'*32,ExecMainPID='300',ExecMainStartTimestampMonotonic='10',ExecMainExitTimestampMonotonic=str(timer[0]//1000),ExecMainCode='1',ExecMainStatus='0',Result='success',KillMode='control-group',KillSignal='15',ExecStop='',ExecStopPost='',StandardError='inherit',StandardOutput='journal')
   out='\n'.join(k+'='+v for k,v in props.items())
  else:
   assert relay not in args, args
   out=''
  return types.SimpleNamespace(returncode=rc,stdout=out,stderr='')
 subprocess.run=run
 os.geteuid=lambda:0
 os.kill=lambda pid,sig:shutil.rmtree(root/'proc'/str(pid))
 source=sys.stdin.read()
 for path in ('/etc','/proc','/sys/fs/cgroup','/run','/opt','/var/lib','/usr/local/bin','/usr/lib','/lib'):source=source.replace("'"+path,"'"+str(root)+path)
 def execute(mode,code=None,role='bridge',expected=True):
  sys.argv=['fixture',mode,role,'b'*64,'192.0.2.40','[]',str(expected).lower()]
  ns={}
  try:exec(compile(source,'<replacement-host>','exec'),ns)
  except ValueError as e:assert str(e)==code,(str(e),code)
  else:assert code is None,code
  finally:
   if 'directory' in ns:os.close(ns['directory'])
   sys.excepthook=sys.__excepthook__
 foreign_unit=True
 execute('discover','replacement_unknown_ultra_unit')
 assert not (unit_dir/relay).is_symlink() and not fence_calls
 foreign_unit=False
 execute('discover','replacement_worker_requires_shutdown')
 assert worker.exists()
 for command in (b'/usr/bin/ansible-playbook\0foreign.yml\0',b'/usr/bin/python3\0/opt/ultra-recovery/reconcile.py\0',b'/usr/local/bin/ultra-install-linux-amd64\0'):
  (worker/'cmdline').write_bytes(command)
  execute('discover','replacement_worker_requires_shutdown')
  assert worker.exists()
 shutil.rmtree(worker)
 foreign_unit=True
 # A lookalike DB tunnel name is not an exempt retained unit.
 previous_run=subprocess.run
 def lookalike(args,**kw):
  result=previous_run(args,**kw)
  if len(args)>1 and args[1]=='list-units':result.stdout='ultra-db-tunnel.extra.service loaded active running fixture\n'
  return result
 subprocess.run=lookalike
 execute('discover','replacement_unknown_ultra_unit')
 subprocess.run=previous_run;foreign_unit=False
 # Discovery must not parse or depend on the disposable legacy journal.
 journal.unlink();execute('discover')
 for data in (b'',b'broken',b'fixture-accounting-journal'.ljust(4096,b'x')):
  journal.write_bytes(data);execute('discover')
 assert not (unit_dir/relay).is_symlink() and not fence_calls
 # Synthetic foreign ownership and a mount table with a nested bind mount:
 # the fail-closed gate must run before inspecting or changing either.
 foreign=root/'opt/ultra-ansible/foreign';foreign.mkdir(parents=True)
 (foreign/'data').write_text('foreign-data')
 mountinfo=root/'proc/self/mountinfo';mountinfo.parent.mkdir(parents=True)
 mountinfo.write_text('42 1 8:1 /foreign '+str(foreign)+' rw - ext4 /dev/fixture rw\n')
 pgdata=root/'var/lib/postgresql/16/ultra-replica';pgdata.mkdir(parents=True)
 (pgdata/'PG_VERSION').write_text('fixture-db')
 foreign_unit_path=unit_dir/'ultra-bot.service';foreign_unit_path.write_text('foreign-unit')
 # Manual preparation or a non-bridge role must not bypass the ownership gate.
 # In particular, exit TLS and retained DB objects are not cleanup authority.
 for role,retained in (('bridge',True),('exit-0',False),('former-0',False)):
  for mode in ('fence','clean'):
   execute(mode,'replacement_ownership_boundary_unverified',role,retained)
 assert not (unit_dir/relay).is_symlink() and not fence_calls
 assert (foreign/'data').read_text()=='foreign-data' and mountinfo.exists()
 assert (pgdata/'PG_VERSION').read_text()=='fixture-db' and foreign_unit_path.read_text()=='foreign-unit'
 mountinfo.write_text('1 0 8:1 / / rw - ext4 /dev/fixture rw\n')
 # Exercise the legacy implementation only in this synthetic fixture.
 source=source.replace("need(mode=='discover','replacement_ownership_boundary_unverified')",'')
 behavior='interrupted'
 execute('discover')
 try:execute('fence')
 except KeyboardInterrupt:pass
 else:raise AssertionError('interruption expected')
 assert fence_calls==['term'] and (unit_dir/relay).is_symlink()
 execute('clean','replacement_bridge_checkpoint_unverified')
 for broken in ('missing','wrong-invocation'):
  behavior=broken;execute('fence','replacement_bridge_checkpoint_unverified')
  assert fence_calls==['term'] and (unit_dir/relay).is_symlink()
 behavior='ok'
 execute('fence')
 mountinfo.write_text('1 0 8:1 / / rw - ext4 /dev/fixture rw\n42 1 8:1 /foreign '+str(foreign)+' rw - ext4 /dev/fixture rw\n')
 execute('clean','replacement_cleanup_mount_present')
 assert (foreign/'data').read_text()=='foreign-data' and (pgdata/'PG_VERSION').read_text()=='fixture-db'
 mountinfo.write_text('1 0 8:1 / / rw - ext4 /dev/fixture rw\n')
 for mode in ('fence','clean','clean'):
  execute(mode)
  mask=root/'etc/systemd/system'/('ultra-deploy-'+('a'*64)+'.service')
  assert (unit_dir/relay).is_symlink() and fence_calls==['term']
  assert mask.is_symlink() and os.readlink(mask)=='/dev/null'
  assert (root/'etc/ultra-relay/fullchain.pem').read_text()=='fixture-certificate'
  assert (root/'etc/ultra-db-tunnel/id_ed25519').read_text()=='fixture-tunnel-key'
  assert journal.read_bytes()==b'fixture-accounting-journal'.ljust(4096,b'x')
  assert replica_unit.read_text()=='fixture-retained-replica-unit'
  assert replica_link.is_symlink() and os.readlink(replica_link)=='../ultra-postgres-replica.service'
  if mode=='clean':
   assert not (root/'etc/systemd/system/ultra-auto-upgrade.timer').is_symlink()
   assert not (root/'etc/systemd/system/ultra-recovery-backup.service').is_symlink()
   assert not (root/'etc/systemd/system/multi-user.target.wants/ultra-relay.service').is_symlink()
   assert not (root/'usr/local/bin/ultra-client').exists()
   inode=(root/'etc/ultra-relay/exit_nodes.bootstrap.json').stat().st_ino
   if 'old_inode' in globals():assert inode==old_inode
   old_inode=inode
 with journal.open('rb') as f:
  fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
  execute('clean','replacement_bridge_journal_busy')
 journal.write_bytes(b'changed'.ljust(4096,b'x'))
 execute('clean','replacement_bridge_journal_changed')
finally:shutil.rmtree(root)
`
	cmd := exec.Command("python3", "-c", program)
	cmd.Stdin = strings.NewReader(replacementHostProgram)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("remote fixture: %v\n%s", err, out)
	}
}

func TestReplacementMountAdmission(t *testing.T) {
	program := `import os,re,sys,tempfile,pathlib
exec(sys.stdin.read())
with tempfile.TemporaryDirectory() as d:
 p=pathlib.Path(d)/'mountinfo'
 def check(rows,target,expected=None):
  p.write_text(rows)
  try:require_no_mounts(target,p)
  except ValueError as e:assert str(e)==expected,(str(e),expected)
  else:assert expected is None,expected
 root='1 0 8:1 / / rw - ext4 /dev/fixture rw\n'
 check(root,'/opt/ultra')
 check(root+'2 1 8:1 /foreign /opt/ultra/data rw - ext4 /dev/fixture rw\n','/opt/ultra','replacement_cleanup_mount_present')
 check(root+'2 1 8:1 /foreign /opt/ultra rw - ext4 /dev/fixture rw\n','/opt/ultra','replacement_cleanup_mount_present')
 check(root+'2 1 8:1 /foreign /opt/ultra\\040space/data rw - ext4 /dev/fixture rw\n','/opt/ultra space','replacement_cleanup_mount_present')
 check(root+'2 1 8:1 /foreign /opt/ultra-other rw - ext4 /dev/fixture rw\n','/opt/ultra')
 check(root+'malformed\n','/opt/ultra','replacement_mountinfo_unavailable')
 check(root+'2 1 8:1 / /elsewhere rw optional extra -\n','/opt/ultra','replacement_mountinfo_unavailable')
 check(root+'1 1 8:1 / /elsewhere rw - ext4 /dev/fixture rw\n','/opt/ultra','replacement_mountinfo_unavailable')
 check(root+'0 1 8:1 / /elsewhere rw - ext4 /dev/fixture rw\n','/opt/ultra','replacement_mountinfo_unavailable')
 check(root+'2 1 8:1 / /elsewhere rw shared:1 - ext4 /dev/fixture rw\n','/opt/ultra')
 check('2 1 8:1 / /elsewhere rw - ext4 /dev/fixture rw\n','/opt/ultra','replacement_mountinfo_unavailable')
 p.write_bytes(root.encode()+b'2 1 8:1 / /opt/ultra/\xff rw - ext4 /dev/fixture rw\n')
 try:require_no_mounts('/opt/ultra',p)
 except ValueError as e:assert str(e)=='replacement_cleanup_mount_present'
 else:raise AssertionError('non-UTF8 mount missed')
 check(root+'2 1 8:1 / /opt/ultra/\u00a0child rw - ext4 /dev/fixture rw\n','/opt/ultra','replacement_cleanup_mount_present')
 check(root+'2 1 8:1 / /elsewhere/\u2028child rw - ext4 /dev/fixture rw\n','/opt/ultra')
 check(root+'2 1 8:1 / /opt/ultra\\777x rw - ext4 /dev/fixture rw\n','/opt/ultra','replacement_mountinfo_unavailable')
 check('','/opt/ultra','replacement_mountinfo_unavailable')
 p.unlink()
 try:require_no_mounts('/opt/ultra',p)
 except ValueError as e:assert str(e)=='replacement_mountinfo_unavailable'
 else:raise AssertionError('missing mountinfo accepted')
`
	cmd := exec.Command("python3", "-c", program)
	cmd.Stdin = strings.NewReader(replacementMountDefinitions)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("mount fixture: %v\n%s", err, out)
	}
}

func TestReplacementDropinAdmission(t *testing.T) {
	program := `import os,re,sys,stat,tempfile
from pathlib import Path
exec(sys.stdin.read())
with tempfile.TemporaryDirectory() as d:
 root=Path(d);mountinfo=root/'mountinfo';mountinfo.write_text('1 0 8:1 / / rw - ext4 /dev/fixture rw\n')
 original=require_no_mounts
 def require_no_mounts(path):return original(path,mountinfo)
 names=['ultra-relay.service','ultra-bot.service','ultra-ansible-controller.service']
 validate_dropins(root,names)
 relay=root/'ultra-relay.service.d';relay.mkdir();(relay/'automation.conf').write_text('fixture')
 validate_dropins(root,names)
 def rejected():
  try:validate_dropins(root,names)
  except ValueError as e:assert str(e)=='replacement_unknown_unit_dropin'
  else:raise AssertionError('unknown drop-in accepted')
 (relay/'foreign.conf').write_text('fixture');rejected();(relay/'foreign.conf').unlink()
 (relay/'automation.conf').unlink();(relay/'automation.conf').symlink_to('/dev/null');rejected()
`
	cmd := exec.Command("python3", "-c", program)
	cmd.Stdin = strings.NewReader(replacementMountDefinitions + replacementDropinDefinitions)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("drop-in fixture: %v\n%s", err, out)
	}
}

func TestReplacementFenceAdmissionModel(t *testing.T) {
	program := `import sys
exec(sys.stdin.read())
name='ultra-relay.service';managed={name}
base=dict(LoadState='loaded',ActiveState='inactive',SubState='dead',MainPID='0',ControlPID='0',ControlGroup='',Job='',ExecStop='',ExecStopPost='',KillMode='control-group',Requires='',Requisite='',BindsTo='',PartOf='',Conflicts='',RequiredBy='',RequisiteOf='',BoundBy='',ConsistsOf='',ConflictedBy='',TriggeredBy='',Triggers='')
assert fence_admit_unit(name,base,[],managed)
def reject(changes,code,pids=None,units=managed):
 p=dict(base);p.update(changes)
 try:fence_admit_unit(name,p,[] if pids is None else pids,units)
 except ValueError as e:assert str(e)==code,(str(e),code)
 else:raise AssertionError(code)
for key in ('ExecStop','ExecStopPost'):reject({key:'/bin/false'},'replacement_fence_stop_hook_forbidden')
for key in ('Requires','Requisite','BindsTo','PartOf','Conflicts','RequiredBy','RequisiteOf','BoundBy','ConsistsOf','ConflictedBy','TriggeredBy','Triggers'):reject({key:'ssh.service'},'replacement_fence_dependencies_unsupported')
reject({'Job':'24/start'},'replacement_fence_job_pending')
reject({'KillMode':'none'},'replacement_fence_kill_mode_unsupported')
reject({'ActiveState':'active','SubState':'running','MainPID':'123'},'replacement_fence_unit_not_idle')
reject({'ControlGroup':'/system.slice/ssh.service'},'replacement_fence_cgroup_unsupported')
reject({},'replacement_fence_cgroup_not_empty',[12])
reject({},'replacement_fence_cgroup_unavailable',['12'])
for pids in (None, [0], [-1], [True], [1.5]):
 p=dict(base)
 try:fence_admit_unit(name,p,pids,managed)
 except ValueError as e:assert str(e)=='replacement_fence_cgroup_unavailable',(pids,str(e))
 else:raise AssertionError(('invalid cgroup accepted',pids))
reject({'LoadState':'error'},'replacement_fence_unit_load_unsupported')
reject({'ControlPID':'123'},'replacement_fence_unit_not_idle')
reject({'SubState':'running'},'replacement_fence_unit_not_idle')
reject({},'replacement_fence_unit_unknown',units=set())
p=dict(base);del p['ExecStop']
try:fence_admit_unit(name,p,[],managed)
except ValueError as e:assert str(e)=='replacement_fence_properties_unavailable'
else:raise AssertionError('missing properties accepted')
`
	cmd := exec.Command("python3", "-c", program)
	cmd.Stdin = strings.NewReader(replacementFenceAdmissionDefinitions)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("fence admission model: %v\n%s", err, out)
	}
}

func TestReplacementHostReceiptRequiresBridgeCheckpoint(t *testing.T) {
	for _, tc := range []struct {
		mode, checkpoint string
		bridge, accepted bool
	}{
		{"discover", "unassessed", true, true},
		{"fence", "unassessed", true, false},
		{"clean", "unassessed", false, false},
		{"discover", "running", true, true},
		{"discover", "pending", true, true},
		{"fence", "pending", true, false},
		{"fence", "verified", true, true},
		{"fence", "not-required", true, false},
		{"clean", "running", true, false},
		{"clean", "", true, false},
		{"clean", "empty", true, true},
		{"clean", "not-required", false, true},
	} {
		raw := mustReplacementJSON(map[string]string{"state": tc.mode, "binding": "fixture", "bridge_checkpoint": tc.checkpoint})
		if err := validateReplacementHostReceipt(raw, tc.mode, "fixture", tc.bridge); (err == nil) != tc.accepted {
			t.Errorf("%+v: %v", tc, err)
		}
	}
	if err := validateReplacementHostReceipt([]byte(`{"code":"replacement_bridge_checkpoint_unsupported"}`), "discover", "fixture", true); err == nil ||
		err.Error() != "replacement_bridge_checkpoint_unsupported" {
		t.Fatalf("missing actionable legacy diagnostic: %v", err)
	}
}

func TestProductionReplacementKeyedRouteComparison(t *testing.T) {
	one := exits.BootstrapEntry{Name: "a", Address: "192.0.2.1", Port: 443, TunnelUUID: "9c92f7c9-a088-4982-a977-9e4fd270b3b5"}
	two := exits.BootstrapEntry{Name: "b", Address: "192.0.2.2", Port: 443, TunnelUUID: "9c92f7c9-a088-4982-a977-9e4fd270b3b6"}
	if err := comparePreservedRouteIdentities([]exits.BootstrapEntry{one, two}, []exits.BootstrapEntry{two, one}); err != nil {
		t.Fatal(err)
	}
	two.TunnelUUID = one.TunnelUUID
	if err := comparePreservedRouteIdentities([]exits.BootstrapEntry{one, two}, []exits.BootstrapEntry{one, one}); err == nil {
		t.Fatal("duplicate/mismatched routes accepted")
	}
}
