package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	ansibleassets "github.com/NikitaDmitryuk/ultra/deploy/ansible"
	"github.com/NikitaDmitryuk/ultra/internal/exits"
	"github.com/NikitaDmitryuk/ultra/internal/install"
	"github.com/NikitaDmitryuk/ultra/internal/installplan"
)

func TestPreservedPrimaryDesiredExcludesProvisioningAndPreservesCredentials(t *testing.T) {
	p, ds, inv, inspection := dependencyFixture(t)
	p.Database = installplan.DatabaseConfig{Enabled: true, Name: "fixture", User: "app", PrimaryHost: "192.0.2.40"}
	p.SourceValues = map[string]string{preservePrimarySourceKey: "true"}
	path := filepath.Join(t.TempDir(), "credentials.json")
	p.Secrets.DatabaseCredentialsFile = path
	ds.DBDSN = "postgres://app:fixture@127.0.0.1:25432/fixture"
	raw, _ := json.Marshal(map[string]any{"database": map[string]string{"dsn": ds.DBDSN}})
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	ds.PostgresConfig = &install.PostgresConfig{DBName: "fixture", DBUser: "app", DBPassword: "fixture"}
	inv["all"].(map[string]any)["children"].(map[string]any)["databases"] = map[string]any{
		"hosts": map[string]any{"database": map[string]any{}},
	}
	directory := t.TempDir()
	prior := []exits.BootstrapEntry{
		{
			Name:                 "primary",
			Address:              "192.0.2.20",
			Port:                 24443,
			TunnelUUID:           "9c92f7c9-a088-4982-a977-9e4fd270b3b5",
			PinnedPeerCertSHA256: strings.Repeat("a", 64),
		},
	}
	ds.Bootstrap = append([]exits.BootstrapEntry(nil), prior...)
	ds.Bootstrap[0].PinnedPeerCertSHA256 = "" // Fresh renderer has not observed the exit certificate.
	if err := preparePreservedPrimaryDesired(p, ds, inv, directory, prior); err != nil {
		t.Fatal(err)
	}
	if ds.PostgresConfig != nil {
		t.Fatal("primary provisioning survived preservation mode")
	}
	if err := prepareBootstrapVariables(p, ds, inv, inspection, directory); err != nil {
		t.Fatal(err)
	}
	db := dependencyVars(inv, "databases", "database")
	for _, key := range []string{"ultra_postgres", "ultra_database_import_dump", "ultra_database_import_password"} {
		if _, found := db[key]; found {
			t.Fatalf("primary mutation input leaked: %s", key)
		}
	}
	bridge := dependencyVars(inv, "bridge", "bridge")
	replica, found := bridge["ultra_postgres_replica"].(map[string]any)
	if !found || replica["primary_host"] != p.Database.PrimaryHost || replica["password"] != postgresReplicationPassword("fixture") {
		t.Fatal("preserved primary standby lost its existing derived credential")
	}
	common := inv["all"].(map[string]any)["vars"].(map[string]any)
	if common["ultra_preserved_primary_routes"].([]exits.BootstrapEntry)[0].PinnedPeerCertSHA256 != prior[0].PinnedPeerCertSHA256 {
		t.Fatal("fresh renderer replaced original TLS trust")
	}
	if common["ultra_generate_exit_tls"] != false || common["ultra_preserve_primary"] != true {
		t.Fatal("preserved primary or TLS mode missing")
	}
	if common["ultra_preserved_primary_database"] != "fixture" || common["ultra_preserved_primary_user"] != "app" {
		t.Fatal("preserved primary monitor target missing")
	}
	if err := validatePreservedPrimaryFrozenMode(p, inv); err != nil {
		t.Fatal(err)
	}
	common["ultra_preserve_primary"] = false
	if err := validatePreservedPrimaryFrozenMode(p, inv); err == nil {
		t.Fatal("changed frozen preservation mode accepted")
	}
	common["ultra_preserve_primary"] = true
	delete(p.SourceValues, preservePrimarySourceKey)
	if err := validatePreservedPrimaryFrozenMode(p, inv); err == nil {
		t.Fatal("ordinary bootstrap reused a preserved-primary frozen request")
	}
	ds.DBDSN = "postgres://app:changed@127.0.0.1:25432/fixture"
	if err := preparePreservedPrimaryDesired(p, ds, inv, directory, prior); err == nil {
		t.Fatal("changed primary credentials accepted")
	}
}

func TestPreservedPrimaryRoutesRetainExactTunnelIdentity(t *testing.T) {
	p := &installplan.InstallPlan{Exits: []installplan.ExitNode{{Name: "main", DialAddr: "192.0.2.20", Port: 24443}}}
	route := exits.BootstrapEntry{
		Name:                 "main",
		Address:              "192.0.2.20",
		Port:                 24443,
		TunnelUUID:           "9c92f7c9-a088-4982-a977-9e4fd270b3b5",
		PinnedPeerCertSHA256: strings.Repeat("a", 64),
	}
	inspection := func(raw []byte) map[string]bootstrapInspection {
		wire, _ := json.Marshal(
			map[string]any{
				"files": []map[string]string{{"source": exits.BootstrapFileName, "content": base64.StdEncoding.EncodeToString(raw)}},
			},
		)
		var i bootstrapInspection
		if err := json.Unmarshal(wire, &i); err != nil {
			t.Fatal(err)
		}
		return map[string]bootstrapInspection{"bridge": i}
	}
	raw, _ := json.Marshal([]exits.BootstrapEntry{route})
	got, err := preservedPrimaryBootstrapRoutes(p, inspection(raw))
	if err != nil || len(got) != 1 || got[0].TunnelUUID != route.TunnelUUID || got[0].PinnedPeerCertSHA256 != route.PinnedPeerCertSHA256 {
		t.Fatalf("route identity not retained: %v", err)
	}
	dynamic := exits.BootstrapEntry{
		Name:       "vultr-atl",
		Address:    "192.0.2.99",
		Port:       51001,
		TunnelUUID: "44444444-4444-4444-8444-444444444444",
		Priority:   75,
		Enabled:    exits.BootstrapEnabledPtr(true),
	}
	full, _ := json.Marshal([]exits.BootstrapEntry{route, dynamic})
	got, err = preservedPrimaryBootstrapRoutes(p, inspection(full))
	if err != nil || len(got) != 1 || got[0].Name != route.Name || got[0].PinnedPeerCertSHA256 != route.PinnedPeerCertSHA256 {
		t.Fatalf("unmanaged database routes were not preserved outside the managed bootstrap subset: %v", err)
	}
	ambiguous, _ := json.Marshal([]exits.BootstrapEntry{route, route})
	if _, err := preservedPrimaryBootstrapRoutes(p, inspection(ambiguous)); err == nil {
		t.Fatal("ambiguous managed route accepted")
	}
	for _, invalid := range [][]byte{nil, []byte(`[]`), []byte(`[{"name":"main","name":"other"}]`)} {
		if _, err := preservedPrimaryBootstrapRoutes(p, inspection(invalid)); err == nil {
			t.Fatal("missing, changed or ambiguous route accepted")
		}
	}
	p.Exits[0].DialAddr = "192.0.2.21"
	if _, err := preservedPrimaryBootstrapRoutes(p, inspection(raw)); err == nil {
		t.Fatal("replacement address silently reused old tunnel identity")
	}
}

func TestPreservedPrimaryPlaybooksExcludePrimaryMutation(t *testing.T) {
	// Parse the actual embedded playbooks, so adding a new unguarded primary
	// task or provisioning role fails this regression test.
	program := `import copy,json,sys,yaml
preserve='ultra_preserve_primary | default(false) | bool'
not_preserve='not ('+preserve+')'
role_guards={'postgres':not_preserve+' and ultra_postgres is defined','database_import':not_preserve+" and ultra_database_import_dump | default('') | length > 0"}
def primary_play(name,plays):
 matches=[(i,play) for i,play in enumerate(plays) if play.get('name')=='Verify preserved primary before application mutation']
 assert len(matches)==1, (name,matches)
 index,primary=matches[0]
 preflight={'name':'Reject unaccepted tunnel recovery before bootstrap mutations','hosts':'exits','gather_facts':False,'any_errors_fatal':True,'tasks':[{'name':'Verify managed tunnel recovery is absent','ultra_tunnel_tls_fence':{'action':'bootstrap-preflight','domain':"{{ ultra_tunnel_domain | default('') }}"}}]}
 assert plays[:index]==([preflight] if name=='bootstrap.yml' else []), (name,plays[:index])
 expected={'name':'Verify preserved primary before application mutation','hosts':'databases','gather_facts':False,'any_errors_fatal':True,'tasks':[
  {'name':'Verify preserved primary','ansible.builtin.import_tasks':'tasks/preserved-primary-before.yml','when':preserve},
  {'name':'Restore replica-state observation on the preserved primary','ansible.builtin.include_role':{'name':'postgres','tasks_from':'monitor'},'vars':{'postgres_monitor_database_name':'{{ ultra_preserved_primary_database }}','postgres_monitor_database_user':'{{ ultra_preserved_primary_user }}'},'when':preserve}]}
 assert primary==expected, (name,primary)
 return primary
def validate(name,plays):
 primary=primary_play(name,plays)
 standby=[role for play in plays for role in play.get('roles',[]) if isinstance(role,dict) and role.get('role')=='postgres_replica']
 assert len(standby)==1 and standby[0]['when']=='ultra_postgres_replica is defined', (name,standby)
 prerequisites=[task for play in plays for task in play.get('tasks',[]) if task.get('name')=='Observe preserved primary replica prerequisites without provisioning']
 assert len(prerequisites)==1, (name,prerequisites)
 database_plays=[play for play in plays if play.get('name')=='Configure primary database']
 assert len(database_plays)==1, (name,database_plays)
 database=database_plays[0]
 for section,task_name,guard in [
  ('pre_tasks','Install client tools for archive validation',role_guards['database_import']),
  ('pre_tasks','Check archive and existing database before provisioning',role_guards['database_import']),
  ('post_tasks','Configure managed bridge replication observation after database import',role_guards['postgres'])]:
  matches=[task for task in database.get(section,[]) if task.get('name')==task_name]
  assert len(matches)==1 and matches[0].get('when')==guard, (name,section,task_name,matches)
 for play in plays:
  for role in play.get('roles',[]):
   if isinstance(role,dict) and role.get('role') in ('postgres','database_import'):
     assert role.get('when')==role_guards[role['role']], (name,role)
   if isinstance(role,dict) and role.get('role') == 'postgres_replica':
    assert role.get('when') == 'ultra_postgres_replica is defined', (name,role)
  if play['name']=='Prepare primary replication slot and identity':
   preserved_index=next(i for i,task in enumerate(play['tasks']) if task.get('name')=='Observe preserved primary replica prerequisites without provisioning')
   assert all(i < preserved_index for i,task in enumerate(play['tasks']) if task.get('register') in ('postgres_replica_primary_identity','postgres_replica_primary_parameters')), (name,'skipped registers overwrite preserved projections')
   for task in play['tasks']:
    if task.get('name') == 'Observe preserved primary replica prerequisites without provisioning':
     assert task['ansible.builtin.include_role'] == {'name':'postgres_replica','tasks_from':'preserved_primary'}
     assert task['when'] == 'ultra_preserve_primary | default(false) | bool'
    else:
     assert task.get('when')==not_preserve, (name,task)
  monitor=[task for task in primary['tasks'] if task.get('name')=='Restore replica-state observation on the preserved primary']
  assert len(monitor)==1 and monitor[0]['when']=='ultra_preserve_primary | default(false) | bool', (name,monitor)
  assert monitor[0]['vars']=={'postgres_monitor_database_name':'{{ ultra_preserved_primary_database }}','postgres_monitor_database_user':'{{ ultra_preserved_primary_user }}'}, (name,monitor)
for name,text in json.load(sys.stdin).items():
 plays=yaml.safe_load(text)
 validate(name,plays)
 def rejected(label,mutate):
  fixture=copy.deepcopy(plays)
  mutate(fixture)
  try:
   validate(name,fixture)
  except AssertionError:
   return
  raise AssertionError((name,label,'accepted'))
 def gate(p):
  return next(play for play in p if play.get('name')=='Verify preserved primary before application mutation')
 def replication(p):
  return next(play for play in p if play.get('name')=='Prepare primary replication slot and identity')
 def postgres_role(p):
  return next(role for play in p for role in play.get('roles',[]) if isinstance(role,dict) and role.get('role')=='postgres')
 def database_preflight(p):
  return next(task for play in p if play.get('name')=='Configure primary database' for task in play['pre_tasks'] if task.get('name')=='Check archive and existing database before provisioning')
 rejected('extra play',lambda p:p.insert(0,{'name':'unexpected','hosts':'databases'}))
 rejected('gate pre_tasks',lambda p:gate(p).update(pre_tasks=[{'name':'unexpected'}]))
 rejected('gate disabled',lambda p:gate(p).update(when=False))
 rejected('gate task changed',lambda p:gate(p)['tasks'][0].update(when=False))
 rejected('role guard weakened',lambda p:postgres_role(p).update(when=postgres_role(p)['when']+' or true'))
 rejected('task guard weakened',lambda p:replication(p)['tasks'][0].update(when=not_preserve+' or true'))
 rejected('preflight guard weakened',lambda p:database_preflight(p).update(when=database_preflight(p)['when']+' or true'))
 if name=='bootstrap.yml':
  rejected('preflight changed',lambda p:p[0]['tasks'][0]['ultra_tunnel_tls_fence'].update(action='other'))
`
	payload := map[string]string{}
	for _, name := range []string{"bootstrap.yml", "bootstrap-postgres.yml"} {
		raw, err := ansibleassets.Bundle.ReadFile("playbooks/" + name)
		if err != nil {
			t.Fatal(err)
		}
		payload[name] = string(raw)
	}
	monitor, err := os.ReadFile(filepath.Join("..", "..", "deploy", "ansible", "roles", "postgres", "tasks", "monitor.yml"))
	if err != nil {
		t.Fatal(err)
	}
	monitorSQL := string(monitor)
	for _, forbidden := range []string{"DROP ", "TRUNCATE ", "INSERT INTO ", "UPDATE ", "DELETE FROM ", "ALTER TABLE "} {
		if strings.Contains(strings.ToUpper(monitorSQL), forbidden) {
			t.Fatalf("replica monitor changes application data: %s", forbidden)
		}
	}
	raw, _ := json.Marshal(payload)
	cmd := exec.Command("python3", "-c", program)
	cmd.Stdin = strings.NewReader(string(raw))
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("primary mutation gate: %v %s", err, output)
	}
}

func TestPreservedPrimaryIdentityAcrossComponentProcesses(t *testing.T) {
	ansible, err := exec.LookPath("ansible-playbook")
	if err != nil {
		t.Skip("local ansible-playbook is unavailable")
	}
	socketDirectory, err := os.MkdirTemp("", "upp-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(socketDirectory) })
	listener, err := net.Listen("unix", filepath.Join(socketDirectory, "socket"))
	if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
		t.Skip("local Unix sockets are forbidden; Ansible RPC cannot execute")
	}
	if err != nil {
		t.Fatal(err)
	}
	_ = listener.Close()
	directory := t.TempDir()
	bin := filepath.Join(directory, "bin")
	if err := os.Mkdir(bin, 0700); err != nil {
		t.Fatal(err)
	}
	observed := filepath.Join(directory, "observed.json")
	write := func(path string, raw []byte, mode os.FileMode) {
		t.Helper()
		if err := os.WriteFile(path, raw, mode); err != nil {
			t.Fatal(err)
		}
	}
	write(
		observed,
		[]byte("BEGIN\n{\"system_identifier\":\"12345\",\"database\":\"fixture\",\"database_oid\":16384,\"primary\":true}\nROLLBACK\n"),
		0600,
	)
	// Replace only the PostgreSQL executable with a fixture. The actual Ansible
	// tasks, assertions and local identity publication run unmodified.
	write(filepath.Join(bin, "runuser"), []byte("#!/bin/sh\ncat "+shellQuote(observed)+"\n"), 0700)
	vars := map[string]any{
		"ultra_preserve_primary": true, "ultra_preserved_primary_database": "fixture",
		"ultra_preserved_primary_user":          "app",
		"ultra_preserved_primary_host":          "192.0.2.40",
		"ultra_preserved_primary_identity_file": filepath.Join(directory, "primary.json"),
		"ansible_connection":                    "local", "ansible_python_interpreter": "/usr/bin/python3",
	}
	inventory := map[string]any{"all": map[string]any{"vars": vars, "children": map[string]any{
		"bridge":    map[string]any{"hosts": map[string]any{"bridge": map[string]any{"ansible_host": "192.0.2.10"}}},
		"exits":     map[string]any{"hosts": map[string]any{"exit_0": map[string]any{"ansible_host": "192.0.2.20"}}},
		"databases": map[string]any{"hosts": map[string]any{"database": map[string]any{"ansible_host": "192.0.2.40"}}},
	}}}
	write(filepath.Join(directory, "inventory.json"), mustPreservedJSON(t, inventory), 0600)
	run := func(stage string, succeeds bool) {
		t.Helper()
		raw, err := ansibleassets.Bundle.ReadFile("playbooks/tasks/preserved-primary-" + stage + ".yml")
		if err != nil {
			t.Fatal(err)
		}
		// Fixture values contain no production data; show failed expressions.
		raw = []byte(strings.ReplaceAll(string(raw), "no_log: true", "no_log: false"))
		task := filepath.Join(directory, stage+".yml")
		write(task, raw, 0600)
		play := filepath.Join(directory, "play.yml")
		write(play, []byte("- hosts: databases\n  gather_facts: false\n  tasks:\n    - ansible.builtin.import_tasks: "+task+"\n"), 0600)
		cmd := exec.Command(ansible, "-i", filepath.Join(directory, "inventory.json"), play)
		cmd.Env = append(
			os.Environ(),
			"PATH="+bin+":"+os.Getenv("PATH"),
			"ANSIBLE_LOCAL_TEMP="+filepath.Join(directory, "local"),
			"ANSIBLE_REMOTE_TEMP="+filepath.Join(directory, "remote"),
		)
		output, err := cmd.CombinedOutput()
		if (err == nil) != succeeds {
			t.Fatalf("%s success=%v: %v\n%s", stage, succeeds, err, output)
		}
	}
	run("before", true)
	run("after", true)
	identity, err := os.ReadFile(filepath.Join(directory, "primary.json"))
	if err != nil || !json.Valid(identity) {
		t.Fatalf("preserved primary identity is not valid JSON: %v", err)
	}
	var saved map[string]any
	if err = json.Unmarshal(identity, &saved); err != nil || saved["system_identifier"] != "12345" ||
		saved["database"] != "fixture" || saved["database_oid"] != float64(16384) || saved["primary"] != true {
		t.Fatalf("preserved primary identity snapshot changed: %v", err)
	}
	write(
		observed,
		[]byte("BEGIN\n{\"system_identifier\":\"54321\",\"database\":\"fixture\",\"database_oid\":16384,\"primary\":true}\nROLLBACK\n"),
		0600,
	)
	run("after", false)
}

func mustPreservedJSON(t *testing.T, value any) []byte {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
