package main

import (
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/NikitaDmitryuk/ultra/internal/db"
)

func TestManualMigrationRejectsUnconfirmedOrUnsupportedBeforeConnecting(t *testing.T) {
	dir := t.TempDir()
	id := strings.Repeat("a", 40)
	if err := os.WriteFile(filepath.Join(dir, "release.json"), []byte(`{"commit":"`+id+`","database_schema_max":30}`), 0600); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		args []string
		want string
	}{
		{[]string{"--bundle", dir, "--from-schema", "26"}, "matching --confirm-revision"},
		{[]string{"--bundle", dir, "--from-schema", "25", "--confirm-revision", id}, "unsupported manual-update schema transition"},
		{[]string{"--bundle", dir, "--from-schema", "27", "--confirm-revision", id}, "unsupported manual-update schema transition"},
		{[]string{"--bundle", dir, "--from-schema", "26", "--confirm-revision", id, "--confirm-irreversible-traffic-compaction"}, "belongs to manual-update-close-rollback"},
	} {
		if err := runManualUpdateMigrate(test.args, io.Discard); err == nil || !strings.Contains(err.Error(), test.want) {
			t.Fatalf("got %v; want %s", err, test.want)
		}
	}
	if err := runManualUpdateCloseRollback([]string{"--bundle", dir, "--confirm-revision", id}, io.Discard); err == nil ||
		!strings.Contains(err.Error(), "requires --confirm-irreversible") {
		t.Fatalf("unexpected closure admission: %v", err)
	}
}

func TestManualMigrationUsesGuardedTransactionAndSeparateClosure(t *testing.T) {
	migrations, err := db.ManualUpdateMigrationSQL(26, 30)
	if err != nil {
		t.Fatal(err)
	}
	if partial, err := db.ManualUpdateMigrationSQL(28, 29); err != nil || len(partial) != 1 {
		t.Fatalf("28 -> 29: migrations=%d err=%v", len(partial), err)
	}
	if prior, err := db.ManualUpdateMigrationSQL(26, 28); err != nil || len(prior) != 2 {
		t.Fatalf("26 -> 28: migrations=%d err=%v", len(prior), err)
	}
	if latest, err := db.ManualUpdateMigrationSQL(29, 30); err != nil || len(latest) != 1 {
		t.Fatalf("29 -> 30: migrations=%d err=%v", len(latest), err)
	}
	if partial, err := db.ManualUpdateMigrationSQL(28, 30); err != nil || len(partial) != 2 {
		t.Fatalf("28 -> 30: migrations=%d err=%v", len(partial), err)
	}
	for _, closeRollback := range []bool{false, true} {
		req := manualMigrationRequest{
			Primary:       replacementPrimary{SystemIdentifier: "12345", Database: "test'quoted", DatabaseOID: 12, Migrations: "1,2"},
			From:          26,
			To:            30,
			SQL:           migrations,
			CloseRollback: closeRollback,
			User:          "application_owner",
		}
		if closeRollback {
			req.From = req.To
			req.SQL = nil
		}
		payload, err := json.Marshal(req)
		if err != nil {
			t.Fatal(err)
		}
		// Execute the actual remote program with subprocess replaced. This proves
		// the submitted SQL contract without contacting any database or host.
		program := `import subprocess,os,sys,json
os.geteuid=lambda:0
def run(args,**kw):
 assert args[:5]==['runuser','-u','postgres','--','psql']
 assert '-v' in args and 'ON_ERROR_STOP=1' in args
 assert kw['timeout']==50
 q=kw['input']; assert q.startswith('BEGIN;') and q.endswith('COMMIT;')
 assert 'SET LOCAL ROLE "application_owner";' in q
 for text in ['lock_timeout','statement_timeout','pg_advisory_xact_lock(817365004)','LOCK TABLE public.schema_migrations','pg_is_in_recovery()','pg_control_system()','test\'\'quoted','migration_primary_or_schema_changed']:
  assert text in q,text
 close=json.loads(sys.argv[1])['close_rollback']
 if close:
  assert 'SET allow_delete=true' in q and 'CREATE TABLE' not in q
 else:
  assert 'SET allow_delete=true' not in q
  assert 'CREATE TABLE member_subscription_reissues' in q
  for version in [27,28,29,30]:assert 'INSERT INTO public.schema_migrations(version) VALUES('+str(version)+');' in q
 class R:returncode=0
 return R()
subprocess.run=run
` + manualMigrationProgram
		cmd := exec.Command("python3", "-c", program, string(payload))
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("close=%t: %v: %s", closeRollback, err, output)
		}
	}
}

func TestManualMigrationIdentityComparisonAllowsOnlySchemaChange(t *testing.T) {
	before := replacementPrimary{SystemIdentifier: "a", Database: "test", DatabaseOID: 10, Migrations: "1"}
	after := before
	after.Migrations = "1,2"
	if !sameManualMigrationPrimary(before, after) {
		t.Fatal("schema transition rejected")
	}
	after.DatabaseOID++
	if sameManualMigrationPrimary(before, after) {
		t.Fatal("database replacement accepted")
	}
}

func TestManualMigrationIsolatedPostgresTransaction(t *testing.T) {
	for _, name := range []string{"initdb", "pg_ctl", "psql", "python3"} {
		if _, err := exec.LookPath(name); err != nil {
			t.Skip(name + " unavailable")
		}
	}
	root, err := os.MkdirTemp("/tmp", "ultra-migration-test-")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(root) }()
	data := filepath.Join(root, "data")
	if raw, err := exec.Command("initdb", "-D", data, "-A", "trust", "--no-locale").CombinedOutput(); err != nil {
		t.Fatalf("isolated initdb: %v %s", err, raw)
	}
	if raw, err := exec.Command("pg_ctl", "-D", data, "-l", filepath.Join(root, "log"), "-o", "-k "+root+" -c listen_addresses='' -c fsync=off", "-w", "start").CombinedOutput(); err != nil {
		log, _ := os.ReadFile(filepath.Join(root, "log"))
		t.Fatalf("isolated postgres: %v %s %s", err, raw, log)
	}
	defer func() { _ = exec.Command("pg_ctl", "-D", data, "-m", "immediate", "-w", "stop").Run() }()
	env := append(os.Environ(), "PGHOST="+root, "PGDATABASE=postgres")
	sql := func(query string) string {
		t.Helper()
		cmd := exec.Command("psql", "--no-psqlrc", "-qAt", "-v", "ON_ERROR_STOP=1", "-d", "postgres", "-c", query)
		cmd.Env = env
		raw, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("isolated SQL: %v %s", err, raw)
		}
		return strings.TrimSpace(string(raw))
	}
	sql(`CREATE ROLE migration_test_owner NOLOGIN;
GRANT USAGE,CREATE ON SCHEMA public TO migration_test_owner;
SET ROLE migration_test_owner;
CREATE TABLE schema_migrations(version int PRIMARY KEY,applied_at timestamptz NOT NULL DEFAULT now());
INSERT INTO schema_migrations(version) SELECT generate_series(1,26);
CREATE TABLE users(uuid uuid PRIMARY KEY,account_id uuid);
CREATE TABLE service_access(account_id uuid PRIMARY KEY);
CREATE TABLE vpn_locations(
 id uuid PRIMARY KEY,provider_region text UNIQUE,name text NOT NULL,exit_id uuid,
 published boolean NOT NULL DEFAULT false,applied boolean NOT NULL DEFAULT false
);
CREATE TABLE vpn_route_credentials(
 uuid uuid PRIMARY KEY,user_uuid uuid NOT NULL REFERENCES users(uuid),
 location_id uuid NOT NULL REFERENCES vpn_locations(id),UNIQUE(user_uuid,location_id)
);
CREATE TABLE traffic_stats(id bigserial PRIMARY KEY,user_uuid uuid REFERENCES users(uuid),collected_at timestamptz,exit_tag text DEFAULT '',uplink_bytes bigint DEFAULT 0,downlink_bytes bigint DEFAULT 0);`)
	var primary replacementPrimary
	if err := json.Unmarshal([]byte(sql(`SELECT json_build_object('system_identifier',(SELECT system_identifier::text FROM pg_control_system()),'database',current_database(),'database_oid',(SELECT oid::bigint FROM pg_database WHERE datname=current_database()),'migrations',(SELECT string_agg(version::text,',' ORDER BY version) FROM schema_migrations))`)), &primary); err != nil {
		t.Fatal(err)
	}
	migrations, err := db.ManualUpdateMigrationSQL(26, 30)
	if err != nil {
		t.Fatal(err)
	}
	req := manualMigrationRequest{Primary: primary, From: 26, To: 30, SQL: migrations, User: "migration_test_owner"}
	invoke := func(request manualMigrationRequest) error {
		t.Helper()
		payload, err := json.Marshal(request)
		if err != nil {
			t.Fatal(err)
		}
		// Keep the real psql process and transaction; only replace remote root
		// privilege switching with the current isolated cluster's owner.
		prefix := `import subprocess,os
original_run=subprocess.run
os.geteuid=lambda:0
subprocess.run=lambda args,**kw:original_run(args[4:],**kw)
`
		cmd := exec.Command("python3", "-c", prefix+manualMigrationProgram, string(payload))
		cmd.Env = env
		_, err = cmd.CombinedOutput()
		return err
	}
	bad := req
	bad.Primary.DatabaseOID++
	if invoke(bad) == nil {
		t.Fatal("wrong database identity accepted")
	}
	bad = req
	bad.SQL = []string{migrations[0], migrations[1] + "\nSELECT deliberate_failure;"}
	if invoke(bad) == nil {
		t.Fatal("invalid second migration accepted")
	}
	if got := sql(`SELECT count(*) FROM schema_migrations`); got != "26" {
		t.Fatalf("failed migration left ledger: %s", got)
	}
	if got := sql(`SELECT to_regclass('member_subscription_reissues') IS NULL`); got != "t" {
		t.Fatalf("first migration escaped rollback: %s", got)
	}
	if err := invoke(req); err != nil {
		t.Fatalf("valid migration: %v", err)
	}
	if got := sql(`SELECT count(*) FROM schema_migrations`); got != "30" {
		t.Fatalf("wrong final ledger: %s", got)
	}
	if got := sql(`SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid='traffic_hourly'::regclass`); got != "migration_test_owner" {
		t.Fatalf("new table owned by wrong role: %s", got)
	}
	if got := sql(`SELECT allow_delete FROM traffic_compaction_state WHERE singleton`); got != "f" {
		t.Fatalf("migration closed rollback: %s", got)
	}
	if invoke(req) == nil {
		t.Fatal("stale starting ledger accepted")
	}
	req.Primary.Migrations = sql(`SELECT string_agg(version::text,',' ORDER BY version) FROM schema_migrations`)
	req.CloseRollback = true
	req.From = req.To
	req.SQL = nil
	if err := invoke(req); err != nil {
		t.Fatalf("rollback closure: %v", err)
	}
	if got := sql(`SELECT allow_delete FROM traffic_compaction_state WHERE singleton`); got != "t" {
		t.Fatalf("rollback closure not committed: %s", got)
	}
}
