package db

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/NikitaDmitryuk/ultra/internal/db/migrations"
	"github.com/jackc/pgx/v5/pgxpool"
)

// This experimental, test-only inventory is not an admission check. pg_dump
// omits runtime privileges, extension internals and other compatibility facts.
// It must not be used to relax OpenExistingSchema's fail-closed behavior.
type experimentalSchemaManifest struct {
	ServerVersion string
	DumpVersion   string
	Schema        string
}

func manifestCommand(t *testing.T, name string, args ...string) string {
	t.Helper()
	cmd := exec.Command(name, args...)
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=/tmp/opencode", "LC_ALL=C", "TMPDIR=/tmp/opencode"}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%s failed: %v\n%s", name, err, out)
	}
	return string(out)
}

// Only the random pg_dump session guard is removed; SQL literals and function
// bodies, including blank lines and SQL comments, must remain byte-for-byte.
func normalizeSchemaDump(dump string) string {
	var lines []string
	all := strings.Split(dump, "\n")
	for i, line := range all {
		if (i == 4 && strings.HasPrefix(line, `\restrict `)) || (i == len(all)-3 && strings.HasPrefix(line, `\unrestrict `)) {
			continue
		}
		lines = append(lines, line)
	}
	return strings.Join(lines, "\n") + "\n"
}

func experimentalManifest(t *testing.T, socket string, database string, pool *pgxpool.Pool) experimentalSchemaManifest {
	t.Helper()
	var version string
	if err := pool.QueryRow(context.Background(), "SHOW server_version").Scan(&version); err != nil {
		t.Fatal(err)
	}
	dumpVersion := strings.TrimSpace(manifestCommand(t, "pg_dump", "--version"))
	dump := manifestCommand(
		t,
		"pg_dump",
		"--host",
		socket,
		"--port",
		"5432",
		"--username",
		"ultra_manifest",
		"--dbname",
		database,
		"--schema-only",
		"--no-owner",
		"--no-privileges",
	)
	return experimentalSchemaManifest{version, dumpVersion, normalizeSchemaDump(dump)}
}

func manifestCluster(t *testing.T) (string, *pgxpool.Pool) {
	t.Helper()
	for _, tool := range []string{"initdb", "pg_ctl"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s unavailable", tool)
		}
	}
	if os.Geteuid() == 0 {
		t.Skip("initdb refuses root")
	}
	if err := os.MkdirAll("/tmp/opencode", 0700); err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp("/tmp/opencode", "schema-manifest-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(dir); err != nil {
			t.Error(err)
		}
	})
	data := filepath.Join(dir, "data")
	manifestCommand(t, "initdb", "-D", data, "-U", "ultra_manifest", "--auth=trust", "--no-locale", "--encoding=UTF8")
	manifestCommand(
		t,
		"pg_ctl",
		"-D",
		data,
		"-l",
		filepath.Join(dir, "log"),
		"-o",
		fmt.Sprintf("-c listen_addresses='' -c unix_socket_directories='%s' -c port=5432", dir),
		"-w",
		"start",
	)
	t.Cleanup(func() { manifestCommand(t, "pg_ctl", "-D", data, "-m", "immediate", "-w", "stop") })
	pool := manifestPool(t, dir, "postgres")
	return dir, pool
}

func manifestPool(t *testing.T, dir, database string) *pgxpool.Pool {
	t.Helper()
	config, err := pgxpool.ParseConfig("host=" + dir + " port=5432 user=ultra_manifest dbname=" + database + " sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	pool, err := pgxpool.NewWithConfig(context.Background(), config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return pool
}

func TestExperimentalSchemaManifest(t *testing.T) {
	if _, err := exec.LookPath("pg_dump"); err != nil {
		t.Skip("pg_dump unavailable")
	}
	dir, pool := manifestCluster(t)
	otherDir, other := manifestCluster(t)
	for _, p := range []*pgxpool.Pool{pool, other} {
		if err := (&DB{Pool: p}).migrate(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	first := experimentalManifest(t, dir, "postgres", pool)
	if second := experimentalManifest(t, dir, "postgres", pool); first != second {
		t.Fatal("manifest is not deterministic")
	}
	if independent := experimentalManifest(t, otherDir, "postgres", other); first != independent {
		t.Fatal("independent clean clusters differ")
	}
	t.Logf("server %s; %s", first.ServerVersion, first.DumpVersion)

	// Different namespace names are significant: this prototype intentionally
	// does not rewrite SQL identifiers or function bodies to compare across names.
	for i, p := range []*pgxpool.Pool{pool, other} {
		name := []string{"manifest_alpha", "manifest_beta"}[i]
		if _, err := p.Exec(context.Background(), "CREATE SCHEMA "+name+"; CREATE TABLE "+name+".example (id integer)"); err != nil {
			t.Fatal(err)
		}
	}
	alpha := experimentalManifest(t, dir, "postgres", pool)
	beta := experimentalManifest(t, otherDir, "postgres", other)
	if alpha == beta || !strings.Contains(alpha.Schema, "manifest_alpha") || !strings.Contains(beta.Schema, "manifest_beta") {
		t.Fatal("schema names lost")
	}
	if _, err := pool.Exec(context.Background(), "DROP SCHEMA manifest_alpha CASCADE"); err != nil {
		t.Fatal(err)
	}
	if reset := experimentalManifest(t, dir, "postgres", pool); reset != first {
		t.Fatal("schema reset differs")
	}

	// Exercise an actual historical checkpoint: migrations 1..22 followed by
	// the current migration runner. This is not a simulation of arbitrary legacy states.
	if _, err := other.Exec(context.Background(), "CREATE DATABASE manifest_history"); err != nil {
		t.Fatal(err)
	}
	historical := manifestPool(t, otherDir, "manifest_history")
	catalog, err := migrations.Catalog()
	if err != nil {
		t.Fatal(err)
	}
	if len(catalog) < 22 {
		t.Fatal("missing historical migration prefix")
	}
	if _, err := historical.Exec(context.Background(), `CREATE TABLE schema_migrations (version INT PRIMARY KEY, applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW())`); err != nil {
		t.Fatal(err)
	}
	for _, m := range catalog[:22] {
		if _, err := historical.Exec(context.Background(), m.SQL); err != nil {
			t.Fatalf("historical migration %d: %v", m.Version, err)
		}
		if _, err := historical.Exec(context.Background(), "INSERT INTO schema_migrations(version) VALUES($1)", m.Version); err != nil {
			t.Fatal(err)
		}
	}
	if err := (&DB{Pool: historical}).migrate(context.Background()); err != nil {
		t.Fatalf("historical upgrade: %v", err)
	}
	history := experimentalManifest(t, otherDir, "manifest_history", historical)
	if history != first {
		t.Error("migration-22 checkpoint does not match clean manifest")
	}

	for _, mutation := range []string{
		`CREATE TABLE manifest_extra (id integer DEFAULT 3 CHECK (id > 0))`,
		`CREATE INDEX manifest_extra_idx ON manifest_extra(id)`,
		`CREATE FUNCTION manifest_extra_fn() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NEW; END $$`,
		`CREATE OR REPLACE FUNCTION manifest_extra_fn() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  -- significant comment retained

  RETURN NULL;
END $$`,
		`CREATE OR REPLACE FUNCTION manifest_extra_fn() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  -- changed comment

  RETURN NULL;
END $$`,
		`CREATE OR REPLACE FUNCTION manifest_extra_fn() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  -- changed comment
  RETURN NULL;
END $$`,
		`CREATE TRIGGER manifest_extra_tr BEFORE INSERT ON manifest_extra FOR EACH ROW EXECUTE FUNCTION manifest_extra_fn()`,
		`ALTER TABLE manifest_extra ENABLE ROW LEVEL SECURITY`,
		`CREATE POLICY manifest_extra_policy ON manifest_extra USING (id > 1)`,
	} {
		if _, err := pool.Exec(context.Background(), mutation); err != nil {
			t.Fatal(err)
		}
		next := experimentalManifest(t, dir, "postgres", pool)
		if next == first {
			t.Fatalf("mutation not captured: %s", mutation)
		}
		first = next
	}
}

func TestNormalizeSchemaDumpPreservesFunctionText(t *testing.T) {
	input := "-- header\n-- header\n-- header\n\n\\restrict random\nCREATE FUNCTION f() RETURNS text AS $$\n-- meaningful\n\n\\unrestrict inside\n$$ LANGUAGE sql;\n\n\\unrestrict random\n\n"
	got := normalizeSchemaDump(input)
	if !strings.Contains(got, "-- meaningful\n\n\\unrestrict inside\n") {
		t.Fatal("function body changed")
	}
	if strings.Contains(got, "restrict random") {
		t.Fatal("random guard retained")
	}
	crlfBody := strings.Replace(input, "-- meaningful\n", "-- meaningful\r\n", 1)
	if normalizeSchemaDump(crlfBody) == got {
		t.Fatal("function body line endings were erased")
	}
}

func TestHistoricalAccountingRepairInvariants(t *testing.T) {
	if _, err := exec.LookPath("pg_dump"); err != nil {
		t.Skip("pg_dump unavailable")
	}
	dir, pool := manifestCluster(t)
	ctx := context.Background()
	catalog, err := migrations.Catalog()
	if err != nil {
		t.Fatal(err)
	}
	if len(catalog) < 23 {
		t.Fatal("missing accounting migrations")
	}
	if _, err := pool.Exec(ctx, `CREATE TABLE schema_migrations (version INT PRIMARY KEY, applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW())`); err != nil {
		t.Fatal(err)
	}
	for _, m := range catalog[:21] {
		if _, err := pool.Exec(ctx, m.SQL); err != nil {
			t.Fatalf("migration %d: %v", m.Version, err)
		}
		if _, err := pool.Exec(ctx, `INSERT INTO schema_migrations(version) VALUES($1)`, m.Version); err != nil {
			t.Fatal(err)
		}
	}
	// Version 22 was historically also used for unrelated DDL. Model only its
	// recorded version and completely absent accounting extension, not that DDL.
	if _, err := pool.Exec(ctx, `INSERT INTO schema_migrations(version) VALUES(22)`); err != nil {
		t.Fatal(err)
	}
	if err := (&DB{Pool: pool}).migrate(ctx); err != nil {
		t.Fatalf("repair upgrade: %v", err)
	}
	if err := (&DB{Pool: pool}).ValidateAccountingSchema(ctx); err != nil {
		t.Fatalf("accounting and pool invariants: %v", err)
	}
	before := experimentalManifest(t, dir, "postgres", pool)
	if _, err := pool.Exec(ctx, `COMMENT ON TABLE traffic_accounts IS 'fixture annotation'`); err != nil {
		t.Fatal(err)
	}
	after := experimentalManifest(t, dir, "postgres", pool)
	if before == after {
		t.Fatal("schema dump did not detect annotation")
	}
	if err := (&DB{Pool: pool}).ValidateAccountingSchema(ctx); err != nil {
		t.Fatalf("annotation changed accounting or pool invariants: %v", err)
	}
}
