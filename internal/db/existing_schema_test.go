package db

import (
	"context"
	"errors"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/NikitaDmitryuk/ultra/internal/db/migrations"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type existingPrivilegeFixture struct {
	denied string
	err    error
	seen   []string
}

type existingPrivilegeRow struct {
	valid bool
	err   error
}

func (r existingPrivilegeRow) Scan(dest ...any) error {
	if r.err != nil {
		return r.err
	}
	*dest[0].(*bool) = r.valid
	return nil
}

func (f *existingPrivilegeFixture) QueryRow(_ context.Context, _ string, args ...any) pgx.Row {
	relation := args[0].(string)
	f.seen = append(f.seen, relation)
	return existingPrivilegeRow{valid: relation != f.denied, err: f.err}
}

func TestExistingSchemaReadPrivileges(t *testing.T) {
	ctx := context.Background()
	f := &existingPrivilegeFixture{}
	if err := validateExistingReadPrivileges(ctx, f); err != nil || !reflect.DeepEqual(f.seen, existingSchemaReadRelations) {
		t.Fatalf("full manifest not checked: seen=%v err=%v", f.seen, err)
	}
	for _, relation := range existingSchemaReadRelations {
		f := &existingPrivilegeFixture{denied: relation}
		if err := validateExistingReadPrivileges(ctx, f); !errors.Is(err, errExistingSchemaPrivilege) {
			t.Fatalf("missing privilege for %s: %v", relation, err)
		}
	}
	want := errors.New("catalog unavailable")
	if err := validateExistingReadPrivileges(ctx, &existingPrivilegeFixture{err: want}); !errors.Is(err, want) {
		t.Fatalf("query error: %v", err)
	}
}

func TestExistingTrafficPrivilegesPostgres(t *testing.T) {
	dir, admin := manifestCluster(t)
	ctx := context.Background()
	name := "traffic_acl_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	schema := pgx.Identifier{name}.Sanitize()
	role := pgx.Identifier{name + "_role"}.Sanitize()
	group := pgx.Identifier{name + "_group"}.Sanitize()
	exec := func(sql string) {
		t.Helper()
		if _, err := admin.Exec(ctx, sql); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	exec("CREATE ROLE " + group)
	exec("CREATE ROLE " + role + " LOGIN INHERIT")
	exec("GRANT " + group + " TO " + role)
	exec("CREATE SCHEMA " + schema)
	dsn := "host=" + dir + " port=5432 user=ultra_manifest dbname=postgres sslmode=disable"
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = name
	owner, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	if err := (&DB{Pool: owner}).migrate(ctx); err != nil {
		t.Fatal(err)
	}
	exec("GRANT USAGE ON SCHEMA " + schema + " TO " + group)
	exec("GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA " + schema + " TO " + group)
	exec("GRANT USAGE ON ALL SEQUENCES IN SCHEMA " + schema + " TO " + group)
	cfg.ConnConfig.User = name + "_role"
	worker, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer worker.Close()
	check := func(want error) {
		t.Helper()
		err := validateExistingTrafficPrivileges(ctx, worker)
		if !errors.Is(err, want) {
			t.Fatalf("privilege check: got %v, want %v", err, want)
		}
	}
	check(nil)
	// The same role must be rejected through the actual connection hook, not
	// merely by a standalone manifest helper.
	admissionCfg := cfg.Copy()
	admissionCfg.AfterConnect = checkExistingSchemaConn
	admission, err := pgxpool.NewWithConfig(ctx, admissionCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer admission.Close()
	if err := admission.Ping(ctx); !errors.Is(err, ErrExistingSchemaUnaudited) {
		t.Fatalf("fully granted role: %v", err)
	}
	exec("REVOKE INSERT ON " + schema + ".traffic_batches FROM " + group)
	if err := admission.Ping(ctx); !errors.Is(err, errExistingSchemaPrivilege) {
		t.Fatalf("connection hook after revoke: %v", err)
	}
	exec("GRANT INSERT ON " + schema + ".traffic_batches TO " + group)
	for _, item := range existingTrafficPrivileges {
		for _, privilege := range strings.Split(item.privilege, ", ") {
			object := schema + "." + pgx.Identifier{item.relation}.Sanitize()
			exec("REVOKE " + privilege + " ON " + object + " FROM " + group)
			check(errExistingSchemaPrivilege)
			exec("GRANT " + privilege + " ON " + object + " TO " + group)
		}
	}
	seq := schema + ".traffic_stats_id_seq"
	exec("REVOKE USAGE ON SEQUENCE " + seq + " FROM " + group)
	check(errExistingSchemaPrivilege)
	exec("GRANT UPDATE ON SEQUENCE " + seq + " TO " + group)
	check(nil)
	exec("REVOKE UPDATE ON SEQUENCE " + seq + " FROM " + group)
	exec("GRANT USAGE ON SEQUENCE " + seq + " TO " + group)
	exec("ALTER TABLE " + schema + ".traffic_stats ENABLE ROW LEVEL SECURITY")
	check(errExistingSchemaPrivilege)
	exec("ALTER TABLE " + schema + ".traffic_stats DISABLE ROW LEVEL SECURITY")
	exec("REVOKE USAGE ON SCHEMA " + schema + " FROM " + group)
	check(errExistingSchemaPrivilege)
}

func TestExistingSchemaMigrationVersions(t *testing.T) {
	expected := []migrations.Migration{{Version: 1}, {Version: 2}, {Version: 3}}
	for _, tc := range []struct {
		name     string
		versions []int
		ok       bool
	}{
		{"exact", []int{1, 2, 3}, true},
		{"missing middle", []int{1, 3}, false},
		{"extra", []int{1, 2, 3, 4}, false},
		{"wrong same maximum", []int{1, 1, 3}, false},
		{"empty", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := validateMigrationVersions(expected, tc.versions); (got == nil) != tc.ok {
				t.Fatalf("got %v", got)
			}
		})
	}
	if validateMigrationVersions(nil, nil) == nil {
		t.Fatal("empty catalog accepted")
	}
}

func TestExistingSchemaPostgres(t *testing.T) {
	dir, _ := manifestCluster(t)
	dsn := "host=" + dir + " port=5432 user=ultra_manifest dbname=postgres sslmode=disable"
	for _, tc := range []struct {
		name, mutation string
		want           error
	}{
		{"matching", "", ErrExistingSchemaUnaudited},
		{"ledger primary key", `ALTER TABLE schema_migrations DROP CONSTRAINT schema_migrations_pkey`, errExistingSchemaMigrationStructure},
		{"ledger version type", `ALTER TABLE schema_migrations ALTER COLUMN version TYPE bigint`, errExistingSchemaMigrationStructure},
		{"ledger version nullable", `ALTER TABLE schema_migrations DROP CONSTRAINT schema_migrations_pkey; ALTER TABLE schema_migrations ALTER COLUMN version DROP NOT NULL`, errExistingSchemaMigrationStructure},
		{"ledger applied_at type", `ALTER TABLE schema_migrations ALTER COLUMN applied_at TYPE timestamp without time zone`, errExistingSchemaMigrationStructure},
		{"ledger applied_at nullable", `ALTER TABLE schema_migrations ALTER COLUMN applied_at DROP NOT NULL`, errExistingSchemaMigrationStructure},
		{"accounting column", `ALTER TABLE traffic_batches DROP COLUMN digest`, ErrAccountingSchema},
		{"missing version", `DELETE FROM schema_migrations WHERE version=1`, errExistingSchemaVersions},
		{"missing ledger", `DROP TABLE schema_migrations`, errExistingSchemaPrivilege},
		{"row security", `ALTER TABLE users ENABLE ROW LEVEL SECURITY`, errExistingSchemaPrivilege},
		{"forced row security", `ALTER TABLE users FORCE ROW LEVEL SECURITY`, errExistingSchemaPrivilege},
	} {
		t.Run(tc.name, func(t *testing.T) { testExistingSchemaPostgresCase(t, dsn, tc.mutation, tc.want) })
	}
}

func testExistingSchemaPostgresCase(t *testing.T, dsn, mutation string, want error) {
	t.Helper()
	ctx := context.Background()
	control, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := control.Close(ctx); err != nil {
			t.Error(err)
		}
	}()
	name := "ultra_existing_test_" + uuid.NewString()
	schema := pgx.Identifier{name}.Sanitize()
	if _, err := control.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, err := control.Exec(ctx, "DROP SCHEMA "+schema+" CASCADE"); err != nil {
			t.Error(err)
		}
	}()
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	cfg.MaxConns = 1
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	d := &DB{Pool: pool}
	if err := d.migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO traffic_accounts DEFAULT VALUES`); err != nil {
		t.Fatal(err)
	}
	if mutation != "" {
		if _, err := pool.Exec(ctx, mutation); err != nil {
			t.Fatal(err)
		}
	}
	// Each snapshot brackets only the public admission call; fixture mutations
	// happen outside the bracket and cannot mask changes made by admission.
	application := "ultra_admission_" + uuid.NewString()
	admissionDSN := existingSchemaTestDSN(t, dsn, schema, application)
	assertAdmission := func(want error) {
		t.Helper()
		before := existingSchemaSnapshot(t, ctx, control, name)
		beforeData := existingSchemaDataSnapshot(t, ctx, pool, name)
		opened, err := OpenExistingSchema(ctx, admissionDSN)
		if opened != nil {
			opened.Close()
			t.Fatal("admission unexpectedly returned a pool")
		}
		if !errors.Is(err, want) {
			t.Fatalf("unexpected admission error: %v", err)
		}
		after := existingSchemaSnapshot(t, ctx, control, name)
		if !reflect.DeepEqual(before, after) {
			t.Fatal("admission changed the schema catalog snapshot")
		}
		if afterData := existingSchemaDataSnapshot(t, ctx, pool, name); !reflect.DeepEqual(beforeData, afterData) {
			t.Fatal("admission changed table data")
		}
		var connections int
		if err := control.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity WHERE application_name=$1`, application).Scan(&connections); err != nil {
			t.Fatal(err)
		}
		if connections != 0 {
			t.Fatalf("admission left %d connections open", connections)
		}
	}
	assertAdmission(want)
	if mutation == "" {
		cfg, err := existingSchemaPoolConfig(admissionDSN)
		if err != nil {
			t.Fatal(err)
		}
		candidate, err := pgxpool.NewWithConfig(ctx, cfg)
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 2; i++ {
			if err := candidate.Ping(ctx); !errors.Is(err, ErrExistingSchemaUnaudited) {
				candidate.Close()
				t.Fatalf("connection attempt %d: %v", i, err)
			}
			if candidate.Stat().TotalConns() != 0 {
				candidate.Close()
				t.Fatal("rejected connection entered pool")
			}
		}
		candidate.Close()

		// Block the ledger read after the read-only transaction has started.
		lock, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := lock.Rollback(ctx); err != nil && !errors.Is(err, pgx.ErrTxClosed) {
				t.Error(err)
			}
		}()
		if _, err := lock.Exec(ctx, `LOCK TABLE schema_migrations IN ACCESS EXCLUSIVE MODE`); err != nil {
			t.Fatal(err)
		}
		cancelCtx, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
		started := time.Now()
		opened, err := OpenExistingSchema(cancelCtx, admissionDSN)
		cancel()
		if opened != nil {
			opened.Close()
			t.Fatal("blocked admission returned a pool")
		}
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("blocked admission: %v", err)
		}
		if elapsed := time.Since(started); elapsed > 5*time.Second {
			t.Fatalf("cancelled admission took %s", elapsed)
		}
		if err := lock.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(5 * time.Second)
		for {
			var remaining int
			if err := control.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity WHERE application_name=$1`, application).Scan(&remaining); err != nil {
				t.Fatal(err)
			}
			if remaining == 0 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("cancelled admission left %d connections", remaining)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
}

func existingSchemaDataSnapshot(t *testing.T, ctx context.Context, pool *pgxpool.Pool, schema string) []string {
	t.Helper()
	rows, err := pool.Query(
		ctx,
		`SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=$1 AND c.relkind IN ('r','p') ORDER BY c.relname`,
		schema,
	)
	if err != nil {
		t.Fatal(err)
	}
	var tables []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			rows.Close()
			t.Fatal(err)
		}
		tables = append(tables, name)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		t.Fatal(err)
	}
	var result []string
	for _, table := range tables {
		query := `SELECT row_to_json(t)::text FROM ` + pgx.Identifier{schema, table}.Sanitize() + ` t ORDER BY 1`
		data, err := pool.Query(ctx, query)
		if err != nil {
			t.Fatal(err)
		}
		result = append(result, "table:"+table)
		for data.Next() {
			var row string
			if err := data.Scan(&row); err != nil {
				data.Close()
				t.Fatal(err)
			}
			result = append(result, row)
		}
		err = data.Err()
		data.Close()
		if err != nil {
			t.Fatal(err)
		}
	}
	return result
}

func TestExistingSchemaReadPrivilegesPostgres(t *testing.T) {
	dir, _ := manifestCluster(t)
	dsn := "host=" + dir + " port=5432 user=ultra_manifest dbname=postgres sslmode=disable"
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := conn.Close(ctx); err != nil {
			t.Error(err)
		}
	}()
	name := "ultra_priv_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	schema := pgx.Identifier{name}.Sanitize()
	role := pgx.Identifier{name + "_role"}.Sanitize()
	if _, err := conn.Exec(ctx, "CREATE ROLE "+role+" NOLOGIN"); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, err := conn.Exec(ctx, "DROP ROLE "+role); err != nil {
			t.Error(err)
		}
	}()
	if _, err := conn.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, err := conn.Exec(ctx, "DROP SCHEMA "+schema+" CASCADE"); err != nil {
			t.Error(err)
		}
	}()
	for _, relation := range existingSchemaReadRelations {
		if _, err := conn.Exec(ctx, "CREATE TABLE "+schema+"."+pgx.Identifier{relation}.Sanitize()+" (id integer)"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := conn.Exec(ctx, "GRANT USAGE ON SCHEMA "+schema+" TO "+role); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(ctx, "GRANT SELECT ON ALL TABLES IN SCHEMA "+schema+" TO "+role); err != nil {
		t.Fatal(err)
	}
	check := func(want error) {
		t.Helper()
		tx, err := conn.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := tx.Rollback(ctx); err != nil && !errors.Is(err, pgx.ErrTxClosed) {
				t.Error(err)
			}
		}()
		if _, err := tx.Exec(ctx, "SET LOCAL ROLE "+role); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, "SET LOCAL search_path TO "+schema); err != nil {
			t.Fatal(err)
		}
		err = validateExistingReadPrivileges(ctx, tx)
		if want == nil && err != nil || want != nil && !errors.Is(err, want) {
			t.Fatalf("privilege check: got %v, want %v", err, want)
		}
	}
	check(nil)
	for _, relation := range existingSchemaReadRelations {
		table := schema + "." + pgx.Identifier{relation}.Sanitize()
		if _, err := conn.Exec(ctx, "ALTER TABLE "+table+" ENABLE ROW LEVEL SECURITY"); err != nil {
			t.Fatal(err)
		}
		check(errExistingSchemaPrivilege)
		if _, err := conn.Exec(ctx, "ALTER TABLE "+table+" DISABLE ROW LEVEL SECURITY"); err != nil {
			t.Fatal(err)
		}
	}
	check(nil)
	if _, err := conn.Exec(ctx, "REVOKE USAGE ON SCHEMA "+schema+" FROM "+role); err != nil {
		t.Fatal(err)
	}
	check(errExistingSchemaPrivilege)
	if _, err := conn.Exec(ctx, "GRANT USAGE ON SCHEMA "+schema+" TO "+role); err != nil {
		t.Fatal(err)
	}
	check(nil)
	if _, err := conn.Exec(ctx, "REVOKE SELECT ON "+schema+".users FROM "+role); err != nil {
		t.Fatal(err)
	}
	check(errExistingSchemaPrivilege)
	if _, err := conn.Exec(ctx, "GRANT SELECT ON "+schema+".users TO "+role); err != nil {
		t.Fatal(err)
	}
	check(nil)
	if _, err := conn.Exec(ctx, "DROP TABLE "+schema+".users"); err != nil {
		t.Fatal(err)
	}
	check(errExistingSchemaPrivilege)
	if _, err := conn.Exec(ctx, "CREATE VIEW "+schema+".users AS SELECT 1 AS id"); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(ctx, "GRANT SELECT ON "+schema+".users TO "+role); err != nil {
		t.Fatal(err)
	}
	check(errExistingSchemaPrivilege)
}

func existingSchemaTestDSN(t *testing.T, dsn, schema, application string) string {
	t.Helper()
	if strings.HasPrefix(dsn, "postgres://") || strings.HasPrefix(dsn, "postgresql://") {
		u, err := url.Parse(dsn)
		if err != nil {
			t.Fatal(err)
		}
		q := u.Query()
		q.Set("search_path", schema)
		q.Set("application_name", application)
		u.RawQuery = q.Encode()
		return u.String()
	}
	return dsn + " search_path='" + schema + "' application_name='" + application + "'"
}

func existingSchemaSnapshot(t *testing.T, ctx context.Context, conn *pgx.Conn, schema string) []string {
	t.Helper()
	rows, err := conn.Query(ctx, `
SELECT item FROM (
 SELECT 'relation:' || c.oid || ':' || row_to_json(c)::text AS item FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=$1
 UNION ALL SELECT 'attribute:' || a.attrelid || ':' || a.attnum || ':' || row_to_json(a)::text FROM pg_attribute a JOIN pg_class c ON c.oid=a.attrelid JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=$1
 UNION ALL SELECT 'constraint:' || x.oid || ':' || row_to_json(x)::text FROM pg_constraint x JOIN pg_namespace n ON n.oid=x.connamespace WHERE n.nspname=$1
 UNION ALL SELECT 'default:' || x.oid || ':' || row_to_json(x)::text FROM pg_attrdef x JOIN pg_class c ON c.oid=x.adrelid JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=$1
 UNION ALL SELECT 'trigger:' || x.oid || ':' || row_to_json(x)::text FROM pg_trigger x JOIN pg_class c ON c.oid=x.tgrelid JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=$1
 UNION ALL SELECT 'function:' || x.oid || ':' || row_to_json(x)::text FROM pg_proc x JOIN pg_namespace n ON n.oid=x.pronamespace WHERE n.nspname=$1
 UNION ALL SELECT 'type:' || x.oid || ':' || row_to_json(x)::text FROM pg_type x JOIN pg_namespace n ON n.oid=x.typnamespace WHERE n.nspname=$1
 UNION ALL SELECT 'namespace:' || row_to_json(n)::text FROM pg_namespace n WHERE n.nspname=$1
) snapshot ORDER BY item`, schema)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var result []string
	for rows.Next() {
		var item string
		if err := rows.Scan(&item); err != nil {
			t.Fatal(err)
		}
		result = append(result, item)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return result
}

func TestOpenExistingSchemaInvalidDSN(t *testing.T) {
	d, err := OpenExistingSchema(context.Background(), "://invalid")
	if err == nil || d != nil {
		t.Fatalf("invalid DSN: db=%v err=%v", d, err)
	}
}
