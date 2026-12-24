package db

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/NikitaDmitryuk/ultra/internal/db/migrations"
	"github.com/NikitaDmitryuk/ultra/internal/db/sqlc"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// ErrExistingSchemaUnaudited prevents admission until all runtime schema and
// privilege requirements have been audited. The checks below are necessary,
// but are not sufficient evidence that a candidate can safely run.
var ErrExistingSchemaUnaudited = errors.New("existing schema runtime compatibility and privileges not audited")

var errExistingSchemaPrivilege = errors.New("existing schema required relation or privilege missing")
var errExistingSchemaVersions = errors.New("migration version set mismatch")
var errExistingSchemaMigrationStructure = errors.New("incompatible schema_migrations structure")

// The migration ledger is itself untrusted input: reading version numbers alone
// would accept a fabricated table lacking the ledger's uniqueness invariant.
func validateExistingMigrationStructure(ctx context.Context, q schemaQuerier) error {
	var valid bool
	err := q.QueryRow(ctx, `SELECT
 EXISTS(SELECT 1 FROM pg_attribute WHERE attrelid=to_regclass('schema_migrations') AND attname='version' AND NOT attisdropped AND format_type(atttypid,atttypmod)='integer' AND attnotnull) AND
 EXISTS(SELECT 1 FROM pg_attribute WHERE attrelid=to_regclass('schema_migrations') AND attname='applied_at' AND NOT attisdropped AND format_type(atttypid,atttypmod)='timestamp with time zone' AND attnotnull) AND
 EXISTS(SELECT 1 FROM pg_constraint WHERE conrelid=to_regclass('schema_migrations') AND contype='p' AND convalidated AND pg_get_constraintdef(oid)='PRIMARY KEY (version)')`).Scan(&valid)
	if err != nil {
		return fmt.Errorf("check migration ledger structure: %w", err)
	}
	if !valid {
		return errExistingSchemaMigrationStructure
	}
	return nil
}

// Necessary, not sufficient: queries/routes.sql reads users and vpn_locations;
// queries/subscriptions.sql reads users and subscription_tokens. Admission
// itself reads schema_migrations. Requiring relation-wide SELECT is deliberately
// conservative, including when narrower column grants might suffice. Other SQLC,
// raw SQL, triggers, sequences, RLS and external monitor privileges are only
// partially covered; these checks cannot be an admission decision on their own.
var existingSchemaReadRelations = []string{
	"schema_migrations", "users", "vpn_locations", "subscription_tokens",
}

func validateExistingReadPrivileges(ctx context.Context, q schemaQuerier) error {
	for _, relation := range existingSchemaReadRelations {
		var valid bool
		err := q.QueryRow(ctx, `SELECT COALESCE((SELECT c.relkind IN ('r','p') AND NOT c.relrowsecurity AND NOT c.relforcerowsecurity AND has_schema_privilege(c.relnamespace, 'USAGE') AND has_table_privilege(c.oid, 'SELECT') FROM pg_class c WHERE c.oid=to_regclass($1)), false)`, relation).
			Scan(&valid)
		if err != nil {
			return fmt.Errorf("check read privilege for %s: %w", relation, err)
		}
		if !valid {
			return fmt.Errorf("%w: %s", errExistingSchemaPrivilege, relation)
		}
	}
	return nil
}

// A deliberately partial traffic-recording subset, for the connecting role (not
// a separate bot or monitor role). traffic_batch.sql writes these relations;
// migration 028's invoker trigger also updates/deletes traffic_stats. Relation-
// wide grants and disabled RLS deliberately reject some usable column-grant or
// policy configurations. Other runtime relations, functions and triggers remain
// unaudited; passing this check is not admission.
var existingTrafficPrivileges = []struct{ relation, privilege string }{
	{"traffic_batches", "SELECT, INSERT"},
	{"account_exit_usage", "SELECT, INSERT, UPDATE"},
	{"traffic_stats", "SELECT, INSERT, UPDATE, DELETE"},
	{"traffic_hourly", "SELECT, INSERT, UPDATE"},
	{"traffic_last_seen", "SELECT, INSERT, UPDATE"},
	{"traffic_compaction_state", "SELECT"},
}

func validateExistingTrafficPrivileges(ctx context.Context, q schemaQuerier) error {
	for _, item := range existingTrafficPrivileges {
		var valid bool
		err := q.QueryRow(ctx, `SELECT COALESCE((SELECT c.relkind IN ('r','p') AND NOT c.relrowsecurity AND NOT c.relforcerowsecurity AND has_schema_privilege(c.relnamespace, 'USAGE') AND (SELECT bool_and(has_table_privilege(c.oid, p)) FROM unnest($2::text[]) p) FROM pg_class c WHERE c.oid=to_regclass($1)), false)`, item.relation, strings.Split(item.privilege, ", ")).
			Scan(&valid)
		if err != nil {
			return fmt.Errorf("check traffic privileges for %s: %w", item.relation, err)
		}
		if !valid {
			return fmt.Errorf("%w: %s (%s)", errExistingSchemaPrivilege, item.relation, item.privilege)
		}
	}
	// nextval accepts USAGE or UPDATE; resolve the actual serial dependency,
	// rather than assuming that the sequence still has its original name.
	var valid bool
	err := q.QueryRow(ctx, `SELECT COALESCE((SELECT c.relkind='S' AND has_schema_privilege(c.relnamespace, 'USAGE') AND (has_sequence_privilege(c.oid, 'USAGE') OR has_sequence_privilege(c.oid, 'UPDATE')) FROM pg_class c WHERE c.oid=to_regclass(pg_get_serial_sequence('traffic_stats', 'id'))), false)`).
		Scan(&valid)
	if err != nil {
		return fmt.Errorf("check traffic_stats serial sequence: %w", err)
	}
	if !valid {
		return fmt.Errorf("%w: traffic_stats.id sequence (USAGE or UPDATE)", errExistingSchemaPrivilege)
	}
	return nil
}

func validateMigrationVersions(expected []migrations.Migration, actual []int) error {
	if len(expected) == 0 || len(expected) != len(actual) {
		return errExistingSchemaVersions
	}
	for i, m := range expected {
		if m.Version != actual[i] {
			return errExistingSchemaVersions
		}
	}
	return nil
}

// OpenExistingSchema never migrates or repairs. It currently always rejects:
// the accounting and pool checks do not cover the entire runtime contract.
// Callers must not interpret successful individual checks as admission.
func OpenExistingSchema(ctx context.Context, dsn string) (*DB, error) {
	cfg, err := existingSchemaPoolConfig(dsn)
	if err != nil {
		return nil, err
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("db: existing schema pool: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("db: existing schema: %w", err)
	}
	return &DB{Pool: pool, Queries: sqlc.New(pool)}, nil
}

func existingSchemaPoolConfig(dsn string) (*pgxpool.Config, error) {
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("db: parse DSN: %w", err)
	}
	cfg.MaxConns = 10
	cfg.MinConns = 0
	cfg.ConnConfig.ConnectTimeout = 5 * time.Second
	cfg.MaxConnLifetime = 30 * time.Minute
	cfg.HealthCheckPeriod = time.Minute
	cfg.AfterConnect = checkExistingSchemaConn
	return cfg, nil
}

func checkExistingSchemaConn(ctx context.Context, conn *pgx.Conn) error {
	catalog, err := migrations.Catalog()
	if err != nil {
		return err
	}
	tx, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return err
	}
	defer func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = tx.Rollback(cleanupCtx)
	}()
	if err := validateExistingReadPrivileges(ctx, tx); err != nil {
		return err
	}
	if err := validateExistingTrafficPrivileges(ctx, tx); err != nil {
		return err
	}
	if err := validateExistingMigrationStructure(ctx, tx); err != nil {
		return err
	}
	rows, err := tx.Query(ctx, `SELECT version FROM schema_migrations ORDER BY version`)
	if err != nil {
		return err
	}
	var versions []int
	for rows.Next() {
		var version int
		if err := rows.Scan(&version); err != nil {
			rows.Close()
			return err
		}
		versions = append(versions, version)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	if err := validateMigrationVersions(catalog, versions); err != nil {
		return err
	}
	if err := validateAccountingSchema(ctx, tx); err != nil {
		return err
	}
	if err := validatePoolSchema(ctx, tx); err != nil {
		return err
	}
	return ErrExistingSchemaUnaudited
}
