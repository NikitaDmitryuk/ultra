package db

import (
	"context"
	"fmt"

	"github.com/NikitaDmitryuk/ultra/internal/db/migrations"
)

func migrationSQL(version int) string {
	catalog, err := migrations.Catalog()
	if err != nil || version < 1 || version > len(catalog) {
		panic(fmt.Sprintf("invalid embedded migration %d: %v", version, err))
	}
	return catalog[version-1].SQL
}

var (
	migration022 = migrationSQL(22)
	migration027 = migrationSQL(27)
	migration028 = migrationSQL(28)
	migration029 = migrationSQL(29)
	migration030 = migrationSQL(30)
)

func (d *DB) migrate(ctx context.Context) error {
	catalog, err := migrations.Catalog()
	if err != nil {
		return fmt.Errorf("load migrations: %w", err)
	}
	tx, err := d.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(817365004)`); err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `
		CREATE TABLE IF NOT EXISTS schema_migrations (
			version    INT         PRIMARY KEY,
			applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
		)`)
	if err != nil {
		return fmt.Errorf("create migrations table: %w", err)
	}

	for _, m := range catalog {
		var applied bool
		if err := tx.QueryRow(ctx,
			"SELECT EXISTS(SELECT 1 FROM schema_migrations WHERE version=$1)", m.Version,
		).Scan(&applied); err != nil {
			return fmt.Errorf("check migration %d: %w", m.Version, err)
		}
		if applied {
			continue
		}
		if m.Version == 23 {
			if err := repairAccountingSchema(ctx, tx); err != nil {
				return fmt.Errorf("apply migration 23: %w", err)
			}
		}
		if _, err := tx.Exec(ctx, m.SQL); err != nil {
			return fmt.Errorf("apply migration %d: %w", m.Version, err)
		}
		if _, err := tx.Exec(ctx,
			"INSERT INTO schema_migrations(version) VALUES($1)", m.Version,
		); err != nil {
			return fmt.Errorf("record migration %d: %w", m.Version, err)
		}
	}
	if err := validateAccountingSchema(ctx, tx); err != nil {
		return err
	}
	if err := validatePoolSchema(ctx, tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
