package db

import (
	"context"
	_ "embed"
	"fmt"
)

//go:embed migrations/001_initial.sql
var migration001 string

//go:embed migrations/002_bot_admins.sql
var migration002 string

//go:embed migrations/003_users_admin_meta.sql
var migration003 string

//go:embed migrations/004_ip_observations.sql
var migration004 string

//go:embed migrations/005_admin_audit.sql
var migration005 string

//go:embed migrations/006_drop_user_note.sql
var migration006 string

//go:embed migrations/007_drop_admin_audit.sql
var migration007 string

//go:embed migrations/008_drop_legacy_tables.sql
var migration008 string

//go:embed migrations/009_notifications_user_cascade.sql
var migration009 string

//go:embed migrations/010_leak_global_only.sql
var migration010 string

//go:embed migrations/011_users_proxy_kind.sql
var migration011 string

//go:embed migrations/012_exit_nodes.sql
var migration012 string

//go:embed migrations/013_exit_nodes_cert_pin.sql
var migration013 string

//go:embed migrations/014_alert_state.sql
var migration014 string

//go:embed migrations/015_exit_location_selection.sql
var migration015 string

//go:embed migrations/016_subscription_tokens.sql
var migration016 string

//go:embed migrations/017_members.sql
var migration017 string

//go:embed migrations/018_cloud.sql
var migration018 string

//go:embed migrations/019_route_traffic.sql
var migration019 string

//go:embed migrations/020_exit_budgets.sql
var migration020 string

//go:embed migrations/021_invite_recipient_name.sql
var migration021 string

//go:embed migrations/022_reliability.sql
var migration022 string

//go:embed migrations/023_accounting_schema.sql
var migration023 string

//go:embed migrations/024_service_access.sql
var migration024 string

//go:embed migrations/025_provider_pool.sql
var migration025 string

//go:embed migrations/026_personal_notifications.sql
var migration026 string

//go:embed migrations/027_member_reissues.sql
var migration027 string

//go:embed migrations/028_hourly_traffic.sql
var migration028 string

//go:embed migrations/029_gaming_routes.sql
var migration029 string

//go:embed migrations/030_gaming_toggle.sql
var migration030 string

func (d *DB) migrate(ctx context.Context) error {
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

	type migration struct {
		version int
		sql     string
	}
	migrations := []migration{
		{1, migration001},
		{2, migration002},
		{3, migration003},
		{4, migration004},
		{5, migration005},
		{6, migration006},
		{7, migration007},
		{8, migration008},
		{9, migration009},
		{10, migration010},
		{11, migration011},
		{12, migration012},
		{13, migration013},
		{14, migration014},
		{15, migration015},
		{16, migration016},
		{17, migration017},
		{18, migration018},
		{19, migration019},
		{20, migration020},
		{21, migration021},
		{22, migration022},
		{23, migration023},
		{24, migration024},
		{25, migration025},
		{26, migration026},
		{27, migration027},
		{28, migration028},
		{29, migration029},
		{30, migration030},
	}

	for _, m := range migrations {
		var applied bool
		if err := tx.QueryRow(ctx,
			"SELECT EXISTS(SELECT 1 FROM schema_migrations WHERE version=$1)", m.version,
		).Scan(&applied); err != nil {
			return fmt.Errorf("check migration %d: %w", m.version, err)
		}
		if applied {
			continue
		}
		if m.version == 23 {
			if err := repairAccountingSchema(ctx, tx); err != nil {
				return fmt.Errorf("apply migration 23: %w", err)
			}
		}
		if _, err := tx.Exec(ctx, m.sql); err != nil {
			return fmt.Errorf("apply migration %d: %w", m.version, err)
		}
		if _, err := tx.Exec(ctx,
			"INSERT INTO schema_migrations(version) VALUES($1)", m.version,
		); err != nil {
			return fmt.Errorf("record migration %d: %w", m.version, err)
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
