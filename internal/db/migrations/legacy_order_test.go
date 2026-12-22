package migrations

import (
	"io/fs"
	"testing"
)

func TestLegacyMigrationOrder(t *testing.T) {
	legacy := []string{
		"001_initial.sql", "002_bot_admins.sql", "003_users_admin_meta.sql",
		"004_ip_observations.sql", "005_admin_audit.sql", "006_drop_user_note.sql",
		"007_drop_admin_audit.sql", "008_drop_legacy_tables.sql", "009_notifications_user_cascade.sql",
		"010_leak_global_only.sql", "011_users_proxy_kind.sql", "012_exit_nodes.sql",
		"013_exit_nodes_cert_pin.sql", "014_alert_state.sql", "015_exit_location_selection.sql",
		"016_subscription_tokens.sql", "017_members.sql", "018_cloud.sql",
		"019_route_traffic.sql", "020_exit_budgets.sql", "021_invite_recipient_name.sql",
		"022_reliability.sql", "023_accounting_schema.sql", "024_service_access.sql",
		"025_provider_pool.sql", "026_personal_notifications.sql", "027_member_reissues.sql",
		"028_hourly_traffic.sql", "029_gaming_routes.sql", "030_gaming_toggle.sql",
	}
	catalog, err := Catalog()
	if err != nil {
		t.Fatal(err)
	}
	if len(catalog) < len(legacy) {
		t.Fatalf("catalog has %d migrations, expected at least %d", len(catalog), len(legacy))
	}
	for i, name := range legacy {
		data, err := fs.ReadFile(source, name)
		if err != nil {
			t.Fatalf("legacy migration %s: %v", name, err)
		}
		if catalog[i].Version != i+1 || catalog[i].SQL != string(data) {
			t.Fatalf("legacy migration %s is not at version %d", name, i+1)
		}
	}
}
