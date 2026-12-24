package db

import (
	"testing"

	"github.com/NikitaDmitryuk/ultra/internal/db/migrations"
)

func TestMigrationCatalogLegacyConsumers(t *testing.T) {
	catalog, err := migrations.Catalog()
	if err != nil {
		t.Fatal(err)
	}
	for version, actual := range map[int]string{
		22: migration022, 27: migration027, 28: migration028, 29: migration029, 30: migration030,
	} {
		if len(catalog) < version || actual != catalog[version-1].SQL {
			t.Fatalf("migration %d differs from runtime catalog", version)
		}
	}
}
