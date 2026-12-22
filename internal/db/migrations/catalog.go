package migrations

import (
	"embed"
	"fmt"
	"io/fs"
	"regexp"
	"sort"
	"strconv"
)

//go:embed *.sql
var source embed.FS

var migrationName = regexp.MustCompile(`^([0-9]+)_[A-Za-z0-9_]+\.sql$`)

type Migration struct {
	Version int
	SQL     string
}

func readCatalog(source fs.FS) ([]Migration, error) {
	entries, err := fs.ReadDir(source, ".")
	if err != nil {
		return nil, err
	}
	if len(entries) == 0 {
		return nil, fmt.Errorf("no migrations")
	}
	result := make([]Migration, 0, len(entries))
	for _, entry := range entries {
		match := migrationName.FindStringSubmatch(entry.Name())
		if entry.IsDir() || match == nil {
			return nil, fmt.Errorf("invalid migration name: %s", entry.Name())
		}
		version, err := strconv.Atoi(match[1])
		if err != nil || version < 1 || fmt.Sprintf("%03d", version) != match[1] {
			return nil, fmt.Errorf("invalid migration version: %s", entry.Name())
		}
		data, err := fs.ReadFile(source, entry.Name())
		if err != nil {
			return nil, fmt.Errorf("read migration %s: %w", entry.Name(), err)
		}
		if len(data) == 0 {
			return nil, fmt.Errorf("empty migration: %s", entry.Name())
		}
		result = append(result, Migration{Version: version, SQL: string(data)})
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Version < result[j].Version })
	for i, migration := range result {
		if migration.Version != i+1 {
			return nil, fmt.Errorf("migration sequence: expected %d, got %d", i+1, migration.Version)
		}
	}
	return result, nil
}

// Catalog returns all embedded migrations in validated execution order.
func Catalog() ([]Migration, error) { return readCatalog(source) }

// Max returns the maximum version of the same validated catalog used at runtime.
func Max() (int, error) {
	entries, err := Catalog()
	if err != nil {
		return 0, err
	}
	return entries[len(entries)-1].Version, nil
}
