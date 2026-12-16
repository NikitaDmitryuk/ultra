package db

import "fmt"

// ManualUpdateMigrationSQL is the reviewed additive deployment transition.
// Other transitions need their own compatibility analysis before admission.
func ManualUpdateMigrationSQL(from, to int) ([]string, error) {
	if from != 26 || to != 28 {
		return nil, fmt.Errorf("unsupported manual-update schema transition %d -> %d", from, to)
	}
	return []string{migration027, migration028}, nil
}
