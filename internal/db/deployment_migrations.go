package db

import "fmt"

// ManualUpdateMigrationSQL is the reviewed additive deployment transition.
// Other transitions need their own compatibility analysis before admission.
func ManualUpdateMigrationSQL(from, to int) ([]string, error) {
	switch {
	case from == 26 && to == 28:
		return []string{migration027, migration028}, nil
	case from == 26 && to == 29:
		return []string{migration027, migration028, migration029}, nil
	case from == 28 && to == 29:
		return []string{migration029}, nil
	default:
		return nil, fmt.Errorf("unsupported manual-update schema transition %d -> %d", from, to)
	}
}
