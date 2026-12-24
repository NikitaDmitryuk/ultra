package main

import "errors"

// journalRecoveryPlan is only a model of a previously persisted manifest. It
// neither validates paths nor authorizes filesystem operations.
type journalObjectIdentity struct {
	Device uint64
	Inode  uint64
}

type journalRecoveryEntry struct {
	Name        string
	Expected    *journalObjectIdentity // nil means absent when the manifest was created
	Source      *journalObjectIdentity
	Destination *journalObjectIdentity
}

func journalRecoveryPlan(entries []journalRecoveryEntry) ([]string, error) {
	invalid := errors.New("replacement_journal_recovery_ambiguous")
	names := []string{"runtime.db", "runtime.db-wal", "runtime.db-shm", "runtime.db-journal"}
	if len(entries) != len(names) {
		return nil, invalid
	}
	var pending []string
	seen := make(map[journalObjectIdentity]bool)
	for i, entry := range entries {
		if entry.Name != names[i] {
			return nil, invalid
		}
		if entry.Expected == nil {
			if entry.Source != nil || entry.Destination != nil {
				return nil, invalid
			}
			continue
		}
		id := *entry.Expected
		if id.Device == 0 || id.Inode == 0 || seen[id] {
			return nil, invalid
		}
		seen[id] = true
		switch {
		case entry.Source != nil && entry.Destination == nil && *entry.Source == id:
			pending = append(pending, entry.Name)
		case entry.Source == nil && entry.Destination != nil && *entry.Destination == id:
		default:
			return nil, invalid
		}
	}
	return pending, nil
}
