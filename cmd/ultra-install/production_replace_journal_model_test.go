package main

import (
	"reflect"
	"testing"
)

func TestJournalRecoveryPlan(t *testing.T) {
	a := journalObjectIdentity{Device: 1, Inode: 10}
	b := journalObjectIdentity{Device: 1, Inode: 11}
	other := journalObjectIdentity{Device: 1, Inode: 12}
	base := []journalRecoveryEntry{
		{Name: "runtime.db", Expected: &a, Source: &a},
		{Name: "runtime.db-wal", Expected: &b, Source: &b},
		{Name: "runtime.db-shm"},
		{Name: "runtime.db-journal"},
	}
	check := func(entries []journalRecoveryEntry, want []string, fail bool) {
		t.Helper()
		got, err := journalRecoveryPlan(entries)
		if (err != nil) != fail || !reflect.DeepEqual(got, want) {
			t.Fatalf("plan=%v err=%v; want %v fail=%v", got, err, want, fail)
		}
	}
	check(base, []string{"runtime.db", "runtime.db-wal"}, false)
	partial := append([]journalRecoveryEntry(nil), base...)
	partial[0].Source, partial[0].Destination = nil, &a
	check(partial, []string{"runtime.db-wal"}, false)
	partial[1].Source, partial[1].Destination = nil, &b
	check(partial, nil, false)
	for name, mutate := range map[string]func([]journalRecoveryEntry){
		"both locations":     func(e []journalRecoveryEntry) { e[0].Destination = &a },
		"neither location":   func(e []journalRecoveryEntry) { e[0].Source = nil },
		"replaced source":    func(e []journalRecoveryEntry) { e[0].Source = &other },
		"unexpected sidecar": func(e []journalRecoveryEntry) { e[2].Source = &other },
		"duplicate inode":    func(e []journalRecoveryEntry) { e[1].Expected, e[1].Source = &a, &a },
		"wrong order":        func(e []journalRecoveryEntry) { e[0], e[1] = e[1], e[0] },
	} {
		t.Run(name, func(t *testing.T) {
			entries := append([]journalRecoveryEntry(nil), base...)
			mutate(entries)
			check(entries, nil, true)
		})
	}
	check(base[:3], nil, true)
}
