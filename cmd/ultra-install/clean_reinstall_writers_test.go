package main

import (
	"errors"
	"strings"
	"testing"
)

func TestCollectCleanWriterUnits(t *testing.T) {
	calls := 0
	run := func(args ...string) (string, error) {
		if len(args) != 5 || args[0] != "systemctl" || args[1] != "show" || args[3] != "--all" ||
			args[4] != "--property=Id,LoadState,ActiveState" {
			t.Fatalf("unexpected command: %q", args)
		}
		calls++
		if calls == 1 {
			return "Id=" + args[2] + "\nLoadState=loaded\nActiveState=active\n", nil
		}
		return "Id=" + args[2] + "\nLoadState=loaded\nActiveState=inactive\n", nil
	}
	writers, blockers := collectCleanWriterUnits("host", "primary", run)
	if calls != len(cleanBarrierExpected("primary")) || len(writers) != calls || writers[0].State != "active" ||
		writers[1].State != "unknown" ||
		blockers[0] != "writer_inventory_incomplete" {
		t.Fatalf("unexpected result: %v %v", writers, blockers)
	}
}

func TestCollectCleanWriterUnitsFailsClosed(t *testing.T) {
	for _, output := range []string{"", "Id=x\nLoadState=loaded\nActiveState=active\n", "Id=x\nId=x\nLoadState=loaded\nActiveState=active\n", strings.Repeat("x", 65537)} {
		writers, blockers := collectCleanWriterUnits("host", "bridge", func(...string) (string, error) { return output, nil })
		if len(writers) == 0 || writers[0].State != "unknown" || len(blockers) < 2 ||
			strings.Contains(strings.Join(blockers, " "), "private diagnostic") {
			t.Fatalf("unexpected result: %v %v", writers, blockers)
		}
	}
	duplicate, duplicateBlockers := collectCleanWriterUnits("host", "primary", func(args ...string) (string, error) {
		return "Id=" + args[2] + "\nLoadState=loaded\nActiveState=active\nActiveState=active\n", nil
	})
	if duplicate[0].State != "unknown" || len(duplicateBlockers) < 2 ||
		!strings.HasPrefix(duplicateBlockers[1], "writer_unit_unresolved:") {
		t.Fatal("duplicate property must remain unresolved")
	}
	writers, blockers := collectCleanWriterUnits(
		"host",
		"bridge",
		func(...string) (string, error) { return "", errors.New("private diagnostic") },
	)
	if writers[0].State != "unknown" || strings.Contains(strings.Join(blockers, " "), "private diagnostic") {
		t.Fatal("runner error leaked or admitted")
	}
	called := false
	writers, blockers = collectCleanWriterUnits("host", "former", func(...string) (string, error) { called = true; return "", nil })
	if called || len(writers) != 0 || len(blockers) < 2 {
		t.Fatal("unknown role must block without commands")
	}
}
