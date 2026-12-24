package main

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestCleanSystemdReadOnlyIncomplete(t *testing.T) {
	calls := 0
	run := func(args ...string) (string, error) {
		calls++
		if len(args) != 5 || args[0] != "systemctl" || args[1] != "show" || args[3] != "--all" ||
			args[4] != "--property=Id,LoadState,ActiveState,MainPID,ControlPID,ControlGroup,Job" {
			t.Fatalf("unexpected command: %q", args)
		}
		return fmt.Sprintf("Id=%s\nLoadState=loaded\nActiveState=inactive\nMainPID=0\nControlPID=0\nControlGroup=\nJob=\n", args[2]), nil
	}
	o, err := collectCleanSystemd("primary", run)
	if err != nil || calls != len(cleanBarrierExpected("primary")) || o.Complete || len(cleanBarrierBlockers(o)) == 0 {
		t.Fatalf("observation unexpectedly complete: %+v, %v", o, err)
	}
	for _, u := range o.Units {
		if !u.Stopped || u.OwnershipVerified || u.JobsChecked || u.DescendantsChecked {
			t.Fatalf("unexpected evidence: %+v", u)
		}
	}
}

func TestCleanSystemdInvalidAndUnknown(t *testing.T) {
	if _, err := collectCleanSystemd("invalid", func(...string) (string, error) { t.Fatal("runner called"); return "", nil }); err == nil {
		t.Fatal("invalid role accepted")
	}
	if _, err := collectCleanSystemd("bridge", nil); err == nil {
		t.Fatal("nil runner accepted")
	}
	for _, text := range []string{"", "Id=x\nId=x\n", strings.Repeat("x", 65537)} {
		o, err := collectCleanSystemd("bridge", func(...string) (string, error) { return text, nil })
		if err == nil || len(o.Units) != 0 {
			t.Fatal("invalid output accepted")
		}
	}
	if _, err := collectCleanSystemd("bridge", func(...string) (string, error) { return "", errors.New("failed") }); err == nil {
		t.Fatal("runner error accepted")
	}
	o, err := collectCleanSystemd("primary", func(args ...string) (string, error) {
		return fmt.Sprintf("Id=%s\nLoadState=not-found\nActiveState=inactive\nMainPID=0\nControlPID=0\nControlGroup=\nJob=\n", args[2]), nil
	})
	if err != nil || o.Units[0].Presence != "" || len(cleanBarrierBlockers(o)) == 0 {
		t.Fatal("not-found treated as proven absence")
	}
}

func TestCleanSystemdTimerWithoutServiceProperties(t *testing.T) {
	o, err := collectCleanSystemd("primary", func(args ...string) (string, error) {
		if strings.HasSuffix(args[2], ".timer") {
			return fmt.Sprintf("Id=%s\nLoadState=loaded\nActiveState=inactive\nJob=\n", args[2]), nil
		}
		return fmt.Sprintf("Id=%s\nLoadState=loaded\nActiveState=inactive\nMainPID=0\nControlPID=0\nControlGroup=\nJob=\n", args[2]), nil
	})
	if err != nil || len(cleanBarrierBlockers(o)) == 0 {
		t.Fatalf("unexpected observation: %+v, %v", o, err)
	}
	for _, u := range o.Units {
		if strings.HasSuffix(u.Name, ".timer") && (u.Presence != "present" || u.Stopped) {
			t.Fatalf("unexpected timer evidence: %+v", u)
		}
	}
}
