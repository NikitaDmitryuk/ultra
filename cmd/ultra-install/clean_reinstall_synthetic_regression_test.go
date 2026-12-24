package main

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func TestCleanSyntheticBarrierRuntimeEvidence(t *testing.T) {
	for _, role := range []string{"bridge", "static", "managed", "primary"} {
		for _, presence := range []string{"absent", "present"} {
			t.Run(role+"/"+presence, func(t *testing.T) {
				base := cleanBarrierFixture(role)
				u := &base.Units[0]
				u.Presence = presence
				u.OwnershipVerified, u.EffectiveVerified, u.DropinsVerified, u.DependenciesVerified, u.Stopped = true, true, true, true, true
				name := u.Name
				prefix := "unit_runtime_unverified:"
				if presence == "present" {
					prefix = "unit_unverified_or_active:"
				}
				for label, mutate := range map[string]func(*cleanBarrierUnit){
					"jobs unchecked":        func(u *cleanBarrierUnit) { u.JobsChecked = false },
					"job exists":            func(u *cleanBarrierUnit) { u.NoJobs = false },
					"descendants unchecked": func(u *cleanBarrierUnit) { u.DescendantsChecked = false },
					"descendant exists":     func(u *cleanBarrierUnit) { u.NoDescendants = false },
				} {
					t.Run(label, func(t *testing.T) {
						o := base
						o.Units = append([]cleanBarrierUnit(nil), base.Units...)
						mutate(&o.Units[0])
						if got, want := cleanBarrierBlockers(o), []string{prefix + name}; !reflect.DeepEqual(got, want) {
							t.Fatalf("blockers = %v, want %v", got, want)
						}
					})
				}
			})
		}
		for _, name := range []string{"unknown.service", "unknown.timer", "unknown.socket", "unknown.path"} {
			o := cleanBarrierFixture(role)
			o.Units = append(
				o.Units,
				cleanBarrierUnit{
					Name:               name,
					Presence:           "absent",
					JobsChecked:        true,
					NoJobs:             true,
					DescendantsChecked: true,
					NoDescendants:      true,
				},
			)
			if got, want := cleanBarrierBlockers(o), []string{"unexpected_or_duplicate_unit:" + name}; !reflect.DeepEqual(got, want) {
				t.Errorf("%s %s: blockers = %v, want %v", role, name, got, want)
			}
		}
	}
}

func TestCleanSyntheticSystemdFailureAndEvidence(t *testing.T) {
	valid := func(name string) string {
		return fmt.Sprintf("Id=%s\nLoadState=loaded\nActiveState=inactive\nMainPID=0\nControlPID=0\nControlGroup=\nJob=42/start\n", name)
	}
	for _, tc := range []struct {
		name string
		text func(string) string
		err  error
		want string
	}{
		{"runner failure", valid, errors.New("failed"), "clean_systemd_observation_failed"},
		{"oversize", func(string) string { return strings.Repeat("x", 65537) }, nil, "clean_systemd_observation_failed"},
		{"wrong id", func(string) string { return valid("other.service") }, nil, "clean_systemd_observation_invalid"},
		{"missing job", func(n string) string { return strings.Replace(valid(n), "Job=42/start\n", "", 1) }, nil, "clean_systemd_observation_invalid"},
		{"duplicate job", func(n string) string { return valid(n) + "Job=\n" }, nil, "clean_systemd_observation_invalid"},
		{"unknown field", func(n string) string { return valid(n) + "Triggers=unknown.socket\n" }, nil, "clean_systemd_observation_invalid"},
		{"carriage return", func(n string) string { return strings.Replace(valid(n), "Job=42/start\n", "Job=42/start\r\n", 1) }, nil, "clean_systemd_observation_invalid"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			o, err := collectCleanSystemd("primary", func(args ...string) (string, error) {
				calls++
				if calls == 2 {
					return tc.text(args[2]), tc.err
				}
				return valid(args[2]), nil
			})
			if err == nil || err.Error() != tc.want || calls != 2 || o.Role != "primary" || len(o.Units) != 0 || o.Complete {
				t.Fatalf("observation=%+v err=%v calls=%d", o, err, calls)
			}
		})
	}
	o, err := collectCleanSystemd("primary", func(args ...string) (string, error) { return valid(args[2]), nil })
	if err != nil || o.Complete || len(cleanBarrierBlockers(o)) == 0 {
		t.Fatalf("observation=%+v err=%v", o, err)
	}
	expected := cleanBarrierExpected("primary")
	if len(o.Units) != len(expected) {
		t.Fatalf("got %d units, want %d", len(o.Units), len(expected))
	}
	for i, u := range o.Units {
		if u.Name != expected[i] {
			t.Fatalf("unit %d = %q, want %q", i, u.Name, expected[i])
		}
		if !u.Stopped || u.JobsChecked || u.NoJobs || u.DescendantsChecked || u.NoDescendants {
			t.Fatalf("unexpected runtime evidence: %+v", u)
		}
	}
}
