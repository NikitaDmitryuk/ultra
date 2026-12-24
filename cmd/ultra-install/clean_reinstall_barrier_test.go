package main

import "testing"

func TestCleanBarrierRequiredInventory(t *testing.T) {
	required := map[string][]string{
		"bridge": {
			"ultra-relay.service",
			"ultra-bot.service",
			"ultra-ansible-controller.service",
			"ultra-auto-upgrade.service",
			"ultra-auto-upgrade.timer",
			"ultra-recovery-backup.service",
			"ultra-recovery-backup.timer",
			"ultra-recovery-reconcile.service",
			"ultra-recovery-reconcile.timer",
		},
		"static": {
			"ultra-relay.service",
			"ultra-warp-watchdog.service",
			"ultra-warp-watchdog.timer",
			"ultra-tunnel-tls-reconcile.service",
			"ultra-tunnel-tls-reconcile.timer",
		},
		"managed": {
			"ultra-relay.service",
			"ultra-warp-watchdog.service",
			"ultra-warp-watchdog.timer",
			"ultra-tunnel-tls-reconcile.service",
			"ultra-tunnel-tls-reconcile.timer",
		},
		"primary": {
			"ultra-recovery-backup.service",
			"ultra-recovery-backup.timer",
			"ultra-recovery-reconcile.service",
			"ultra-recovery-reconcile.timer",
		},
	}
	for role, names := range required {
		names = append(
			names,
			"ultra-recovery-prune.service",
			"ultra-recovery-prune.timer",
			"ultra-monitor.service",
			"ultra-monitor.timer",
			"ultra-monitor-probe.service",
			"ultra-monitor-probe.timer",
		)
		got := map[string]bool{}
		for _, name := range cleanBarrierExpected(role) {
			got[name] = true
		}
		for _, name := range names {
			if !got[name] {
				t.Errorf("%s missing %s", role, name)
			}
		}
		for _, name := range []string{"ultra-db-tunnel.service", "ultra-postgres-replica.service", "postgresql.service", "ssh.service", "certbot.timer", "certbot.service"} {
			if got[name] {
				t.Errorf("%s must not classify %s as a candidate", role, name)
			}
		}
		o := cleanBarrierFixture(role)
		o.Units = append(o.Units, cleanBarrierUnit{Name: "certbot.timer"})
		if len(cleanBarrierBlockers(o)) == 0 {
			t.Errorf("%s accepted external activation", role)
		}
	}
}

func cleanBarrierFixture(role string) cleanBarrierObservation {
	o := cleanBarrierObservation{Role: role, Complete: true}
	for _, name := range cleanBarrierExpected(role) {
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
	}
	return o
}

func TestCleanBarrierComparison(t *testing.T) {
	for _, role := range []string{"bridge", "static", "managed", "primary"} {
		t.Run(role, func(t *testing.T) {
			o := cleanBarrierFixture(role)
			if got := cleanBarrierBlockers(o); len(got) != 0 {
				t.Fatal(got)
			}
			o.Units[0] = cleanBarrierUnit{
				Name:                 o.Units[0].Name,
				Presence:             "present",
				OwnershipVerified:    true,
				EffectiveVerified:    true,
				DropinsVerified:      true,
				DependenciesVerified: true,
				Stopped:              true,
				JobsChecked:          true,
				NoJobs:               true,
				DescendantsChecked:   true,
				NoDescendants:        true,
			}
			if got := cleanBarrierBlockers(o); len(got) != 0 {
				t.Fatal(got)
			}
			for name, change := range map[string]func(*cleanBarrierObservation){
				"ownership":    func(o *cleanBarrierObservation) { o.Units[0].OwnershipVerified = false },
				"effective":    func(o *cleanBarrierObservation) { o.Units[0].EffectiveVerified = false },
				"dropins":      func(o *cleanBarrierObservation) { o.Units[0].DropinsVerified = false },
				"dependencies": func(o *cleanBarrierObservation) { o.Units[0].DependenciesVerified = false },
				"active":       func(o *cleanBarrierObservation) { o.Units[0].Stopped = false },
				"jobs":         func(o *cleanBarrierObservation) { o.Units[0].NoJobs = false },
				"descendants":  func(o *cleanBarrierObservation) { o.Units[0].DescendantsChecked = false },
				"unknown":      func(o *cleanBarrierObservation) { o.Units[0].Presence = "unknown" },
				"missing":      func(o *cleanBarrierObservation) { o.Units = o.Units[1:] },
				"incomplete":   func(o *cleanBarrierObservation) { o.Complete = false },
				"duplicate":    func(o *cleanBarrierObservation) { o.Units = append(o.Units, o.Units[0]) },
				"unknown unit": func(o *cleanBarrierObservation) { o.Units = append(o.Units, cleanBarrierUnit{Name: "other.socket"}) },
				"protected": func(o *cleanBarrierObservation) {
					o.Units = append(o.Units, cleanBarrierUnit{Name: "ultra-db-tunnel.service"})
				},
			} {
				t.Run(name, func(t *testing.T) {
					copy := o
					copy.Units = append([]cleanBarrierUnit(nil), o.Units...)
					change(&copy)
					if got := cleanBarrierBlockers(copy); len(got) == 0 {
						t.Fatal("expected blocker")
					}
				})
			}
		})
	}
	if len(cleanBarrierBlockers(cleanBarrierObservation{})) == 0 {
		t.Fatal("unknown role accepted")
	}
	o := cleanBarrierFixture("bridge")
	o.Units[0].JobsChecked = false
	if len(cleanBarrierBlockers(o)) == 0 {
		t.Fatal("absent unit with unchecked jobs accepted")
	}
}
