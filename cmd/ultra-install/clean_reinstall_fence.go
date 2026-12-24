package main

import "sort"

// This is a comparison of supplied observations, not a live fence, proof of
// exclusive control, or permission to stop units or remove any objects.
type cleanBarrierUnit struct {
	Name string
	// Presence is "absent" or "present". A known name is not ownership.
	Presence                                                                    string
	OwnershipVerified, EffectiveVerified, DropinsVerified, DependenciesVerified bool
	Stopped, JobsChecked, NoJobs, DescendantsChecked, NoDescendants             bool
}

type cleanBarrierObservation struct {
	Role string
	// Complete covers all activation sources and writers, including non-systemd
	// and detached workers, not merely the names listed below.
	Complete bool
	Units    []cleanBarrierUnit
}

// These are candidates to inspect, including optional and retired layouts;
// absence must itself be observed. Protected units are never candidates.
func cleanBarrierExpected(role string) []string {
	var units []string
	switch role {
	case "bridge":
		units = []string{
			"ultra-relay.service",
			"ultra-bot.service",
			"ultra-ansible-controller.service",
			"ultra-auto-upgrade.service",
			"ultra-auto-upgrade.timer",
			"ultra-recovery-backup.service",
			"ultra-recovery-backup.timer",
			"ultra-recovery-reconcile.service",
			"ultra-recovery-reconcile.timer",
			"ultra-recovery-prune.service",
			"ultra-recovery-prune.timer",
			"ultra-monitor.service",
			"ultra-monitor.timer",
			"ultra-monitor-probe.service",
			"ultra-monitor-probe.timer",
		}
	case "static", "managed":
		units = []string{
			"ultra-relay.service",
			"ultra-warp-watchdog.service",
			"ultra-warp-watchdog.timer",
			"ultra-tunnel-tls-reconcile.service",
			"ultra-tunnel-tls-reconcile.timer",
			"ultra-recovery-prune.service",
			"ultra-recovery-prune.timer",
			"ultra-monitor.service",
			"ultra-monitor.timer",
			"ultra-monitor-probe.service",
			"ultra-monitor-probe.timer",
		}
	case "primary":
		units = []string{
			"ultra-recovery-backup.service",
			"ultra-recovery-backup.timer",
			"ultra-recovery-reconcile.service",
			"ultra-recovery-reconcile.timer",
			"ultra-recovery-prune.service",
			"ultra-recovery-prune.timer",
			"ultra-monitor.service",
			"ultra-monitor.timer",
			"ultra-monitor-probe.service",
			"ultra-monitor-probe.timer",
		}
	default:
		return nil
	}
	sort.Strings(units)
	return units
}

// cleanBarrierBlockers evaluates only the supplied snapshot. Even an empty
// result does not establish a persistent reboot barrier or authorize cleanup.
func cleanBarrierBlockers(o cleanBarrierObservation) []string {
	expected := cleanBarrierExpected(o.Role)
	if expected == nil {
		return []string{"unknown_role"}
	}
	var blockers []string
	if !o.Complete {
		blockers = append(blockers, "writer_inventory_incomplete")
	}
	want := make(map[string]bool, len(expected))
	for _, name := range expected {
		want[name] = true
	}
	seen := make(map[string]bool, len(o.Units))
	for _, u := range o.Units {
		if !want[u.Name] || seen[u.Name] {
			blockers = append(blockers, "unexpected_or_duplicate_unit:"+u.Name)
			continue
		}
		seen[u.Name] = true
		switch u.Presence {
		case "absent":
			// Jobs and descendants can outlive the unit definition.
			if !u.JobsChecked || !u.NoJobs || !u.DescendantsChecked || !u.NoDescendants {
				blockers = append(blockers, "unit_runtime_unverified:"+u.Name)
			}
		case "present":
			if !u.OwnershipVerified || !u.EffectiveVerified || !u.DropinsVerified || !u.DependenciesVerified || !u.Stopped ||
				!u.JobsChecked ||
				!u.NoJobs ||
				!u.DescendantsChecked ||
				!u.NoDescendants {
				blockers = append(blockers, "unit_unverified_or_active:"+u.Name)
			}
		default:
			blockers = append(blockers, "unit_presence_unknown:"+u.Name)
		}
	}
	for _, name := range expected {
		if !seen[name] {
			blockers = append(blockers, "unit_not_observed:"+name)
		}
	}
	sort.Strings(blockers)
	return blockers
}
