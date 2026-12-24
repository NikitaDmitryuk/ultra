package main

import (
	"errors"
	"strings"
)

// The caller supplies the transport. This collector deliberately cannot prove
// ownership, inventory completeness, job absence or cgroup emptiness.
type cleanSystemdRunner func(args ...string) (string, error)

func collectCleanSystemd(role string, run cleanSystemdRunner) (cleanBarrierObservation, error) {
	out := cleanBarrierObservation{Role: role}
	names := cleanBarrierExpected(role)
	if names == nil || run == nil {
		return out, errors.New("clean_systemd_invalid_input")
	}
	for _, name := range names {
		text, err := run("systemctl", "show", name, "--all", "--property=Id,LoadState,ActiveState,MainPID,ControlPID,ControlGroup,Job")
		if err != nil || len(text) > 65536 {
			return cleanBarrierObservation{Role: role}, errors.New("clean_systemd_observation_failed")
		}
		fields := make(map[string]string)
		for _, line := range strings.Split(strings.TrimSuffix(text, "\n"), "\n") {
			key, value, ok := strings.Cut(line, "=")
			if !ok || strings.ContainsAny(value, "\r\x00") {
				return cleanBarrierObservation{Role: role}, errors.New("clean_systemd_observation_invalid")
			}
			switch key {
			case "Id", "LoadState", "ActiveState", "MainPID", "ControlPID", "ControlGroup", "Job":
			default:
				return cleanBarrierObservation{Role: role}, errors.New("clean_systemd_observation_invalid")
			}
			if _, exists := fields[key]; exists {
				return cleanBarrierObservation{Role: role}, errors.New("clean_systemd_observation_invalid")
			}
			fields[key] = value
		}
		_, hasJob := fields["Job"]
		if fields["Id"] != name || fields["LoadState"] == "" || fields["ActiveState"] == "" || !hasJob {
			return cleanBarrierObservation{Role: role}, errors.New("clean_systemd_observation_invalid")
		}
		u := cleanBarrierUnit{Name: name}
		if fields["LoadState"] == "loaded" {
			u.Presence = "present"
			u.Stopped = (fields["ActiveState"] == "inactive" || fields["ActiveState"] == "failed") && fields["MainPID"] == "0" &&
				fields["ControlPID"] == "0"
		}
		out.Units = append(out.Units, u)
	}
	return out, nil
}
