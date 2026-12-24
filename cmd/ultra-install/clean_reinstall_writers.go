package main

import "strings"

// collectCleanWriterUnits detects running known systemd units only. An inactive
// unit says nothing about other activation paths or detached executors.
func collectCleanWriterUnits(host, role string, run cleanSystemdRunner) ([]cleanObservedWriter, []string) {
	blockers := []string{"writer_inventory_incomplete"}
	names := cleanBarrierExpected(role)
	if !cleanScopeText(host) || names == nil || run == nil {
		return nil, append(blockers, "writer_unit_input_invalid")
	}
	writers := make([]cleanObservedWriter, 0, len(names))
	for _, name := range names {
		w := cleanObservedWriter{Host: host, Source: name, State: "unknown"}
		text, err := run("systemctl", "show", name, "--all", "--property=Id,LoadState,ActiveState")
		fields := map[string]string{}
		valid := err == nil && len(text) <= 65536
		if valid {
			for _, line := range strings.Split(strings.TrimSuffix(text, "\n"), "\n") {
				key, value, ok := strings.Cut(line, "=")
				if !ok || strings.ContainsAny(value, "\r\x00") || (key != "Id" && key != "LoadState" && key != "ActiveState") {
					valid = false
					break
				}
				if _, exists := fields[key]; exists {
					valid = false
					break
				}
				fields[key] = value
			}
		}
		if valid && len(fields) == 3 && fields["Id"] == name && fields["LoadState"] == "loaded" {
			switch fields["ActiveState"] {
			case "active", "activating", "reloading", "deactivating":
				w.State = "active"
			}
		}
		if w.State == "unknown" {
			blockers = append(blockers, "writer_unit_unresolved:"+name)
		}
		writers = append(writers, w)
	}
	return writers, blockers
}
