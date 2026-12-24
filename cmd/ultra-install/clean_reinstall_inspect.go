package main

import (
	"encoding/json"
	"fmt"
	"io"
)

// cleanReinstallInspection contains only structural information from a historical
// snapshot. Counts are hints, not evidence of current hosts or authorization.
type cleanReinstallInspection struct {
	BridgeHints   int      `json:"bridge_hints"`
	ExitHints     int      `json:"exit_hints"`
	DatabaseHints int      `json:"database_hints"`
	Blockers      []string `json:"blockers"`
}

func inspectCleanReinstallSnapshot(directory string) (cleanReinstallInspection, error) {
	hints, err := loadCleanFrozenInventory(directory)
	if err != nil {
		return cleanReinstallInspection{}, err
	}
	observation := observeCleanReinstall(cleanObservationInput{InventoryHints: hints})
	result := cleanReinstallInspection{
		Blockers: []string{
			"live observation not performed; inventory completeness and freshness not established",
			"historical inventory hints require identity reconciliation",
		},
	}
	for _, hint := range observation.InventoryHints {
		switch hint.Group {
		case "bridge":
			result.BridgeHints++
		case "exits":
			result.ExitHints++
		case "databases":
			result.DatabaseHints++
		}
	}
	return result, nil
}

// This command deliberately returns blocked even when the local snapshot is
// readable: historical hints cannot authorize a reinstall.
func runCleanReinstallInspect(args []string, stdout, stderr io.Writer) int {
	if len(args) != 2 || args[0] != "--snapshot" {
		_, _ = fmt.Fprintln(stderr, `{"category":"blocked","reason":"expected --snapshot ABSOLUTE_DIRECTORY"}`)
		return 2
	}
	inspection, err := inspectCleanReinstallSnapshot(args[1])
	if err != nil {
		_, _ = fmt.Fprintln(stderr, `{"category":"blocked","reason":"historical inventory unavailable or untrusted"}`)
		return 2
	}
	if err := json.NewEncoder(stdout).Encode(struct {
		Category    string                   `json:"category"`
		Observation string                   `json:"observation"`
		Historical  cleanReinstallInspection `json:"historical"`
	}{"blocked", "unknown", inspection}); err != nil {
		return 2
	}
	return 2
}
