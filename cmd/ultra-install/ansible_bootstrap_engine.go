package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
)

// Reject old attempts rather than interpreting their state as a new bootstrap.
func bootstrapUsesComponents(directory string) (bool, error) {
	raw, err := readBootstrapGenerationInput(filepath.Join(directory, "execution-mode.json"))
	if os.IsNotExist(err) {
		return false, errors.New("bootstrap_engine_legacy_unsupported")
	}
	if err != nil {
		return false, err
	}
	var mode frozenExecution
	if json.Unmarshal(raw, &mode) != nil || mode.Schema != 1 {
		return false, errors.New("bootstrap_engine_invalid")
	}
	switch mode.BootstrapEngine {
	case "":
		return false, errors.New("bootstrap_engine_legacy_unsupported")
	case "components-v1":
		if _, err := os.Lstat(filepath.Join(directory, "apply", "job.json")); err == nil {
			return false, errors.New("bootstrap_engine_conflicts_with_legacy_job")
		} else if !os.IsNotExist(err) {
			return false, err
		}
		return true, nil
	default:
		return false, errors.New("bootstrap_engine_unsupported")
	}
}
