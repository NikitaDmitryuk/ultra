package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCleanReinstallInspectCommand(t *testing.T) {
	dir, err := os.MkdirTemp(".", ".inspect-command-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	dir, err = filepath.Abs(dir)
	if err != nil {
		t.Fatal(err)
	}
	data := `{"all":{"vars":{"secret":"private-secret"},"children":{"bridge":{"hosts":{"bridge":{"ansible_host":"192.0.2.1"}}},"exits":{"hosts":{}},"databases":{"hosts":{}}}}}`
	if err := os.WriteFile(filepath.Join(dir, "inventory.frozen.json"), []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	var out, stderr bytes.Buffer
	if code := runCleanReinstallInspect([]string{"--snapshot", dir}, &out, &stderr); code != 2 {
		t.Fatalf("exit %d", code)
	}
	var result struct {
		Category    string                   `json:"category"`
		Observation string                   `json:"observation"`
		Historical  cleanReinstallInspection `json:"historical"`
	}
	if err := json.Unmarshal(out.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if result.Category != "blocked" || result.Observation != "unknown" || result.Historical.BridgeHints != 1 ||
		len(result.Historical.Blockers) == 0 {
		t.Fatalf("unexpected result: %#v", result)
	}
	for _, private := range []string{"private-secret", "192.0.2.1", dir} {
		if strings.Contains(out.String()+stderr.String(), private) {
			t.Fatal("private data exposed")
		}
	}
	for _, args := range [][]string{nil, {"--snapshot", dir + "/missing"}, {"--snapshot", dir, "extra"}} {
		out.Reset()
		stderr.Reset()
		if runCleanReinstallInspect(args, &out, &stderr) != 2 || out.Len() != 0 || strings.Contains(stderr.String(), dir) {
			t.Fatal("invalid invocation was not safely blocked")
		}
	}
}

func TestCleanReinstallInspectSnapshot(t *testing.T) {
	dir, err := os.MkdirTemp(".", ".inspect-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	dir, err = filepath.Abs(dir)
	if err != nil {
		t.Fatal(err)
	}
	data := `{"all":{"vars":{"secret":"private-secret"},"children":{"bridge":{"hosts":{"bridge":{"ansible_host":"192.0.2.1"}}},"exits":{"hosts":{"private-alias":{"ansible_host":"exit.example.com"}}},"databases":{"hosts":{}}}}}`
	if err := os.WriteFile(filepath.Join(dir, "inventory.frozen.json"), []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	got, err := inspectCleanReinstallSnapshot(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got.BridgeHints != 1 || got.ExitHints != 1 || got.DatabaseHints != 0 || len(got.Blockers) == 0 ||
		!strings.Contains(got.Blockers[0], "live observation not performed") {
		t.Fatalf("unexpected summary: %#v", got)
	}
	raw, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	for _, private := range []string{"192.0.2.1", "exit.example.com", "private-alias", "private-secret", dir} {
		if strings.Contains(string(raw), private) {
			t.Fatalf("private data in summary: %s", raw)
		}
	}
}

func TestCleanReinstallInspectRequiresTrustedExplicitSnapshot(t *testing.T) {
	for _, dir := range []string{"", ".", "/nonexistent-clean-reinstall-snapshot"} {
		got, err := inspectCleanReinstallSnapshot(dir)
		if err == nil || got.BridgeHints != 0 || len(got.Blockers) != 0 {
			t.Fatalf("accepted %q: %#v %v", dir, got, err)
		}
		if strings.Contains(err.Error(), dir) && dir != "" && dir != "." {
			t.Fatal("error exposed snapshot path")
		}
	}
}
