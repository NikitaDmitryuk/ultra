package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	manualupdate "github.com/NikitaDmitryuk/ultra/deploy/manual-update"
)

func TestManualUpdateStageWireProtocol(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 is required for the local staging fixture")
	}
	dir := t.TempDir()
	root := filepath.Join(dir, "stage")
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	quoted, err := json.Marshal(root)
	if err != nil {
		t.Fatal(err)
	}
	program := strings.Replace(manualupdate.Stage, `Path("/var/lib/ultra-update")`, "Path("+string(quoted)+")", 1)
	program = strings.Replace(program, "if os.geteuid() != 0:", "if False:", 1)
	// Production is never contacted. Run the actual Python CLI with only its
	// ownership location and root entry check redirected to a local fixture.
	call := func(ctx context.Context, args []string, input []byte, _ bool) ([]byte, error) {
		cmd := exec.CommandContext(ctx, python, append([]string{"-c", program}, args[3:]...)...)
		cmd.Stdin = bytes.NewReader(input)
		raw, err := cmd.Output()
		var failure *exec.ExitError
		if errors.As(err, &failure) {
			t.Errorf("stage action %s: %s", args[3], failure.Stderr)
		}
		if err != nil {
			t.Errorf("stage action %s: %v", args[3], err)
		}
		return raw, err
	}
	files := map[string][]byte{"ultra-relay": []byte("fixture binary"), "activate.py": []byte("fixture helper")}
	manifest := manualUpdateManifest{
		Schema: 1, ID: strings.Repeat("b", 40), Role: "exit",
		SHA256: map[string]string{"ultra-relay": digestManualUpdate(files["ultra-relay"])},
	}
	for range 2 {
		if err := stageManualUpdate(t.Context(), call, manifest, files); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(filepath.Join(root, manifest.ID, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	var published manualUpdateManifest
	if err := json.Unmarshal(raw, &published); err != nil || published.ID != manifest.ID ||
		published.SHA256["ultra-relay"] != manifest.SHA256["ultra-relay"] {
		t.Fatalf("unexpected published manifest: %+v, %v", published, err)
	}
}

func TestManualUpdateStageObservesLostChunkResponse(t *testing.T) {
	binary := make([]byte, (2<<20)+1)
	helper := []byte("fixture helper")
	files := map[string][]byte{"ultra-relay": binary, "activate.py": helper}
	manifest := manualUpdateManifest{
		Schema: 1, ID: strings.Repeat("a", 40), Role: "exit",
		SHA256: map[string]string{"ultra-relay": digestManualUpdate(binary)},
	}
	receipt := manualUpdateStageReceipt{
		ID: manifest.ID, Manifest: manifest, Phase: "receiving",
		Offsets: map[string]int{}, SHA256: map[string]string{},
	}
	var appends, queries int
	call := func(_ context.Context, args []string, input []byte, mutate bool) ([]byte, error) {
		switch args[3] {
		case "append":
			appends++
			name := args[7]
			offset, err := strconv.Atoi(args[9])
			if err != nil || offset != receipt.Offsets[name] {
				t.Fatalf("replayed or invalid offset: %v", args[6:])
			}
			if appends == 1 {
				receipt.Offsets[name] += len(input) / 2
				return nil, errors.New("SSH disconnected in the middle of a chunk")
			}
			receipt.Offsets[name] += len(input)
		case "query":
			queries++
			if mutate {
				t.Fatal("query used mutation transport")
			}
		case "seal":
			receipt.Phase = "sealed"
			for name, data := range files {
				receipt.SHA256[name] = digestManualUpdate(data)
			}
		}
		return json.Marshal(receipt)
	}
	if err := stageManualUpdate(t.Context(), call, manifest, files); err != nil {
		t.Fatal(err)
	}
	if queries != 1 || appends != 3 {
		t.Fatalf("expected one read and three distinct writes, got %d and %d", queries, appends)
	}
}
