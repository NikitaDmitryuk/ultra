package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/NikitaDmitryuk/ultra/internal/db"
)

func TestCandidateSchemaBindingCLI(t *testing.T) {
	if os.Getenv("ULTRA_SCHEMA_BINDING_TEST") == "1" {
		for i, arg := range os.Args {
			if arg == "--" {
				os.Args = append([]string{"ultra-install"}, os.Args[i+1:]...)
				main()
				os.Exit(0)
			}
		}
		os.Exit(99)
	}
	dir := t.TempDir()
	marker := filepath.Join(dir, "external-called")
	for _, name := range []string{"ssh", "psql", "pg_dump"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\ntouch '"+marker+"'\nexit 99\n"), 0700); err != nil {
			t.Fatal(err)
		}
	}
	run := func(args ...string) ([]byte, []byte, error) {
		cmd := exec.Command(os.Args[0], append([]string{"-test.run=^TestCandidateSchemaBindingCLI$", "--"}, args...)...)
		cmd.Env = []string{"ULTRA_SCHEMA_BINDING_TEST=1", "PATH=" + dir, "DATABASE_URL=invalid-do-not-connect", "HOME=" + dir}
		cmd.Dir = dir
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		err := cmd.Run()
		return stdout.Bytes(), stderr.Bytes(), err
	}
	output, stderr, err := run("candidate-schema-binding")
	if err != nil || len(stderr) != 0 {
		t.Fatalf("command: %v stderr=%s", err, stderr)
	}
	var binding db.CandidateSchemaBinding
	decoder := json.NewDecoder(bytes.NewReader(output))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&binding); err != nil {
		t.Fatal(err)
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		t.Fatalf("extra output: %v", err)
	}
	if binding.Complete || db.VerifyCandidateSchemaBinding(binding) != nil {
		t.Fatal("output is not the partial embedded binding")
	}
	for _, extra := range []string{"--help", "--config", "unexpected"} {
		out, stderr, err := run("candidate-schema-binding", extra)
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 2 || len(out) != 0 || !strings.Contains(string(stderr), "takes no arguments") {
			t.Fatalf("unexpected argument %q: %v stdout=%s stderr=%s", extra, err, out, stderr)
		}
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatal("external command was invoked")
	}
}

type bindingFailWriter struct{}

func (bindingFailWriter) Write([]byte) (int, error) { return 0, errors.New("write failed") }

func TestCandidateSchemaBindingWriteError(t *testing.T) {
	if err := writeCandidateSchemaBinding(bindingFailWriter{}); err == nil {
		t.Fatal("write failure ignored")
	}
}
