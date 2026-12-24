package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func githubPrivateStage(t *testing.T) string {
	t.Helper()
	directory := t.TempDir()
	if err := os.Chmod(directory, 0700); err != nil {
		t.Fatal(err)
	}
	return directory
}

func makeReleaseTreeRemovable(t *testing.T, directory string) {
	t.Helper()
	t.Cleanup(func() {
		var paths []string
		_ = filepath.WalkDir(directory, func(path string, _ os.DirEntry, err error) error {
			if err == nil {
				paths = append(paths, path)
			}
			return nil
		})
		for i := len(paths) - 1; i >= 0; i-- {
			info, err := os.Lstat(paths[i])
			if err == nil && info.IsDir() {
				_ = os.Chmod(paths[i], 0700)
			}
		}
	})
}

func githubFixture(t *testing.T) (map[string][]byte, struct{}, string) {
	t.Helper()
	files := map[string][]byte{}
	names := []string{
		"ultra-relay-linux-amd64",
		"ultra-relay-linux-arm64",
		"ultra-bot-linux-amd64",
		"ultra-bot-linux-arm64",
		"ultra-client-linux-amd64",
		"ultra-client-linux-arm64",
		"ultra-recovery.tar.gz",
		"ultra-install-linux-amd64",
		"ultra-install-linux-arm64",
		"ultra-ansible.tar.gz",
		"ultra-ansible-runtime-linux-amd64.tar.gz",
		"ultra-ansible-runtime-linux-arm64.tar.gz",
		"mobile-bootstrap.sh",
		"ssh-direct-socket.py",
	}
	var sums strings.Builder
	var rows []map[string]any
	for _, name := range names {
		content := []byte(name)
		if name == "ultra-ansible.tar.gz" {
			content = fixtureAnsibleAgeBundle(t)
		}
		files[name] = content
		digest := sha256.Sum256(content)
		hash := hex.EncodeToString(digest[:])
		sums.WriteString(hash + "  " + name + "\n")
		rows = append(rows, map[string]any{"name": name, "sha256": hash, "size": len(content)})
	}
	files["checksums.txt"] = []byte(sums.String())
	digest := sha256.Sum256(files["checksums.txt"])
	rows = append(
		rows,
		map[string]any{"name": "checksums.txt", "sha256": hex.EncodeToString(digest[:]), "size": len(files["checksums.txt"])},
	)
	manifest := map[string]any{
		"schema_version":      1,
		"version":             "v2.5.0",
		"source_commit":       strings.Repeat("a", 40),
		"database_schema_min": 24,
		"database_schema_max": 26,
		"capabilities":        []string{"service-access-v1", "provider-pool-quota-v1", "lifecycle-gate-v1", "ansible-deploy-v1"},
		"assets":              rows,
	}
	files["release-manifest.json"], _ = json.Marshal(manifest)
	files["release-manifest.json.minisig"] = []byte("good")
	files["checksums.txt.minisig"] = []byte("good")
	bin := t.TempDir()
	signer := filepath.Join(bin, "minisign")
	script := `#!/bin/sh
[ "$#" = 6 ] && [ "$1" = -Vm ] && [ "$3" = -x ] && [ "$5" = -P ] && [ "$6" = trusted-key ] || exit 17
[ "$4" = "$2.minisig" ] || exit 18
[ "$(cat "$4")" = good ] || exit 19
printf '%s\n' "$2" >> "$MINISIGN_TEST_LOG"
`
	if err := os.WriteFile(signer, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MINISIGN_TEST_LOG", filepath.Join(bin, "calls"))
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	return files, struct{}{}, signer
}

func fixtureAnsibleAgeBundle(t *testing.T) []byte {
	t.Helper()
	var raw bytes.Buffer
	zipped := gzip.NewWriter(&raw)
	archive := tar.NewWriter(zipped)
	for _, architecture := range []string{"amd64", "arm64"} {
		payload := []byte("fixture age archive for " + architecture)
		header := &tar.Header{
			Name: "roles/age/files/age-v1.4.0-linux-" + architecture + ".tar.gz",
			Mode: 0600,
			Size: int64(len(payload)),
		}
		if err := archive.WriteHeader(header); err != nil {
			t.Fatal(err)
		}
		if _, err := archive.Write(payload); err != nil {
			t.Fatal(err)
		}
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zipped.Close(); err != nil {
		t.Fatal(err)
	}
	return raw.Bytes()
}
