package deployansible

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func ageReleaseFixture(t *testing.T, members map[string]string) (string, string) {
	t.Helper()
	var raw bytes.Buffer
	zipped := gzip.NewWriter(&raw)
	archive := tar.NewWriter(zipped)
	for name, value := range members {
		if err := archive.WriteHeader(&tar.Header{Name: name, Mode: 0600, Size: int64(len(value))}); err != nil {
			t.Fatal(err)
		}
		if _, err := archive.Write([]byte(value)); err != nil {
			t.Fatal(err)
		}
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zipped.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "ultra-ansible.tar.gz")
	if err := os.WriteFile(path, raw.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw.Bytes())
	return path, hex.EncodeToString(sum[:])
}

func TestRunLocalExportsVerifiedReleaseAge(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 unavailable")
	}
	members := map[string]string{
		"roles/age/files/age-v1.4.0-linux-amd64.tar.gz": "amd64 fixture",
		"roles/age/files/age-v1.4.0-linux-arm64.tar.gz": "arm64 fixture",
		"controller.py":                "must not replace embedded source",
		"../../escape":                 "must not extract unrelated paths",
		"../attempt/escape":            "must not extract relative traversal",
		"roles/age/files/../../escape": "must not normalize traversal",
		`roles\age\files\age-v1.4.0-linux-amd64.tar.gz`: "must not accept backslash aliases",
		"/tmp/ultra-release-escape":                     "must not extract absolute paths",
	}
	archive, digest := ageReleaseFixture(t, members)
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	executable := filepath.Join(root, "ansible-playbook")
	script := "#!" + python + "\n" + `import json,pathlib,sys
job=pathlib.Path(sys.argv[-1][1:]).parent
for arch in ('amd64','arm64'):
    assert (job/'bundle/roles/age/files'/('age-v1.4.0-linux-'+arch+'.tar.gz')).read_text()==arch+' fixture'
result=job/'result.json'
result.write_text('{"configured":true}')
result.chmod(0o600)
`
	if err := os.WriteFile(executable, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	variables := map[string]any{"ultra_ansible_bundle_source": archive, "ultra_ansible_bundle_sha256": digest}
	job := filepath.Join(root, "attempt")
	if _, err := RunLocal(context.Background(), "bootstrap-automation", map[string]any{"all": map[string]any{}}, variables, job, python, executable); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "escape")); !os.IsNotExist(err) {
		t.Fatal("unexpected archive path extracted")
	}
	if err := os.WriteFile(archive, []byte("changed release"), 0600); err != nil {
		t.Fatal(err)
	}
	// Resume uses the already frozen bundle, so source removal cannot change it.
	if _, err := RunLocal(context.Background(), "bootstrap-automation", map[string]any{"all": map[string]any{}}, variables, job, python, executable); err != nil {
		t.Fatal(err)
	}
}

func TestReleaseAgeRejectsIncompleteOrChangedBundle(t *testing.T) {
	for _, kind := range []string{"missing", "checksum", "symlink"} {
		t.Run(kind, func(t *testing.T) {
			members := map[string]string{"roles/age/files/age-v1.4.0-linux-amd64.tar.gz": "fixture"}
			if kind != "missing" {
				members["roles/age/files/age-v1.4.0-linux-arm64.tar.gz"] = "fixture"
			}
			source, digest := ageReleaseFixture(t, members)
			if kind == "checksum" {
				digest = "0000000000000000000000000000000000000000000000000000000000000000"
			}
			if kind == "symlink" {
				link := filepath.Join(t.TempDir(), "link")
				if err := os.Symlink(source, link); err != nil {
					t.Fatal(err)
				}
				source = link
			}
			export, err := releaseAssetExporter(
				map[string]any{"ultra_ansible_bundle_source": source, "ultra_ansible_bundle_sha256": digest},
				Export,
			)
			if err != nil {
				t.Fatal(err)
			}
			if err = export(filepath.Join(t.TempDir(), "bundle")); err == nil {
				t.Fatal("invalid release bundle accepted")
			}
		})
	}
}

func TestReleaseAgeComposesWithPinnedBundle(t *testing.T) {
	members := map[string]string{
		"roles/age/files/age-v1.4.0-linux-amd64.tar.gz": "amd64 fixture",
		"roles/age/files/age-v1.4.0-linux-arm64.tar.gz": "arm64 fixture",
	}
	source, digest := ageReleaseFixture(t, members)
	variables := map[string]any{"ultra_ansible_bundle_source": source, "ultra_ansible_bundle_sha256": digest}
	if err := os.Remove(source); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"complete", "partial", "symlink", "empty"} {
		t.Run(kind, func(t *testing.T) {
			base := func(directory string) error {
				if err := Export(directory); err != nil {
					return err
				}
				for name, value := range members {
					if kind == "partial" && strings.Contains(name, "arm64") {
						continue
					}
					target := filepath.Join(directory, filepath.FromSlash(name))
					if err := os.MkdirAll(filepath.Dir(target), 0700); err != nil {
						return err
					}
					if kind == "symlink" {
						if err := os.Symlink(source, target); err != nil {
							return err
						}
						continue
					}
					if kind == "empty" {
						value = ""
					}
					if err := writePrivate(target, []byte(value)); err != nil {
						return err
					}
				}
				return nil
			}
			export, err := releaseAssetExporter(variables, base)
			if err != nil {
				t.Fatal(err)
			}
			err = export(filepath.Join(t.TempDir(), "bundle"))
			if (err == nil) != (kind == "complete") {
				t.Fatalf("kind=%s: %v", kind, err)
			}
		})
	}
}

func TestReleaseAgeRejectsMalformedIdentity(t *testing.T) {
	for _, variables := range []map[string]any{
		{"ultra_ansible_bundle_source": nil, "ultra_ansible_bundle_sha256": nil},
		{"ultra_ansible_bundle_source": 123},
		{"ultra_ansible_bundle_sha256": 123},
	} {
		if _, err := releaseAssetExporter(variables, Export); err == nil {
			t.Fatal("malformed identity silently ignored")
		}
	}
}
