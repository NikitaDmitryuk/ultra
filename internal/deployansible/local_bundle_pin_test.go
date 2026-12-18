package deployansible

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestPinnedBootstrapBundleCloneAndSourceIdentity(t *testing.T) {
	source, _ := retryFixture(t)
	if err := Export(filepath.Join(source, "bundle")); err != nil {
		t.Fatal(err)
	}
	legacy := filepath.Join(source, "bundle", "legacy-source-marker")
	if err := os.WriteFile(legacy, []byte("old-version\n"), 0600); err != nil {
		t.Fatal(err)
	}
	empty := filepath.Join(source, "bundle", "empty-source-marker")
	if err := os.WriteFile(empty, nil, 0600); err != nil {
		t.Fatal(err)
	}
	request, err := os.ReadFile(filepath.Join(source, "request.json"))
	if err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(source, "next-generation")
	export, err := pinnedBootstrapExporter(source, target, "bootstrap", request)
	if err != nil {
		t.Fatal(err)
	}
	// Publish through the same atomic preparation path and retention receipt hook.
	digest := sha256.Sum256(request)
	hash := hex.EncodeToString(digest[:])
	if err = prepareLocalOperation(target, "bootstrap", request, hash, export); err != nil {
		t.Fatal(err)
	}
	original, err := retentionInventory(filepath.Join(source, "bundle"))
	if err != nil {
		t.Fatal(err)
	}
	copied, err := retentionInventory(filepath.Join(target, "bundle"))
	if err != nil {
		t.Fatal(err)
	}
	originalRaw, err := json.Marshal(original)
	if err != nil {
		t.Fatal(err)
	}
	copiedRaw, err := json.Marshal(copied)
	if err != nil || !bytes.Equal(originalRaw, copiedRaw) {
		t.Fatal("source role/controller tree changed")
	}
	if _, err = pinnedBootstrapExporter(source, target, "bootstrap", request); err != nil {
		t.Fatal("same pin did not resume", err)
	}
	if _, err = pinnedBootstrapExporter(source, filepath.Join(source, "changed"), "bootstrap", []byte(`{}`)); err == nil {
		t.Fatal("original request drift accepted")
	}
	if err = os.WriteFile(legacy, []byte("different-version"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = pinnedBootstrapExporter(source, target, "bootstrap", request); err == nil {
		t.Fatal("source bundle drift accepted")
	}
}

func TestPinnedBootstrapBundleRejectsUnsafeTree(t *testing.T) {
	source, _ := retryFixture(t)
	if err := Export(filepath.Join(source, "bundle")); err != nil {
		t.Fatal(err)
	}
	request, err := os.ReadFile(filepath.Join(source, "request.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Symlink(filepath.Join(source, "request.json"), filepath.Join(source, "bundle", "untrusted")); err != nil {
		t.Fatal(err)
	}
	if _, err = pinnedBootstrapExporter(source, filepath.Join(source, "next"), "bootstrap", request); err == nil {
		t.Fatal("unsafe bundle symlink accepted")
	}
}

func largePinnedAgeArchive(t *testing.T) []byte {
	t.Helper()
	var raw bytes.Buffer
	zipped, err := gzip.NewWriterLevel(&raw, gzip.NoCompression)
	if err != nil {
		t.Fatal(err)
	}
	archive := tar.NewWriter(zipped)
	payload := bytes.Repeat([]byte("a"), (1<<20)+4096)
	if err := archive.WriteHeader(&tar.Header{Name: "age/age", Mode: 0755, Size: int64(len(payload))}); err != nil {
		t.Fatal(err)
	}
	if _, err := archive.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zipped.Close(); err != nil {
		t.Fatal(err)
	}
	if raw.Len() <= 1<<20 {
		t.Fatal("fixture did not exceed the generic cap")
	}
	return raw.Bytes()
}

func TestPinnedBootstrapClonesLargeAgeArchives(t *testing.T) {
	source, _ := retryFixture(t)
	if err := Export(filepath.Join(source, "bundle")); err != nil {
		t.Fatal(err)
	}
	data := largePinnedAgeArchive(t)
	for _, architecture := range []string{"amd64", "arm64"} {
		path := filepath.Join(source, "bundle", "roles", "age", "files", "age-v1.4.0-linux-"+architecture+".tar.gz")
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	request, err := os.ReadFile(filepath.Join(source, "request.json"))
	if err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(source, "next-generation")
	export, err := pinnedBootstrapExporter(source, target, "bootstrap", request)
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256(request)
	if err := prepareLocalOperation(target, "bootstrap", request, hex.EncodeToString(hash[:]), export); err != nil {
		t.Fatal(err)
	}
	for _, architecture := range []string{"amd64", "arm64"} {
		cloned, err := os.ReadFile(filepath.Join(target, "bundle", "roles", "age", "files", "age-v1.4.0-linux-"+architecture+".tar.gz"))
		if err != nil || !bytes.Equal(cloned, data) {
			t.Fatal("large archive changed during clone", err)
		}
	}
}

func TestPinnedBootstrapBundleSizeScope(t *testing.T) {
	for _, relative := range []string{"controller.py", "roles/age/files/untrusted.tar.gz", "other/roles/age/files/age-v1.4.0-linux-amd64.tar.gz"} {
		t.Run(relative, func(t *testing.T) {
			source, _ := retryFixture(t)
			if err := Export(filepath.Join(source, "bundle")); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(source, "bundle", filepath.FromSlash(relative))
			if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, bytes.Repeat([]byte("a"), (1<<20)+1), 0600); err != nil {
				t.Fatal(err)
			}
			request, err := os.ReadFile(filepath.Join(source, "request.json"))
			if err != nil {
				t.Fatal(err)
			}
			target := filepath.Join(source, "next-generation")
			export, err := pinnedBootstrapExporter(source, target, "bootstrap", request)
			if err != nil {
				t.Fatal(err)
			}
			hash := sha256.Sum256(request)
			if err := prepareLocalOperation(target, "bootstrap", request, hex.EncodeToString(hash[:]), export); err == nil {
				t.Fatal("oversized non-age source accepted")
			}
		})
	}
}

func TestPinnedBootstrapAgeArchiveUpperBound(t *testing.T) {
	for _, architecture := range []string{"amd64", "arm64"} {
		relative := "roles/age/files/age-v1.4.0-linux-" + architecture + ".tar.gz"
		path := filepath.Join(t.TempDir(), "archive")
		file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY, 0600)
		if err != nil {
			t.Fatal(err)
		}
		if err := file.Truncate((32 << 20) + 1); err != nil {
			t.Fatal(err)
		}
		if err := file.Close(); err != nil {
			t.Fatal(err)
		}
		if _, err := readPinnedBundleFile(path, relative); err == nil {
			t.Fatal("age archive exceeded 32 MiB cap")
		}
	}
}
