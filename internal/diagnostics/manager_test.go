package diagnostics

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestArtifactStorageLimitAndExpiry(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "diagnostics")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	id, err := captureID()
	if err != nil {
		t.Fatal(err)
	}
	stale := filepath.Join(dir, id+".artifact")
	if err := os.WriteFile(stale, []byte("stale"), 0600); err != nil {
		t.Fatal(err)
	}
	m, err := New(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(m.Close)
	if _, err := os.Stat(stale); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stale artifact not removed: %v", err)
	}

	file, err := m.openArtifact(id)
	if err != nil {
		t.Fatal(err)
	}
	info, err := file.Stat()
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("artifact mode: %v, %v", info, err)
	}
	if _, err := os.Stat(stale); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("live artifact exposed by name: %v", err)
	}

	w := &limitedWriter{dst: file, limit: 3, failed: make(chan struct{})}
	if _, err := w.Write([]byte("abc")); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("d")); !errors.Is(err, ErrArtifactLimit) {
		t.Fatalf("writer exceeded its limit: %v", err)
	}
	if size, err := w.result(); size != 3 || !errors.Is(err, ErrArtifactLimit) {
		t.Fatalf("writer result = %d, %v", size, err)
	}
	expires := time.Now().Add(time.Minute)
	e := &entry{
		Capture: Capture{ID: id, State: "completed", ArtifactSizeBytes: 3, ExpiresAt: &expires},
		file:    file,
		expiry:  time.AfterFunc(time.Hour, func() {}),
	}
	m.entries[id], m.retained = e, 3
	download, err := m.Open(id)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Open(id); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("concurrent download: %v", err)
	}
	past := time.Now().Add(-time.Second)
	e.ExpiresAt = &past
	if _, err := m.Status(id); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expired status: %v", err)
	}
	if _, err := m.Open(id); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expired download: %v", err)
	}

	m.Cancel(id)
	if m.retained != 3 {
		t.Fatalf("in-flight download released its reservation")
	}
	data, err := io.ReadAll(download.Reader)
	download.Close()
	if err != nil || !bytes.Equal(data, []byte("abc")) || m.retained != 0 {
		t.Fatalf("unexpected in-flight result: %q, %v, retained = %d", data, err, m.retained)
	}

	m.retained = MaxTotalBytes
	if _, err := m.Start(Request{Kind: "cpu", DurationSeconds: 10}); !errors.Is(err, ErrStorageUnavailable) {
		t.Fatalf("capture started when storage was at its cap: %v", err)
	}
}

func TestDiagnosticShutdownCancelsAndReleasesProcessSlot(t *testing.T) {
	first, err := New(filepath.Join(t.TempDir(), "first"), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(first.Close)
	second, err := New(filepath.Join(t.TempDir(), "second"), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(second.Close)
	request := Request{Kind: "trace", DurationSeconds: 10}
	if _, err := first.Start(request); err != nil {
		t.Fatal(err)
	}
	if _, err := second.Start(request); !errors.Is(err, ErrActive) {
		t.Fatalf("second manager acquired the active slot: %v", err)
	}
	first.Close()
	if len(first.entries) != 0 || first.active != nil {
		t.Fatalf("shutdown left capture state")
	}
	if _, err := second.Start(request); err != nil {
		t.Fatalf("shutdown did not release process slot: %v", err)
	}
}
