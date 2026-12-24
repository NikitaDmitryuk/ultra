//go:build linux

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/NikitaDmitryuk/ultra/internal/runtimestate"
	bolt "go.etcd.io/bbolt"
	berrors "go.etcd.io/bbolt/errors"
	"golang.org/x/sys/unix"
)

func fixture(t *testing.T) string {
	t.Helper()
	return fixtureVersion(t, runtimestate.TrafficBatchV1)
}

func fixtureVersion(t *testing.T, version int) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "runtime.db")
	s, e := runtimestate.Open(p)
	if e != nil {
		t.Fatal(e)
	}
	for _, id := range []string{"a", "b"} {
		at := time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC)
		sample := runtimestate.Sample{AccountID: "account", ExitTag: "direct", Period: "2026-01", UplinkBytes: 7}
		if version == runtimestate.TrafficBatchV2 {
			sample.CollectedAt = at.Add(-time.Hour)
		}
		if e = s.AppendBatch(runtimestate.TrafficBatch{
			Version: version, NodeID: s.NodeID(), BatchID: id,
			CollectedAt: at, Samples: []runtimestate.Sample{sample},
		}); e != nil {
			t.Fatal(e)
		}
	}
	if e = s.Close(); e != nil {
		t.Fatal(e)
	}
	d, e := bolt.Open(p, 0600, nil)
	if e != nil {
		t.Fatal(e)
	}
	e = d.Update(func(tx *bolt.Tx) error {
		// Selected damaged batch: preserve its raw bytes and original index, but
		// require every surviving batch to remain readable by the relay.
		if e := replaceBatch(tx, "a", []byte("batch-a")); e != nil {
			return e
		}
		var watermark [8]byte
		binary.BigEndian.PutUint64(watermark[:], 123)
		return tx.Bucket([]byte("charge_watermarks")).Put([]byte("2026-01/exit/account"), watermark[:])
	})
	if e != nil {
		t.Fatal(e)
	}
	if e = d.Close(); e != nil {
		t.Fatal(e)
	}
	return p
}

func replaceBatch(tx *bolt.Tx, id string, raw []byte) error {
	b, meta := tx.Bucket([]byte("batches")), tx.Bucket([]byte("meta"))
	oldLen := len(b.Get([]byte(id)))
	n := binary.BigEndian.Uint64(meta.Get([]byte("journal_bytes"))) - uint64(oldLen) + uint64(len(raw))
	if err := b.Put([]byte(id), raw); err != nil {
		return err
	}
	var size [8]byte
	binary.BigEndian.PutUint64(size[:], n)
	return meta.Put([]byte("journal_bytes"), size[:])
}

func fixtureBatches(t *testing.T, path string) (index, survivor []byte) {
	t.Helper()
	d, err := bolt.Open(path, 0600, &bolt.Options{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	err = d.View(func(tx *bolt.Tx) error {
		index = bytes.Clone(tx.Bucket([]byte("batch_inputs")).Get([]byte("a")))
		survivor = bytes.Clone(tx.Bucket([]byte("batches")).Get([]byte("b")))
		return nil
	})
	if err = errors.Join(err, d.Close()); err != nil {
		t.Fatal(err)
	}
	return index, survivor
}

func TestQuarantine(t *testing.T) {
	for _, version := range []int{runtimestate.TrafficBatchV1, runtimestate.TrafficBatchV2} {
		t.Run(fmt.Sprintf("V%d", version), func(t *testing.T) { testQuarantine(t, version) })
	}
}

func testQuarantine(t *testing.T, version int) {
	t.Helper()
	p := fixtureVersion(t, version)
	index, survivor := fixtureBatches(t, p)
	if e := os.Chmod(p, 0400); e != nil {
		t.Fatal(e)
	}
	before, e := os.ReadFile(p)
	if e != nil {
		t.Fatal(e)
	}
	out := filepath.Join(t.TempDir(), "out")
	if e = run(p, out, []string{"a"}); e != nil {
		t.Fatal(e)
	}
	after, _ := os.ReadFile(p)
	if !bytes.Equal(before, after) {
		t.Fatal("source changed")
	}
	raw, e := os.ReadFile(filepath.Join(out, "archive.json"))
	if e != nil {
		t.Fatal(e)
	}
	var a archive
	if e = json.Unmarshal(raw, &a); e != nil || len(a.Entries) != 1 || a.Entries[0].ID != "a" || string(a.Entries[0].Batch) != "batch-a" ||
		!a.Entries[0].HasInput ||
		!bytes.Equal(a.Entries[0].Input, index) {
		t.Fatalf("archive: %+v %v", a, e)
	}
	backup, e := os.ReadFile(filepath.Join(out, "backup.db"))
	if e != nil || !bytes.Equal(before, backup) || a.BackupSHA256 != fmt.Sprintf("%x", sha256.Sum256(backup)) {
		t.Fatalf("backup is not an exact source copy or archive hash differs: %v", e)
	}
	candidate := filepath.Join(out, "candidate.db")
	d, e := bolt.Open(candidate, 0600, &bolt.Options{ReadOnly: true})
	if e != nil {
		t.Fatal(e)
	}
	e = d.View(func(tx *bolt.Tx) error {
		if tx.Bucket([]byte("batches")).Get([]byte("a")) != nil || !bytes.Equal(tx.Bucket([]byte("batches")).Get([]byte("b")), survivor) ||
			binary.BigEndian.Uint64(tx.Bucket([]byte("charge_watermarks")).Get([]byte("2026-01/exit/account"))) != 123 ||
			binary.BigEndian.Uint64(tx.Bucket([]byte("meta")).Get([]byte("journal_bytes"))) != uint64(len(survivor)) {
			t.Fatal("unexpected candidate")
		}
		return nil
	})
	if e = errors.Join(e, d.Close()); e != nil {
		t.Fatal(e)
	}
	runtime, e := runtimestate.Open(candidate)
	if e != nil {
		t.Fatalf("relay cannot open candidate: %v", e)
	}
	pending, e := runtime.PendingBatches(0)
	if e = errors.Join(e, runtime.Close()); e != nil || len(pending) != 1 || pending[0].BatchID != "b" || pending[0].Version != version {
		t.Fatalf("unexpected replay queue: %+v, %v", pending, e)
	}
	if version == runtimestate.TrafficBatchV2 && !pending[0].Samples[0].CollectedAt.Equal(time.Date(2026, 1, 2, 2, 0, 0, 0, time.UTC)) {
		t.Fatal("V2 admission time not preserved")
	}
	for _, name := range []string{"backup.db", "candidate.db", "archive.json"} {
		i, e := os.Stat(filepath.Join(out, name))
		if e != nil || i.Mode().Perm() != 0600 {
			t.Fatalf("permissions %s: %v %v", name, i, e)
		}
	}
}

func TestRejectNestedBatchInput(t *testing.T) {
	for _, id := range []string{"orphan", "b"} {
		t.Run(id, func(t *testing.T) {
			p := fixture(t)
			d, err := bolt.Open(p, 0600, nil)
			if err != nil {
				t.Fatal(err)
			}
			err = d.Update(func(tx *bolt.Tx) error {
				inputs := tx.Bucket([]byte("batch_inputs"))
				if err := inputs.Delete([]byte(id)); err != nil {
					return err
				}
				nested, err := inputs.CreateBucket([]byte(id))
				if err != nil {
					return err
				}
				return nested.Put([]byte("key"), []byte("value"))
			})
			if err = errors.Join(err, d.Close()); err != nil {
				t.Fatal(err)
			}
			before, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			out := filepath.Join(t.TempDir(), "out")
			if err = run(p, out, []string{"a"}); err == nil || !strings.Contains(err.Error(), "nested batch_inputs bucket") {
				t.Fatalf("expected nested input rejection, got %v", err)
			}
			if _, err = os.Stat(filepath.Join(out, "candidate.db")); !os.IsNotExist(err) {
				t.Fatalf("published candidate: %v", err)
			}
			after, err := os.ReadFile(p)
			if err != nil || !bytes.Equal(before, after) {
				t.Fatalf("source changed: %v", err)
			}
		})
	}
}

func TestRejectInvalidRemainingBatch(t *testing.T) {
	for _, tc := range []struct {
		name    string
		corrupt func([]byte) []byte
	}{
		{"invalid JSON", func(_ []byte) []byte { return []byte("batch-b") }},
		{"invalid envelope", func(raw []byte) []byte {
			return bytes.Replace(raw, []byte(`"batch_id":"b"`), []byte(`"batch_id":"wrong"`), 1)
		}},
		{"invalid version", func(raw []byte) []byte { return bytes.Replace(raw, []byte(`"version":1`), []byte(`"version":99`), 1) }},
		{"noncanonical digest", func(raw []byte) []byte { return append(raw, '\n') }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := fixture(t)
			d, err := bolt.Open(p, 0600, nil)
			if err != nil {
				t.Fatal(err)
			}
			err = d.Update(func(tx *bolt.Tx) error {
				return replaceBatch(tx, "b", tc.corrupt(bytes.Clone(tx.Bucket([]byte("batches")).Get([]byte("b")))))
			})
			if err = errors.Join(err, d.Close()); err != nil {
				t.Fatal(err)
			}
			before, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			out := filepath.Join(t.TempDir(), "out")
			if err = run(p, out, []string{"a"}); err == nil || !strings.Contains(err.Error(), "candidate journal validation") {
				t.Fatalf("expected candidate validation failure, got %v", err)
			}
			if _, err = os.Stat(filepath.Join(out, "candidate.db")); !os.IsNotExist(err) {
				t.Fatalf("published candidate: %v", err)
			}
			after, err := os.ReadFile(p)
			if err != nil || !bytes.Equal(before, after) {
				t.Fatalf("source changed: %v", err)
			}
		})
	}
}

func TestSyncOutputParentWithTrailingSlash(t *testing.T) {
	p := fixture(t)
	parent := t.TempDir()
	out := filepath.Join(parent, "out")
	var calls []string
	if err := runWithSync(p, out+"/", []string{"a"}, func(path string) error {
		calls = append(calls, path)
		return syncDir(path)
	}); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(calls, []string{parent, out, out}) {
		t.Fatalf("unexpected sync order: %v", calls)
	}
}

func TestSyncOutputParentFailure(t *testing.T) {
	p := fixture(t)
	parent := t.TempDir()
	out := filepath.Join(parent, "out")
	want := errors.New("injected directory sync failure")
	err := runWithSync(p, out+"/", []string{"a"}, func(path string) error {
		if path != parent {
			t.Fatalf("expected sync of parent, got %s", path)
		}
		return want
	})
	if !errors.Is(err, want) {
		t.Fatalf("expected parent sync failure: %v", err)
	}
	if _, err = os.Stat(filepath.Join(out, "candidate.db")); !os.IsNotExist(err) {
		t.Fatalf("published candidate after sync failure: %v", err)
	}
}

func TestRejectOutputParentTraversalThroughSymlink(t *testing.T) {
	p := fixture(t)
	root := t.TempDir()
	realParent := filepath.Join(root, "real")
	child := filepath.Join(realParent, "child")
	if err := os.MkdirAll(child, 0700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(child, link); err != nil {
		t.Fatal(err)
	}
	// Do not use filepath.Join here: it would erase the ambiguous component.
	out := link + "/../out"
	if err := run(p, out, []string{"a"}); err == nil || !strings.Contains(err.Error(), "parent (..)") {
		t.Fatalf("expected ambiguous output rejection, got %v", err)
	}
	for _, path := range []string{filepath.Join(root, "out"), filepath.Join(realParent, "out")} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("created output at %s: %v", path, err)
		}
	}
}

func TestReject(t *testing.T) {
	for _, mode := range []struct {
		name     string
		readOnly bool
	}{{"writer", false}, {"reader", true}} {
		t.Run("locked/"+mode.name, func(t *testing.T) {
			p := fixture(t)
			d, e := bolt.Open(p, 0600, &bolt.Options{ReadOnly: mode.readOnly})
			if e != nil {
				t.Fatal(e)
			}
			defer func() {
				if err := d.Close(); err != nil {
					t.Error(err)
				}
			}()
			out := filepath.Join(t.TempDir(), "out")
			if run(p, out, []string{"a"}) == nil {
				t.Fatal("accepted open db")
			}
			if _, e = os.Stat(out); !os.IsNotExist(e) {
				t.Fatal("output created")
			}
		})
	}
	t.Run("missing", func(t *testing.T) {
		p := fixture(t)
		out := filepath.Join(t.TempDir(), "out")
		if run(p, out, []string{"missing"}) == nil {
			t.Fatal("accepted missing id")
		}
		if _, e := os.Stat(filepath.Join(out, "candidate.db")); !os.IsNotExist(e) {
			t.Fatal("published candidate")
		}
	})
	t.Run("existing output", func(t *testing.T) {
		p := fixture(t)
		if run(p, t.TempDir(), []string{"a"}) == nil {
			t.Fatal("accepted existing dir")
		}
	})
	t.Run("duplicates", func(t *testing.T) {
		p := fixture(t)
		if run(p, filepath.Join(t.TempDir(), "out"), []string{"a", "a"}) == nil {
			t.Fatal("accepted duplicate")
		}
	})
}

func TestLockSourceRejectsChangesAfterLstat(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(string) error
	}{
		{"truncate", func(p string) error { return os.Truncate(p, 0) }},
		{"permissions", func(p string) error { return os.Chmod(p, 0644) }},
		{"replace", func(p string) error {
			if err := os.Rename(p, p+".original"); err != nil {
				return err
			}
			return os.WriteFile(p, []byte("replacement"), 0600)
		}},
		{"symlink", func(p string) error {
			if err := os.Rename(p, p+".original"); err != nil {
				return err
			}
			return os.Symlink(p+".original", p)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := fixture(t)
			info, err := os.Lstat(p)
			if err != nil {
				t.Fatal(err)
			}
			if err = tc.change(p); err != nil {
				t.Fatal(err)
			}
			before, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			f, err := lockSource(p, info)
			if err == nil {
				_ = f.Close()
				t.Fatal("accepted changed source")
			}
			after, err := os.ReadFile(p)
			if err != nil || !bytes.Equal(before, after) {
				t.Fatalf("source changed during rejection: %v", err)
			}
			// Failure must also release any lock acquired by lockSource.
			reopened, err := os.Open(p)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if err := reopened.Close(); err != nil {
					t.Error(err)
				}
			}()
			if err = unix.Flock(int(reopened.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
				t.Fatalf("lock leaked on failure: %v", err)
			}
		})
	}
}

func TestSourceDescriptorIsReadOnlyAndExclusive(t *testing.T) {
	p := fixture(t)
	info, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	f, err := lockSource(p, info)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	flags, err := unix.FcntlInt(f.Fd(), unix.F_GETFL, 0)
	if err != nil || flags&unix.O_ACCMODE != unix.O_RDONLY {
		t.Fatalf("source descriptor not read-only: flags=%#x, err=%v", flags, err)
	}
	if _, err = f.WriteAt([]byte("x"), 0); err == nil {
		t.Fatal("source descriptor permits writes")
	}
	snapshot := filepath.Join(t.TempDir(), "backup.db")
	if _, err = copyFileFrom(f, snapshot); err != nil {
		t.Fatal(err)
	}
	backup, err := bolt.Open(snapshot, 0600, &bolt.Options{ReadOnly: true, Timeout: time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := backup.Close(); err != nil {
			t.Error(err)
		}
	}()
	for _, readOnly := range []bool{true, false} {
		db, err := bolt.Open(p, 0600, &bolt.Options{ReadOnly: readOnly, Timeout: time.Millisecond})
		if err == nil {
			_ = db.Close()
			t.Fatalf("bbolt acquired source lock (readOnly=%t)", readOnly)
		}
		if !errors.Is(err, berrors.ErrTimeout) {
			t.Fatalf("unexpected lock error: %v", err)
		}
	}
	if err = f.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := bolt.Open(p, 0600, &bolt.Options{Timeout: time.Millisecond})
	if err != nil {
		t.Fatalf("source lock not released: %v", err)
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestVerifyLockedSourceAfterReplacement(t *testing.T) {
	p := fixture(t)
	info, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	f, err := lockSource(p, info)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := f.Close(); err != nil {
			t.Error(err)
		}
	}()
	if err = os.Rename(p, p+".original"); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(p, []byte("replacement"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = verifySource(p, f, info); err == nil {
		t.Fatal("accepted path replacement while holding lock on original inode")
	}
}

func TestCopyFileHash(t *testing.T) {
	dir := t.TempDir()
	src, dst := filepath.Join(dir, "src"), filepath.Join(dir, "dst")
	data := bytes.Repeat([]byte("copy and hash multiple buffers\x00"), 5000)
	if err := os.WriteFile(src, data, 0600); err != nil {
		t.Fatal(err)
	}
	hash, err := copyFile(src, dst)
	if err != nil || hash != fmt.Sprintf("%x", sha256.Sum256(data)) {
		t.Fatalf("copy hash mismatch: %s, %v", hash, err)
	}
	if _, err = copyFile(src, dst); !errors.Is(err, os.ErrExist) {
		t.Fatalf("copy must not overwrite existing file: %v", err)
	}
	actual, err := os.ReadFile(dst)
	if err != nil || !bytes.Equal(data, actual) {
		t.Fatalf("copy contents mismatch: %v", err)
	}
}
