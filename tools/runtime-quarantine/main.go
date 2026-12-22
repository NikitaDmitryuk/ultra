//go:build linux

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/NikitaDmitryuk/ultra/internal/runtimestate"
	bolt "go.etcd.io/bbolt"
	"golang.org/x/sys/unix"
)

type entry struct {
	ID       string `json:"id"`
	Batch    []byte `json:"batch_base64"`
	Input    []byte `json:"input_base64"`
	HasInput bool   `json:"has_input"`
}
type archive struct {
	Format       int     `json:"format"`
	BackupSHA256 string  `json:"backup_sha256"`
	Entries      []entry `json:"entries"`
}

func main() {
	input := flag.String("db", "", "closed source bbolt journal")
	out := flag.String("out", "", "new private output directory")
	ids := flag.String("ids", "", "comma-separated exact batch IDs")
	confirm := flag.Bool("accept-loss", false, "acknowledge possible loss of accounting and RAM-pending")
	flag.Parse()
	if !*confirm || *input == "" || *out == "" || *ids == "" || flag.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "Requires -db, -out, -ids and -accept-loss. Source remains unchanged; no automatic restore or deployment.")
		os.Exit(2)
	}
	fmt.Fprintln(
		os.Stderr,
		"WARNING: selected unsent accounting and RAM-pending may be lost; archive is private, not a replay format. Do not automatically roll back.",
	)
	if err := run(*input, *out, strings.Split(*ids, ",")); err != nil {
		fmt.Fprintln(os.Stderr, "FAILED:", err)
		os.Exit(1)
	}
	fmt.Fprintln(os.Stderr, "Verified candidate created; source was not changed. Do not deploy without separate authorization.")
}

func run(input, dir string, ids []string) error {
	return runWithSync(input, dir, ids, syncDir)
}

func runWithSync(input, dir string, ids []string, syncDirectory func(string) error) (result error) {
	// Cleaning a parent component before resolving symlinks can redirect a
	// private archive to a different directory. Require an unambiguous path.
	for _, component := range strings.Split(dir, string(os.PathSeparator)) {
		if component == ".." {
			return errors.New("output path must not contain parent (..) components")
		}
	}
	if filepath.Base(strings.TrimRight(dir, string(os.PathSeparator))) == "." {
		return errors.New("output path must name a new directory")
	}
	dir = filepath.Clean(dir)
	selected := map[string]bool{}
	for _, id := range ids {
		if id == "" || strings.TrimSpace(id) != id || selected[id] {
			return errors.New("empty, whitespace or duplicate batch ID")
		}
		selected[id] = true
	}
	info, err := os.Lstat(input)
	if err != nil {
		return err
	}
	source, err := lockSource(input, info)
	if err != nil {
		return fmt.Errorf("exclusive source lock: %w", err)
	}
	defer func() { result = errors.Join(result, source.Close()) }()
	if err = os.Mkdir(dir, 0700); err != nil {
		return fmt.Errorf("create new output directory: %w", err)
	}
	if err = syncDirectory(filepath.Dir(dir)); err != nil {
		return err
	}
	backup := filepath.Join(dir, "backup.db")
	candidate := filepath.Join(dir, "candidate.incomplete")
	hash, err := copyFileFrom(source, backup)
	if err != nil {
		return err
	}
	if err = verifySource(input, source, info); err != nil {
		return err
	}
	// bbolt never opens the original inode. It works on our private, byte-for-byte
	// snapshot while the original exclusive lock is still held.
	db, err := bolt.Open(backup, 0600, &bolt.Options{ReadOnly: true, Timeout: time.Second})
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, db.Close()) }()
	var records []entry
	err = db.View(func(tx *bolt.Tx) error {
		if err := check(tx); err != nil {
			return err
		}
		batches, inputs, meta := tx.Bucket([]byte("batches")), tx.Bucket([]byte("batch_inputs")), tx.Bucket([]byte("meta"))
		if batches == nil || inputs == nil || meta == nil {
			return errors.New("unsupported journal: required buckets missing")
		}
		var total uint64
		if err := batches.ForEach(func(k, v []byte) error {
			if v == nil {
				return errors.New("nested batch bucket")
			}
			total += uint64(len(v))
			return nil
		}); err != nil {
			return err
		}
		count := meta.Get([]byte("journal_bytes"))
		if len(count) != 8 || binary.BigEndian.Uint64(count) != total {
			return errors.New("journal byte counter mismatch")
		}
		for _, id := range ids {
			v := batches.Get([]byte(id))
			if v == nil {
				return fmt.Errorf("batch not found: %s", id)
			}
			digest := inputs.Get([]byte(id))
			records = append(records, entry{ID: id, Batch: bytes.Clone(v), Input: bytes.Clone(digest), HasInput: digest != nil})
		}
		return nil
	})
	if err != nil {
		return err
	}
	candidateHash, err := copyFile(backup, candidate)
	if err != nil {
		return err
	}
	if candidateHash != hash {
		return errors.New("backup changed before candidate preparation")
	}
	a := archive{Format: 1, BackupSHA256: hash, Entries: records}
	raw, err := json.MarshalIndent(a, "", "  ")
	if err != nil {
		return err
	}
	if err = writeFile(filepath.Join(dir, "archive.json"), append(raw, '\n')); err != nil {
		return err
	}
	// Verify archive serialization before touching candidate.
	encoded, err := os.ReadFile(filepath.Join(dir, "archive.json"))
	if err != nil {
		return err
	}
	var decoded archive
	if err = json.Unmarshal(encoded, &decoded); err != nil {
		return err
	}
	canonical, _ := json.Marshal(decoded)
	original, _ := json.Marshal(a)
	if !bytes.Equal(canonical, original) {
		return errors.New("archive verification failed")
	}
	if err = syncDirectory(dir); err != nil {
		return err
	}
	c, err := bolt.Open(candidate, 0600, &bolt.Options{Timeout: time.Second})
	if err != nil {
		return err
	}
	err = db.View(func(src *bolt.Tx) error {
		return c.View(func(dst *bolt.Tx) error {
			if e := check(dst); e != nil {
				return e
			}
			return compare(src, dst, nil)
		})
	})
	if err != nil {
		return errors.Join(err, c.Close())
	}
	err = c.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte("batches"))
		in := tx.Bucket([]byte("batch_inputs"))
		meta := tx.Bucket([]byte("meta"))
		n := binary.BigEndian.Uint64(meta.Get([]byte("journal_bytes")))
		for _, r := range records {
			if !bytes.Equal(b.Get([]byte(r.ID)), r.Batch) || !bytes.Equal(in.Get([]byte(r.ID)), r.Input) {
				return errors.New("candidate changed")
			}
			n -= uint64(len(r.Batch))
			if e := b.Delete([]byte(r.ID)); e != nil {
				return e
			}
			if e := in.Delete([]byte(r.ID)); e != nil {
				return e
			}
		}
		var v [8]byte
		binary.BigEndian.PutUint64(v[:], n)
		return meta.Put([]byte("journal_bytes"), v[:])
	})
	if err == nil {
		err = c.View(func(tx *bolt.Tx) error {
			if e := check(tx); e != nil {
				return e
			}
			var total uint64
			if e := tx.Bucket([]byte("batches")).ForEach(func(_, v []byte) error { total += uint64(len(v)); return nil }); e != nil {
				return e
			}
			v := tx.Bucket([]byte("meta")).Get([]byte("journal_bytes"))
			if len(v) != 8 || binary.BigEndian.Uint64(v) != total {
				return errors.New("candidate byte counter mismatch")
			}
			if e := runtimestate.ValidateJournal(tx); e != nil {
				return fmt.Errorf("candidate journal validation: %w", e)
			}
			return nil
		})
	}
	if err == nil {
		err = db.View(func(src *bolt.Tx) error {
			return c.View(func(dst *bolt.Tx) error { return compare(src, dst, selected) })
		})
	}
	if e := c.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	if err = verifySource(input, source, info); err != nil {
		return err
	}
	if err = os.Rename(candidate, filepath.Join(dir, "candidate.db")); err != nil {
		return err
	}
	return syncDirectory(dir)
}

func validateSource(info os.FileInfo) error {
	if !info.Mode().IsRegular() || info.Size() == 0 {
		return errors.New("source must be an existing nonempty regular file")
	}
	if info.Mode().Perm()&0077 != 0 {
		return errors.New("source permissions must exclude group and others")
	}
	return nil
}

func lockSource(path string, expected os.FileInfo) (*os.File, error) {
	if err := validateSource(expected); err != nil {
		return nil, err
	}
	// O_NONBLOCK also avoids hanging on a FIFO substituted after Lstat.
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	// On Linux, bbolt uses flock (EX for writers, SH for readers). A separate
	// bbolt Open on this inode would conflict, or downgrade EX to SH if given a
	// duplicate of our fd. Never give bbolt this descriptor, not even read-only.
	if err = unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return nil, errors.Join(err, f.Close())
	}
	if err = verifySource(path, f, expected); err != nil {
		return nil, errors.Join(err, f.Close())
	}
	return f, nil
}

func verifySource(path string, f *os.File, expected os.FileInfo) error {
	opened, err := f.Stat()
	if err != nil {
		return err
	}
	current, err := os.Lstat(path)
	if err != nil {
		return err
	}
	for _, info := range []os.FileInfo{opened, current} {
		if err = validateSource(info); err != nil {
			return err
		}
		if !os.SameFile(expected, info) || expected.Size() != info.Size() || !expected.ModTime().Equal(info.ModTime()) {
			return errors.New("source changed during preparation")
		}
	}
	return nil
}

func check(tx *bolt.Tx) error {
	var first error
	for e := range tx.Check() {
		if e != nil && first == nil {
			first = fmt.Errorf("bbolt check: %w", e)
		}
	}
	return first
}
func compare(src, dst *bolt.Tx, ids map[string]bool) error {
	var walk func(*bolt.Bucket, *bolt.Bucket, string) error
	walk = func(a, b *bolt.Bucket, path string) error {
		if a == nil || b == nil {
			return errors.New("bucket mismatch: " + path)
		}
		if a.Sequence() != b.Sequence() {
			return errors.New("bucket sequence mismatch: " + path)
		}
		ca, cb := a.Cursor(), b.Cursor()
		ka, va := ca.First()
		kb, vb := cb.First()
		for ka != nil || kb != nil {
			if ka != nil && ((path == "/batches" || path == "/batch_inputs") && ids[string(ka)]) {
				ka, va = ca.Next()
				continue
			}
			if !bytes.Equal(ka, kb) || (ka == nil) != (kb == nil) {
				return errors.New("key mismatch: " + path)
			}
			if va == nil || vb == nil {
				if va != nil || vb != nil {
					return errors.New("bucket/value mismatch")
				}
				if e := walk(a.Bucket(ka), b.Bucket(kb), path+"/"+string(ka)); e != nil {
					return e
				}
			} else if (ids == nil || path != "/meta" || string(ka) != "journal_bytes") && !bytes.Equal(va, vb) {
				return errors.New("value mismatch: " + path)
			}
			ka, va = ca.Next()
			kb, vb = cb.Next()
		}
		return nil
	}
	// Root buckets have no public root bucket; compare names and recurse.
	ca, cb := src.Cursor(), dst.Cursor()
	ka, _ := ca.First()
	kb, _ := cb.First()
	for ka != nil || kb != nil {
		if !bytes.Equal(ka, kb) || (ka == nil) != (kb == nil) {
			return errors.New("root mismatch")
		}
		if e := walk(src.Bucket(ka), dst.Bucket(kb), "/"+string(ka)); e != nil {
			return e
		}
		ka, _ = ca.Next()
		kb, _ = cb.Next()
	}
	return nil
}
func copyFile(src, dst string) (hash string, result error) {
	in, e := os.Open(src)
	if e != nil {
		return "", e
	}
	defer func() { result = errors.Join(result, in.Close()) }()
	return copyFileFrom(in, dst)
}

func copyFileFrom(in *os.File, dst string) (string, error) {
	info, e := in.Stat()
	if e != nil {
		return "", e
	}
	out, e := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return "", e
	}
	h := sha256.New()
	_, e = io.CopyN(io.MultiWriter(out, h), io.NewSectionReader(in, 0, info.Size()), info.Size())
	if e == nil {
		e = out.Sync()
	}
	if ce := out.Close(); e == nil {
		e = ce
	}
	if e != nil {
		return "", e
	}
	sum, e := hashFile(dst)
	if e != nil {
		return "", e
	}
	if sum != hex.EncodeToString(h.Sum(nil)) {
		return "", errors.New("copy verification failed")
	}
	return sum, nil
}

func hashFile(path string) (hash string, result error) {
	f, e := os.Open(path)
	if e != nil {
		return "", e
	}
	defer func() { result = errors.Join(result, f.Close()) }()
	h := sha256.New()
	if _, e = io.Copy(h, f); e != nil {
		return "", e
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
func writeFile(path string, b []byte) error {
	f, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return e
	}
	_, e = f.Write(b)
	if e == nil {
		e = f.Sync()
	}
	if ce := f.Close(); e == nil {
		e = ce
	}
	return e
}
func syncDir(path string) error {
	f, e := os.Open(path)
	if e != nil {
		return e
	}
	err := f.Sync()
	return errors.Join(err, f.Close())
}
