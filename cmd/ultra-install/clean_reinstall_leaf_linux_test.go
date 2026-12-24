//go:build linux

package main

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestInspectCleanOwnedLeaf(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "nested"), 0700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(root, "nested", "owned")
	if err := os.WriteFile(file, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	rootFD, err := unix.Open(root, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := unix.Close(rootFD); err != nil {
			t.Error(err)
		}
	}()
	var st unix.Stat_t
	if err := unix.Stat(file, &st); err != nil {
		t.Fatal(err)
	}
	id := cleanLeafIdentity{Device: uint64(st.Dev), Inode: st.Ino}
	fd, err := inspectCleanOwnedLeaf(rootFD, "nested/owned", id)
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.Close(fd); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("nested", filepath.Join(root, "alias")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("owned", filepath.Join(root, "nested", "leaf-link")); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"../nested/owned", "/nested/owned", "nested//owned", "nested/./owned", "alias/owned", "nested/leaf-link", "nested", "missing"} {
		if fd, err := inspectCleanOwnedLeaf(rootFD, name, id); err == nil {
			if err := unix.Close(fd); err != nil {
				t.Error(err)
			}
			t.Errorf("accepted %q", name)
		}
	}
	wrong := id
	wrong.Inode++
	if fd, err := inspectCleanOwnedLeaf(rootFD, "nested/owned", wrong); err == nil {
		if err := unix.Close(fd); err != nil {
			t.Error(err)
		}
		t.Error("accepted changed identity")
	}
	wrong = id
	wrong.Device++
	if fd, err := inspectCleanOwnedLeaf(rootFD, "nested/owned", wrong); err == nil {
		if err := unix.Close(fd); err != nil {
			t.Error(err)
		}
		t.Error("accepted changed device")
	}
	if err := os.Link(file, filepath.Join(root, "other")); err != nil {
		t.Fatal(err)
	}
	if fd, err := inspectCleanOwnedLeaf(rootFD, "nested/owned", id); err == nil {
		if err := unix.Close(fd); err != nil {
			t.Error(err)
		}
		t.Error("accepted hard-linked file")
	}
}
