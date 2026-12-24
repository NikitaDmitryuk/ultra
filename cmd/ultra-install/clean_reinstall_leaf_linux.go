//go:build linux

package main

import (
	"errors"
	"strings"

	"golang.org/x/sys/unix"
)

type cleanLeafIdentity struct {
	Device uint64
	Inode  uint64
}

// inspectCleanOwnedLeaf pins and checks one explicitly inventoried regular file.
// It is read-only: neither a matching identity nor the returned descriptor is
// evidence of writer exclusion or authority to unlink the path.
func inspectCleanOwnedLeaf(rootFD int, relative string, expected cleanLeafIdentity) (int, error) {
	fail := func() (int, error) { return -1, errors.New("clean_owned_leaf_unverified") }
	if rootFD < 0 || expected.Inode == 0 || relative == "" || strings.HasPrefix(relative, "/") || strings.IndexByte(relative, 0) >= 0 {
		return fail()
	}
	for _, part := range strings.Split(relative, "/") {
		if part == "" || part == "." || part == ".." {
			return fail()
		}
	}
	fd, err := unix.Openat2(rootFD, relative, &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_CLOEXEC | unix.O_NOFOLLOW,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_XDEV,
	})
	if err != nil {
		return fail()
	}
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink != 1 || uint64(st.Dev) != expected.Device ||
		st.Ino != expected.Inode {
		_ = unix.Close(fd)
		return fail()
	}
	return fd, nil
}
