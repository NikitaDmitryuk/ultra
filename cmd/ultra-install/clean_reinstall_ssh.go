package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"

	"github.com/NikitaDmitryuk/ultra/internal/installplan"
	"golang.org/x/crypto/ssh"
	"golang.org/x/sys/unix"
)

type cleanReinstallRouteRunner func(context.Context, ...string) ([]byte, error)

func cleanReinstallIPRoute(ctx context.Context, args ...string) ([]byte, error) {
	return exec.CommandContext(ctx, "/usr/bin/ip", args...).Output()
}

// Only hardware-backed interfaces are accepted; virtual, loopback and tunnel
// interfaces have no device entry under the kernel's physical device tree.
func cleanReinstallPhysicalInterface(sysfs, name string) error {
	if !regexp.MustCompile(`^[a-zA-Z0-9_.:-]{1,15}$`).MatchString(name) {
		return errors.New("invalid interface")
	}
	device, err := filepath.EvalSymlinks(filepath.Join(sysfs, "class/net", name, "device"))
	if err != nil {
		return errors.New("physical device unavailable")
	}
	root, err := filepath.EvalSymlinks(filepath.Join(sysfs, "devices"))
	if err != nil {
		return errors.New("physical device tree unavailable")
	}
	rel, err := filepath.Rel(root, device)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || rel == "virtual" ||
		strings.HasPrefix(rel, "virtual"+string(filepath.Separator)) {
		return errors.New("not a physical device")
	}
	info, err := os.Stat(device)
	if err != nil || !info.IsDir() {
		return errors.New("physical device unavailable")
	}
	return nil
}

func cleanReinstallRoute(ctx context.Context, run cleanReinstallRouteRunner, address, source string) (string, error) {
	ip := net.ParseIP(address)
	if run == nil || ip == nil || ip.String() != address {
		return "", errors.New("invalid route target")
	}
	args := []string{"-j", "route", "get", address}
	if source != "" {
		src := net.ParseIP(source)
		if src == nil || src.String() != source || (src.To4() == nil) != (ip.To4() == nil) {
			return "", errors.New("invalid route source")
		}
		args = append(args, "from", source)
	}
	raw, err := run(ctx, args...)
	if err != nil || len(raw) > 65536 {
		return "", errors.New("route lookup failed")
	}
	var routes []struct {
		Dev       string          `json:"dev"`
		Type      string          `json:"type"`
		Gateway   string          `json:"gateway"`
		Multipath json.RawMessage `json:"multipath"`
	}
	if json.Unmarshal(raw, &routes) != nil || len(routes) != 1 || routes[0].Dev == "" ||
		(routes[0].Type != "" && routes[0].Type != "unicast") ||
		len(routes[0].Multipath) != 0 {
		return "", errors.New("route lookup ambiguous")
	}
	return routes[0].Dev, nil
}

func newCleanReinstallSystemTransport(
	p *installplan.InstallPlan,
	workspace, helperSHA string,
	executable func() (string, error),
	ctx context.Context,
	run cleanReinstallRouteRunner,
) (*cleanReinstallSSHTransport, error) {
	if ctx == nil || run == nil {
		return nil, errors.New("clean_reinstall_transport_configuration_invalid")
	}
	return newCleanReinstallTransport(p, workspace, helperSHA, executable,
		func(name string) error { return cleanReinstallPhysicalInterface("/sys", name) },
		func(address, source string) (string, error) { return cleanReinstallRoute(ctx, run, address, source) })
}

// A workspace is an operator-owned 0700 directory; each literal host has a
// separate immutable 0600 known_hosts record. Approval applies to one exact
// host/key pair, supplied out of band, not an automatically discovered key.
type cleanReinstallSSHTransport struct {
	plan      installplan.InstallPlan
	workspace string
	physical  func(string) error
	route     func(address, source string) (string, error)
}

type cleanReinstallSSHTarget struct {
	Role, Address, Identity string
	Jump                    bool
}

func newCleanReinstallTransport(
	p *installplan.InstallPlan,
	workspace, helperSHA string,
	executable func() (string, error),
	physical func(string) error,
	route func(string, string) (string, error),
) (*cleanReinstallSSHTransport, error) {
	if p == nil || p.Automation == nil || physical == nil || route == nil || !filepath.IsAbs(workspace) ||
		!regexp.MustCompile(`^[a-zA-Z0-9_.:-]{1,15}$`).MatchString(p.SSH.ManualUpdateDirectInterface) {
		return nil, errors.New("clean_reinstall_transport_configuration_invalid")
	}
	if err := cleanReinstallPrivatePath(workspace, true); err != nil {
		return nil, err
	}
	clone := *p
	automation := *p.Automation
	clone.Automation = &automation
	if err := admitManualUpdateDirectSSH(&clone, executable, helperSHA); err != nil {
		return nil, err
	}
	if clone.SSH.ManualUpdateDirectHelper == "" {
		return nil, errors.New("clean_reinstall_direct_helper_required")
	}
	return &cleanReinstallSSHTransport{clone, workspace, physical, route}, nil
}

func cleanReinstallPrivatePath(path string, directory bool) error {
	info, err := os.Lstat(path)
	if err != nil {
		return errors.New("clean_reinstall_private_path_invalid")
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != uint32(os.Geteuid()) || info.Mode()&os.ModeSymlink != 0 ||
		(directory && (!info.IsDir() || info.Mode().Perm() != 0700)) ||
		(!directory && (!info.Mode().IsRegular() || info.Mode().Perm() != 0600 || st.Nlink != 1)) {
		return errors.New("clean_reinstall_private_path_invalid")
	}
	return nil
}

func cleanReinstallKey(value string) ([]byte, error) {
	key, _, _, rest, err := ssh.ParseAuthorizedKey([]byte(value))
	if err != nil || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("clean_reinstall_pin_invalid")
	}
	return ssh.MarshalAuthorizedKey(key), nil
}

// prepare requires fresh route and physical-interface evidence for every use.
// jump paths are deliberately unsupported; callers must not bypass this method.
func (t *cleanReinstallSSHTransport) prepare(h cleanReinstallSSHTarget, key string, approveTOFU bool) (result string, resultErr error) {
	if h.Jump {
		return "", errors.New("clean_reinstall_jump_unsupported")
	}
	switch h.Role {
	case "bridge", "static", "managed", "primary":
	default:
		return "", errors.New("clean_reinstall_role_invalid")
	}
	ip := net.ParseIP(h.Address)
	if ip == nil || ip.String() != h.Address || h.Identity == "" {
		return "", errors.New("clean_reinstall_target_invalid")
	}
	source := t.plan.SSH.ManualUpdateDirectSource
	if source != "" && (net.ParseIP(source) == nil || (net.ParseIP(source).To4() == nil) != (ip.To4() == nil)) {
		return "", errors.New("clean_reinstall_source_invalid")
	}
	if err := t.physical(t.plan.SSH.ManualUpdateDirectInterface); err != nil {
		return "", errors.New("clean_reinstall_physical_interface_unverified")
	}
	dev, err := t.route(h.Address, source)
	if err != nil || dev != t.plan.SSH.ManualUpdateDirectInterface {
		return "", errors.New("clean_reinstall_route_mismatch")
	}
	if err := cleanReinstallPrivatePath(t.workspace, true); err != nil {
		return "", err
	}
	pin, err := cleanReinstallKey(key)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256([]byte(h.Address))
	path := filepath.Join(t.workspace, hex.EncodeToString(digest[:])+".known_hosts")
	record := append([]byte(h.Address+" "), pin...)
	if approveTOFU {
		f, e := os.CreateTemp(t.workspace, ".pin-")
		if e != nil {
			return "", errors.New("clean_reinstall_pin_write_failed")
		}
		temp := f.Name()
		defer func() {
			if err := os.Remove(temp); err != nil && !os.IsNotExist(err) {
				result, resultErr = "", errors.Join(resultErr, errors.New("clean_reinstall_pin_write_failed"))
			}
		}()
		_, e = f.Write(record)
		if e == nil {
			e = f.Sync()
		}
		closeErr := f.Close()
		if e == nil {
			e = closeErr
		}
		if e != nil {
			return "", errors.New("clean_reinstall_pin_write_failed")
		}
		e = os.Link(temp, path)
		if e != nil && !os.IsExist(e) {
			return "", errors.New("clean_reinstall_pin_write_failed")
		}
		if e == nil {
			if e = os.Remove(temp); e != nil {
				return "", errors.New("clean_reinstall_pin_write_failed")
			}
			dir, e := os.Open(t.workspace)
			if e != nil {
				return "", errors.New("clean_reinstall_pin_write_failed")
			}
			e = dir.Sync()
			closeErr := dir.Close()
			if e == nil {
				e = closeErr
			}
			if e != nil {
				return "", errors.New("clean_reinstall_pin_write_failed")
			}
		}
	} else if _, e := os.Lstat(path); os.IsNotExist(e) {
		return "", errors.New("clean_reinstall_pin_approval_required")
	} else if e != nil {
		return "", errors.New("clean_reinstall_pin_open_failed")
	}
	if err := cleanReinstallPrivatePath(path, false); err != nil {
		return "", err
	}
	// O_NOFOLLOW prevents replacing a checked record with a symlink while opening.
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return "", errors.New("clean_reinstall_pin_open_failed")
	}
	file := os.NewFile(uintptr(fd), path)
	info, statErr := file.Stat()
	data, readErr := io.ReadAll(io.LimitReader(file, 16385))
	closeErr := file.Close()
	if statErr != nil || readErr != nil || closeErr != nil || info == nil {
		return "", errors.New("clean_reinstall_pin_open_failed")
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 ||
		!bytes.Equal(data, record) {
		return "", errors.New("clean_reinstall_pin_conflict")
	}
	return path, nil
}

// withSSH keeps an immutable anonymous pin alive until the synchronous consumer
// returns. The consumer must wait for SSH and must not retain the arguments.
func (t *cleanReinstallSSHTransport) withSSH(
	h cleanReinstallSSHTarget,
	key string,
	approveTOFU bool,
	profile string,
	consume func([]string) error,
) (resultErr error) {
	if consume == nil {
		return errors.New("clean_reinstall_consumer_required")
	}
	path, err := t.prepare(h, key, approveTOFU)
	if err != nil {
		return err
	}
	// Revalidate the record while creating the snapshot; the path may have changed
	// after prepare. Never snapshot unverified contents.
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return errors.New("clean_reinstall_pin_open_failed")
	}
	file := os.NewFile(uintptr(fd), path)
	info, statErr := file.Stat()
	data, readErr := io.ReadAll(io.LimitReader(file, 16385))
	closeErr := file.Close()
	pin, keyErr := cleanReinstallKey(key)
	if statErr != nil || readErr != nil || closeErr != nil || keyErr != nil || info == nil {
		return errors.New("clean_reinstall_pin_open_failed")
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 ||
		!bytes.Equal(data, append([]byte(h.Address+" "), pin...)) {
		return errors.New("clean_reinstall_pin_conflict")
	}
	memfd, err := unix.MemfdCreate("clean-reinstall-pin", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
	if err != nil {
		return errors.New("clean_reinstall_pin_snapshot_failed")
	}
	snapshot := os.NewFile(uintptr(memfd), "clean-reinstall-pin")
	defer func() {
		if err := snapshot.Close(); err != nil {
			resultErr = errors.Join(resultErr, errors.New("clean_reinstall_pin_snapshot_failed"))
		}
	}()
	if _, err = snapshot.Write(data); err != nil {
		return errors.New("clean_reinstall_pin_snapshot_failed")
	}
	if _, err = unix.FcntlInt(snapshot.Fd(), unix.F_ADD_SEALS, unix.F_SEAL_WRITE|unix.F_SEAL_GROW|unix.F_SEAL_SHRINK|unix.F_SEAL_SEAL); err != nil {
		return errors.New("clean_reinstall_pin_snapshot_failed")
	}
	p := t.plan
	a := *p.Automation
	a.KnownHostsFile = fmt.Sprintf("/proc/%d/fd/%d", os.Getpid(), snapshot.Fd())
	p.Automation = &a
	return consume(retainedSSH(&p, h.Address, h.Identity, false, true, profile))
}

// Ansible process trees do not have a verified synchronous descriptor lifecycle.
func (t *cleanReinstallSSHTransport) ansibleArgs(h cleanReinstallSSHTarget, key string, approveTOFU bool) (string, error) {
	return "", errors.New("clean_reinstall_ansible_pin_lifecycle_unsupported")
}
