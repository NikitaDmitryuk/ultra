package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/NikitaDmitryuk/ultra/internal/installplan"
	"golang.org/x/crypto/ssh"
)

func cleanTestSSHArgs(
	tr *cleanReinstallSSHTransport,
	h cleanReinstallSSHTarget,
	key string,
	approve bool,
	profile string,
) ([]string, error) {
	var args []string
	err := tr.withSSH(h, key, approve, profile, func(a []string) error { args = append([]string(nil), a...); return nil })
	return args, err
}

func cleanTestKey(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return string(ssh.MarshalAuthorizedKey(key))
}
func TestCleanReinstallDirectTransport(t *testing.T) {
	for _, role := range []string{"bridge", "static", "managed", "primary"} {
		t.Run(role, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Chmod(dir, 0700); err != nil {
				t.Fatal(err)
			}
			helper := []byte("fixture helper")
			if err := os.WriteFile(filepath.Join(dir, "ssh-direct-socket.py"), helper, 0700); err != nil {
				t.Fatal(err)
			}
			p := &installplan.InstallPlan{Automation: &installplan.AutomationConfig{}}
			p.SSH.ManualUpdateDirectInterface = "eth0"
			p.Bridge.SSHHost = "192.0.2.1"
			routeDev := "eth0"
			physical := true
			tr, err := newCleanReinstallTransport(
				p,
				dir,
				digestManualUpdate(helper),
				func() (string, error) { return filepath.Join(dir, "ultra-install"), nil },
				func(_ string) error {
					if !physical {
						return os.ErrInvalid
					}
					return nil
				},
				func(_, _ string) (string, error) { return routeDev, nil },
			)
			if err != nil {
				t.Fatal(err)
			}
			h := cleanReinstallSSHTarget{Role: role, Address: "192.0.2.1", Identity: "/key"}
			key := cleanTestKey(t)
			if _, err = cleanTestSSHArgs(tr, h, key, false, "probe"); err == nil {
				t.Fatal("missing pin accepted")
			}
			args, err := cleanTestSSHArgs(tr, h, key, true, "probe")
			if err != nil {
				t.Fatal(err)
			}
			joined := strings.Join(args, " ")
			for _, s := range []string{"StrictHostKeyChecking=yes", "UpdateHostKeys=no", "ProxyCommand=", "--interface", "eth0", "--host", h.Address} {
				if !strings.Contains(joined, s) {
					t.Fatalf("missing %s: %s", s, joined)
				}
			}
			if _, err := tr.ansibleArgs(h, key, false); err == nil {
				t.Fatal("ansible must fail closed")
			}
			if _, err = cleanTestSSHArgs(tr, h, cleanTestKey(t), true, "probe"); err == nil {
				t.Fatal("pin conflict accepted")
			}
			if _, err = cleanTestSSHArgs(tr, h, key, false, "probe"); err != nil {
				t.Fatal(err)
			}
			routeDev = "tun0"
			if _, err = cleanTestSSHArgs(tr, h, key, false, "probe"); err == nil {
				t.Fatal("wrong route accepted")
			}
			routeDev = "eth0"
			physical = false
			if _, err = cleanTestSSHArgs(tr, h, key, false, "probe"); err == nil {
				t.Fatal("nonphysical accepted")
			}
			physical = true
			h.Jump = true
			if _, err = cleanTestSSHArgs(tr, h, key, false, "probe"); err == nil {
				t.Fatal("jump accepted")
			}
			h.Jump = false
			pinPath, err := tr.prepare(h, key, false)
			if err != nil {
				t.Fatal(err)
			}
			if err = os.Chmod(pinPath, 0644); err != nil {
				t.Fatal(err)
			}
			if _, err = tr.prepare(h, key, true); err == nil {
				t.Fatal("public pin accepted")
			}
		})
	}
}

func cleanTestTransport(t *testing.T) (*cleanReinstallSSHTransport, cleanReinstallSSHTarget) {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	helper := []byte("helper")
	if err := os.WriteFile(filepath.Join(dir, "ssh-direct-socket.py"), helper, 0700); err != nil {
		t.Fatal(err)
	}
	p := &installplan.InstallPlan{Automation: &installplan.AutomationConfig{}}
	p.SSH.ManualUpdateDirectInterface = "eth0"
	p.Bridge.SSHHost = "192.0.2.1"
	tr, err := newCleanReinstallTransport(
		p,
		dir,
		digestManualUpdate(helper),
		func() (string, error) { return filepath.Join(dir, "ultra-install"), nil },
		func(string) error { return nil },
		func(string, string) (string, error) { return "eth0", nil },
	)
	if err != nil {
		t.Fatal(err)
	}
	return tr, cleanReinstallSSHTarget{Role: "bridge", Address: "192.0.2.1", Identity: "/key"}
}
func TestCleanReinstallRouteAndPhysical(t *testing.T) {
	root := t.TempDir()
	physical := filepath.Join(root, "devices/pci/nic")
	virtual := filepath.Join(root, "devices/virtual/net/tun")
	for _, p := range []string{physical, virtual, filepath.Join(root, "class/net/eth0"), filepath.Join(root, "class/net/tun0")} {
		if err := os.MkdirAll(p, 0700); err != nil {
			t.Fatal(err)
		}
	}
	for n, target := range map[string]string{"eth0": physical, "tun0": virtual} {
		if err := os.Symlink(target, filepath.Join(root, "class/net", n, "device")); err != nil {
			t.Fatal(err)
		}
	}
	if err := cleanReinstallPhysicalInterface(root, "eth0"); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"tun0", "missing", "../bad"} {
		if cleanReinstallPhysicalInterface(root, name) == nil {
			t.Fatal(name)
		}
	}
	for _, tc := range []struct {
		output string
		fail   bool
	}{{`[{"dev":"eth0"}]`, false}, {`[{"dev":"tun0"},{"dev":"eth0"}]`, true}, {`[{"type":"blackhole","dev":"eth0"}]`, true}, {`[{"dev":"eth0","multipath":[]}]`, true}, {`{}`, true}} {
		got, err := cleanReinstallRoute(context.Background(), func(_ context.Context, args ...string) ([]byte, error) {
			if strings.Join(args, " ") != "-j route get 192.0.2.1 from 192.0.2.2" {
				t.Error(args)
			}
			return []byte(tc.output), nil
		}, "192.0.2.1", "192.0.2.2")
		if (err != nil) != tc.fail || (!tc.fail && got != "eth0") {
			t.Fatalf("%s: %s %v", tc.output, got, err)
		}
	}
	if _, err := cleanReinstallRoute(context.Background(), func(context.Context, ...string) ([]byte, error) { return nil, errors.New("failed") }, "192.0.2.1", ""); err == nil {
		t.Fatal("runner error")
	}
}
func TestCleanReinstallPinLinksAndConcurrent(t *testing.T) {
	for _, kind := range []string{"symlink", "hardlink"} {
		t.Run(kind, func(t *testing.T) {
			tr, h := cleanTestTransport(t)
			key := cleanTestKey(t)
			sum := sha256.Sum256([]byte(h.Address))
			path := filepath.Join(tr.workspace, hex.EncodeToString(sum[:])+".known_hosts")
			target := filepath.Join(tr.workspace, "other")
			if err := os.WriteFile(target, []byte("foreign"), 0600); err != nil {
				t.Fatal(err)
			}
			var err error
			if kind == "symlink" {
				err = os.Symlink(target, path)
			} else {
				err = os.Link(target, path)
			}
			if err != nil {
				t.Fatal(err)
			}
			if _, err = cleanTestSSHArgs(tr, h, key, true, "probe"); err == nil {
				t.Fatal("link accepted")
			}
			raw, _ := os.ReadFile(target)
			if string(raw) != "foreign" {
				t.Fatal("modified")
			}
		})
	}
	tr, h := cleanTestTransport(t)
	keys := []string{cleanTestKey(t), cleanTestKey(t)}
	var wg sync.WaitGroup
	result := make([]error, 2)
	for i := range keys {
		wg.Add(1)
		go func(i int) { defer wg.Done(); _, result[i] = cleanTestSSHArgs(tr, h, keys[i], true, "probe") }(i)
	}
	wg.Wait()
	if (result[0] == nil) == (result[1] == nil) {
		t.Fatalf("expected exactly one winner: %v", result)
	}
}
func TestCleanReinstallOpenSSHConfiguration(t *testing.T) {
	binary, err := exec.LookPath("ssh")
	if err != nil {
		t.Skip("ssh unavailable")
	}
	tr, h := cleanTestTransport(t)
	key := cleanTestKey(t)
	err = tr.withSSH(h, key, true, "probe", func(args []string) error {
		args = append([]string{"-G"}, args[1:]...)
		out, err := exec.Command(binary, args...).Output()
		if err != nil {
			return err
		}
		text := string(out)
		for _, want := range []string{"stricthostkeychecking true", "updatehostkeys false", "proxycommand 'python3'", "userknownhostsfile /proc/"} {
			if !strings.Contains(text, want) {
				t.Errorf("missing %q", want)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// Ensure the route fixture remains valid JSON independently of parsing order.
	if !json.Valid([]byte(`[{"dev":"eth0"}]`)) {
		t.Fatal("fixture")
	}
}

func TestCleanReinstallPinSnapshotReplacement(t *testing.T) {
	tr, h := cleanTestTransport(t)
	key := cleanTestKey(t)
	sum := sha256.Sum256([]byte(h.Address))
	path := filepath.Join(tr.workspace, hex.EncodeToString(sum[:])+".known_hosts")
	var snapshot string
	err := tr.withSSH(h, key, true, "probe", func(args []string) error {
		for _, a := range args {
			if strings.HasPrefix(a, "UserKnownHostsFile=") {
				snapshot = strings.TrimPrefix(a, "UserKnownHostsFile=")
			}
		}
		if snapshot == "" {
			t.Fatal("missing snapshot")
		}
		if err := os.Remove(path); err != nil {
			return err
		}
		evil := filepath.Join(tr.workspace, "replacement")
		if err := os.WriteFile(evil, []byte("substitute"), 0600); err != nil {
			return err
		}
		if err := os.Symlink(evil, path); err != nil {
			return err
		}
		content, err := os.ReadFile(snapshot)
		if err != nil {
			return err
		}
		pin, _ := cleanReinstallKey(key)
		if string(content) != h.Address+" "+string(pin) {
			t.Fatal("snapshot substituted")
		}
		binary, err := exec.LookPath("ssh-keygen")
		if err != nil {
			t.Skip("ssh-keygen unavailable")
		}
		if out, err := exec.Command(binary, "-F", h.Address, "-f", snapshot).CombinedOutput(); err != nil ||
			!strings.Contains(string(out), strings.TrimSpace(string(pin))) {
			t.Fatalf("child cannot read verified pin: %s %v", out, err)
		}
		if err := os.WriteFile(snapshot, []byte("modified"), 0600); err == nil {
			t.Fatal("snapshot writable")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.ReadFile(snapshot); err == nil {
		t.Fatal("snapshot descriptor leaked")
	}
	if err := tr.withSSH(h, key, true, "probe", func([]string) error { t.Fatal("symlink accepted"); return nil }); err == nil {
		t.Fatal("symlink accepted")
	}
}
