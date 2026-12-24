package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestLivePingCloudPinLookup(t *testing.T) {
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen unavailable")
	}
	const address = "192.0.2.42"
	const key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	dir := t.TempDir()
	hashfile := filepath.Join(dir, "hash")
	if err := os.WriteFile(hashfile, []byte(address+" "+key+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("ssh-keygen", "-q", "-H", "-f", hashfile).CombinedOutput(); err != nil {
		t.Fatalf("hash: %s: %v", out, err)
	}
	hashed, err := os.ReadFile(hashfile)
	if err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "bin")
	if err := os.Mkdir(bin, 0700); err != nil {
		t.Fatal(err)
	}
	scan := filepath.Join(bin, "ssh-keyscan")
	if err := os.WriteFile(scan, []byte("#!/bin/sh\nprintf '%s\\n' '"+address+" "+key+"'\n"), 0700); err != nil {
		t.Fatal(err)
	}
	program := strings.Replace(
		livePingCloudPinProgram,
		"n=json.loads(sys.argv[1])",
		"def ssh(address,pins,command,body=b''): return b''\nn=json.loads(sys.argv[1])",
		1,
	)
	program = strings.Replace(program, "Path('/var/lib/ultra-relay/vultr')", "Path("+strconvQuote(dir)+")", 1)
	node := `{"address":"` + address + `","operation_id":"00000000-0000-0000-0000-000000000000"}`
	cases := []struct {
		name, pins         string
		tofu, ok, captured bool
	}{
		{"bare", address + " " + key + "\n", false, true, false},
		{"bracket", "[" + address + "]:22 " + key + "\n", false, true, false},
		{"hashed", string(hashed), false, true, false},
		{"malformed", address + " garbage\n", true, false, false},
		{"malformed bracket", "[" + address + "]:22 garbage\n", true, false, false},
		{"revoked malformed", "@revoked " + address + " garbage\n", true, false, false},
		{"authority malformed bracket", "@cert-authority [" + address + "]:22 garbage\n", true, false, false},
		{"malformed hashed", strings.Fields(string(hashed))[0] + " garbage\n", true, false, false},
		{"valid and malformed", address + " " + key + "\n[" + address + "]:22 garbage\n", true, false, false},
		{"bad blob bare", address + " " + key + "\n" + address + " ssh-ed25519 garbage\n", true, false, false},
		{"bad blob bracket", address + " " + key + "\n[" + address + "]:22 ssh-ed25519 garbage\n", true, false, false},
		{"bad blob hashed", address + " " + key + "\n" + strings.Fields(string(hashed))[0] + " ssh-ed25519 garbage\n", true, false, false},
		{"absent denied", "192.0.2.9 " + key + "\n", false, false, false},
		{"absent allowed", "192.0.2.9 " + key + "\n", true, true, true},
		{"conflict", address + " " + key + "\n[" + address + "]:22 ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ==\n", true, false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			flag := "false"
			if tc.tofu {
				flag = "true"
			}
			cmd := exec.Command("python3", "-c", program, node, flag, tc.pins)
			cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"))
			out, err := cmd.CombinedOutput()
			if (err == nil) != tc.ok {
				t.Fatalf("error=%v output=%s", err, out)
			}
			if tc.ok {
				var got struct {
					KnownHosts string `json:"known_hosts"`
					TOFU       bool   `json:"tofu"`
				}
				if err := json.Unmarshal(out, &got); err != nil || got.TOFU != tc.captured || got.KnownHosts != address+" "+key+"\n" {
					t.Fatalf("result %s err=%v", out, err)
				}
			}
		})
	}
	// Temporary test directories are not trusted production ancestors.
	program = strings.Replace(program, "for a in (p,*p.parents):", "for a in (p,):", 1)
	managed := filepath.Join(dir, "00000000-0000-0000-0000-000000000000", "known_hosts")
	if err := os.Mkdir(filepath.Dir(managed), 0700); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, managed, fallback string
		ok                      bool
	}{
		{"managed bracket", "[" + address + "]:22 " + key + "\n", "", true},
		{"managed absent", "192.0.2.9 " + key + "\n", "", false},
		{"managed malformed", address + " garbage\n", "", false},
		{"source conflict", address + " " + key + "\n", address + " ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ==\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(managed, []byte(tc.managed), 0600); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command("python3", "-c", program, node, "true", tc.fallback)
			cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"))
			out, err := cmd.CombinedOutput()
			if (err == nil) != tc.ok {
				t.Fatalf("error=%v output=%s", err, out)
			}
			if tc.ok && !strings.Contains(string(out), `"tofu": false`) {
				t.Fatalf("unexpected result %s", out)
			}
		})
	}
}

func strconvQuote(s string) string { b, _ := json.Marshal(s); return string(b) }

func TestOtherPinLookupsRejectMalformedMatches(t *testing.T) {
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen unavailable")
	}
	const address = "192.0.2.42"
	const key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	dir := t.TempDir()
	hashfile := filepath.Join(dir, "hash")
	if err := os.WriteFile(hashfile, []byte(address+" "+key+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("ssh-keygen", "-q", "-H", "-f", hashfile).CombinedOutput(); err != nil {
		t.Fatalf("%s: %v", out, err)
	}
	hashed, err := os.ReadFile(hashfile)
	if err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"manual", "replacement"} {
		for _, tc := range []struct {
			name, pins string
			ok         bool
		}{
			{"bare", address + " " + key + "\n", true}, {"bracket", "[" + address + "]:22 " + key + "\n", true}, {"hashed", string(hashed), true},
			{"mixed bracket", address + " " + key + "\n[" + address + "]:22 garbage\n", false},
			{"mixed hashed", address + " " + key + "\n" + strings.Fields(string(hashed))[0] + " garbage\n", false},
			{"bad blob bare", address + " " + key + "\n" + address + " ssh-ed25519 garbage\n", false},
			{"bad blob bracket", address + " " + key + "\n[" + address + "]:22 ssh-ed25519 garbage\n", false},
			{"bad blob hashed", address + " " + key + "\n" + strings.Fields(string(hashed))[0] + " ssh-ed25519 garbage\n", false},
			{"marker", address + " " + key + "\n@revoked " + address + " garbage\n", false},
			{"authority", "@cert-authority [" + address + "]:22 garbage\n", false},
		} {
			t.Run(target+"/"+tc.name, func(t *testing.T) {
				var program string
				if target == "manual" {
					start := strings.Index(manualUpdateManagedSSH, "def exact_pins(path):")
					end := strings.Index(manualUpdateManagedSSH, "trusted_file(key)\n")
					if start < 0 || end < start {
						t.Fatal("missing exact_pins")
					}
					program = "import subprocess,tempfile\nfrom pathlib import Path\n" + sshPinProbeProgram + "\naddress=" + strconvQuote(
						address,
					) + "\n" + manualUpdateManagedSSH[start:end] + "\nexact_pins(" + strconvQuote(
						hashfile,
					) + ")\n"
				} else {
					program = strings.Replace(replacementPingCaptureProgram, "/etc/ultra-fleet/id_ed25519", filepath.Join(dir, "key"), 1)
					program = strings.Replace(program, "/var/lib/ultra-relay/vultr", filepath.Join(dir, "cloud"), 1)
					program = strings.Replace(program, "for a in [p]+list(p.parents):", "for a in [p]:", 1)
					program = "import os,subprocess,types\nos.geteuid=lambda:0\nreal_run=subprocess.run\ndef run(args,**kw):\n if args[0]=='ssh': return types.SimpleNamespace(returncode=0)\n return real_run(args,**kw)\nsubprocess.run=run\n" + program
				}
				if err := os.WriteFile(hashfile, []byte(tc.pins), 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, "key"), []byte("fixture"), 0600); err != nil {
					t.Fatal(err)
				}
				var cmd *exec.Cmd
				if target == "manual" {
					cmd = exec.Command("python3", "-c", program)
				} else {
					cmd = exec.Command("python3", "-c", program, `{"nodes":[{"retained":true,"operation_id":"00000000-0000-0000-0000-000000000000","address":"192.0.2.42"}]}`, tc.pins)
				}
				out, err := cmd.CombinedOutput()
				if (err == nil) != tc.ok {
					t.Fatalf("err=%v output=%s", err, out)
				}
			})
		}
	}
}
