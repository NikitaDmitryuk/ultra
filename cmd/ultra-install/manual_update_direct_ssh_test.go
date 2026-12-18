package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/NikitaDmitryuk/ultra/internal/installplan"
)

func directSSHTestPlan() *installplan.InstallPlan {
	return &installplan.InstallPlan{
		SSH:        installplan.SSHConfig{ManualUpdateDirectInterface: "eth0"},
		Bridge:     installplan.BridgeConfig{SSHHost: "192.0.2.1", SSHIdentity: "/keys/bridge"},
		Exits:      []installplan.ExitNode{{SSHHost: "192.0.2.2"}},
		Automation: &installplan.AutomationConfig{KnownHostsFile: "/pins/known_hosts"},
	}
}

func TestManualUpdateDirectSSHAdmission(t *testing.T) {
	directory := t.TempDir()
	helper := filepath.Join(directory, "ssh-direct-socket.py")
	executable := func() (string, error) { return filepath.Join(directory, "ultra-install"), nil }
	for _, name := range []string{"default", "source-only", "invalid-interface", "hostname", "invalid-source", "missing-helper", "helper-mismatch", "valid"} {
		t.Run(name, func(t *testing.T) {
			p := directSSHTestPlan()
			switch name {
			case "default":
				p.SSH.ManualUpdateDirectInterface = ""
			case "source-only":
				p.SSH.ManualUpdateDirectInterface = ""
				p.SSH.ManualUpdateDirectSource = "192.0.2.10"
			case "invalid-interface":
				p.SSH.ManualUpdateDirectInterface = "eth0;false"
			case "hostname":
				p.Exits[0].SSHHost = "exit.example.com"
			case "invalid-source":
				p.SSH.ManualUpdateDirectSource = "source.example.com"
			case "helper-mismatch", "valid":
				if err := os.WriteFile(helper, []byte("# helper fixture"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			expected := ""
			if name == "valid" || name == "helper-mismatch" {
				digest := sha256.Sum256([]byte("# helper fixture"))
				expected = hex.EncodeToString(digest[:])
			}
			if name == "helper-mismatch" {
				expected = strings.Repeat("0", 64)
			}
			err := admitManualUpdateDirectSSH(p, executable, expected)
			wantOK := name == "default" || name == "valid"
			if (err == nil) != wantOK {
				t.Fatalf("admission: %v", err)
			}
			if name == "valid" && p.SSH.ManualUpdateDirectHelper != helper {
				t.Fatal("helper not admitted")
			}
			if name != "valid" && p.SSH.ManualUpdateDirectHelper != "" {
				t.Fatal("failed/default admission enabled transport")
			}
		})
	}
}

func TestManualUpdateDirectSSHPreservesPolicyAndJump(t *testing.T) {
	p := directSSHTestPlan()
	defaultArgs := strings.Join(retainedSSH(p, "192.0.2.2", "/keys/operator", false, true), " ")
	if strings.Contains(defaultArgs, "ProxyCommand=") {
		t.Fatal("configuration enabled transport before admission")
	}
	p.SSH.ManualUpdateDirectHelper = "/bundle with spaces/ssh-direct-socket.py"
	p.SSH.ManualUpdateDirectSource = "192.0.2.10"
	for _, profile := range []string{"probe", "mutate"} {
		args := strings.Join(retainedSSH(p, "192.0.2.2", "/keys/operator", false, true, profile), " ")
		timeout := "15"
		if profile == "mutate" {
			timeout = "30"
		}
		for _, required := range []string{"ConnectTimeout=" + timeout, "StrictHostKeyChecking=yes", "UpdateHostKeys=no", "UserKnownHostsFile=/pins/known_hosts", "ControlMaster=no", "ProxyCommand=", "'--host' '192.0.2.2'", "'--timeout' '" + timeout + "'", "'--source' '192.0.2.10'", "'--interface' 'eth0'", "'/bundle with spaces/ssh-direct-socket.py'"} {
			if !strings.Contains(args, required) {
				t.Errorf("missing %q: %s", required, args)
			}
		}
		jump := retainedProxyCommand(p, profile)
		for _, required := range []string{"ssh-direct-socket.py", "192.0.2.1", "-W", "%h:%p", "ConnectTimeout=" + timeout} {
			if !strings.Contains(jump, required) {
				t.Errorf("jump lost %q: %s", required, jump)
			}
		}
		outer := strings.Join(retainedSSH(p, "10.0.0.2", "/keys/database", true, true, profile), " ")
		if !strings.Contains(outer, "-W") || strings.Contains(outer, "'--host' '10.0.0.2'") {
			t.Fatal("database jump route replaced")
		}
	}
	if got := manualUpdateDirectProxyCommand(p, "exit.example.com", "probe"); got != "false" {
		t.Fatalf("nonliteral target can fall back: %s", got)
	}
}

func TestManualUpdateDirectSSHHostCalls(t *testing.T) {
	// An argv-only SSH double exercises the real call adapters without opening
	// any network connection, including the managed-exit bridge hop.
	directory := t.TempDir()
	if err := os.WriteFile(filepath.Join(directory, "ssh"), []byte("#!/bin/sh\nprintf '%s\\n' \"$@\"\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", directory+":"+os.Getenv("PATH"))
	p := directSSHTestPlan()
	p.SSH.ManualUpdateDirectHelper = filepath.Join(directory, "ssh-direct-socket.py")
	p.Automation.KnownHostsFile = filepath.Join(directory, "known_hosts")
	if err := os.WriteFile(p.Automation.KnownHostsFile, []byte("fixture pins\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, host := range []manualUpdateHost{
		{role: "bridge", address: "192.0.2.1", identity: "/keys/bridge"},
		{role: "exit", address: "192.0.2.2", identity: "/keys/exit"},
		{role: "managed exit", address: "192.0.2.3", operationID: "00000000-0000-0000-0000-000000000001"},
	} {
		for _, mutate := range []bool{false, true} {
			out, err := host.call(context.Background(), p, []string{"uname", "-m"}, nil, mutate)
			if err != nil {
				t.Fatal(err)
			}
			target := host.address
			if host.operationID != "" {
				target = p.Bridge.SSHHost
			}
			if !strings.Contains(string(out), "'--host' '"+target+"'") {
				t.Fatalf("%s operator hop unbound: %s", host.role, out)
			}
		}
	}
}

func TestManualUpdateDirectSSHOpenSSHProxyExpansion(t *testing.T) {
	ssh, err := exec.LookPath("ssh")
	if err != nil {
		t.Skip("OpenSSH unavailable")
	}
	directory := filepath.Join(t.TempDir(), "bundle %h with spaces")
	if err := os.Mkdir(directory, 0700); err != nil {
		t.Fatal(err)
	}
	helper := filepath.Join(directory, "ssh-direct-socket.py")
	// This substitute exits before creating a socket. Real OpenSSH executes
	// both ProxyCommand layers, testing its percent expansion and shell quoting.
	if err := os.WriteFile(helper, []byte("import json,pathlib,sys\npathlib.Path(__file__).with_suffix('.argv').write_text(json.dumps(sys.argv[1:]))\n"), 0600); err != nil {
		t.Fatal(err)
	}
	p := directSSHTestPlan()
	p.SSH.ManualUpdateDirectHelper = helper
	for _, jump := range []bool{false, true} {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		args := retainedSSH(p, "192.0.2.2", "/nonexistent-fixture-key", jump, true)
		command := exec.CommandContext(ctx, ssh, args[1:]...)
		output, _ := command.CombinedOutput()
		cancel()
		data, err := os.ReadFile(strings.TrimSuffix(helper, ".py") + ".argv")
		if err != nil {
			t.Fatalf("helper was not invoked (jump=%v): %v: %s", jump, err, output)
		}
		var captured []string
		if err := json.Unmarshal(data, &captured); err != nil {
			t.Fatal(err)
		}
		target := "192.0.2.2"
		if jump {
			target = "192.0.2.1"
		}
		if !strings.Contains(strings.Join(captured, " "), "--host "+target) {
			t.Fatalf("wrong local destination: %v", captured)
		}
		if err := os.Remove(strings.TrimSuffix(helper, ".py") + ".argv"); err != nil {
			t.Fatal(err)
		}
	}
}
