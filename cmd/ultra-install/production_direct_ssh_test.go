package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/NikitaDmitryuk/ultra/internal/installplan"
)

func TestProductionDirectSSHAuthenticatesReleaseHelper(t *testing.T) {
	directory := t.TempDir()
	contents := []byte("# authenticated direct transport fixture\n")
	if err := os.WriteFile(filepath.Join(directory, "ssh-direct-socket.py"), contents, 0600); err != nil {
		t.Fatal(err)
	}
	manifest := &automationRelease{}
	raw, _ := json.Marshal(
		map[string]any{
			"assets": []map[string]any{{"name": "ssh-direct-socket.py", "sha256": digestSHA256(contents), "size": len(contents)}},
		},
	)
	if err := json.Unmarshal(raw, manifest); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"valid", "corrupt-helper", "database-hostname", "source-only"} {
		t.Run(mode, func(t *testing.T) {
			p := directSSHTestPlan()
			p.Automation.ReleaseDir = directory
			p.Database.Enabled = true
			p.Database.PrimaryHost = "192.0.2.3"
			if mode == "database-hostname" {
				p.Database.PrimaryHost = "db.example.com"
			}
			if mode == "source-only" {
				p.SSH.ManualUpdateDirectInterface = ""
				p.SSH.ManualUpdateDirectSource = "192.0.2.10"
			}
			if mode == "corrupt-helper" {
				if err := os.WriteFile(filepath.Join(directory, "ssh-direct-socket.py"), []byte("changed"), 0600); err != nil {
					t.Fatal(err)
				}
				defer func() { _ = os.WriteFile(filepath.Join(directory, "ssh-direct-socket.py"), contents, 0600) }()
			}
			err := admitProductionDirectSSH(p, manifest)
			if mode == "valid" {
				if err != nil || p.SSH.ManualUpdateDirectHelper == "" {
					t.Fatalf("verified helper not admitted: %v", err)
				}
			} else if err == nil || p.SSH.ManualUpdateDirectHelper != "" {
				t.Fatalf("invalid transport admitted: %v", err)
			}
		})
	}
}

func TestProductionDirectSSHBootstrapInventory(t *testing.T) {
	directory := t.TempDir()
	pins := filepath.Join(directory, "pins")
	if err := os.WriteFile(pins, []byte("fixture pins"), 0600); err != nil {
		t.Fatal(err)
	}
	p := installplan.LegacyValuesToPlan(map[string]string{
		"BRIDGE_IP": "192.0.2.1", "MAIN_EXIT_IP": "192.0.2.2", "DATABASE_IP": "192.0.2.3",
		"BRIDGE_SSH_KEY": "/keys/bridge", "MAIN_EXIT_SSH_KEY": "/keys/exit", "DATABASE_SSH_KEY": "/keys/database",
		"ULTRA_MANUAL_UPDATE_SSH_INTERFACE": "eth0", "ULTRA_MANUAL_UPDATE_SSH_SOURCE": "192.0.2.10",
	})
	completeDeploymentFixture(p, directory, pins)
	if _, err := bootstrapInventory(p, directory); err == nil {
		t.Fatal("configured but unadmitted direct route can fall back to default routing")
	}
	p.SSH.ManualUpdateDirectHelper = filepath.Join(directory, "bundle with spaces", "ssh-direct-socket.py")
	inventory, err := bootstrapInventory(p, directory)
	if err != nil {
		t.Fatal(err)
	}
	children := inventory["all"].(map[string]any)["children"].(map[string]any)
	for group, alias := range map[string]string{"bridge": "bridge", "exits": "exit_0", "databases": "database"} {
		host := children[group].(map[string]any)["hosts"].(map[string]any)[alias].(map[string]any)
		args := host["ansible_ssh_common_args"].(string)
		for _, required := range []string{"ProxyCommand=", "ProxyJump=none", "StrictHostKeyChecking=yes", "GlobalKnownHostsFile=/dev/null", "ControlMaster=no", "UserKnownHostsFile="} {
			if !strings.Contains(args, required) {
				t.Fatalf("%s lost %s", alias, required)
			}
		}
		// Parse the exact Ansible argument string as OpenSSH does. This catches
		// nested shell quoting errors without opening any network connection.
		python := `import json,shlex,subprocess,sys
args=json.load(sys.stdin)
p=subprocess.run(['ssh','-G']+shlex.split(args['args'])+['root@'+args['address']],capture_output=True,text=True,check=True)
values=dict(line.split(' ',1)for line in p.stdout.splitlines())
assert values['stricthostkeychecking']=='true'
assert values['controlmaster']=='false'
proxy=shlex.split(values['proxycommand'])
assert proxy[0]=='python3'
assert proxy[1]==args['helper']
for key,value in [('--interface','eth0'),('--source','192.0.2.10'),('--host',args['address'])]:
 assert proxy[proxy.index(key)+1]==value
`
		input, _ := json.Marshal(
			map[string]string{"args": args, "address": host["ansible_host"].(string), "helper": p.SSH.ManualUpdateDirectHelper},
		)
		command := exec.Command("python3", "-c", python)
		command.Stdin = strings.NewReader(string(input))
		if out, err := command.CombinedOutput(); err != nil {
			t.Fatalf("%s OpenSSH transport parsing: %v: %s", alias, err, out)
		}
	}
}
