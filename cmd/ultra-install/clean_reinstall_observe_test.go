package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/NikitaDmitryuk/ultra/internal/installplan"
)

func TestCleanReinstallObserve(t *testing.T) {
	in := cleanObservationInput{
		Current: []cleanReinstallHost{
			{Identity: "primary", Role: "primary"},
			{Identity: "bridge", Role: "bridge", Addresses: []string{"192.0.2.1"}},
		},
		Previous: []cleanReinstallHost{{Identity: "bridge", Role: "bridge"}, {Identity: "former", Role: "static"}},
		Writers: []cleanObservedWriter{
			{Host: "former", Source: "timer", State: "active"},
			{Host: "missing", Source: "unit", State: "inactive"},
		},
		Objects: []cleanObservedObject{
			{Host: "primary", Object: "database", Kind: "old"},
			{Host: "bridge", Object: "unit", Kind: "unknown"},
		},
	}
	out := observeCleanReinstall(in)
	if len(out.Hosts) != 3 || out.Hosts[1].Role != "former" || out.Hosts[2].Role != "primary" {
		t.Fatalf("hosts: %#v", out.Hosts)
	}
	if out.Writers[0].State != "active" || out.Writers[1].State != "unknown" || out.Objects[1].Kind != "unknown" || len(out.Blockers) < 3 {
		t.Fatalf("observation: %#v", out)
	}
	in.Current[1].Addresses[0] = "changed"
	if out.Hosts[0].Addresses[0] != "192.0.2.1" {
		t.Fatal("aliased input")
	}
}

func TestCleanReinstallInventoryLargeJSON(t *testing.T) {
	var b strings.Builder
	b.WriteByte('{')
	for i := 0; i < 30000; i++ {
		fmt.Fprintf(&b, "\"key%d\":0,", i)
	}
	b.WriteString(`"Kelvin":0,"\u212aELVIN":1}`)
	if err := cleanInventoryJSONValue(json.NewDecoder(strings.NewReader(b.String()))); err == nil {
		t.Fatal("unicode case-fold duplicate accepted")
	}
	b.Reset()
	b.WriteByte('{')
	for i := 0; i < 30000; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, "\"key%d\":0", i)
	}
	b.WriteByte('}')
	if err := cleanInventoryJSONValue(json.NewDecoder(strings.NewReader(b.String()))); err != nil {
		t.Fatal(err)
	}
	if err := cleanInventoryJSONValue(json.NewDecoder(strings.NewReader(strings.Repeat("[", 130) + "0" + strings.Repeat("]", 130)))); err == nil {
		t.Fatal("deep nesting accepted")
	}
}

func TestCleanReinstallInventoryPrivateModes(t *testing.T) {
	dir, err := os.MkdirTemp(".", ".observe-mode-")
	if err != nil {
		t.Fatal(err)
	}
	dir, err = filepath.Abs(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0700); _ = os.RemoveAll(dir) })
	path := filepath.Join(dir, "inventory.frozen.json")
	raw := `{"all":{"children":{"bridge":{"hosts":{"bridge":{"ansible_host":"example.com"}}},"exits":{"hosts":{}},"databases":{"hosts":{}}}}}`
	if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	for _, dm := range []os.FileMode{0700, 0500, 0750, 0710, os.ModeSticky | 0700} {
		for _, fm := range []os.FileMode{0600, 0400, 0640, 0444, 0700, os.ModeSetuid | 0600} {
			if err := os.Chmod(dir, dm); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(path, fm); err != nil {
				t.Fatal(err)
			}
			_, err := loadCleanFrozenInventory(dir)
			want := (dm == 0700 || dm == 0500) && (fm == 0600 || fm == 0400)
			if (err == nil) != want {
				t.Errorf("dir %04o file %04o error %v", dm, fm, err)
			}
		}
	}
}

func TestCleanReinstallFrozenInventoryRendererHostname(t *testing.T) {
	dir, err := os.MkdirTemp(".", ".observe-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	dir, err = filepath.Abs(dir)
	if err != nil {
		t.Fatal(err)
	}
	pins := filepath.Join(dir, "known_hosts")
	if err := os.WriteFile(pins, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	p := installplan.LegacyValuesToPlan(map[string]string{
		"BRIDGE_IP": "192.0.2.1", "MAIN_EXIT_IP": "192.0.2.2", "BRIDGE_SSH_KEY": "/keys/bridge",
		"MAIN_EXIT_SSH_KEY": "/keys/exit", "DATABASE_IP": "192.0.2.40", "DATABASE_SSH_KEY": "/keys/db", "SSH_USER": "root",
	})
	p.Bridge.SSHHost = "Bridge.Example.com."
	p.Exits[0].SSHHost = "exit.example.net"
	completeDeploymentFixture(p, "/release", pins)
	inventory, err := bootstrapInventory(p, dir)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(inventory)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "inventory.frozen.json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	hints, err := loadCleanFrozenInventory(dir)
	if err != nil || len(hints) != 3 || hints[0].Address != "Bridge.Example.com." || hints[2].Address != "exit.example.net" {
		t.Fatalf("hints %#v: %v", hints, err)
	}
	out := observeCleanReinstall(
		cleanObservationInput{InventoryHints: hints, Writers: []cleanObservedWriter{{Host: "bridge", Source: "unit", State: "inactive"}}},
	)
	if len(out.Hosts) != 0 || len(out.InventoryHints) != 3 || out.Writers[0].State != "unknown" || len(out.Blockers) < 3 {
		t.Fatalf("invented identity or authorization: %#v", out)
	}
	hints[0].Address = "changed"
	if out.InventoryHints[0].Address != "Bridge.Example.com." {
		t.Fatal("aliased hints")
	}
}

func TestCleanReinstallInventoryEndpointValidation(t *testing.T) {
	for _, s := range []string{"host.example", "Host.Example.", "localhost", "192.0.2.1", "2001:db8::1"} {
		if got, ok := cleanInventoryEndpoint(s); !ok || got != s {
			t.Errorf("rejected %q: %q", s, got)
		}
	}
	for _, s := range []string{"", " host.example", "host..example", "-host.example", "host-.example", "host_example.com", "host.example..", "127.1", "123", "host.123", "0x7f000001", "[::1]", "host:22", "host/example"} {
		if got, ok := cleanInventoryEndpoint(s); ok {
			t.Errorf("accepted %q as %q", s, got)
		}
	}
}

func TestCleanReinstallObserveEmptyIsBlocked(t *testing.T) {
	if got := observeCleanReinstall(cleanObservationInput{}); len(got.Blockers) == 0 {
		t.Fatal("empty inventory must not authorize anything")
	}
}

func TestCleanReinstallObserveConflicts(t *testing.T) {
	out := observeCleanReinstall(cleanObservationInput{
		Current:  []cleanReinstallHost{{Identity: "bridge", Role: "bridge", Addresses: []string{"192.0.2.1"}}},
		Previous: []cleanReinstallHost{{Identity: "bridge", Role: "bridge", Addresses: []string{"192.0.2.2"}}},
		Writers:  []cleanObservedWriter{{"bridge", "unit", "active"}, {"bridge", "unit", "inactive"}, {"bridge", "unit", "active"}},
		Objects:  []cleanObservedObject{{"bridge", "unit", "old"}, {"bridge", "unit", "old"}, {"bridge", "unit", "absent"}},
	})
	if len(out.Hosts[0].Addresses) != 2 || len(out.Blockers) < 6 {
		t.Fatalf("missing historical address or blockers: %#v", out)
	}
	for _, w := range out.Writers {
		if w.State != "unknown" {
			t.Fatalf("writer conflict: %#v", out.Writers)
		}
	}
	for _, o := range out.Objects {
		if o.Kind != "unknown" {
			t.Fatalf("object conflict: %#v", out.Objects)
		}
	}
}

func TestCleanReinstallFrozenInventory(t *testing.T) {
	dir, err := os.MkdirTemp(".", ".observe-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	dir, err = filepath.Abs(dir)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "inventory.frozen.json")
	valid := `{"all":{"vars":{"secret":"not returned"},"children":{"bridge":{"hosts":{"bridge":{"ansible_host":"192.0.2.1"}}},"exits":{"hosts":{"exit_0":{"ansible_host":"192.0.2.2"}}},"databases":{"hosts":{}}}}}`
	write := func(s string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(s), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(valid)
	hints, err := loadCleanFrozenInventory(dir)
	if err != nil || len(hints) != 2 || hints[0].Address != "192.0.2.1" {
		t.Fatalf("hints %#v error %v", hints, err)
	}
	out := observeCleanReinstall(cleanObservationInput{InventoryHints: hints})
	if len(out.Hosts) != 0 || len(out.Blockers) < 2 {
		t.Fatalf("invented identities: %#v", out)
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadCleanFrozenInventory(dir); err == nil {
		t.Fatal("accepted public file")
	}
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	write(`{"all":{},"all":{}}`)
	if _, err := loadCleanFrozenInventory(dir); err == nil {
		t.Fatal("accepted duplicate")
	}
	write(`{"all":{"children":{"bridge":{"hosts":{}},"exits":{"hosts":{}}}}}`)
	if _, err := loadCleanFrozenInventory(dir); err == nil {
		t.Fatal("accepted incomplete groups")
	}
	write(`{"all":{"children":{"bridge":{"hosts":{}},"exits":{"hosts":{}},"databases":{"hosts":{}}}}}`)
	if _, err := loadCleanFrozenInventory(dir); err == nil {
		t.Fatal("accepted missing bridge")
	}
	write(`{"all":{},"ALL":{}}`)
	if _, err := loadCleanFrozenInventory(dir); err == nil {
		t.Fatal("accepted case ambiguous keys")
	}
	write(valid)
	link := filepath.Join(dir, "hardlink")
	if err := os.Link(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := loadCleanFrozenInventory(dir); err == nil {
		t.Fatal("accepted hardlink")
	}
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("elsewhere", path); err != nil {
		t.Fatal(err)
	}
	if _, err := loadCleanFrozenInventory(dir); err == nil {
		t.Fatal("accepted symlink")
	}
}
