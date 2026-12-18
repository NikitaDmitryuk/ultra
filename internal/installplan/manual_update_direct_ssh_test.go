package installplan

import (
	"encoding/json"
	"testing"
)

func TestManualUpdateDirectSSHConfiguration(t *testing.T) {
	p := LegacyValuesToPlan(map[string]string{
		"ULTRA_MANUAL_UPDATE_SSH_INTERFACE": "eth0",
		"ULTRA_MANUAL_UPDATE_SSH_SOURCE":    "192.0.2.10",
	})
	if p.SSH.ManualUpdateDirectInterface != "eth0" || p.SSH.ManualUpdateDirectSource != "192.0.2.10" {
		t.Fatal("direct SSH settings lost")
	}
	var ssh SSHConfig
	if err := json.Unmarshal([]byte(`{"manual_update_direct_interface":"eth1","manual_update_direct_source":"192.0.2.11","ManualUpdateDirectHelper":"/untrusted"}`), &ssh); err != nil {
		t.Fatal(err)
	}
	if ssh.ManualUpdateDirectInterface != "eth1" || ssh.ManualUpdateDirectSource != "192.0.2.11" ||
		ssh.ManualUpdateDirectHelper != "" {
		t.Fatal("runtime helper admitted from configuration")
	}
}
