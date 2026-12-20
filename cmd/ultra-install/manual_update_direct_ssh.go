package main

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/NikitaDmitryuk/ultra/internal/installplan"
	"github.com/NikitaDmitryuk/ultra/internal/operatorssh"
)

// Runtime admission authenticates the direct socket helper before an operator
// command can use the configured physical interface.
func admitManualUpdateDirectSSH(p *installplan.InstallPlan, executable func() (string, error), expectedHelperSHA256 string) error {
	p.SSH.ManualUpdateDirectHelper = ""
	if p.SSH.ManualUpdateDirectInterface == "" {
		if p.SSH.ManualUpdateDirectSource != "" {
			return errors.New("manual-update direct SSH source requires an interface")
		}
		return nil
	}
	if !regexp.MustCompile(`^[a-zA-Z0-9_.:-]{1,15}$`).MatchString(p.SSH.ManualUpdateDirectInterface) {
		return errors.New("manual-update direct SSH interface is invalid")
	}
	if source := p.SSH.ManualUpdateDirectSource; source != "" && net.ParseIP(source) == nil {
		return errors.New("manual-update direct SSH source must be a literal IP")
	}
	addresses := []string{p.Bridge.SSHHost}
	for _, exit := range p.Exits {
		addresses = append(addresses, exit.SSHHost)
	}
	for _, address := range addresses {
		if net.ParseIP(address) == nil {
			return errors.New("manual-update direct SSH destinations must be literal IPs")
		}
	}
	path, err := executable()
	if err != nil {
		return errors.New("manual-update direct SSH executable location unavailable")
	}
	helper := filepath.Join(filepath.Dir(path), "ssh-direct-socket.py")
	info, err := os.Stat(helper)
	if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
		return errors.New("manual-update direct SSH requires ssh-direct-socket.py beside ultra-install")
	}
	if !regexp.MustCompile(`^[a-f0-9]{64}$`).MatchString(expectedHelperSHA256) {
		return errors.New("manual-update release does not authenticate ssh-direct-socket.py")
	}
	contents, err := os.ReadFile(helper)
	if err != nil || digestManualUpdate(contents) != expectedHelperSHA256 {
		return errors.New("manual-update direct SSH helper checksum mismatch")
	}
	p.SSH.ManualUpdateDirectHelper = helper
	return nil
}

func manualUpdateDirectProxyCommand(p *installplan.InstallPlan, address, profile string) string {
	// This guard also covers destinations discovered after initial admission.
	// An invalid target must never produce a default network connection.
	if net.ParseIP(address) == nil {
		return "false"
	}
	timeout := operatorssh.DefaultPolicy.ProbeConnectTimeoutSeconds
	if profile == "mutate" {
		timeout = operatorssh.DefaultPolicy.MutateConnectTimeoutSeconds
	}
	args := []string{"python3", p.SSH.ManualUpdateDirectHelper,
		"--interface", p.SSH.ManualUpdateDirectInterface,
		"--timeout", strconv.Itoa(timeout), "--port", "22", "--host", address}
	if p.SSH.ManualUpdateDirectSource != "" {
		args = append(args, "--source", p.SSH.ManualUpdateDirectSource)
	}
	for i := range args {
		// OpenSSH expands percent tokens even inside shell quotes.
		args[i] = strings.ReplaceAll(args[i], "%", "%%")
	}
	return strings.Join(quoteRetainedArgs(args), " ")
}

// Replacement and its child bootstrap must admit the same authenticated helper
// before any native SSH or generated Ansible inventory can contact a host.
func admitProductionDirectSSH(p *installplan.InstallPlan, manifest *automationRelease) error {
	p.SSH.ManualUpdateDirectHelper = ""
	if p.SSH.ManualUpdateDirectInterface == "" && p.SSH.ManualUpdateDirectSource == "" {
		return nil
	}
	if p.Automation == nil || manifest == nil {
		return errors.New("production_direct_ssh_release_required")
	}
	asset, err := upgradeAsset(manifest, "ssh-direct-socket.py")
	if err != nil {
		return errors.New("production_direct_ssh_helper_required")
	}
	if p.Database.Enabled && net.ParseIP(p.Database.PrimaryHost) == nil {
		return errors.New("production_direct_ssh_database_literal_required")
	}
	return admitManualUpdateDirectSSH(p, func() (string, error) {
		return filepath.Join(p.Automation.ReleaseDir, "ultra-install"), nil
	}, asset.SHA)
}

func bootstrapDirectSSHArgs(p *installplan.InstallPlan, address, common string) string {
	if p.SSH.ManualUpdateDirectHelper == "" {
		return common
	}
	return common + " -o ProxyJump=none -o " + shellQuote("ProxyCommand="+manualUpdateDirectProxyCommand(p, address, "mutate"))
}
