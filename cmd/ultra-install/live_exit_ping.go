package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/NikitaDmitryuk/ultra/internal/config"
	"github.com/NikitaDmitryuk/ultra/internal/installplan"
	"github.com/google/uuid"
)

type livePingHost struct {
	Role         string `json:"role"`
	Address      string `json:"address"`
	Binding      string `json:"binding"`
	TunnelUUID   string `json:"tunnel_uuid"`
	Port         int    `json:"port"`
	Pin          string `json:"pin"`
	KnownHosts   string `json:"known_hosts,omitempty"`
	TOFU         bool   `json:"ssh_tofu,omitempty"`
	Provider     string `json:"provider,omitempty"`
	Installer    string `json:"installer,omitempty"`
	InstallerSHA string `json:"installer_sha,omitempty"`
	LeaseID      string `json:"lease_id,omitempty"`
	Bot          bool   `json:"bot,omitempty"`
	Spec         string `json:"spec"`
	Binary       string `json:"binary"`
}

type livePingObserved struct {
	Spec    string `json:"spec"`
	Binary  string `json:"binary"`
	Exit    bool   `json:"exit_ping"`
	Publish bool   `json:"happ_exit_ping"`
}

type livePingJournal struct {
	Version     int                `json:"version"`
	Config      string             `json:"config"`
	ConfigSHA   string             `json:"config_sha"`
	ManifestSHA string             `json:"manifest_sha"`
	HelperSHA   string             `json:"helper_sha"`
	PinsSHA     string             `json:"pins_sha"`
	Binding     string             `json:"binding"`
	Primary     replacementPrimary `json:"primary"`
	Hosts       []livePingHost     `json:"hosts"`
	Phase       string             `json:"phase"`
}

func runLiveExitPing(args []string, out io.Writer) error {
	return runLiveExitPingWithTransport(args, out, nil, nil)
}

func runLiveExitPingWithTransport(
	args []string, out io.Writer,
	remoteCall func(context.Context, int, livePingHost, string, []string, bool) ([]byte, error),
	observePrimary func(context.Context) (replacementPrimary, error),
) error {
	fs := flag.NewFlagSet("live-exit-ping", flag.ContinueOnError)
	fs.SetOutput(out)
	path := fs.String("config", "install.config", "canonical operator configuration")
	state := fs.String("state-dir", "", "absolute private transaction workspace")
	manifestSHA := fs.String("manifest-sha256", "", "SHA-256 of the exact installed release manifest")
	tofu := fs.Bool("cloud-tofu", false, "permit first-use pin only when managed pin is absent")
	accepted := fs.Bool("happ-accepted", false, "confirm isolated/preproduction Happ acceptance on Linux and Android")
	mode := fs.String("mode", "", "preflight, stage, publish, recover or status")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	fresh := *mode == "preflight"
	if fs.NArg() != 0 || (!fresh && *mode != "stage" && *mode != "publish" && *mode != "recover" && *mode != "status") ||
		!filepath.IsAbs(*state) ||
		filepath.Clean(*state) != *state {
		return errors.New("live_exit_ping_arguments_invalid")
	}
	if !fresh && (*tofu || *manifestSHA != "") {
		return errors.New("live_exit_ping_pin_options_preflight_only")
	}
	if *mode == "publish" && !*accepted {
		return errors.New("live_exit_ping_happ_acceptance_required")
	}
	configPath, err := filepath.Abs(*path)
	if err != nil {
		return err
	}
	lock, err := openOperatorLock(
		filepath.Join(filepath.Dir(configPath), "."+filepath.Base(configPath)+".manual-deploy.lock"),
		uint32(os.Geteuid()),
	)
	if err != nil {
		return err
	}
	defer lock.Close() //nolint:errcheck
	if err = replacementLocalQuiescence(); err != nil {
		return err
	}
	raw, err := readRebuildInput(configPath, true)
	if err != nil {
		return err
	}
	ctx, interrupt := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer interrupt()
	ctx, cancel := context.WithTimeout(ctx, 50*time.Minute)
	defer cancel()
	var journal livePingJournal
	var original []byte
	planPath := configPath
	if fresh {
		if err = rebuildNoSymlinkAncestors(filepath.Dir(*state)); err != nil {
			return err
		}
		journal = livePingJournal{
			Version:     2,
			Config:      configPath,
			ManifestSHA: *manifestSHA,
			Binding:     digestSHA256([]byte(uuid.NewString())),
			Phase:       "planned",
			ConfigSHA:   digestSHA256(raw),
		}
		original = raw
	} else {
		if err := livePingPrivateWorkspace(*state); err != nil {
			return err
		}
		r, err := readRebuildInput(filepath.Join(*state, "journal.json"), true)
		if err != nil {
			return err
		}
		if retainedReconcileUniqueJSON(r) != nil || json.Unmarshal(r, &journal) != nil || journal.Version != 2 || journal.Config != configPath || !livePingHash(journal.Binding) || len(journal.Hosts) != 3 {
			return errors.New("live_exit_ping_journal_invalid")
		}
		planPath = filepath.Join(*state, "config.original")
		original, err = readRebuildInput(planPath, true)
		if err != nil || digestSHA256(original) != journal.ConfigSHA {
			return errors.New("live_exit_ping_config_backup_invalid")
		}
	}
	candidate, err := livePingConfig(original)
	if err != nil {
		return err
	}
	postCommit := journal.Phase == "commit" || journal.Phase == "completed" || journal.Phase == "release-after-rollback" ||
		journal.Phase == "rolled-back"
	if !postCommit && !bytes.Equal(raw, original) && !bytes.Equal(raw, candidate) {
		return errors.New("live_exit_ping_config_changed")
	}
	p, err := installplan.LoadLifecycleConfig(planPath)
	if err != nil || installplan.ValidatePlan(p) != nil {
		return errors.New("live_exit_ping_config_invalid")
	}
	if p.Automation == nil || p.Automation.KnownHostsFile == "" || !p.Database.Enabled || p.Database.PrimaryHost == "" ||
		p.SSH.ManualUpdateDirectInterface == "" || len(p.Exits) != 1 || p.Bridge.SSHHost != p.Bridge.Address || p.Features.HappProviderID == nil {
		return errors.New("live_exit_ping_requires_remote_bridge_one_static_and_dedicated_primary")
	}
	if fresh && (!filepath.IsAbs(p.Automation.ReleaseDir) || filepath.Clean(p.Automation.ReleaseDir) != p.Automation.ReleaseDir) {
		return errors.New("live_exit_ping_release_path_invalid")
	}
	if err = (&config.Spec{Role: config.RoleBridge, ExitPing: true, HappExitPing: true, HappProviderID: *p.Features.HappProviderID}).ValidateExitPing(); err != nil {
		return err
	}
	bridge := livePingHost{
		Role:     "bridge",
		Address:  p.Bridge.SSHHost,
		Binding:  journal.Binding,
		Provider: *p.Features.HappProviderID,
		Bot:      p.Bot.Enabled,
		LeaseID:  uuid.NewSHA1(uuid.NameSpaceOID, []byte(journal.Binding)).String(),
	}
	roll := livePingRollout{
		plan: p, j: &journal, dir: *state, config: configPath, original: original, candidate: candidate, out: out,
		remoteCall: remoteCall, observePrimary: observePrimary,
	}
	if fresh {
		return roll.preflight(ctx, bridge, *tofu)
	}
	if journal.Hosts[0].Address != bridge.Address || journal.Hosts[0].LeaseID != bridge.LeaseID ||
		journal.Hosts[1].Address != p.Exits[0].SSHHost {
		return errors.New("live_exit_ping_recovery_binding_changed")
	}
	if err = roll.boundInventory(); err != nil {
		return err
	}
	if journal.Hosts[0].Provider != bridge.Provider ||
		journal.Hosts[0].Installer != filepath.Join(managedControllerDirectory(p.Automation.Version), "ultra-install") ||
		journal.Hosts[0].Bot != bridge.Bot ||
		!livePingHash(journal.Hosts[0].InstallerSHA) ||
		journal.Hosts[1].Binary != journal.Hosts[0].Binary {
		return errors.New("live_exit_ping_recovery_artifact_changed")
	}
	if err := roll.admitWorkspaceTransport(); err != nil {
		return err
	}
	// A previous journal rename can be visible even if directory fsync failed.
	if *mode != "status" {
		if err = syncUpgradeDirectory(*state); err != nil {
			return err
		}
	}
	if *mode == "stage" {
		if journal.Phase != "preflight" || !bytes.Equal(raw, original) {
			return errors.New("live_exit_ping_stage_requires_preflight_workspace")
		}
		return roll.stagePreflight(ctx)
	}
	if *mode == "status" {
		return roll.status(ctx)
	}
	if journal.Phase != "completed" && journal.Phase != "rolled-back" && journal.Phase != "aborted" && journal.Phase != "preflight" {
		if err := roll.exclusiveAdmission(ctx); err != nil {
			return err
		}
	}
	if *mode == "publish" {
		if journal.Phase != "staged" || !bytes.Equal(raw, original) {
			return errors.New("live_exit_ping_publication_requires_staged_workspace")
		}
		return roll.publish(ctx)
	}
	if journal.Phase == "commit" {
		return roll.commit(ctx)
	}
	return roll.recover(ctx)
}

var livePingHex = regexp.MustCompile(`^[a-f0-9]{64}$`)

func livePingHash(v string) bool { return livePingHex.MatchString(v) }

func livePingConfig(raw []byte) ([]byte, error) {
	lines := strings.Split(string(raw), "\n")
	count := map[string]int{}
	for i, line := range lines {
		key, value, ok := strings.Cut(line, "=")
		key = strings.TrimSpace(key)
		if !ok || (key != "EXIT_PING_ENABLE" && key != "HAPP_EXIT_PING_ENABLE") {
			continue
		}
		if strings.TrimSpace(value) != "false" {
			return nil, errors.New("live_exit_ping_explicit_false_baseline_required")
		}
		count[key]++
		lines[i] = key + "=true"
	}
	if count["EXIT_PING_ENABLE"] != 1 || count["HAPP_EXIT_PING_ENABLE"] != 1 {
		return nil, errors.New("live_exit_ping_requires_two_unique_config_flags")
	}
	return []byte(strings.Join(lines, "\n")), nil
}

func livePingRoute(ctx context.Context, address, iface string) error {
	if net.ParseIP(address).To4() == nil {
		return errors.New("live_exit_ping_literal_ipv4_required")
	}
	dev, err := os.Readlink(filepath.Join("/sys/class/net", iface))
	if err != nil || strings.Contains(dev, "/virtual/") {
		return errors.New("live_exit_ping_physical_interface_required")
	}
	raw, err := exec.CommandContext(ctx, "ip", "-j", "route", "get", address).Output()
	var route []struct {
		Device string `json:"dev"`
	}
	if err != nil || json.Unmarshal(raw, &route) != nil || len(route) != 1 || route[0].Device != iface {
		return errors.New("live_exit_ping_route_not_on_physical_interface")
	}
	return nil
}

type livePingRollout struct {
	plan                *installplan.InstallPlan
	j                   *livePingJournal
	dir, config         string
	original, candidate []byte
	out                 io.Writer
	remoteCall          func(context.Context, int, livePingHost, string, []string, bool) ([]byte, error)
	observePrimary      func(context.Context) (replacementPrimary, error)
}

func (t *livePingRollout) save(phase string) error {
	next := *t.j
	next.Phase = phase
	err := replaceUpgradeMetadata(filepath.Join(t.dir, "journal.json"), mustReplacementJSON(next))
	if err == nil || phase == "commit" {
		t.j.Phase = phase
	}
	return err
}

func livePingPrivateWorkspace(dir string) error {
	if err := rebuildNoSymlinkAncestors(dir); err != nil {
		return err
	}
	s, err := os.Lstat(dir)
	if err != nil || !s.IsDir() || s.Mode().Perm() != 0700 || s.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return errors.New("live_exit_ping_workspace_not_private")
	}
	return nil
}

func (t *livePingRollout) admitWorkspaceTransport() error {
	if !livePingHash(t.j.ManifestSHA) {
		return errors.New("live_exit_ping_workspace_manifest_binding_invalid")
	}
	helper := filepath.Join(t.dir, "ssh-direct-socket.py")
	pins := filepath.Join(t.dir, "known_hosts")
	for path, digest := range map[string]string{helper: t.j.HelperSHA, pins: t.j.PinsSHA} {
		data, err := readRebuildInput(path, true)
		if err != nil || len(data) == 0 || !livePingHash(digest) || digestSHA256(data) != digest {
			return errors.New("live_exit_ping_workspace_transport_changed")
		}
	}
	t.plan.Automation.KnownHostsFile = pins
	t.plan.SSH.ManualUpdateDirectHelper = helper
	return nil
}

func (t *livePingRollout) preflight(ctx context.Context, bridge livePingHost, tofu bool) error {
	p := t.plan
	pins, err := readRebuildInput(p.Automation.KnownHostsFile, false)
	if err != nil || len(pins) == 0 || len(pins) > 48*1024 {
		return errors.New("live_exit_ping_operator_pins_unavailable")
	}
	raw, err := os.ReadFile(filepath.Join(p.Automation.ReleaseDir, "release-manifest.json"))
	if err != nil || !livePingHash(t.j.ManifestSHA) || digestSHA256(raw) != t.j.ManifestSHA {
		return errors.New("live_exit_ping_manifest_changed")
	}
	manifest, err := verifyAutomationRelease(p.Automation.ReleaseDir, p.Automation.Version)
	if err != nil {
		return err
	}
	verifiedRaw, err := os.ReadFile(filepath.Join(p.Automation.ReleaseDir, "release-manifest.json"))
	if err != nil || !bytes.Equal(raw, verifiedRaw) {
		return errors.New("live_exit_ping_manifest_changed")
	}
	if err = admitProductionDirectSSH(p, manifest); err != nil || p.SSH.ManualUpdateDirectHelper == "" {
		return errors.New("live_exit_ping_direct_ssh_required")
	}
	helper, err := os.ReadFile(p.SSH.ManualUpdateDirectHelper)
	helperAsset, assetErr := upgradeAsset(manifest, "ssh-direct-socket.py")
	if err != nil || assetErr != nil || digestSHA256(helper) != helperAsset.SHA {
		return errors.New("live_exit_ping_direct_ssh_required")
	}
	if _, err = replacementTargets(p); err != nil {
		return err
	}
	asset, err := upgradeAsset(manifest, "ultra-install-linux-amd64")
	if err != nil {
		return err
	}
	relay, err := upgradeAsset(manifest, "ultra-relay-linux-amd64")
	if err != nil {
		return err
	}
	bridge.Installer, bridge.InstallerSHA = filepath.Join(managedControllerDirectory(manifest.Version), "ultra-install"), asset.SHA
	bridge.Binary = relay.SHA
	if err = os.Mkdir(t.dir, 0700); err != nil {
		return errors.New("live_exit_ping_new_workspace_required")
	}
	if err = syncUpgradeDirectory(filepath.Dir(t.dir)); err != nil {
		return err
	}
	for name, data := range map[string][]byte{"config.original": t.original, "known_hosts": pins, "ssh-direct-socket.py": helper} {
		if err = replaceUpgradeMetadata(filepath.Join(t.dir, name), data); err != nil {
			return err
		}
	}
	t.j.HelperSHA, t.j.PinsSHA = helperAsset.SHA, digestSHA256(pins)
	if err = t.admitWorkspaceTransport(); err != nil {
		return err
	}
	for _, a := range []string{p.Bridge.SSHHost, p.Exits[0].SSHHost, p.Database.PrimaryHost} {
		if err = livePingRoute(ctx, a, p.SSH.ManualUpdateDirectInterface); err != nil {
			return err
		}
	}
	t.j.Primary, err = observeReplacementPrimary(ctx, p)
	if err != nil {
		return err
	}
	if err = validateUnchangedDatabaseSchema(t.j.Primary, manifest.DatabaseSchemaMax); err != nil {
		return err
	}
	t.j.Hosts, err = t.inventory(ctx, bridge, tofu)
	if err != nil {
		return err
	}
	if err = t.save("preflight"); err != nil {
		return err
	}
	_, err = fmt.Fprintln(
		t.out,
		"Preflight verified all hosts; pinned transport and topology saved locally. No lease or deployment changes.",
	)
	return err
}

func (t *livePingRollout) stagePreflight(ctx context.Context) error {
	if err := t.topology(ctx); err != nil {
		return err
	}
	for i, h := range t.j.Hosts {
		a, err := t.observeHost(ctx, i, h)
		if err != nil || a.Spec != h.Spec || a.Binary != h.Binary {
			return fmt.Errorf("live_exit_ping_preflight_binding_changed: node=%d", i)
		}
	}
	// Negotiate the persistent release protocol before any worker can acquire.
	if err := t.exclusiveAdmission(ctx); err != nil {
		return err
	}
	if state, err := t.leaseOutcome(ctx); err != nil || state != "unowned" {
		return errors.New("live_exit_ping_release_protocol_unavailable_or_workspace_used")
	}
	if err := t.save("planned"); err != nil {
		return err
	}
	return t.stage(ctx)
}

func (t *livePingRollout) nodes() ([]replacementPingRoute, error) {
	nodes, err := manualUpdateExitInventory(t.plan, t.j.Primary)
	if err != nil || len(nodes) != 2 || nodes[0].Retained == nodes[1].Retained {
		return nil, errors.New("live_exit_ping_expected_one_static_one_managed")
	}
	if nodes[0].Retained {
		nodes[0], nodes[1] = nodes[1], nodes[0]
	}
	if nodes[0].Address != t.plan.Exits[0].SSHHost || net.ParseIP(nodes[1].Address).To4() == nil {
		return nil, errors.New("live_exit_ping_exit_address_mismatch")
	}
	return nodes, nil
}

func (t *livePingRollout) boundInventory() error {
	nodes, err := t.nodes()
	if err != nil {
		return err
	}
	for i, h := range t.j.Hosts {
		if h.Binding != t.j.Binding || !livePingHash(h.Binary) || !livePingHash(h.Spec) {
			return errors.New("live_exit_ping_host_binding_changed")
		}
		if i == 0 {
			if h.Role != "bridge" {
				return errors.New("live_exit_ping_host_binding_changed")
			}
			continue
		}
		n := nodes[i-1]
		if h.Role != "exit" || h.Address != n.Address || h.TunnelUUID != n.TunnelUUID || h.Port != n.Port || h.Pin != n.Pin ||
			(i == 2) != (h.KnownHosts != "") {
			return errors.New("live_exit_ping_host_binding_changed")
		}
	}
	return nil
}

func (t *livePingRollout) inventory(ctx context.Context, bridge livePingHost, tofu bool) ([]livePingHost, error) {
	nodes, err := t.nodes()
	if err != nil {
		return nil, err
	}
	hosts := []livePingHost{bridge}
	for i, n := range nodes {
		h := livePingHost{Role: "exit", Address: n.Address, Binding: bridge.Binding, TunnelUUID: n.TunnelUUID, Port: n.Port, Pin: n.Pin}
		if i == 0 {
			h.Binary = bridge.Binary
		} else {
			_ = livePingRoute(ctx, n.Address, t.plan.SSH.ManualUpdateDirectInterface) // managed SSH is always via bridge
			pins, err := readRebuildInput(t.plan.Automation.KnownHostsFile, false)
			if err != nil {
				return nil, errors.New("live_exit_ping_operator_pins_unavailable")
			}
			var captured struct {
				KnownHosts string `json:"known_hosts"`
				TOFU       bool   `json:"tofu"`
			}
			raw, e := t.remote(ctx, 0, bridge, livePingCloudPinProgram, []string{string(mustReplacementJSON(n)), fmt.Sprint(tofu), string(pins)}, false)
			if e != nil || retainedReconcileUniqueJSON(raw) != nil || json.Unmarshal(raw, &captured) != nil || captured.KnownHosts == "" || (captured.TOFU && !tofu) {
				return nil, errors.New("live_exit_ping_managed_ssh_pin_unavailable")
			}
			h.KnownHosts, h.TOFU = captured.KnownHosts, captured.TOFU
			if captured.TOFU {
				if _, err := fmt.Fprintln(t.out, "Managed SSH pin captured by TOFU; host identity not independently verified."); err != nil {
					return nil, err
				}
			}
		}
		hosts = append(hosts, h)
	}
	for i, h := range hosts {
		a, err := t.observeHost(ctx, i, h)
		if err != nil || a.Publish || (i == 0 && a.Exit) || (i == 2 && !a.Exit) {
			return nil, fmt.Errorf("live_exit_ping_host_preflight_failed: node=%d", i)
		}
		h.Spec, h.Binary = a.Spec, a.Binary
		hosts[i] = h
	}
	return hosts, nil
}

func (t *livePingRollout) remote(ctx context.Context, i int, h livePingHost, program string, args []string, mutate bool) ([]byte, error) {
	if t.remoteCall != nil {
		return t.remoteCall(ctx, i, h, program, args, mutate)
	}
	p := t.plan
	addr, key := p.Bridge.SSHHost, p.BridgeSSHIdentity()
	if i == 1 {
		addr, key = p.Exits[0].SSHHost, p.ExitSSHIdentity(p.Exits[0])
	}
	if i == 2 {
		b := base64.StdEncoding.EncodeToString([]byte(program))
		args, program = []string{h.Address, h.KnownHosts, b, string(mustReplacementJSON(args))}, livePingCloudRemoteProgram
	}
	if err := livePingRoute(ctx, addr, p.SSH.ManualUpdateDirectInterface); err != nil {
		return nil, err
	}
	if mutate {
		return retainedMutation(ctx, p, addr, key, false, program, args)
	}
	return retainedRemote(ctx, p, addr, key, false, program, args)
}

func (t *livePingRollout) policyRemote(ctx context.Context, i int, h livePingHost, mode, action string) ([]byte, error) {
	prog := "import base64,io,sys\nworker_source=base64.b64decode(" + fmt.Sprintf(
		"%q",
		base64.StdEncoding.EncodeToString([]byte(livePingPolicyProgram)),
	) + ")\nsys.stdin=io.StringIO(base64.b64decode(" + fmt.Sprintf(
		"%q",
		base64.StdEncoding.EncodeToString(mustReplacementJSON(h)),
	) + ").decode())\nexec(worker_source)\n"
	return t.remote(
		ctx,
		i,
		h,
		prog,
		[]string{mode, h.Binding, action},
		mode != "observe-host" && mode != "status" && mode != "lease-status" && mode != "exclusive-admission" &&
			!strings.HasPrefix(mode, "verify-"),
	)
}

func (t *livePingRollout) observeHost(ctx context.Context, i int, h livePingHost) (livePingObserved, error) {
	var a livePingObserved
	raw, err := t.policyRemote(ctx, i, h, "observe-host", "stage")
	if err != nil || retainedReconcileUniqueJSON(raw) != nil || json.Unmarshal(raw, &a) != nil || !livePingHash(a.Spec) ||
		!livePingHash(a.Binary) {
		return a, errors.New("live_exit_ping_host_not_verified")
	}
	return a, nil
}

type livePingResult struct {
	Binding string `json:"binding"`
	State   string `json:"state"`
	Fenced  bool   `json:"fenced"`
}

func (t *livePingRollout) result(ctx context.Context, i int, mode, action string) (livePingResult, error) {
	var r livePingResult
	raw, err := t.policyRemote(ctx, i, t.j.Hosts[i], mode, action)
	if err != nil || retainedReconcileUniqueJSON(raw) != nil || json.Unmarshal(raw, &r) != nil || r.Binding != t.j.Binding {
		return r, fmt.Errorf("live_exit_ping_remote_uncertain: node=%d action=%s", i, action)
	}
	return r, nil
}

func (t *livePingRollout) wait(ctx context.Context, i int, mode, action string) (livePingResult, error) {
	for {
		r, err := t.result(ctx, i, mode, action)
		if err != nil || r.State != "running" {
			return r, err
		}
		if err = replacementPingPollPause(ctx); err != nil {
			return r, err
		}
	}
}

func (t *livePingRollout) work(ctx context.Context, i int, action string, recovery bool) error {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Minute)
	defer cancel()
	if recovery {
		r, err := t.wait(ctx, i, "retry", action)
		if err != nil {
			return err
		}
		if r.State == "succeeded" {
			return nil
		}
	}
	// A failed submit is an unknown outcome, never a reason to replay it.
	_, submitErr := t.result(ctx, i, "submit", action)
	r, err := t.wait(ctx, i, "status", action)
	if err != nil {
		return errors.Join(submitErr, err)
	}
	if r.State != "succeeded" {
		return fmt.Errorf("live_exit_ping_action_not_verified: node=%d action=%s", i, action)
	}
	return nil
}

func (t *livePingRollout) fence(ctx context.Context, i int, action string) error {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Minute)
	defer cancel()
	// Cancellation prevents a late submit; an already-running worker is
	// allowed to finish. Do not restore while systemd is still changing files.
	_, _ = t.result(ctx, i, "cancel", action)
	r, err := t.wait(ctx, i, "status", action)
	if err != nil || !r.Fenced {
		return fmt.Errorf("live_exit_ping_fence_unverified: node=%d action=%s", i, action)
	}
	return nil
}

func (t *livePingRollout) topology(ctx context.Context) error {
	if t.observePrimary != nil {
		return stepsObserveReplacement(ctx, t.observePrimary, t.j.Primary)
	}
	if err := livePingRoute(ctx, t.plan.Bridge.SSHHost, t.plan.SSH.ManualUpdateDirectInterface); err != nil {
		return err
	}
	if err := livePingRoute(ctx, t.plan.Database.PrimaryHost, t.plan.SSH.ManualUpdateDirectInterface); err != nil {
		return err
	}
	return stepsObserveReplacement(
		ctx,
		func(ctx context.Context) (replacementPrimary, error) { return observeReplacementPrimary(ctx, t.plan) },
		t.j.Primary,
	)
}

func (t *livePingRollout) probe(ctx context.Context) error {
	nodes, err := t.nodes()
	if err != nil {
		return err
	}
	for i, n := range nodes {
		raw, err := t.remote(
			ctx,
			0,
			t.j.Hosts[0],
			livePingProbeProgram,
			[]string{string(mustReplacementJSON(t.j.Hosts[0])), string(mustReplacementJSON(n)), fmt.Sprint(i)},
			true,
		)
		if err != nil || strings.TrimSpace(string(raw)) != `{"verified":true,"count":1,"mode":"isolated"}` {
			return fmt.Errorf("live_exit_ping_isolated_probe_failed: exit=%d", i+1)
		}
	}
	return nil
}

func (t *livePingRollout) cleanup(ctx context.Context, result *error) {
	if *result == nil {
		return
	}
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 65*time.Minute)
	defer cancel()
	*result = errors.Join(*result, t.recover(cleanup))
}

func (t *livePingRollout) stage(ctx context.Context) (result error) {
	defer t.cleanup(ctx, &result)
	if err := t.work(ctx, 0, "acquire", false); err != nil {
		return err
	}
	if err := t.topology(ctx); err != nil {
		return err
	}
	if err := t.save("staging"); err != nil {
		return err
	}
	for _, i := range []int{2, 1, 0} {
		if err := t.work(ctx, i, "stage", false); err != nil {
			return err
		}
	}
	if err := t.probe(ctx); err != nil {
		return err
	}
	if err := t.topology(ctx); err != nil {
		return err
	}
	if err := t.save("staged"); err != nil {
		return err
	}
	_, err := fmt.Fprintln(t.out, "Both exits passed isolated probes. Publication is off; lease remains held for Happ acceptance.")
	return err
}

func (t *livePingRollout) publish(ctx context.Context) (result error) {
	defer t.cleanup(ctx, &result)
	if err := t.topology(ctx); err != nil {
		return err
	}
	for i := range t.j.Hosts {
		r, err := t.result(ctx, i, "status", "stage")
		if err != nil || r.State != "succeeded" || r.Fenced {
			return errors.New("live_exit_ping_staged_worker_unverified")
		}
		r, err = t.result(ctx, i, "verify-stage", "stage")
		if err != nil || r.State != "succeeded" {
			return errors.New("live_exit_ping_staged_spec_changed")
		}
	}
	if err := t.probe(ctx); err != nil {
		return err
	}
	if err := t.topology(ctx); err != nil {
		return err
	}
	if err := t.save("publishing"); err != nil {
		return err
	}
	if err := t.work(ctx, 0, "publish", false); err != nil {
		return err
	}
	if err := t.topology(ctx); err != nil {
		return err
	}
	// This is the recovery decision, durable before either config or release.
	// Once recorded, recovery is forward only even if release's reply is lost.
	if err := t.save("commit"); err != nil {
		// Atomic replacement may have renamed before its fsync failed. Do not
		// choose rollback or release on ambiguous local durability.
		return fmt.Errorf("live_exit_ping_commit_checkpoint_uncertain: %w", err)
	}
	return t.commit(ctx)
}

func (t *livePingRollout) commit(ctx context.Context) error {
	outcome, err := t.leaseOutcome(ctx)
	if err != nil {
		return err
	}
	if outcome == "unowned" {
		return errors.New("live_exit_ping_exact_release_unverified")
	}
	if outcome == "released" {
		return t.complete()
	}
	if outcome == "owned" {
		for i := range t.j.Hosts {
			mode := "verify-stage"
			if i == 0 {
				mode = "verify-published"
			}
			v, err := t.result(ctx, i, mode, "stage")
			if err != nil || v.State != "succeeded" {
				return errors.New("live_exit_ping_forward_verification_failed")
			}
		}
	}
	current, err := readRebuildInput(t.config, true)
	if err != nil {
		return err
	}
	if outcome == "owned" && bytes.Equal(current, t.original) {
		if err = replaceUpgradeMetadata(t.config, t.candidate); err != nil {
			return err
		}
	} else if !bytes.Equal(current, t.candidate) {
		return errors.New("live_exit_ping_config_changed")
	}
	if err = syncUpgradeDirectory(filepath.Dir(t.config)); err != nil {
		return err
	}
	if err = t.finishLeaseRelease(ctx, outcome); err != nil {
		return err
	}
	return t.complete()
}

func (t *livePingRollout) complete() error {
	if err := t.save("completed"); err != nil {
		return err
	}
	_, err := fmt.Fprintln(t.out, "Exit-ping transaction completed: its publication and exact lifecycle release were verified.")
	return err
}

func (t *livePingRollout) leaseOutcome(ctx context.Context) (string, error) {
	r, err := t.result(ctx, 0, "lease-status", "release")
	if err != nil {
		return "", err
	}
	switch r.State {
	case "owned", "pending", "released", "unowned":
		return r.State, nil
	default:
		return "", errors.New("live_exit_ping_exact_release_unverified")
	}
}

func (t *livePingRollout) exclusiveAdmission(ctx context.Context) error {
	r, err := t.result(ctx, 0, "exclusive-admission", "release")
	if err != nil || r.State != "exclusive-admission-v2" {
		return errors.New("live_ping_legacy_dispatch_exclusion_unverified")
	}
	return nil
}

func (t *livePingRollout) finishLeaseRelease(ctx context.Context, outcome string) error {
	if outcome == "released" {
		return nil
	}
	if outcome != "owned" && outcome != "pending" {
		return errors.New("live_exit_ping_exact_release_unverified")
	}
	workErr := t.work(ctx, 0, "release", true)
	outcome, err := t.leaseOutcome(ctx)
	if err != nil || outcome != "released" {
		return errors.Join(workErr, err, errors.New("live_exit_ping_exact_release_unverified"))
	}
	return nil
}

func (t *livePingRollout) recover(ctx context.Context) error {
	switch t.j.Phase {
	case "completed", "rolled-back", "aborted", "preflight":
		_, err := fmt.Fprintf(t.out, "Exit-ping transaction already %s.\n", t.j.Phase)
		return err
	case "commit":
		return errors.New("live_exit_ping_commit_pending: rerun --mode recover with the same workspace")
	case "planned", "staging", "staged", "publishing", "release-after-rollback":
	default:
		return errors.New("live_exit_ping_recovery_phase_invalid")
	}
	phase := t.j.Phase
	if phase == "release-after-rollback" {
		return t.releaseAfterRollback(ctx)
	}
	if phase == "planned" {
		if err := t.fence(ctx, 0, "acquire"); err != nil {
			return err
		}
		outcome, err := t.leaseOutcome(ctx)
		if err != nil {
			return err
		}
		if outcome == "unowned" {
			// No spec worker can be submitted during planned. Do not claim
			// to have released a reservation that the broker cannot prove.
			return t.save("aborted")
		}
	} else {
		outcome, err := t.leaseOutcome(ctx)
		if err != nil || outcome != "owned" {
			return errors.New("live_exit_ping_rollback_lease_not_owned")
		}
		if err := t.fence(ctx, 0, "publish"); err != nil {
			return err
		}
		if err := t.fence(ctx, 0, "stage"); err != nil {
			return err
		}
		if err := t.work(ctx, 0, "restore", true); err != nil {
			return err
		}
		var result error
		for i := 1; i <= 2; i++ {
			if err := t.fence(ctx, i, "stage"); err != nil {
				result = errors.Join(result, err)
				continue
			}
			result = errors.Join(result, t.work(ctx, i, "restore", true))
		}
		if result != nil {
			return result
		}
	}
	current, err := readRebuildInput(t.config, true)
	if err != nil || !bytes.Equal(current, t.original) {
		return errors.New("live_exit_ping_original_config_unverified")
	}
	if err := t.save("release-after-rollback"); err != nil {
		return err
	}
	return t.releaseAfterRollback(ctx)
}

func (t *livePingRollout) releaseAfterRollback(ctx context.Context) error {
	outcome, err := t.leaseOutcome(ctx)
	if err != nil {
		return err
	}
	if outcome != "released" {
		current, err := readRebuildInput(t.config, true)
		if err != nil || !bytes.Equal(current, t.original) {
			return errors.New("live_exit_ping_original_config_unverified")
		}
	}
	if err := t.finishLeaseRelease(ctx, outcome); err != nil {
		return err
	}
	if err := t.save("rolled-back"); err != nil {
		return err
	}
	_, err = fmt.Fprintln(t.out, "Exit-ping rollback verified; lifecycle lease released.")
	return err
}

func (t *livePingRollout) status(ctx context.Context) error {
	if _, err := fmt.Fprintf(t.out, "phase=%s\n", t.j.Phase); err != nil {
		return err
	}
	for i, h := range t.j.Hosts {
		v, err := t.observeHost(ctx, i, h)
		if err != nil {
			return err
		}
		if _, err = fmt.Fprintf(t.out, "node=%d exit_ping=%t happ_exit_ping=%t\n", i, v.Exit, v.Publish); err != nil {
			return err
		}
	}
	return nil
}

const livePingCloudSSH = `import base64,ipaddress,json,os,shlex,stat,subprocess,sys,tempfile
from pathlib import Path
def need(v):
 if not v:raise ValueError('live_exit_ping_cloud_ssh_unverified')
def ssh(address,pins,command,body=b''):
 ipaddress.IPv4Address(address)
 import pwd
 key=Path('/etc/ultra-fleet/id_ed25519');s=key.lstat()
 need(stat.S_ISREG(s.st_mode) and s.st_uid in (0,pwd.getpwnam('ultra-relay').pw_uid) and not s.st_mode&0o077)
 with tempfile.NamedTemporaryFile() as f:
  f.write(pins.encode());f.flush()
  q=subprocess.run(['ssh','-F','/dev/null','-T','-o','BatchMode=yes','-o','IdentitiesOnly=yes','-o','StrictHostKeyChecking=yes','-o','UpdateHostKeys=no','-o','GlobalKnownHostsFile=/dev/null','-o','ControlMaster=no','-o','ConnectTimeout=5','-o','ServerAliveInterval=5','-o','ServerAliveCountMax=2','-o','UserKnownHostsFile='+f.name,'-i',str(key),'root@'+address,command],input=body,capture_output=True,timeout=35)
  need(q.returncode==0);return q.stdout
`

const sshPinProbeProgram = `def pin_probe(path,host):
 with tempfile.NamedTemporaryFile(mode='w+') as probe:
  for line in Path(path).read_text().splitlines():
   fields=line.split()
   if not fields or fields[0].startswith('#'):continue
   i=1 if fields[0].startswith('@') else 0
   if len(fields)>i:
    probe.write(fields[i]+' ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n')
  probe.flush()
  r=subprocess.run(['ssh-keygen','-F',host,'-f',probe.name],capture_output=True,text=True,timeout=5)
  lines=[x for x in r.stdout.splitlines() if x.strip() and not x.startswith('#')]
  if r.returncode not in (0,1) or r.stderr or (r.returncode==0)!=bool(lines):raise ValueError('host pin lookup failed')
  return len(lines)
def validate_pin_entries(lines):
 for line in lines:
  fields=line.split()
  if len(fields)<3 or fields[0].startswith('@'):raise ValueError('host pin entry rejected')
  with tempfile.NamedTemporaryFile(mode='w+') as key:
   key.write(' '.join(fields[1:3])+'\n');key.flush()
   q=subprocess.run(['ssh-keygen','-l','-f',key.name],capture_output=True,text=True,timeout=5)
   if q.returncode!=0:raise ValueError('host pin entry rejected')
`

const livePingCloudPinProgram = livePingCloudSSH + sshPinProbeProgram + `import re
n=json.loads(sys.argv[1]);address=n['address'];ipaddress.IPv4Address(address)
need(re.fullmatch('[a-fA-F0-9-]{36}',n['operation_id']))
p=Path('/var/lib/ultra-relay/vultr')/n['operation_id']/'known_hosts'
def exact(lines,hashed):
 lines=[x.split() for x in lines if x and not x.startswith('#')]
 need(bool(lines) and len(lines)<=10 and all(len(x)>=3 and (x[0] in (address,'['+address+']:22') or (hashed and x[0].startswith('|1|'))) for x in lines))
 return {tuple(x[1:3]) for x in lines},''.join(address+' '+' '.join(x[1:3])+'\n' for x in lines)
def lookup(path):
 groups=[]
 for host in (address,'['+address+']:22'):
  q=subprocess.run(['ssh-keygen','-F',host,'-f',str(path)],capture_output=True,text=True,timeout=5)
  need(q.returncode in (0,1) and not q.stderr)
  found=[x for x in q.stdout.splitlines() if x.strip() and not x.startswith('#')]
  need(len(found)==pin_probe(path,host) and (q.returncode==0)==bool(found))
  if found:
   validate_pin_entries(found);groups.append(exact(found,True))
 if groups:
  need(all(keys==groups[0][0] for keys,_ in groups))
  return groups[0]
 return None
sources=[]
if os.path.lexists(p):
 for a in (p,*p.parents):
  s=a.lstat();need(not stat.S_ISLNK(s.st_mode) and not s.st_mode&0o022)
 need(p.is_file() and p.stat().st_size<65536)
 found=lookup(p);need(found is not None);sources.append(found)
if sys.argv[3]:
 with tempfile.NamedTemporaryFile() as f:
  f.write(sys.argv[3].encode());f.flush()
  found=lookup(f.name)
  if found is not None:sources.append(found)
tofu=not sources
if tofu:
 need(sys.argv[2]=='true')
 q=subprocess.run(['ssh-keyscan','-T','5','-t','ed25519',address],capture_output=True,text=True,timeout=8)
 need(q.returncode==0);sources.append(exact(q.stdout.splitlines(),False))
 need(len(sources[0][0])==1 and next(iter(sources[0][0]))[0]=='ssh-ed25519')
need(all(keys==sources[0][0] for keys,_ in sources));pins=sources[0][1]
ssh(address,pins,'true');print(json.dumps({'known_hosts':pins,'tofu':tofu}))
`

const livePingCloudRemoteProgram = livePingCloudSSH + `sys.stdout.buffer.write(ssh(sys.argv[1],sys.argv[2],shlex.join(['python3','-',*json.loads(sys.argv[4])]),base64.b64decode(sys.argv[3])))
`

const livePingProbeProgram = replacementPingInstallerDefinitions + `import sys,tempfile
r=json.loads(sys.argv[1]);n=json.loads(sys.argv[2]);binding=r['binding'];index=sys.argv[3]
_installer_need(os.geteuid()==0 and re.fullmatch('[a-f0-9]{64}',binding) and index in ('0','1'),'probe_invalid')
verify_current_installer(r['installer'],r['installer_sha'])
lease=_installer_file('/var/lib/ultra-ansible/lifecycle.json',True)
_installer_need(json.loads(lease.read_bytes())=={'id':r['lease_id'],'phase':'applying'},'probe_lease_changed')
base=Path('/var/lib/ultra-replacement-ping')
for p in (base,*base.parents):
 if os.path.lexists(p):
  s=p.lstat();_installer_need(stat.S_ISDIR(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022,'probe_path_untrusted')
base.mkdir(mode=0o700,exist_ok=True);d=base/binding;d.mkdir(mode=0o700,exist_ok=True)
s=d.lstat();_installer_need(stat.S_ISDIR(s.st_mode) and s.st_uid==0 and not s.st_mode&0o077,'probe_path_untrusted')
fd,path=tempfile.mkstemp(prefix='probe-'+index+'-',dir=d)
try:
 with os.fdopen(fd,'w') as f:json.dump({'binding':binding,'nodes':[n]},f)
 q=subprocess.run([r['installer'],'replacement-exit-ping-probe',path,binding],capture_output=True,timeout=25)
 _installer_need(q.returncode==0,'isolated_probe_failed');sys.stdout.buffer.write(q.stdout)
finally:os.unlink(path)
`
