package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"time"

	"github.com/NikitaDmitryuk/ultra/internal/deployansible"
	"github.com/NikitaDmitryuk/ultra/internal/exits"
	"github.com/NikitaDmitryuk/ultra/internal/installplan"
)

type replacementPrimary struct {
	SystemIdentifier string                 `json:"system_identifier"`
	Database         string                 `json:"database"`
	DatabaseOID      uint32                 `json:"database_oid"`
	Migrations       string                 `json:"migrations"`
	Routes           []exits.BootstrapEntry `json:"routes"`
	PingRoutes       []replacementPingRoute `json:"ping_routes,omitempty"`
}

type replacementTarget struct{ Address, Identity, Role string }

type replacementConfigPaths []string

func (paths *replacementConfigPaths) String() string { return strings.Join(*paths, ",") }

func (paths *replacementConfigPaths) Set(path string) error {
	*paths = append(*paths, path)
	return nil
}

type replacementSteps struct {
	// AdmitFailedExecution holds the exact old generation's admission lock while
	// prepare fences and proves the fleet. Nil preserves the no-fence path.
	AdmitFailedExecution func(context.Context, func() error) error
	Observe              func(context.Context) (replacementPrimary, error)
	Discover             func(context.Context, replacementTarget) error
	PrepareSSH           func(context.Context, replacementTarget) error
	PreparePrimarySSH    func(context.Context) error
	Fence                func(context.Context, replacementTarget) error
	Quiescent            func(context.Context, replacementTarget) error
	PrimaryQuiescent     func(context.Context) error
	PrimarySessions      func(context.Context) error
	Sessions             func(context.Context, replacementTarget) error
	Clean                func(context.Context, replacementTarget, []exits.BootstrapEntry) error
	RetireJournal        func() error
	Bootstrap            func(context.Context) error
	Finalize             func(context.Context, func() error) error
	Checkpoint           func(string) error
}

// Every host is discovered before the first fence; every fence is verified
// before the first cleanup. Only explicit replacement calls this transaction.
func executeProductionReplacement(
	ctx context.Context,
	targets []replacementTarget,
	expected replacementPrimary,
	steps replacementSteps,
) error {
	run := func(stage string, work func() error) error {
		if err := steps.Checkpoint(stage); err != nil {
			return err
		}
		if err := work(); err != nil {
			return fmt.Errorf("replace_production_failed: stage=%s: %w", stage, err)
		}
		return nil
	}
	check := func() error {
		actual, err := steps.Observe(ctx)
		if err != nil {
			return err
		}
		if !reflect.DeepEqual(expected, actual) {
			return errors.New("replacement_primary_schema_or_topology_changed")
		}
		return nil
	}
	quiescent := func(label string) error {
		if steps.Quiescent == nil || steps.PrimaryQuiescent == nil {
			return errors.New("replacement_quiescence_verifier_required")
		}
		for _, target := range targets {
			if err := run(label+"-"+target.Role, func() error { return steps.Quiescent(ctx, target) }); err != nil {
				return err
			}
		}
		return run(label+"-primary", func() error { return steps.PrimaryQuiescent(ctx) })
	}
	prepare := func() error {
		for _, target := range targets {
			if err := run("discover-"+target.Role, func() error { return steps.Discover(ctx, target) }); err != nil {
				return err
			}
		}
		if err := run("primary-before-fence", check); err != nil {
			return err
		}
		if steps.PrepareSSH == nil || steps.PreparePrimarySSH == nil {
			return errors.New("replacement_ssh_liveness_preparer_required")
		}
		// Primary transport policy is separate from the destructive inventory.
		if err := run("prepare-ssh-primary", func() error { return steps.PreparePrimarySSH(ctx) }); err != nil {
			return err
		}
		// Validate the entire fleet transport before stopping any application.
		for _, target := range targets {
			if err := run("prepare-ssh-"+target.Role, func() error { return steps.PrepareSSH(ctx, target) }); err != nil {
				return err
			}
		}
		// Check live SSH sessions while the VPN still runs. The primary's idle
		// transaction check belongs after fencing; this preflight is sessions only.
		if steps.Sessions == nil || steps.PrimarySessions == nil {
			return errors.New("replacement_quiescence_verifier_required")
		}
		for _, target := range targets {
			if err := run("sessions-before-fence-"+target.Role, func() error { return steps.Sessions(ctx, target) }); err != nil {
				return err
			}
		}
		if err := run("sessions-before-fence-primary", func() error { return steps.PrimarySessions(ctx) }); err != nil {
			return err
		}
		for _, target := range targets {
			if err := run("fence-"+target.Role, func() error { return steps.Fence(ctx, target) }); err != nil {
				return err
			}
		}
		// The primary identity/schema was captured before fencing. Fencing only
		// targets non-DB hosts, so avoid opening a second primary SSH session here;
		// the immediately following primary gate checks active transactions and
		// must see unrelated root sessions without our own probe tail.
		if err := quiescent("quiescence-before-cleanup"); err != nil {
			return err
		}
		return nil
	}
	if steps.AdmitFailedExecution != nil {
		if err := run("retire-failed-execution", func() error { return steps.AdmitFailedExecution(ctx, prepare) }); err != nil {
			return err
		}
	} else if err := prepare(); err != nil {
		return err
	}
	for _, target := range targets {
		// A previous cleanup can take long enough for another session or primary
		// transaction to appear. Recheck the whole fleet before each mutation.
		if err := quiescent("quiescence-before-clean-" + target.Role); err != nil {
			return err
		}
		if err := run("clean-"+target.Role, func() error { return steps.Clean(ctx, target, expected.Routes) }); err != nil {
			return err
		}
	}
	if err := quiescent("quiescence-after-cleanup"); err != nil {
		return err
	}
	if err := quiescent("quiescence-before-journal"); err != nil {
		return err
	}
	if err := run("retire-local-journal", steps.RetireJournal); err != nil {
		return err
	}
	if err := run("bootstrap", func() error { return steps.Bootstrap(ctx) }); err != nil {
		return err
	}
	finalize := func() error {
		return run("primary-after-bootstrap", check)
	}
	if steps.Finalize != nil {
		if err := steps.Finalize(ctx, finalize); err != nil {
			return err
		}
	} else if err := finalize(); err != nil {
		return err
	}
	return steps.Checkpoint("completed")
}

func replacementTargets(p *installplan.InstallPlan) ([]replacementTarget, error) {
	if p.BridgeNative || localLifecycleBridge(p) || p.Database.PrimaryHost == "" {
		return nil, errors.New("replacement_remote_dedicated_primary_required")
	}
	targets := []replacementTarget{{p.Bridge.SSHHost, p.BridgeSSHIdentity(), "bridge"}}
	for n, exit := range p.Exits {
		for _, target := range targets {
			if samePreservedPrimaryHost(target.Address, exit.SSHHost) {
				return nil, errors.New("replacement_duplicate_target")
			}
		}
		targets = append(targets, replacementTarget{exit.SSHHost, p.ExitSSHIdentity(exit), "exit-" + strconv.Itoa(n)})
	}
	for _, target := range targets {
		if target.Identity == "" || samePreservedPrimaryHost(target.Address, p.Database.PrimaryHost) {
			return nil, errors.New("replacement_primary_in_destructive_inventory")
		}
	}
	return targets, nil
}

func unionReplacementPreviousTargets(current, previous *installplan.InstallPlan, targets []replacementTarget) ([]replacementTarget, error) {
	if !samePreservedPrimaryHost(previous.Database.PrimaryHost, current.Database.PrimaryHost) {
		return nil, errors.New("replacement_previous_primary_changed")
	}
	old, err := replacementTargets(previous)
	if err != nil {
		return nil, err
	}
	for _, target := range old {
		found := false
		for _, existing := range targets {
			if samePreservedPrimaryHost(existing.Address, target.Address) {
				found = true
				break
			}
		}
		if !found {
			target.Role = "former-" + strconv.Itoa(len(targets))
			targets = append(targets, target)
		}
	}
	return targets, nil
}

func observeReplacementPrimary(ctx context.Context, p *installplan.InstallPlan) (replacementPrimary, error) {
	key := p.Database.SSHIdentity
	if key == "" {
		key = p.SSH.Identity
	}
	raw, err := retainedRemote(ctx, p, p.Database.PrimaryHost, key, true, replacementPrimaryProgram, []string{p.Database.Name})
	var observed replacementPrimary
	if err != nil {
		return observed, err
	}
	if json.Unmarshal(raw, &observed) != nil || observed.Database != p.Database.Name || observed.SystemIdentifier == "" ||
		observed.DatabaseOID == 0 ||
		observed.Migrations == "" {
		return observed, errors.New("replacement_primary_observation_invalid")
	}
	return observed, nil
}

func validateUnchangedDatabaseSchema(observed replacementPrimary, schemaMax int) error {
	if schemaMax < 1 || schemaMax > 10000 {
		return errors.New("replacement_schema_contract_invalid")
	}
	want := make([]string, schemaMax)
	for n := range want {
		want[n] = strconv.Itoa(n + 1)
	}
	if observed.Migrations != strings.Join(want, ",") {
		return errors.New("replacement_candidate_would_change_schema")
	}
	return nil
}

func validateReplacementTopology(p *installplan.InstallPlan, observed replacementPrimary, schemaMax int) error {
	if err := validateUnchangedDatabaseSchema(observed, schemaMax); err != nil {
		return err
	}
	managedRoutes, err := managedPreservedPrimaryRoutes(p, observed.Routes)
	if err != nil {
		return errors.New("replacement_authoritative_topology_mismatch")
	}
	desired, err := installplan.RenderDesiredStateWithOptions(p, installplan.RenderOptions{PriorBootstrap: observed.Routes})
	if err != nil {
		return fmt.Errorf("replacement_render_preflight: %w", err)
	}
	if err = comparePreservedRouteIdentities(desired.Bootstrap, managedRoutes); err != nil {
		return err
	}
	return nil
}

func runProductionReplacement(args []string, output io.Writer) (result error) {
	flags := flag.NewFlagSet("replace-production", flag.ContinueOnError)
	flags.SetOutput(output)
	config := flags.String("config", "", "canonical config already pinned to the candidate")
	var previousConfigs replacementConfigPaths
	flags.Var(&previousConfigs, "previous-config", "prior successful/attempted config; may be repeated")
	commit := flags.String("source-commit", "", "exact candidate source commit")
	manifestSHA := flags.String("manifest-sha256", "", "exact candidate manifest digest")
	state := flags.String("state-dir", "", "new private replacement workspace")
	if err := flags.Parse(args); errors.Is(err, flag.ErrHelp) {
		return nil
	} else if err != nil {
		return errors.New("replacement_arguments_invalid")
	}
	if flags.NArg() != 0 {
		return errors.New("replacement_arguments_invalid")
	}
	for _, path := range []string{*config, *state} {
		if !filepath.IsAbs(path) || filepath.Clean(path) != path {
			return errors.New("replacement_absolute_paths_required")
		}
	}
	for _, path := range previousConfigs {
		if !filepath.IsAbs(path) || filepath.Clean(path) != path {
			return errors.New("replacement_absolute_paths_required")
		}
	}
	journal := filepath.Join(filepath.Dir(*config), "dist", "manual", "operation.json")
	localExecutionState, err := deployansible.ExpectedLocalExecutionState()
	if err != nil {
		return fmt.Errorf("replacement_local_execution_state: %w", err)
	}
	if err = deployansible.ConfigureLocalExecutionState(localExecutionState); err != nil {
		return fmt.Errorf("replacement_local_execution_state: %w", err)
	}
	failedExecution, err := deployansible.PreflightExecutionReplacement()
	if err != nil {
		return fmt.Errorf("replacement_local_execution_preflight: %w", err)
	}
	configRaw, err := readRebuildInput(*config, true)
	if err != nil {
		return err
	}
	p, err := installplan.LoadConfig(*config)
	if err != nil {
		return errors.New("replacement_config_invalid")
	}
	if err = installplan.RequireExitPing(p); err != nil {
		return fmt.Errorf("replacement_exit_ping_policy: %w", err)
	}
	if err = authorizePreservedPrimaryBootstrap(p); err != nil {
		return err
	}
	if p.Bridge.ReuseSpec {
		return errors.New("replacement_requires_fresh_bootstrap_config")
	}
	if err = installplan.ValidateBootstrapPlan(p); err != nil {
		return err
	}
	manifest, err := verifyProductionCandidateRelease(
		p.Automation.ReleaseDir,
		*commit,
		p.Automation.Version,
		*manifestSHA,
		"/proc/self/exe",
	)
	if err != nil {
		return err
	}
	if err = admitProductionDirectSSH(p, manifest); err != nil {
		return err
	}
	if _, err = installplan.ReadPlanSecrets(p); err != nil {
		return errors.New("replacement_canonical_application_secrets_unavailable")
	}
	targets, err := replacementTargets(p)
	if err != nil {
		return err
	}
	scopePlans := []*installplan.InstallPlan{p}
	for _, previousConfig := range previousConfigs {
		previousRaw, readErr := readRebuildInput(previousConfig, true)
		if readErr != nil {
			return errors.New("replacement_previous_config_unavailable")
		}
		previous, loadErr := installplan.LoadLifecycleConfig(previousConfig)
		unchanged, verifyErr := readRebuildInput(previousConfig, true)
		if loadErr != nil || verifyErr != nil || string(unchanged) != string(previousRaw) {
			return errors.New("replacement_previous_config_invalid")
		}
		targets, err = unionReplacementPreviousTargets(p, previous, targets)
		if err != nil {
			return err
		}
		scopePlans = append(scopePlans, previous)
	}
	var failedScope *replacementExecutionScope
	if failedExecution != nil {
		failedScope, err = validateReplacementExecutionScope(*failedExecution, p, scopePlans)
		if err != nil {
			return err
		}
		if err = deployansible.ProveFailedExecutionQuiescent(*failedExecution); err != nil {
			return fmt.Errorf("replacement_failed_execution_still_active: %w", err)
		}
	}
	lock, err := openOperatorLock(
		filepath.Join(filepath.Dir(*config), "."+filepath.Base(*config)+".manual-deploy.lock"),
		uint32(os.Geteuid()),
	)
	if err != nil {
		return err
	}
	defer func() { _ = lock.Close() }()
	if err = replacementLocalQuiescence(); err != nil {
		return err
	}
	current, err := readRebuildInput(*config, true)
	if err != nil || string(current) != string(configRaw) {
		return errors.New("replacement_config_changed")
	}
	if err = os.Mkdir(*state, 0700); err != nil {
		return errors.New("replacement_new_workspace_required")
	}
	if err = replaceUpgradeMetadata(filepath.Join(*state, "config.original"), configRaw); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Hour)
	defer cancel()
	observe := func(ctx context.Context) (replacementPrimary, error) { return observeReplacementPrimary(ctx, p) }
	before, err := observe(ctx)
	if err != nil {
		return err
	}
	if err = validateReplacementTopology(p, before, manifest.DatabaseSchemaMax); err != nil {
		return err
	}
	relayAsset, err := upgradeAsset(manifest, "ultra-relay-linux-amd64")
	if err != nil {
		return err
	}
	pingRollout, err := planReplacementPing(p, before, digestSHA256([]byte(*state+*manifestSHA+digestSHA256(configRaw))), relayAsset.SHA)
	if err != nil {
		return err
	}
	if pingRollout != nil {
		for _, node := range pingRollout.Nodes {
			if node.Retained {
				for _, target := range targets {
					if samePreservedPrimaryHost(node.Address, target.Address) {
						return errors.New("replacement_exit_ping_retained_host_in_destructive_inventory")
					}
				}
			}
		}
	}
	// Existing verified pins live in disposable cloud runtime. Capture all of
	// them before the first fencing/cleanup mutation; missing pins close admission.
	if err = captureReplacementPing(ctx, p, pingRollout, *state); err != nil {
		return err
	}
	if failedScope != nil {
		if err = failedScope.verifyPrimary(before); err != nil {
			return err
		}
	}
	routesRaw, _ := json.Marshal(before.Routes)
	knownBridges := make(map[string]bool)
	for _, target := range targets {
		for _, plan := range scopePlans {
			if samePreservedPrimaryHost(target.Address, plan.Bridge.SSHHost) {
				knownBridges[target.Address] = true
			}
		}
	}
	targetsRaw, _ := json.Marshal(targets)
	if err = replaceUpgradeMetadata(filepath.Join(*state, "targets.json"), targetsRaw); err != nil {
		return err
	}
	if err = replaceUpgradeMetadata(filepath.Join(*state, "primary-before.json"), mustReplacementJSON(before)); err != nil {
		return err
	}
	binding := deployansible.ReplacementBinding{
		Workspace:     *state,
		TargetsSHA256: digestSHA256(targetsRaw),
		PrimarySHA256: digestSHA256(mustReplacementJSON(before)),
	}
	ctx, reservation, err := deployansible.ReserveReplacement(ctx, binding, func(previous deployansible.ReplacementReservation) error {
		if err := checkReplacementPingRecovery(previous.Binding.Workspace); err != nil {
			return err
		}
		return validateReplacementReservationScope(previous, p, scopePlans, before)
	})
	if err != nil {
		return fmt.Errorf("replacement_reservation: %w", err)
	}
	defer func() { _ = reservation.Close() }()
	// A dispatcher may have started after the pure initial preflight but before
	// the reservation. Reclassify while holding the continuous global gate.
	admitted, admissionErr := deployansible.PreflightExecutionReplacement()
	if admissionErr != nil || !reflect.DeepEqual(admitted, failedExecution) {
		if reservation.SafeToFinish() {
			_ = reservation.Finish()
		}
		return errors.New("replacement_execution_changed_before_reservation")
	}
	completed := false
	defer func() {
		if completed || reservation.SafeToFinish() {
			result = errors.Join(result, reservation.Finish())
		}
	}()
	remote := func(ctx context.Context, target replacementTarget, mode string) error {
		bridge := knownBridges[target.Address]
		remoteBinding := digestSHA256(configRaw)
		parameters := []string{mode, target.Role, remoteBinding, p.Database.PrimaryHost, string(routesRaw), strconv.FormatBool(bridge)}
		var raw []byte
		var err error
		if mode == "discover" {
			raw, err = retainedRemote(ctx, p, target.Address, target.Identity, false, replacementHostProgram, parameters)
		} else {
			raw, err = retainedMutation(ctx, p, target.Address, target.Identity, false, replacementHostProgram, parameters)
		}
		if err != nil {
			return err
		}
		if err := validateReplacementHostReceipt(raw, mode, remoteBinding, bridge); err != nil {
			return err
		}
		return replaceUpgradeMetadata(filepath.Join(*state, mode+"-"+target.Role+".json"), raw)
	}
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	steps := replacementSteps{
		Observe:  observe,
		Discover: func(ctx context.Context, target replacementTarget) error { return remote(ctx, target, "discover") },
		PreparePrimarySSH: func(ctx context.Context) error {
			if err := reservation.SetPhase("mutating"); err != nil {
				return err
			}
			identity := p.Database.SSHIdentity
			if identity == "" {
				identity = p.SSH.Identity
			}
			raw, err := prepareReplacementSSH(
				ctx,
				p,
				replacementTarget{Address: p.Database.PrimaryHost, Identity: identity, Role: "primary"},
			)
			if err != nil {
				return err
			}
			return replaceUpgradeMetadata(filepath.Join(*state, "ssh-liveness-primary.json"), raw)
		},
		PrepareSSH: func(ctx context.Context, target replacementTarget) error {
			if err := reservation.SetPhase("mutating"); err != nil {
				return err
			}
			raw, err := prepareReplacementSSH(ctx, p, target)
			if err != nil {
				return err
			}
			return replaceUpgradeMetadata(filepath.Join(*state, "ssh-liveness-"+target.Role+".json"), raw)
		},
		Fence: func(ctx context.Context, target replacementTarget) error {
			if err := reservation.SetPhase("mutating"); err != nil {
				return err
			}
			return remote(ctx, target, "fence")
		},
		Quiescent: func(ctx context.Context, target replacementTarget) error {
			return checkReplacementQuiescence(ctx, p, target, false)
		},
		Sessions: func(ctx context.Context, target replacementTarget) error {
			target.Role += "-sessions"
			return checkReplacementQuiescence(ctx, p, target, false)
		},
		PrimarySessions: func(ctx context.Context) error {
			identity := p.Database.SSHIdentity
			if identity == "" {
				identity = p.SSH.Identity
			}
			return checkReplacementQuiescence(ctx, p,
				replacementTarget{Address: p.Database.PrimaryHost, Identity: identity, Role: "primary-sessions"}, true)
		},
		PrimaryQuiescent: func(ctx context.Context) error {
			identity := p.Database.SSHIdentity
			if identity == "" {
				identity = p.SSH.Identity
			}
			return checkReplacementQuiescence(
				ctx,
				p,
				replacementTarget{Address: p.Database.PrimaryHost, Identity: identity, Role: "primary"},
				true,
			)
		},
		Clean: func(ctx context.Context, target replacementTarget, _ []exits.BootstrapEntry) error {
			return remote(ctx, target, "clean")
		},
		Checkpoint: func(stage string) error {
			if err := replaceUpgradeMetadata(
				filepath.Join(*state, "stage.json"),
				mustReplacementJSON(
					map[string]string{
						"stage":           stage,
						"config_sha256":   digestSHA256(configRaw),
						"manifest_sha256": *manifestSHA,
					},
				),
			); err != nil {
				return err
			}
			_, err := fmt.Fprintln(output, "replace-production: "+stage)
			return err
		},
		RetireJournal: func() error {
			return removeProductionReplacementJournal(journal)
		},
		Bootstrap: func(ctx context.Context) error {
			if err := reservation.SetPhase("bootstrap"); err != nil {
				return err
			}
			bootstrapArgs := productionReplacementBootstrapArgs(*config, localExecutionState)
			if pingRollout != nil {
				bootstrapArgs = append(bootstrapArgs, "--stage-exit-ping-publication")
			}
			child := exec.CommandContext(
				ctx,
				executable,
				bootstrapArgs...)
			child.Env = append(os.Environ(), "ULTRA_INSTALL_STATE_DIR="+filepath.Join(*state, "bootstrap"))
			if err := reservation.Handoff(child); err != nil {
				return err
			}
			child.Stdout = output
			child.Stderr = os.Stderr
			if err := child.Run(); err != nil {
				return err
			}
			return stepsObserveReplacement(ctx, observe, before)
		},
	}
	if pingRollout != nil {
		steps.Finalize = func(ctx context.Context, finalize func() error) error {
			return finishReplacementPing(ctx, p, pingRollout, *state,
				func(ctx context.Context) error { return stepsObserveReplacement(ctx, observe, before) }, finalize)
		}
	}
	if failedExecution != nil {
		steps.AdmitFailedExecution = admitReplacementFailedExecution(*failedExecution, failedScope, before, steps)
	}
	executionErr := executeProductionReplacement(ctx, targets, before, steps)
	completed = executionErr == nil
	return executionErr
}

func validateReplacementHostReceipt(raw []byte, mode, binding string, bridge bool) error {
	var receipt struct {
		State      string `json:"state"`
		Binding    string `json:"binding"`
		Checkpoint string `json:"bridge_checkpoint"`
		Code       string `json:"code"`
	}
	if retainedReconcileUniqueJSON(raw) != nil || json.Unmarshal(raw, &receipt) != nil {
		return errors.New("replacement_host_receipt_invalid")
	}
	if receipt.Code != "" {
		switch receipt.Code {
		case "replacement_bridge_checkpoint_unsupported", "replacement_bridge_stop_unit_unsupported",
			"replacement_bridge_pidfd_unavailable", "replacement_bridge_unit_pin_unavailable",
			"replacement_bridge_layout_unsupported", "replacement_bridge_pending_unresolved",
			"replacement_bridge_stop_record_invalid", "replacement_bridge_invocation_unverified",
			"replacement_bridge_invocation_changed", "replacement_bridge_stop_unverified",
			"replacement_bridge_checkpoint_unverified", "replacement_bridge_unmanaged_relay",
			"replacement_bridge_fence_directory_invalid", "replacement_bridge_fence_busy",
			"replacement_bridge_fence_lost", "replacement_bridge_boot_unavailable",
			"replacement_bridge_signal_failed", "replacement_bridge_journal_unavailable",
			"replacement_bridge_journal_busy", "replacement_bridge_journal_changed":
			return errors.New(receipt.Code)
		default:
			return errors.New("replacement_host_receipt_invalid")
		}
	}
	if receipt.State != mode || receipt.Binding != binding {
		return errors.New("replacement_host_receipt_invalid")
	}
	switch receipt.Checkpoint {
	case "unassessed":
		if mode == "discover" {
			return nil
		}
	case "verified", "empty":
		return nil
	case "not-required":
		if !bridge {
			return nil
		}
	case "running", "pending":
		if mode == "discover" {
			return nil
		}
	}
	return errors.New("replacement_bridge_checkpoint_unverified")
}

func removeProductionReplacementJournal(path string) error {
	if err := os.Remove(path); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	return syncUpgradeDirectory(filepath.Dir(path))
}

func productionReplacementBootstrapArgs(config, operatorState string) []string {
	return []string{
		"bootstrap",
		"--config",
		config,
		"--preserve-primary",
		"--operator-state-dir",
		operatorState,
	}
}

func mustReplacementJSON(value any) []byte { raw, _ := json.Marshal(value); return raw }

func replacementLocalQuiescence() error {
	ancestors := map[string]bool{}
	for pid := os.Getpid(); pid > 0; {
		key := strconv.Itoa(pid)
		ancestors[key] = true
		raw, err := os.ReadFile(filepath.Join("/proc", key, "stat"))
		if err != nil {
			return errors.New("replacement_local_process_census_unavailable")
		}
		parts := strings.SplitN(string(raw), ") ", 2)
		if len(parts) != 2 {
			return errors.New("replacement_local_process_census_invalid")
		}
		fields := strings.Fields(parts[1])
		if len(fields) < 2 {
			return errors.New("replacement_local_process_census_invalid")
		}
		next, err := strconv.Atoi(fields[1])
		if err != nil || next == pid {
			return errors.New("replacement_local_process_census_invalid")
		}
		pid = next
	}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if _, err := strconv.Atoi(entry.Name()); err != nil || ancestors[entry.Name()] {
			continue
		}
		raw, err := os.ReadFile(filepath.Join("/proc", entry.Name(), "cmdline"))
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return errors.New("replacement_local_process_census_unavailable")
		}
		for _, arg := range strings.Split(string(raw), "\x00") {
			name := filepath.Base(arg)
			if name == "ultra-install" || strings.HasPrefix(name, "ultra-install-linux-") || name == "manual-deploy.py" ||
				name == "ansible-playbook" ||
				name == "controller.py" {
				return errors.New("replacement_old_local_executor_active")
			}
		}
	}
	return nil
}
