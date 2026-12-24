package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/NikitaDmitryuk/ultra/internal/config"
	"github.com/NikitaDmitryuk/ultra/internal/deployansible"
	"github.com/NikitaDmitryuk/ultra/internal/installplan"
)

func applyPlanN(p *installplan.InstallPlan, format string, staging ...bool) {
	exitOnErr("bootstrap plan", installplan.ValidateBootstrapPlan(p))
	if p.Secrets.DatabaseDumpFile != "" {
		exitOnErr("local database dump preflight", installplan.VerifyDatabaseDump(p.Secrets.DatabaseDumpFile, p.Secrets.DatabaseDumpSHA256))
	}
	if p.Automation == nil {
		exitOnErr(
			"controller release preflight",
			fmt.Errorf(
				"independent Ansible controller requires canonical schema 2 configuration and a complete verified release; plan, render and doctor remain read-only",
			),
		)
	}
	exitOnErr("automation preflight", preflightAutomation(p))
	if p.SSH.ManualUpdateDirectInterface != "" || p.SSH.ManualUpdateDirectSource != "" {
		manifest, err := verifyAutomationRelease(p.Automation.ReleaseDir, p.Automation.Version)
		exitOnErr("direct SSH release", err)
		exitOnErr("direct SSH admission", admitProductionDirectSSH(p, manifest))
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	planJSON, err := json.Marshal(p)
	exitOnErr("bootstrap identity", err)
	planHash := sha256.Sum256(planJSON)
	stateRoot, err := bootstrapStateRoot()
	exitOnErr("bootstrap state directory", err)
	ctx, releaseReservation, err := deployansible.ImportReplacementReservation(ctx, stateRoot)
	exitOnErr("replacement reservation handoff", err)
	defer releaseReservation()
	if len(staging) != 0 && staging[0] {
		exitOnErr("exit ping staging requires replacement handoff", deployansible.RequireReplacementHandoff(ctx))
	}

	planRoot := filepath.Join(stateRoot, "bootstrap-"+hex.EncodeToString(planHash[:]))
	exitOnErr("private bootstrap state", ensurePrivateBootstrapDirectory(stateRoot))
	exitOnErr("private bootstrap workspace", ensurePrivateBootstrapDirectory(planRoot))
	executable, err := resolveAnsibleRuntime(ctx, p, stateRoot, os.Getenv("ULTRA_ANSIBLE_EXECUTABLE"))
	exitOnErr("offline Ansible runtime", err)
	runtimeRelease, err := pinOperatorRuntime(executable)
	exitOnErr("bootstrap runtime lease", err)
	defer runtimeRelease()
	originalCtx := ctx
	ctx, operatorRelease, err := withBootstrapOperatorLock(ctx, stateRoot)
	exitOnErr("bootstrap operator serialization", err)
	defer operatorRelease()
	directory, err := beginBootstrapAttempt(planRoot)
	exitOnErr("bootstrap attempt", err)
	exitOnErr("bootstrap frozen plan", freezeOperatorPlan(directory, p, p.Automation.ReleaseDir))
	operationRuntimeRelease, err := pinOperatorRuntimeForOperation(directory, executable)
	exitOnErr("bootstrap runtime reference", err)
	defer operationRuntimeRelease()
	lockDirectory, err := freezeBootstrapExecution(p, directory, stateRoot)
	exitOnErr("bootstrap execution mode", err)
	ctx, release, err := withFrozenLifecycleLock(ctx, p, lockDirectory, directory)
	exitOnErr("bootstrap operation lease", err)
	defer release()
	python := "/usr/bin/python3"
	if resumed, err := resumePlanBootstrapFinalization(ctx, p, directory, planRoot, python, executable); resumed || err != nil {
		exitOnErr("bootstrap finalization", err)
		emitInstallEvent(format, installplan.EventStep, "", "install finished", "")
		return
	}
	emitInstallEvent(format, installplan.EventStep, "", "inspecting pinned Ansible targets", "")
	preflightPlan := *p
	if p.AdoptRuntime {
		preflightPlan.Exits = nil
	}
	inventory, inspection, err := inspectBootstrapWithTopology(ctx, &preflightPlan, directory, python, executable, false, lockDirectory)
	exitOnErr("Ansible target inspection", err)
	// Read-only architecture discovery is allowed before the reservation. The
	// actual immutable topology/config snapshot is taken only after the broker
	// has gated and drained existing control operations.
	existingJSON, readErr := inspection["bridge"].file("spec.json")
	exitOnErr("bootstrap existing publication", readErr)
	if len(existingJSON) > 0 {
		var existing config.Spec
		exitOnErr("bootstrap existing publication", json.Unmarshal(existingJSON, &existing))
		exitOnErr("bootstrap existing publication", checkPublishedIngressPlan(p, &existing))
	}
	if p.FullAutomation() {
		stage, err := os.MkdirTemp(directory, "legacy-controller-preflight-")
		exitOnErr("legacy controller preflight workspace", err)
		exitOnErr("legacy controller preflight workspace", os.Remove(stage))
		receipt, err := deployansible.RunLocal(ctx, "preflight-legacy-controller", inventory,
			map[string]any{"ultra_lock_directory": lockDirectory}, stage, python, executable)
		exitOnErr("legacy controller preflight", err)
		if receipt.Result.Values["verified"] != true {
			exitOnErr("legacy controller preflight", fmt.Errorf("legacy_controller_preflight_receipt_invalid"))
		}
	}
	inventory, inspection, err = prepareReservedBootstrap(
		ctx,
		p,
		inventory,
		inspection,
		directory,
		lockDirectory,
		python,
		executable,
		format,
	)
	exitOnErr("reserved Ansible bootstrap inputs", err)
	exitOnErr(
		"Ansible bootstrap transaction",
		applyReservedBootstrap(
			ctx,
			originalCtx,
			p,
			inventory,
			inspection,
			directory,
			planRoot,
			lockDirectory,
			python,
			executable,
			format,
			release,
		),
	)
	emitInstallEvent(format, installplan.EventStep, "", "install finished", "")
}

func resumePlanBootstrapFinalization(
	ctx context.Context,
	p *installplan.InstallPlan,
	directory, planRoot, python, executable string,
) (bool, error) {
	if _, err := bootstrapUsesComponents(directory); err != nil {
		return false, err
	}
	return resumeBootstrapFinalization(ctx, p, directory, planRoot, python, executable)
}

func applyRemotePlan(p *installplan.InstallPlan, releaseDir string, format string) {
	exitOnErr("remote bootstrap plan", installplan.ValidateBootstrapPlan(p))
	if releaseDir == "" {
		releaseDir = "/opt/ultra/current"
	}
	if p.Automation != nil {
		manifest, err := verifyAutomationRelease(releaseDir, "")
		exitOnErr("remote controller release", err)
		p.Automation.ReleaseDir = releaseDir
		p.Automation.Version = manifest.Version
	}
	p.Artifacts.ProjectRoot = ""
	p.Artifacts.RelayBinary = filepath.Join(releaseDir, "ultra-relay")
	p.Artifacts.BotBinary = filepath.Join(releaseDir, "ultra-bot")
	applyPlanN(p, format)
}

func checkPublishedIngressPlan(p *installplan.InstallPlan, existing *config.Spec) error {
	if !p.FullAutomation() || p.Automation.Ingress == nil {
		return nil
	}
	if !existing.PrimaryXHTTPIsPublished() {
		if p.AdoptRuntime {
			return fmt.Errorf("adoption_published_ingress_required")
		}
		return nil
	}
	requested := p.Automation.Ingress
	if p.AdoptRuntime && existing.GatewayVLESSPort != requested.GatewayPort {
		return fmt.Errorf("adoption_gateway_plan_mismatch")
	}
	active := existing.PrimaryXHTTP
	if active.ServerName != requested.Domain || active.Host != requested.PublicHost || active.Path != requested.Path ||
		active.BackendPort != requested.BackendPort ||
		active.Port != 443 {
		return fmt.Errorf("published_ingress_change_requires_explicit_cutover")
	}
	return nil
}
