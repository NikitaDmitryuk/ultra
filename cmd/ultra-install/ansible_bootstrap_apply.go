package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/NikitaDmitryuk/ultra/internal/deployansible"
	"github.com/NikitaDmitryuk/ultra/internal/installplan"
)

// All mutation errors return through this transaction instead of os.Exit. A
// legacy adoption restores only application files and a compatible binary; its
// primary database and durable accounting state are never rolled back.
func applyReservedBootstrap(
	ctx, originalCtx context.Context,
	p *installplan.InstallPlan,
	inventory map[string]any,
	inspection map[string]bootstrapInspection,
	directory, planRoot, stateRoot, python, executable, format string,
	release func(),
) (returnErr error) {
	held := true
	verified := false
	if resumed, err := resumeBootstrapFinalization(ctx, p, directory, planRoot, python, executable); resumed || err != nil {
		return err
	}
	generation, err := bootstrapMutationGeneration(directory, inventory)
	if err != nil {
		return err
	}
	defer func() {
		if returnErr == nil || verified {
			return
		}
		if _, err := os.Lstat(filepath.Join(directory, "adoption-maintenance.json")); err != nil {
			return
		}
		cleanupSource := originalCtx
		if held {
			cleanupSource = ctx
		}
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(cleanupSource), 15*time.Minute)
		defer cancel()
		if !held {
			var err error
			cleanup, release, err = withFrozenLifecycleLock(cleanup, p, stateRoot, directory)
			if err != nil {
				returnErr = errors.Join(returnErr, errors.New("bootstrap_rollback_lease_unavailable"))
				return
			}
			defer release()
		}
		if err := ansibleResumeFrozenLifecycle(cleanup, p, inventory, directory, python, executable); err != nil {
			returnErr = errors.Join(returnErr, err)
			return
		}
		stage := bootstrapMutationStage(directory, "rollback-adoption", generation)
		_, err := deployansible.RunLocal(
			cleanup,
			"rollback-adoption",
			inventory,
			map[string]any{"ultra_lifecycle_id": lifecycleID(directory)},
			stage,
			python,
			executable,
		)
		if err != nil {
			returnErr = errors.Join(returnErr, errors.New("bootstrap_compatible_rollback_unconfirmed"))
			return
		}
		if _, err = recordBootstrapRollbackProof(directory, inventory, generation); err != nil {
			returnErr = errors.Join(returnErr, err)
			return
		}
		if err = restoreAdoptionSchedules(cleanup, inventory, directory, python, executable); err != nil {
			returnErr = errors.Join(returnErr, err)
			return
		}
		if err = ansibleLifecycle(cleanup, p, inventory, directory, python, executable, "released", false); err != nil {
			returnErr = errors.Join(returnErr, err)
		}
	}()
	components, engineErr := bootstrapUsesComponents(directory)
	if engineErr != nil {
		return engineErr
	}
	operationVars, err := bootstrapOperationVariables(ctx, p, inventory, directory, stateRoot, components)
	if err != nil {
		return err
	}
	if p.AdoptRuntime {
		preflight, err := os.MkdirTemp(directory, "adoption-preflight-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(preflight) //nolint:errcheck
		if _, err = deployansible.RunLocal(ctx, "adopt", inventory, map[string]any{"ultra_lock_directory": stateRoot, "ultra_adoption_rollback": generation > 1, "ultra_lifecycle_id": lifecycleID(directory)}, filepath.Join(preflight, "compare"), python, executable); err != nil {
			return err
		}
	}
	emitInstallEvent(format, installplan.EventStep, "", "applying Ansible bootstrap", "")
	if p.AdoptRuntime && !components {
		return errors.New("adoption_component_anchor_required")
	}
	cleanupSubscription, err := prepareFrozenBootstrapSubscription(p, inventory, directory)
	if err != nil {
		return err
	}
	if !components {
		// An existing frozen monolithic job keeps its original implementation.
		linked := false
		if generation == 1 {
			var err error
			linked, err = completedBootstrapComponentContinuation(filepath.Join(directory, "apply"), inventory, operationVars)
			if err != nil {
				return err
			}
		}
		if !linked {
			if _, err := runBootstrapMutationStage(ctx, "bootstrap", inventory, operationVars, directory, "apply", generation, python, executable); err != nil {
				return err
			}
		}
	} else if err := runBootstrapComponents(ctx, inventory, operationVars, directory, generation, python, executable); err != nil {
		return err
	}
	if cleanupSubscription != nil {
		if err := cleanupSubscription(); err != nil {
			return errors.New("bootstrap_subscription_stage_cleanup_failed")
		}
	}
	if p.FullAutomation() && p.AdoptRuntime {
		if err := ansibleBootstrapIngress(ctx, p, inventory, bootstrapMutationStage(directory, "ingress-adopt", generation), python, executable, "adopt", operationVars, bootstrapMutationOriginalStage(directory, "ingress-adopt", generation)); err != nil {
			return err
		}
	} else if p.FullAutomation() {
		if err := ansibleBootstrapIngress(ctx, p, inventory, bootstrapMutationStage(directory, "ingress-prepare", generation), python, executable, "prepare", operationVars, bootstrapMutationOriginalStage(directory, "ingress-prepare", generation)); err != nil {
			return err
		}
		if err := ansibleBootstrapIngress(ctx, p, inventory, bootstrapMutationStage(directory, "ingress-activate", generation), python, executable, "activate", operationVars, bootstrapMutationOriginalStage(directory, "ingress-activate", generation)); err != nil {
			return err
		}
	}
	if p.Bot.Enabled {
		if _, err := runBootstrapMutationStage(ctx, "configure-bot", inventory, operationVars, directory, "bot", generation, python, executable); err != nil {
			return err
		}
	}
	// Fleet access and the controller serve user cloud lifecycle operations.
	// Replacement omits recovery automation and its readiness gate only.
	if p.FullAutomation() && preservingBootstrapPrimary(p) {
		if err := bootstrapReplacementController(ctx, p, inventory, directory, inspection["bridge"].Architecture, python, executable, generation); err != nil {
			return err
		}
	} else if p.FullAutomation() {
		if err := ansibleBootstrapAutomationGeneration(ctx, p, inventory, directory, inspection["bridge"].Architecture, python, executable, generation); err != nil {
			return err
		}
		if err := ansibleLifecycle(ctx, p, inventory, directory, python, executable, "checking", false); err != nil {
			return err
		}
		release()
		held = false
		ctx = originalCtx
		if err := verifyBootstrapAutomation(ctx, p, inventory, directory, python, executable, generation); err != nil {
			return err
		}
	}
	verified = true
	if err := markBootstrapVerified(directory); err != nil {
		return err
	}
	_, err = resumeBootstrapFinalization(ctx, p, directory, planRoot, python, executable)
	return err
}

func bootstrapReplacementController(
	ctx context.Context,
	p *installplan.InstallPlan,
	inventory map[string]any,
	directory, architecture, python, executable string,
	generation int,
) error {
	a := p.Automation
	manifest, err := verifyAutomationRelease(a.ReleaseDir, a.Version)
	if err != nil {
		return err
	}
	installer, err := upgradeAsset(manifest, "ultra-install-linux-"+architecture)
	if err != nil {
		return err
	}
	runtime, err := upgradeAsset(manifest, "ultra-ansible-runtime-linux-"+architecture+".tar.gz")
	if err != nil {
		return err
	}
	bundle, err := upgradeAsset(manifest, "ultra-ansible.tar.gz")
	if err != nil {
		return err
	}

	stage := filepath.Join(directory, "controller-sources")
	if err = os.MkdirAll(stage, 0700); err != nil {
		return err
	}
	providerKey, err := prepareComputeProviderSecret(p, stage)
	if err != nil {
		return err
	}
	_, err = runBootstrapMutationStage(ctx, "bootstrap-automation", inventory, map[string]any{
		"ultra_bootstrap_recovery_enabled": false,
		"ultra_fleet_provider_key_source":  providerKey,
		"ultra_fleet_provider_bridge_ip":   a.BridgeIPv4,
		"ultra_controller_directory":       managedControllerDirectory(a.Version),
		"ultra_controller_bridge_address":  p.Bridge.Address,
		"ultra_ansible_bundle_source":      filepath.Join(a.ReleaseDir, bundle.Name),
		"ultra_ansible_bundle_sha256":      bundle.SHA,
		"ultra_controller_runtime_archive": filepath.Join(a.ReleaseDir, runtime.Name),
		"ultra_controller_runtime_sha256":  runtime.SHA,
		"ultra_install_source":             filepath.Join(a.ReleaseDir, installer.Name),
		"ultra_install_sha256":             installer.SHA,
	}, directory, "automation", generation, python, executable)
	return err
}

// The first host mutation already installs age. Seed the component anchor with
// the same manifest identity used by the later controller and recovery stages.
func bootstrapApplyVariables(p *installplan.InstallPlan, stateRoot string) (map[string]any, error) {
	if p.Automation == nil {
		return nil, errors.New("authenticated_bootstrap_age_source_required")
	}
	manifest, err := verifyAutomationRelease(p.Automation.ReleaseDir, p.Automation.Version)
	if err != nil {
		return nil, err
	}
	bundle, err := upgradeAsset(manifest, "ultra-ansible.tar.gz")
	if err != nil {
		return nil, err
	}
	variables := map[string]any{
		"ultra_lock_directory":        stateRoot,
		"ultra_ansible_bundle_source": filepath.Join(p.Automation.ReleaseDir, bundle.Name),
		"ultra_ansible_bundle_sha256": bundle.SHA,
	}
	if preservingBootstrapPrimary(p) {
		variables["ultra_bootstrap_ingress_enabled"] = p.Automation.Ingress != nil
	}
	return variables, nil
}

// A published anchor owns its original base variables, including legacy jobs
// created before external age assets were introduced. Reconstruct the exact
// request and verify its job binding before using any of those frozen inputs.
func bootstrapOperationVariables(
	ctx context.Context,
	p *installplan.InstallPlan,
	inventory map[string]any,
	directory, stateRoot string,
	components bool,
) (map[string]any, error) {
	stage, operation := "apply", "bootstrap"
	if components {
		stage, operation = "bootstrap-postgres", "bootstrap-postgres"
	}
	anchor := filepath.Join(directory, stage)
	if _, err := os.Lstat(anchor); os.IsNotExist(err) {
		return bootstrapApplyVariables(p, stateRoot)
	} else if err != nil {
		return nil, err
	}
	raw, err := readBootstrapGenerationInput(filepath.Join(anchor, "request.json"))
	if err != nil {
		return nil, err
	}
	jobRaw, err := readBootstrapGenerationInput(filepath.Join(anchor, "job.json"))
	if err != nil {
		return nil, err
	}
	var request struct {
		Variables map[string]any `json:"variables"`
	}
	var job struct {
		Schema     int    `json:"schema_version"`
		Operation  string `json:"operation"`
		RequestSHA string `json:"request_sha256"`
		BinarySHA  string `json:"binary_sha256"`
	}
	hash := sha256.Sum256(raw)
	digest := hex.EncodeToString(hash[:])
	if json.Unmarshal(raw, &request) != nil || request.Variables == nil || json.Unmarshal(jobRaw, &job) != nil ||
		job.Schema != 1 || job.Operation != operation || job.RequestSHA != digest || job.BinarySHA != digest ||
		request.Variables["ultra_lock_directory"] != stateRoot {
		return nil, errors.New("bootstrap_frozen_anchor_identity_invalid")
	}
	expected, err := deployansible.LocalRequestBytes(ctx, operation, anchor, inventory, request.Variables)
	if err != nil || !bytes.Equal(raw, expected) {
		return nil, errors.New("bootstrap_frozen_anchor_identity_invalid")
	}
	return request.Variables, nil
}
