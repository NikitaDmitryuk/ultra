package cloudinstall

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"time"

	"github.com/NikitaDmitryuk/ultra/internal/cloud"
	"github.com/NikitaDmitryuk/ultra/internal/db"
	"github.com/NikitaDmitryuk/ultra/internal/deployansible"
	"github.com/NikitaDmitryuk/ultra/internal/exits"
	"github.com/google/uuid"
)

type gamingConfigurer interface {
	GamingReady(context.Context) error
	ConfigurationSettled(context.Context, string) (deployansible.ConfigurationState, deployansible.Result)
	SubmitExitConfiguration(
		context.Context,
		string,
		string,
		deployansible.ExitRequest,
	) (deployansible.ConfigurationState, deployansible.Result)
}

type gamingJob struct {
	ID         string `json:"id"`
	LocationID string `json:"location_id"`
	Generation int64  `json:"generation"`
	Enabled    bool   `json:"enabled"`
	Target     string `json:"target_sha256"`
}

var errGamingJobPending = errors.New("gaming controller job pending")

// GamingJobsSettled guards topology changes against asynchronous controller
// jobs. Callers hold their topology or cloud lock while checking and mutating.
func (p *Provisioner) GamingJobsSettled(ctx context.Context) error {
	entries, err := os.ReadDir(p.StateDir)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return cloud.ErrUnavailable
	}
	for _, entry := range entries {
		if !entry.IsDir() || !canonicalGamingUUID(entry.Name()) {
			continue
		}
		job, err := readGamingJob(filepath.Join(p.StateDir, entry.Name(), "gaming-job.json"))
		if err != nil {
			return cloud.ErrUnavailable
		}
		if job.ID == "" {
			continue
		}
		configurer, ok := p.Configurer.(gamingConfigurer)
		if !ok {
			return cloud.ErrUnavailable
		}
		state, _ := configurer.ConfigurationSettled(ctx, job.ID)
		switch state {
		case deployansible.ConfigurationMissing, deployansible.ConfigurationSucceeded, deployansible.ConfigurationFailed:
		default:
			return errGamingJobPending
		}
	}
	return nil
}

// GamingToggleSupported checks the local ownership and trust material. The
// worker additionally verifies the live provider and remote identities.
func (p *Provisioner) GamingToggleSupported(ctx context.Context, op db.GamingOperation) bool {
	if p == nil || p.DB == nil || p.API == nil || p.Apply == nil || p.Bridge == nil {
		return false
	}
	configurer, ok := p.Configurer.(gamingConfigurer)
	if !ok {
		return false
	}
	if !op.DesiredEnabled && op.Generation == op.AppliedGeneration && !p.GamingReady() {
		return false
	}
	_, _, _, err := p.gamingTarget(ctx, op)
	return err == nil && configurer.GamingReady(ctx) == nil
}

// RunGaming recovers pending operations on each pass. The topology and cloud
// worker locks use the same order as provisioning and retirement.
func (p *Provisioner) RunGaming(ctx context.Context, lockTopology func(context.Context) (func(), error), log *slog.Logger) {
	if log == nil {
		log = slog.Default()
	}
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	var lastCode db.GamingErrorCode
	for {
		code := p.stepGaming(ctx, lockTopology)
		if ctx.Err() != nil {
			return
		}
		if code != "" && code != lastCode {
			log.Warn("gaming worker step failed", "code", code)
		}
		lastCode = code
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (p *Provisioner) stepGaming(ctx context.Context, lockTopology func(context.Context) (func(), error)) db.GamingErrorCode {
	ops, err := p.Routes.PendingGamingOperations(ctx)
	if err != nil {
		return db.GamingInternalError
	}
	var code db.GamingErrorCode
	for _, op := range ops {
		if ctx.Err() != nil {
			break
		}
		if failure := p.stepGamingLocation(ctx, lockTopology, op); failure != "" {
			code = failure
		}
	}
	return code
}

func (p *Provisioner) stepGamingLocation(
	ctx context.Context,
	lockTopology func(context.Context) (func(), error),
	op db.GamingOperation,
) db.GamingErrorCode {
	if op.Phase == db.GamingProvisioning {
		return p.recoverProvisionedGaming(ctx, lockTopology, op)
	}
	unlockTopology, err := lockTopology(ctx)
	if err != nil {
		return db.GamingInternalError
	}
	defer unlockTopology()
	unlockCloud, err := db.NewCloudRepo(p.DB).Lock(ctx)
	if err != nil {
		return db.GamingInternalError
	}
	defer unlockCloud()
	if err := p.Configurer.Ready(ctx); err != nil {
		return db.GamingInternalError
	}
	if err := p.checkGamingPhase(ctx, op); err != nil {
		return gamingTransitionCode(err)
	}
	switch op.Phase {
	case db.GamingExitPending, db.GamingCleanupPending:
		return p.stepGamingExit(ctx, op)
	case db.GamingBridgePending:
		if err := p.Apply(ctx); err != nil {
			return p.failGaming(ctx, op, db.GamingBridgeApplyFailed)
		}
		if err := p.checkGamingPhase(ctx, op); err != nil {
			return gamingTransitionCode(err)
		}
		if !op.DesiredEnabled {
			_, err := p.Routes.AcknowledgeGamingRevocation(ctx, op.LocationID, op.Generation)
			return gamingTransitionCode(err)
		}
		_, err := p.Routes.CompleteGaming(ctx, op.LocationID, op.Generation)
		return gamingTransitionCode(err)
	default:
		return db.GamingInternalError
	}
}

func (p *Provisioner) recoverProvisionedGaming(
	ctx context.Context,
	lockTopology func(context.Context) (func(), error),
	op db.GamingOperation,
) db.GamingErrorCode {
	owner, node, _, err := p.gamingTarget(ctx, op)
	if err != nil || !owner.Offer.GamingEnabled || !p.GamingReady() {
		return db.GamingInternalError
	}
	instance, err := p.API.Get(ctx, owner.InstanceID)
	if err != nil || !gamingInstanceMatches(owner, node, instance) {
		return db.GamingExitVerifyFailed
	}
	if err := p.API.CheckGamingFirewall(ctx, owner.FirewallID, p.BridgeIP, node.Port); err != nil {
		return db.GamingExitVerifyFailed
	}
	if err := p.Verify(ctx, &owner, instance); err != nil {
		return db.GamingExitVerifyFailed
	}
	unlockTopology, err := lockTopology(ctx)
	if err != nil {
		return gamingTransitionCode(err)
	}
	defer unlockTopology()
	unlockCloud, err := db.NewCloudRepo(p.DB).Lock(ctx)
	if err != nil {
		return gamingTransitionCode(err)
	}
	defer unlockCloud()
	if err := p.Configurer.Ready(ctx); err != nil {
		return db.GamingInternalError
	}
	if err := p.checkGamingPhase(ctx, op); err != nil {
		return gamingTransitionCode(err)
	}
	current, currentNode, _, err := p.gamingTarget(ctx, op)
	if err != nil || !current.Offer.GamingEnabled || !gamingInstanceMatches(current, currentNode, instance) || currentNode != node ||
		current.InstallAttempt != owner.InstallAttempt {
		return db.GamingInternalError
	}
	if err := p.Apply(ctx); err != nil {
		return db.GamingBridgeApplyFailed
	}
	_, err = p.Routes.CompleteGaming(ctx, op.LocationID, op.Generation)
	if err == nil {
		err = p.Refresh(ctx)
	}
	return gamingTransitionCode(err)
}

func (p *Provisioner) stepGamingExit(ctx context.Context, op db.GamingOperation) db.GamingErrorCode {
	failure := db.GamingExitCleanupFailed
	if op.DesiredEnabled {
		failure = db.GamingExitApplyFailed
		if !p.GamingReady() {
			return p.failGaming(ctx, op, failure)
		}
	}
	cloudOp, node, request, err := p.gamingTarget(ctx, op)
	if err != nil {
		return p.failGaming(ctx, op, failure)
	}
	instance, err := p.API.Get(ctx, cloudOp.InstanceID)
	if err != nil || !gamingInstanceMatches(cloudOp, node, instance) {
		return p.failGaming(ctx, op, failure)
	}
	if op.DesiredEnabled {
		if err := p.API.CheckGamingFirewall(ctx, cloudOp.FirewallID, p.BridgeIP, node.Port); err != nil {
			return p.failGaming(ctx, op, failure)
		}
	}
	jobPath := filepath.Join(p.StateDir, cloudOp.ID, "gaming-job.json")
	if err := p.applyGamingExitJob(ctx, op, cloudOp, jobPath, request); err != nil {
		if errors.Is(err, errGamingJobPending) {
			return ""
		}
		if code := gamingTransitionCode(err); code == "" {
			return ""
		}
		return p.failGaming(ctx, op, failure)
	}
	if err := p.checkGamingPhase(ctx, op); err != nil {
		return gamingTransitionCode(err)
	}
	if err := p.API.SetGamingFirewall(ctx, cloudOp.FirewallID, p.BridgeIP, node.Port, op.DesiredEnabled); err != nil {
		return p.failGaming(ctx, op, failure)
	}
	if op.DesiredEnabled {
		probe := cloudOp
		probe.Offer.GamingEnabled = true
		if err := p.Verify(ctx, &probe, instance); err != nil {
			return p.failGaming(ctx, op, db.GamingExitVerifyFailed)
		}
	}
	if err := p.checkGamingPhase(ctx, op); err != nil {
		return gamingTransitionCode(err)
	}
	if op.DesiredEnabled {
		_, err = p.Routes.StageGamingCredentials(ctx, op.LocationID, op.Generation)
	} else {
		_, err = p.Routes.CompleteGaming(ctx, op.LocationID, op.Generation)
	}
	if err != nil {
		return gamingTransitionCode(err)
	}
	if err := removeGamingJob(jobPath); err != nil {
		return db.GamingInternalError
	}
	return ""
}

func (p *Provisioner) checkGamingPhase(ctx context.Context, op db.GamingOperation) error {
	current, err := p.Routes.GamingOperationByExit(ctx, op.ExitID)
	if err != nil {
		return err
	}
	if current.LocationID != op.LocationID || current.Generation != op.Generation ||
		current.Phase != op.Phase || current.State != op.State ||
		current.DesiredEnabled != op.DesiredEnabled || !current.OrdinaryApplied {
		return db.ErrGamingGenerationConflict
	}
	return nil
}

func gamingTransitionCode(err error) db.GamingErrorCode {
	if err == nil || errors.Is(err, db.ErrGamingGenerationConflict) || errors.Is(err, db.ErrGamingLocationUnavailable) ||
		errors.Is(err, db.ErrGamingOperationState) || errors.Is(err, context.Canceled) {
		return ""
	}
	return db.GamingInternalError
}

func (p *Provisioner) failGaming(ctx context.Context, op db.GamingOperation, code db.GamingErrorCode) db.GamingErrorCode {
	if err := p.checkGamingPhase(ctx, op); err != nil {
		return gamingTransitionCode(err)
	}
	if _, err := p.Routes.FailGaming(ctx, op.LocationID, op.Generation, code); err != nil {
		return gamingTransitionCode(err)
	}
	return code
}

func (p *Provisioner) gamingTarget(
	ctx context.Context,
	op db.GamingOperation,
) (cloud.Operation, exits.Node, deployansible.ExitRequest, error) {
	var request deployansible.ExitRequest
	var node exits.Node
	if !op.OrdinaryApplied || !canonicalGamingUUID(op.ExitID) {
		return cloud.Operation{}, node, request, cloud.ErrConflict
	}
	owner, err := db.NewCloudRepo(p.DB).Get(ctx, op.ExitID)
	if err != nil || owner.ID != op.ExitID || owner.ExitID != op.ExitID || owner.State != "ready" || owner.Phase != "ready" ||
		owner.InstanceID == "" || owner.FirewallID == "" || owner.ReinstallTarget != "" || owner.ReinstallJobID != "" ||
		owner.RetirementTarget != "" || owner.ServesSubscriptionIngress {
		return owner, node, request, cloud.ErrConflict
	}
	repository := db.NewExitNodeRepo(p.DB)
	node, err = repository.Get(ctx, op.ExitID)
	if err != nil || node.ID != op.ExitID || !node.Enabled || !canonicalGamingUUID(node.TunnelUUID) ||
		net.ParseIP(node.Address).To4() == nil || net.ParseIP(node.Address).Equal(net.ParseIP(p.BridgeIP)) {
		return owner, node, request, cloud.ErrConflict
	}
	// The operation's SSH host pin must already exist. Never bootstrap trust
	// for an address that is already serving subscriber traffic.
	directory := filepath.Join(p.StateDir, owner.ID)
	info, err := os.Lstat(directory)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return owner, node, request, cloud.ErrConflict
	}
	digest := sha256.Sum256([]byte(node.TunnelUUID))
	request = deployansible.ExitRequest{
		Host: node.Address, User: "root", Identity: p.Identity, KnownHosts: filepath.Join(directory, "known_hosts"),
		BridgeIPv4: p.BridgeIP,
		Gaming: &deployansible.ExitGaming{
			TunnelUUIDSHA256: hex.EncodeToString(digest[:]),
			CertPin:          node.PinnedPeerCertSHA256,
			Port:             node.Port,
			Enabled:          op.DesiredEnabled,
		},
	}
	return owner, node, request, request.Validate()
}

func canonicalGamingUUID(value string) bool {
	id, err := uuid.Parse(value)
	return err == nil && id != uuid.Nil && id.String() == value
}

func gamingInstanceMatches(op cloud.Operation, node exits.Node, instance cloud.Instance) bool {
	nodeIP, instanceIP := net.ParseIP(node.Address).To4(), net.ParseIP(instance.IP).To4()
	if op.InstanceID == "" || op.FirewallID == "" || instance.ID != op.InstanceID || instance.FirewallID != op.FirewallID ||
		nodeIP == nil || !nodeIP.Equal(instanceIP) || instance.Status != "active" ||
		len(instance.Tags) != 2 {
		return false
	}
	tag := "ultra-operation-" + op.ID
	return (instance.Tags[0] == "ultra" && instance.Tags[1] == tag) ||
		(instance.Tags[1] == "ultra" && instance.Tags[0] == tag)
}

func (p *Provisioner) applyGamingExitJob(
	ctx context.Context,
	op db.GamingOperation,
	owner cloud.Operation,
	path string,
	request deployansible.ExitRequest,
) error {
	configurer, ok := p.Configurer.(gamingConfigurer)
	if !ok {
		return cloud.ErrUnavailable
	}
	job, err := readGamingJob(path)
	if err != nil {
		return err
	}
	binding, err := json.Marshal(struct {
		InstanceID, FirewallID string
		Request                deployansible.ExitRequest
	}{owner.InstanceID, owner.FirewallID, request})
	if err != nil {
		return err
	}
	digest := sha256.Sum256(binding)
	target := hex.EncodeToString(digest[:])
	if job.ID != "" {
		state, result := configurer.ConfigurationSettled(ctx, job.ID)
		if state == deployansible.ConfigurationUnknown || state == deployansible.ConfigurationPending {
			return errGamingJobPending
		}
		if job.LocationID != op.LocationID || job.Generation != op.Generation || job.Enabled != op.DesiredEnabled ||
			job.Target != target {
			// A superseded controller execution must drain before there can be a
			// new job for this exit, even if the relay has restarted.
			if err := removeGamingJob(path); err != nil {
				return err
			}
			job = gamingJob{}
		} else if state != deployansible.ConfigurationMissing {
			return gamingJobResult(path, state, result, request.Gaming.CertPin)
		}
	}
	if err := p.checkGamingPhase(ctx, op); err != nil {
		return err
	}
	if err := configurer.GamingReady(ctx); err != nil {
		return cloud.ErrUnavailable
	}
	if job.ID == "" {
		job = gamingJob{
			ID: uuid.NewString(), LocationID: op.LocationID, Generation: op.Generation,
			Enabled: op.DesiredEnabled, Target: target,
		}
		if err := saveGamingJob(path, job); err != nil {
			return err
		}
	}
	state, result := configurer.SubmitExitConfiguration(ctx, job.ID, p.Binary, request)
	return gamingJobResult(path, state, result, request.Gaming.CertPin)
}

func gamingJobResult(path string, state deployansible.ConfigurationState, result deployansible.Result, pin string) error {
	switch state {
	case deployansible.ConfigurationSucceeded:
		if result.CertPin == pin {
			return nil
		}
	case deployansible.ConfigurationFailed:
	default:
		return errGamingJobPending
	}
	if err := removeGamingJob(path); err != nil {
		return err
	}
	return cloud.ErrConflict
}

func readGamingJob(path string) (gamingJob, error) {
	var job gamingJob
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return job, nil
	}
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > 4096 {
		return job, cloud.ErrConflict
	}
	raw, err := os.ReadFile(path)
	if err != nil || json.Unmarshal(raw, &job) != nil || job.Generation < 0 ||
		!canonicalGamingUUID(job.ID) || !canonicalGamingUUID(job.LocationID) {
		return gamingJob{}, cloud.ErrConflict
	}
	if digest, err := hex.DecodeString(job.Target); err != nil || len(digest) != sha256.Size {
		return gamingJob{}, cloud.ErrConflict
	}
	return job, nil
}

func saveGamingJob(path string, job gamingJob) error {
	directory := filepath.Dir(path)
	file, err := os.CreateTemp(directory, ".gaming-job-")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name()) //nolint:errcheck
	err = json.NewEncoder(file).Encode(job)
	if err == nil {
		err = file.Sync()
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err := os.Rename(file.Name(), path); err != nil {
		return err
	}
	return syncGamingDirectory(directory)
}

func removeGamingJob(path string) error {
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	return syncGamingDirectory(filepath.Dir(path))
}

func syncGamingDirectory(path string) error {
	directory, err := os.Open(path)
	if err != nil {
		return err
	}
	defer directory.Close() //nolint:errcheck
	return directory.Sync()
}
