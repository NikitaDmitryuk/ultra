package cloudinstall

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/NikitaDmitryuk/ultra/internal/cloud"
	"github.com/NikitaDmitryuk/ultra/internal/db"
	"github.com/NikitaDmitryuk/ultra/internal/deployansible"
	"github.com/NikitaDmitryuk/ultra/internal/exits"
)

func TestGamingInstanceOwnership(t *testing.T) {
	owner := cloud.Operation{ID: "op", InstanceID: "instance", FirewallID: "firewall"}
	node := exits.Node{Address: "192.0.2.10"}
	instance := cloud.Instance{
		ID: owner.InstanceID, FirewallID: owner.FirewallID, IP: node.Address, Status: "active",
		Tags: []string{"ultra-operation-op", "ultra"},
	}
	if !gamingInstanceMatches(owner, node, instance) {
		t.Fatal("confirmed provider target was rejected")
	}
	for name, update := range map[string]func(*cloud.Instance){
		"instance": func(target *cloud.Instance) { target.ID = "other" },
		"firewall": func(target *cloud.Instance) { target.FirewallID = "other" },
		"address":  func(target *cloud.Instance) { target.IP = "192.0.2.11" },
		"status":   func(target *cloud.Instance) { target.Status = "pending" },
		"tags":     func(target *cloud.Instance) { target.Tags = []string{"ultra", "ultra-operation-other"} },
	} {
		t.Run(name, func(t *testing.T) {
			target := instance
			update(&target)
			if gamingInstanceMatches(owner, node, target) {
				t.Fatal("ambiguous provider target was accepted")
			}
		})
	}
}

type gamingConfigReceipt struct {
	state       deployansible.ConfigurationState
	submissions int
}

func (c *gamingConfigReceipt) Ready(context.Context) error       { return nil }
func (c *gamingConfigReceipt) GamingReady(context.Context) error { return nil }

func (c *gamingConfigReceipt) ConfigureExit(context.Context, string, string, deployansible.ExitRequest) (deployansible.Result, error) {
	return deployansible.Result{}, errors.New("unexpected synchronous submit")
}

func (c *gamingConfigReceipt) ConfigurationSettled(context.Context, string) (deployansible.ConfigurationState, deployansible.Result) {
	return c.state, deployansible.Result{}
}

func (c *gamingConfigReceipt) SubmitExitConfiguration(
	context.Context,
	string,
	string,
	deployansible.ExitRequest,
) (deployansible.ConfigurationState, deployansible.Result) {
	c.submissions++
	return deployansible.ConfigurationUnknown, deployansible.Result{}
}

func TestGamingJobFencesSupersedingGenerationAcrossWorkerRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gaming-job.json")
	accepted := gamingJob{
		ID: "10000000-0000-4000-8000-000000000001", LocationID: "10000000-0000-4000-8000-000000000002",
		Generation: 1, Enabled: true, Target: strings.Repeat("a", 64),
	}
	if err := saveGamingJob(path, accepted); err != nil {
		t.Fatal(err)
	}
	for _, state := range []deployansible.ConfigurationState{deployansible.ConfigurationUnknown, deployansible.ConfigurationPending} {
		configurer := &gamingConfigReceipt{state: state}
		p := &Provisioner{Configurer: configurer}
		err := p.applyGamingExitJob(context.Background(),
			db.GamingOperation{LocationID: accepted.LocationID, Generation: 2},
			cloud.Operation{}, path, deployansible.ExitRequest{})
		if !errors.Is(err, errGamingJobPending) || configurer.submissions != 0 {
			t.Fatalf("superseding worker dispatched against unresolved receipt %q", state)
		}
		job, err := readGamingJob(path)
		if err != nil || job != accepted {
			t.Fatalf("persistent job changed across restart, error %v", err)
		}
	}
}

func TestGamingJobsFenceTopologyFromControllerReceipts(t *testing.T) {
	root := t.TempDir()
	directory := filepath.Join(root, "10000000-0000-4000-8000-000000000003")
	if err := os.Mkdir(directory, 0700); err != nil {
		t.Fatal(err)
	}
	job := gamingJob{
		ID: "10000000-0000-4000-8000-000000000001", LocationID: "10000000-0000-4000-8000-000000000002",
		Generation: 1, Enabled: true, Target: strings.Repeat("a", 64),
	}
	if err := saveGamingJob(filepath.Join(directory, "gaming-job.json"), job); err != nil {
		t.Fatal(err)
	}
	for state, pending := range map[deployansible.ConfigurationState]bool{
		deployansible.ConfigurationUnknown: true, deployansible.ConfigurationPending: true,
		deployansible.ConfigurationMissing: false, deployansible.ConfigurationSucceeded: false, deployansible.ConfigurationFailed: false,
	} {
		configurer := &gamingConfigReceipt{state: state}
		p := &Provisioner{Configurer: configurer, StateDir: root}
		err := p.GamingJobsSettled(t.Context())
		if pending && !errors.Is(err, errGamingJobPending) || !pending && err != nil || configurer.submissions != 0 {
			t.Fatalf("controller state %q returned error %v and submitted %d jobs", state, err, configurer.submissions)
		}
	}
}

func TestGamingJobConfirmsCertPinBeforeAcceptingControllerReceipt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gaming-job.json")
	job := gamingJob{
		ID: "10000000-0000-4000-8000-000000000001", LocationID: "10000000-0000-4000-8000-000000000002",
		Generation: 2, Enabled: false, Target: strings.Repeat("a", 64),
	}
	if err := saveGamingJob(path, job); err != nil {
		t.Fatal(err)
	}
	expected := strings.Repeat("a", 64)
	receipt := deployansible.Result{CertPin: expected}
	if err := gamingJobResult(path, deployansible.ConfigurationSucceeded, receipt, expected); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal("a confirmed receipt must persist until the database phase advances")
	}
	if err := gamingJobResult(path, deployansible.ConfigurationSucceeded, deployansible.Result{}, expected); err == nil {
		t.Fatal("a mismatched receipt confirmed the operation")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("a settled invalid result blocked a fresh attempt")
	}
}
