package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/NikitaDmitryuk/ultra/internal/deployansible"
	"github.com/NikitaDmitryuk/ultra/internal/installplan"
)

func bootstrapAgeReleaseFixture(t *testing.T, root string) *installplan.InstallPlan {
	t.Helper()
	files, _, _ := githubFixture(t)
	var raw bytes.Buffer
	zipped := gzip.NewWriter(&raw)
	archive := tar.NewWriter(zipped)
	for _, architecture := range []string{"amd64", "arm64"} {
		payload := []byte(architecture + " initial age fixture")
		if err := archive.WriteHeader(&tar.Header{Name: "roles/age/files/age-v1.4.0-linux-" + architecture + ".tar.gz", Size: int64(len(payload)), Mode: 0600}); err != nil {
			t.Fatal(err)
		}
		if _, err := archive.Write(payload); err != nil {
			t.Fatal(err)
		}
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zipped.Close(); err != nil {
		t.Fatal(err)
	}
	files["ultra-ansible.tar.gz"] = raw.Bytes()
	var manifest map[string]any
	if err := json.Unmarshal(files["release-manifest.json"], &manifest); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw.Bytes())
	for _, value := range manifest["assets"].([]any) {
		asset := value.(map[string]any)
		if asset["name"] == "ultra-ansible.tar.gz" {
			asset["size"] = len(raw.Bytes())
			asset["sha256"] = hex.EncodeToString(sum[:])
		}
	}
	var err error
	files["release-manifest.json"], err = json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	release := retentionReleaseFixture(t, root, "v2.5.0", files)
	return &installplan.InstallPlan{Automation: &installplan.AutomationConfig{ReleaseDir: release, Version: "v2.5.0"}}
}

func TestInitialBootstrapComponentsExportManifestVerifiedAge(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 unavailable")
	}
	root := githubPrivateStage(t)
	p := bootstrapAgeReleaseFixture(t, root)
	vars, err := bootstrapApplyVariables(p, root)
	if err != nil {
		t.Fatal(err)
	}
	directory := filepath.Join(root, "attempt")
	if err := os.Mkdir(directory, 0700); err != nil {
		t.Fatal(err)
	}
	inventory := map[string]any{
		"all": map[string]any{"children": map[string]any{"exits": map[string]any{"hosts": map[string]any{"exit_0": map[string]any{}}}}},
	}
	stub := filepath.Join(root, "ansible-playbook")
	source := "#!" + python + `
import json,pathlib,sys
job=pathlib.Path(sys.argv[-1][1:]).parent
meta=json.loads((job/'job.json').read_text())
v=json.loads((job/'variables.json').read_text())
assert v['ultra_ansible_bundle_source'] and len(v['ultra_ansible_bundle_sha256'])==64
for arch in ('amd64','arm64'):
    assert (job/'bundle/roles/age/files'/('age-v1.4.0-linux-'+arch+'.tar.gz')).read_text()==arch+' initial age fixture'
r={'verified':True}
if meta['operation']=='bootstrap-exit':r.update(exit_host=v['ultra_bootstrap_exit_host'],cert_pin='a'*64)
f=job/'result.json';f.write_text(json.dumps(r));f.chmod(0o600)
`
	if err := os.WriteFile(stub, []byte(source), 0700); err != nil {
		t.Fatal(err)
	}
	ctx, release, err := deployansible.WithOperationLock(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	for _, generation := range []int{1, 1, 2} {
		if generation == 2 {
			// Every newly prepared downstream stage must clone the authenticated
			// anchor even after the operator release cache has been reclaimed.
			if err := os.Chmod(p.Automation.ReleaseDir, 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(vars["ultra_ansible_bundle_source"].(string)); err != nil {
				t.Fatal(err)
			}
		}
		if err := runBootstrapComponents(ctx, inventory, vars, directory, generation, python, stub); err != nil {
			t.Fatal(err)
		}
	}
	original, err := os.ReadFile(filepath.Join(directory, "bootstrap-postgres", "request.json"))
	if err != nil {
		t.Fatal(err)
	}
	fresh, err := bootstrapOperationVariables(ctx, &installplan.InstallPlan{}, inventory, directory, root, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := runBootstrapComponents(ctx, inventory, fresh, directory, 1, python, stub); err != nil {
		t.Fatal(err)
	}
	resumed, err := os.ReadFile(filepath.Join(directory, "bootstrap-postgres", "request.json"))
	if err != nil || !bytes.Equal(original, resumed) {
		t.Fatal("frozen anchor identity changed", err)
	}
}

func TestInitialBootstrapRequiresAuthenticatedAgeSource(t *testing.T) {
	if _, err := bootstrapApplyVariables(&installplan.InstallPlan{}, t.TempDir()); err == nil {
		t.Fatal("missing source accepted")
	}
	root := githubPrivateStage(t)
	p := bootstrapAgeReleaseFixture(t, root)
	path := filepath.Join(p.Automation.ReleaseDir, "ultra-ansible.tar.gz")
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("changed release"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := bootstrapApplyVariables(p, root); err == nil {
		t.Fatal("changed source accepted before bootstrap")
	}
}

func TestReservedBootstrapResumesOriginalAnchorVariables(t *testing.T) {
	for _, components := range []bool{false, true} {
		for _, withAge := range []bool{false, true} {
			name := fmt.Sprintf("components=%v/with-age=%v", components, withAge)
			t.Run(name, func(t *testing.T) {
				python, err := exec.LookPath("python3")
				if err != nil {
					t.Skip("python3 unavailable")
				}
				root := githubPrivateStage(t)
				directory, err := beginBootstrapAttempt(root)
				if err != nil {
					t.Fatal(err)
				}
				inventory := map[string]any{
					"all": map[string]any{"children": map[string]any{"exits": map[string]any{"hosts": map[string]any{}}}},
				}
				variables := map[string]any{"ultra_lock_directory": root, "legacy_frozen_marker": "preserved"}
				if withAge {
					p := bootstrapAgeReleaseFixture(t, root)
					variables, err = bootstrapApplyVariables(p, root)
					if err != nil {
						t.Fatal(err)
					}
				}
				operation, stage := "bootstrap", "apply"
				if components {
					operation, stage = "bootstrap-postgres", "bootstrap-postgres"
					mode, _ := json.Marshal(frozenExecution{Schema: 1, BootstrapEngine: "components-v1"})
					if err := os.WriteFile(filepath.Join(directory, "execution-mode.json"), mode, 0600); err != nil {
						t.Fatal(err)
					}
				}
				anchor := filepath.Join(directory, stage)
				stub := filepath.Join(root, "ansible-playbook")
				source := "#!" + python + `
import json,pathlib,sys
job=pathlib.Path(sys.argv[-1][1:]).parent
op=json.loads((job/'job.json').read_text())['operation']
v=json.loads((job/'variables.json').read_text())
root=pathlib.Path(v['ultra_lock_directory'])
with (root/'operations').open('a') as f:f.write(op+'\n')
marker=root/'initial-anchor-failed'
if op in ('bootstrap','bootstrap-postgres') and not marker.exists():
 marker.write_text('1')
 sys.exit(1)
if op=='configure-bot':sys.exit(1)
f=job/'result.json';f.write_text('{"verified":true}');f.chmod(0o600)
`
				if err := os.WriteFile(stub, withNormalAnsibleFailure(source), 0700); err != nil {
					t.Fatal(err)
				}
				ctx, release, err := deployansible.WithOperationLock(context.Background(), root)
				if err != nil {
					t.Fatal(err)
				}
				defer release()
				if _, err := deployansible.RunLocal(ctx, operation, inventory, variables, anchor, python, stub); err == nil {
					t.Fatal("initial anchor failure missing")
				}
				original, err := os.ReadFile(filepath.Join(anchor, "request.json"))
				if err != nil {
					t.Fatal(err)
				}
				// A legacy continuation does not require the current plan's release to be
				// available. The frozen job, rather than a newly derived projection, owns it.
				p := &installplan.InstallPlan{Bot: installplan.BotConfig{Enabled: true}}
				err = applyReservedBootstrap(
					ctx,
					context.Background(),
					p,
					inventory,
					nil,
					directory,
					root,
					root,
					python,
					stub,
					"human",
					release,
				)
				if err == nil {
					t.Fatal("deliberate downstream failure missing")
				}
				calls, readErr := os.ReadFile(filepath.Join(root, "operations"))
				if readErr != nil {
					t.Fatal(readErr)
				}
				if strings.Count(string(calls), operation+"\n") != 2 || !strings.Contains(string(calls), "configure-bot\n") {
					t.Fatalf("original anchor did not resume: %s (%v)", calls, err)
				}
				resumed, readErr := os.ReadFile(filepath.Join(anchor, "request.json"))
				if readErr != nil || !bytes.Equal(original, resumed) {
					t.Fatal("original request changed", readErr)
				}
				frozen, readErr := bootstrapOperationVariables(ctx, p, inventory, directory, root, components)
				if readErr != nil {
					t.Fatal(readErr)
				}
				actual, _ := json.Marshal(frozen)
				expected, _ := json.Marshal(variables)
				if !bytes.Equal(actual, expected) {
					t.Fatal("original base variables changed")
				}
			})
		}
	}
}
