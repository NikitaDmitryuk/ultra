package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/NikitaDmitryuk/ultra/internal/config"
)

type preparedProbeFixture struct {
	root, stage, executable, active, activeRelay string
	manifest                                     manualUpdateManifest
	state                                        map[string]any
	stageUID, serviceUID                         uint32
}

func writePreparedProbeJSON(t *testing.T, path string, value any) {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
}

func newPreparedProbeFixture(t *testing.T) preparedProbeFixture {
	t.Helper()
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	f := preparedProbeFixture{
		root: root, stage: filepath.Join(root, strings.Repeat("a", 40)),
		active: filepath.Join(root, "active.json"), activeRelay: filepath.Join(root, "ultra-relay"),
		stageUID: uint32(os.Geteuid()), serviceUID: uint32(os.Geteuid()),
	}
	if err := os.Mkdir(f.stage, 0700); err != nil {
		t.Fatal(err)
	}
	f.executable = filepath.Join(f.stage, "ultra-install")
	if err := os.WriteFile(f.executable, []byte("exact candidate installer"), 0700); err != nil {
		t.Fatal(err)
	}
	// The source is intentionally rejected by the ordinary current decoder.
	if err := os.WriteFile(f.active, []byte(`{"role":"bridge","reality":{"private_key":"fixture"}}`), 0600); err != nil {
		t.Fatal(err)
	}
	// Production's relay spec is service-owned; staged transaction files are
	// root-owned. Under root tests, model that split explicitly.
	if os.Geteuid() == 0 {
		f.serviceUID = 65534
		if err := os.Chown(f.active, int(f.serviceUID), int(f.serviceUID)); err != nil {
			t.Fatal(err)
		}
	}
	candidate := []byte(
		`{"schema_version":1,"role":"bridge","vless_port":8444,"public_host":"bridge.example.net","split_routing":false,"exit_ping":true,"happ_exit_ping":true,"happ_provider_id":"fixture-provider","exit":{"address":"192.0.2.2","port":443,"tunnel_uuid":"fixture"},"splithttp_host":"tunnel.example.net","splithttp_path":"/tunnel","splithttp_tls":{"server_name":"tunnel.example.net"},"primary_xhttp":{"host":"bridge.example.net","path":"/public","server_name":"bridge.example.net","port":443,"backend_port":18080,"published":true}}`,
	)
	if err := os.WriteFile(filepath.Join(f.stage, "candidate-spec.json"), candidate, 0600); err != nil {
		t.Fatal(err)
	}
	relay := []byte("exact candidate relay")
	if err := os.WriteFile(f.activeRelay, []byte("previous relay"), 0700); err != nil {
		t.Fatal(err)
	}
	f.manifest = manualUpdateManifest{Schema: 1, ID: filepath.Base(f.stage), Role: "bridge", SHA256: map[string]string{
		"ultra-install": digestManualUpdate(
			[]byte("exact candidate installer"),
		), "ultra-relay": digestManualUpdate(relay), "ultra-bot": strings.Repeat("c", 64),
	}}
	active, err := os.ReadFile(f.active)
	if err != nil {
		t.Fatal(err)
	}
	f.state = map[string]any{
		"manifest": f.manifest, "phase": "prepared", "spec_sha256": digestManualUpdate(active),
		"candidate_spec_sha256": digestManualUpdate(candidate), "migrate_retired_spec": true,
	}
	writePreparedProbeJSON(t, filepath.Join(f.stage, "manifest.json"), f.manifest)
	writePreparedProbeJSON(t, filepath.Join(f.stage, "state.json"), f.state)
	return f
}

func TestManualUpdatePreparedProbeAcceptsBoundCandidateWhileLegacyBridgeStillRuns(t *testing.T) {
	f := newPreparedProbeFixture(t)
	if _, err := config.LoadSpec(filepath.Join(f.stage, "candidate-spec.json")); err != nil {
		t.Fatalf("candidate fixture invalid: %v", err)
	}
	if _, err := config.LoadSpec(f.active); err == nil {
		t.Fatal("fixture no longer proves strict legacy-source rejection")
	}
	load := func(string) (*config.Spec, error) {
		return loadPreparedManualUpdateProbeSpec(f.executable, f.active, f.activeRelay, f.root, f.stageUID, f.serviceUID)
	}
	var output strings.Builder
	called := false
	err := runManualUpdateHappProbeForSpecWithModeAndProbe(strings.NewReader(`{"id":"fixture-exit"}`), &output, load, true,
		func(_ context.Context, spec *config.Spec, _ replacementPingRoute) error {
			called = true
			if spec.PrimaryXHTTP == nil || spec.PrimaryXHTTP.Path != "/public" || spec.SplithttpHost != "tunnel.example.net" {
				t.Fatal("candidate endpoint identity changed")
			}
			return nil
		})
	if err != nil || !called || !strings.Contains(output.String(), `"verified":true`) {
		t.Fatalf("prepared candidate was not used for isolated probe: called=%t err=%v", called, err)
	}
}

func TestManualUpdatePreparedProbeAcceptsActivatedCandidateAndServiceOwnedSpec(t *testing.T) {
	f := newPreparedProbeFixture(t)
	candidate, err := os.ReadFile(filepath.Join(f.stage, "candidate-spec.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(f.active, candidate, 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(f.activeRelay, []byte("exact candidate relay"), 0700); err != nil {
		t.Fatal(err)
	}
	f.state["phase"] = "activated"
	writePreparedProbeJSON(t, filepath.Join(f.stage, "state.json"), f.state)
	if _, err = loadPreparedManualUpdateProbeSpec(
		f.executable, f.active, f.activeRelay, f.root, f.stageUID, f.serviceUID,
	); err != nil {
		t.Fatalf("activated candidate with service-owned spec rejected: %v", err)
	}
}

func TestManualUpdatePreparedProbeRejectsDriftAndDoesNotFallBack(t *testing.T) {
	for _, kind := range []string{"candidate", "candidate-hash", "source", "installer", "manifest-role", "release-id", "state-manifest", "phase", "relay", "candidate-role", "symlink", "permissions"} {
		t.Run(kind, func(t *testing.T) {
			f := newPreparedProbeFixture(t)
			candidatePath := filepath.Join(f.stage, "candidate-spec.json")
			switch kind {
			case "candidate":
				if err := os.WriteFile(candidatePath, []byte("tampered candidate"), 0600); err != nil {
					t.Fatal(err)
				}
			case "candidate-hash":
				f.state["candidate_spec_sha256"] = strings.Repeat("0", 64)
			case "source":
				if err := os.WriteFile(f.active, []byte("changed live spec"), 0600); err != nil {
					t.Fatal(err)
				}
			case "installer":
				if err := os.WriteFile(f.executable, []byte("different installer"), 0700); err != nil {
					t.Fatal(err)
				}
			case "manifest-role":
				f.manifest.Role = "exit"
			case "release-id":
				f.manifest.ID = strings.Repeat("d", 40)
			case "state-manifest":
				f.state["manifest"] = manualUpdateManifest{Schema: 1, ID: strings.Repeat("e", 40), Role: "bridge"}
			case "phase":
				f.state["phase"] = "activating"
			case "relay":
				f.state["phase"] = "activated"
				candidate, err := os.ReadFile(candidatePath)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(f.active, candidate, 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(f.activeRelay, []byte("wrong candidate relay"), 0700); err != nil {
					t.Fatal(err)
				}
			case "candidate-role":
				raw := []byte(
					`{"schema_version":1,"role":"exit","vless_port":443,"exit_ping":true,"exit":{"tunnel_uuid":"fixture"},"exit_cert":{"cert_file":"/cert","key_file":"/key"}}`,
				)
				if err := os.WriteFile(candidatePath, raw, 0600); err != nil {
					t.Fatal(err)
				}
				f.state["candidate_spec_sha256"] = digestManualUpdate(raw)
			case "symlink":
				if err := os.Remove(candidatePath); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(f.active, candidatePath); err != nil {
					t.Fatal(err)
				}
			case "permissions":
				if err := os.Chmod(candidatePath, 0660); err != nil {
					t.Fatal(err)
				}
			}
			writePreparedProbeJSON(t, filepath.Join(f.stage, "manifest.json"), f.manifest)
			writePreparedProbeJSON(t, filepath.Join(f.stage, "state.json"), f.state)
			load := func(string) (*config.Spec, error) {
				return loadPreparedManualUpdateProbeSpec(f.executable, f.active, f.activeRelay, f.root, f.stageUID, f.serviceUID)
			}
			called := false
			err := runManualUpdateHappProbeForSpecWithModeAndProbe(
				strings.NewReader(`{"id":"fixture-exit"}`),
				&strings.Builder{},
				load,
				true,
				func(context.Context, *config.Spec, replacementPingRoute) error { called = true; return nil },
			)
			if err == nil || called {
				t.Fatalf("unverified prepared spec executed a probe or fell back: called=%t err=%v", called, err)
			}
		})
	}
}
