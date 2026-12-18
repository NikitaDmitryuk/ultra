package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"syscall"

	"github.com/NikitaDmitryuk/ultra/internal/config"
)

// The temporary probe may run while the old bridge is still active. Its source
// is the prepared candidate, bound to this exact installer and unchanged active
// spec, rather than a relaxed decoder for legacy production configuration.
func loadPreparedManualUpdateProbeSpec(
	executable, activeSpec, activeRelay, stageRoot string,
	stageUID, serviceUID uint32,
) (*config.Spec, error) {
	fail := errors.New("manual_update_happ_prepared_spec_unavailable")
	stage := filepath.Dir(executable)
	if !filepath.IsAbs(executable) || filepath.Clean(executable) != executable ||
		filepath.Base(executable) != "ultra-install" || filepath.Dir(stage) != stageRoot ||
		!manualUpdateCommit.MatchString(filepath.Base(stage)) {
		return nil, fail
	}
	for _, directory := range []string{stageRoot, stage} {
		info, err := os.Lstat(directory)
		if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
			return nil, fail
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || stat.Uid != stageUID {
			return nil, fail
		}
	}
	readOwned := func(path string, limit int64, ownerUID uint32) ([]byte, error) {
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 || info.Size() < 1 || info.Size() > limit {
			return nil, fail
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || stat.Uid != ownerUID || stat.Nlink != 1 {
			return nil, fail
		}
		data, err := os.ReadFile(path)
		if err != nil || int64(len(data)) > limit {
			return nil, fail
		}
		return data, nil
	}
	read := func(path string, limit int64) ([]byte, error) { return readOwned(path, limit, stageUID) }
	manifestRaw, err := read(filepath.Join(stage, "manifest.json"), 1<<20)
	if err != nil {
		return nil, fail
	}
	var manifest manualUpdateManifest
	if json.Unmarshal(manifestRaw, &manifest) != nil || manifest.Schema != 1 ||
		manifest.Role != "bridge" || manifest.ID != filepath.Base(stage) || len(manifest.SHA256) != 3 ||
		manifest.SHA256["ultra-relay"] == "" || manifest.SHA256["ultra-bot"] == "" || manifest.SHA256["ultra-install"] == "" {
		return nil, fail
	}
	stateRaw, err := read(filepath.Join(stage, "state.json"), 1<<20)
	if err != nil {
		return nil, fail
	}
	var state struct {
		Manifest            manualUpdateManifest `json:"manifest"`
		Phase               string               `json:"phase"`
		SpecSHA256          string               `json:"spec_sha256"`
		CandidateSpecSHA256 string               `json:"candidate_spec_sha256"`
	}
	if json.Unmarshal(stateRaw, &state) != nil || (state.Phase != "prepared" && state.Phase != "activated") ||
		!reflect.DeepEqual(state.Manifest, manifest) {
		return nil, fail
	}
	activeDigest := state.SpecSHA256
	if state.Phase == "activated" {
		activeDigest = state.CandidateSpecSHA256
		relay, err := readOwned(activeRelay, 128<<20, stageUID)
		if err != nil || digestManualUpdate(relay) != manifest.SHA256["ultra-relay"] {
			return nil, fail
		}
	}
	installer, err := read(executable, 128<<20)
	if err != nil || digestManualUpdate(installer) != manifest.SHA256["ultra-install"] {
		return nil, fail
	}
	active, err := readOwned(activeSpec, 1<<20, serviceUID)
	if err != nil || digestManualUpdate(active) != activeDigest {
		return nil, fail
	}
	candidatePath := filepath.Join(stage, "candidate-spec.json")
	candidate, err := read(candidatePath, 1<<20)
	if err != nil || digestManualUpdate(candidate) != state.CandidateSpecSHA256 {
		return nil, fail
	}
	spec, err := config.LoadSpec(candidatePath)
	if err != nil || spec.Role != config.RoleBridge || !manualUpdateHappPolicyAvailable(spec) {
		return nil, fail
	}
	// Do not accept a replacement between digest verification and LoadSpec.
	loaded, err := read(candidatePath, 1<<20)
	if err != nil || digestManualUpdate(loaded) != state.CandidateSpecSHA256 {
		return nil, fail
	}
	return spec, nil
}
