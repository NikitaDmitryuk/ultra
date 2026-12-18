package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"

	manualupdate "github.com/NikitaDmitryuk/ultra/deploy/manual-update"
)

var manualUpdateCommit = regexp.MustCompile(`^(?:[a-f0-9]{40}|[a-f0-9]{64})$`)

type manualUpdateRelease struct {
	Commit                string `json:"commit"`
	SchemaMax             int    `json:"database_schema_max"`
	SourceKind            string `json:"source_kind"`
	SSHDirectHelperSHA256 string `json:"ssh_direct_helper_sha256,omitempty"`
}

type manualUpdateManifest struct {
	Schema int               `json:"schema"`
	ID     string            `json:"id"`
	Role   string            `json:"role"`
	SHA256 map[string]string `json:"sha256"`
}

type manualUpdateStageReceipt struct {
	ID       string               `json:"id"`
	Phase    string               `json:"phase"`
	Offsets  map[string]int       `json:"offsets"`
	SHA256   map[string]string    `json:"sha256"`
	Manifest manualUpdateManifest `json:"manifest"`
}

type manualUpdateNodeCall func(context.Context, []string, []byte, bool) ([]byte, error)

func readManualUpdateRelease(bundle string) (manualUpdateRelease, error) {
	raw, err := os.ReadFile(filepath.Join(bundle, "release.json"))
	var release manualUpdateRelease
	if err != nil {
		return release, err
	}
	if json.Unmarshal(raw, &release) != nil || !manualUpdateCommit.MatchString(release.Commit) ||
		release.SchemaMax < 1 || release.SchemaMax > 10000 ||
		(release.SourceKind != "" && release.SourceKind != "worktree") ||
		(release.SSHDirectHelperSHA256 != "" && !regexp.MustCompile(`^[a-f0-9]{64}$`).MatchString(release.SSHDirectHelperSHA256)) {
		return release, errors.New("invalid manual-update release metadata")
	}
	return release, nil
}

func readManualUpdateStage(bundle, arch, role string, release manualUpdateRelease) (manualUpdateManifest, map[string][]byte, error) {
	var manifest manualUpdateManifest
	if (arch != "amd64" && arch != "arm64") || (role != "bridge" && role != "exit") {
		return manifest, nil, errors.New("unsupported update architecture or role")
	}
	dir := filepath.Join(bundle, arch, role)
	raw, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		return manifest, nil, err
	}
	names := []string{"ultra-relay"}
	if role == "bridge" {
		names = append(names, "ultra-bot", "ultra-install")
	}
	if json.Unmarshal(raw, &manifest) != nil || manifest.Schema != 1 || manifest.ID != release.Commit ||
		manifest.Role != role || len(manifest.SHA256) != len(names) {
		return manifest, nil, errors.New("manual-update manifest differs from release or target role")
	}
	files := map[string][]byte{"activate.py": manualupdate.Activate}
	for _, name := range names {
		path := filepath.Join(dir, name)
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > 128<<20 {
			return manifest, nil, fmt.Errorf("invalid update binary %s", name)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return manifest, nil, err
		}
		if digestManualUpdate(data) != manifest.SHA256[name] {
			return manifest, nil, fmt.Errorf("update binary %s checksum mismatch", name)
		}
		files[name] = data
	}
	return manifest, files, nil
}

func digestManualUpdate(data []byte) string {
	digest := sha256.Sum256(data)
	return hex.EncodeToString(digest[:])
}

func stageManualUpdate(ctx context.Context, call manualUpdateNodeCall, manifest manualUpdateManifest, files map[string][]byte) error {
	prefix := manualUpdateEncodedProgram(manualupdate.Stage)
	invoke := func(action string, input []byte, mutate bool, args ...string) (manualUpdateStageReceipt, error) {
		command := append(append([]string(nil), prefix...), action, "--id", manifest.ID)
		raw, err := call(ctx, append(command, args...), input, mutate)
		var receipt manualUpdateStageReceipt
		if err != nil {
			return receipt, err
		}
		if json.Unmarshal(raw, &receipt) != nil || receipt.ID != manifest.ID ||
			receipt.Manifest.ID != manifest.ID || receipt.Manifest.Role != manifest.Role ||
			receipt.Manifest.Schema != manifest.Schema || len(receipt.Manifest.SHA256) != len(manifest.SHA256) {
			return receipt, errors.New("invalid stage receipt")
		}
		for name, digest := range manifest.SHA256 {
			if receipt.Manifest.SHA256[name] != digest {
				return receipt, errors.New("stage receipt manifest mismatch")
			}
		}
		return receipt, nil
	}
	shaJSON, err := json.Marshal(manifest.SHA256)
	if err != nil {
		return err
	}
	receipt, err := invoke("begin", nil, true, "--role", manifest.Role, "--sha256", string(shaJSON))
	if err != nil {
		return err
	}
	for _, name := range []string{"ultra-relay", "ultra-bot", "ultra-install", "activate.py"} {
		data, ok := files[name]
		if !ok {
			continue
		}
		if receipt.Phase == "sealed" {
			if receipt.SHA256[name] != digestManualUpdate(data) {
				return errors.New("sealed stage checksum mismatch")
			}
			continue
		}
		offset := receipt.Offsets[name]
		if offset < 0 || offset > len(data) {
			return errors.New("invalid upload offset")
		}
		noProgress := 0
		for offset < len(data) {
			end := min(len(data), offset+(2<<20))
			receipt, err = invoke("append", data[offset:end], true,
				"--name", name, "--offset", strconv.Itoa(offset), "--length", strconv.Itoa(end-offset))
			if err != nil {
				// Read the durable offset instead of replaying a possibly
				// committed chunk after a lost SSH response.
				receipt, err = invoke("query", nil, false)
				if err != nil {
					return err
				}
			}
			next := receipt.Offsets[name]
			if next < offset || next > end {
				return errors.New("remote upload offset diverged from submitted bytes")
			}
			if next == offset {
				noProgress++
				if noProgress == 3 {
					return errors.New("upload made no progress after three verified attempts")
				}
				if err := replacementPingPollPause(ctx); err != nil {
					return err
				}
			} else {
				noProgress = 0
			}
			offset = next
		}
	}
	receipt, err = invoke("seal", nil, true, "--activate-sha256", digestManualUpdate(files["activate.py"]))
	if err != nil {
		submitErr := err
		receipt, err = invoke("query", nil, false)
		if err != nil || receipt.Phase != "sealed" {
			return errors.Join(submitErr, err)
		}
	}
	if receipt.Phase != "sealed" {
		return errors.New("stage sealing not confirmed")
	}
	for name, data := range files {
		if receipt.SHA256[name] != digestManualUpdate(data) {
			return errors.New("sealed stage checksum mismatch")
		}
	}
	return nil
}
