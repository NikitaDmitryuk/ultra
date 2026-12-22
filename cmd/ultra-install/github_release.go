package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
)

const githubMetadataLimit int64 = 2 << 20
const githubAssetLimit int64 = 512 << 20
const githubBundleLimit int64 = 2 << 30

var githubAssetName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*$`)
var githubSHA = regexp.MustCompile(`^[a-f0-9]{64}$`)
var stableReleaseTag = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+$`)

// Directory inodes are locks; no lockfiles can leak or alter signed inventories.
// The cache inode gates open+flock, publication, and unlink so an opener cannot
// lease a deleted/replaced inode. Lease holders and Close never retain the gate.
// Bundle locks are nonblocking under the gate to avoid lock-order deadlocks.
func lockReleaseCacheGate(cache string) (*os.File, error) {
	if err := operatorPrivate(cache, true); err != nil {
		return nil, err
	}
	return lockReleaseDirectory(cache, syscall.LOCK_EX)
}
func lockReleaseDirectory(path string, operation int) (*os.File, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), path)
	fail := func(err error) (*os.File, error) { _ = file.Close(); return nil, err }
	info, err := file.Stat()
	if err != nil {
		return fail(err)
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != uint32(os.Geteuid()) || info.Mode().Perm()&0077 != 0 {
		return fail(errors.New("unsafe release cache lock directory"))
	}
	if err := syscall.Flock(fd, operation); err != nil {
		return fail(err)
	}
	current, err := os.Lstat(path)
	if err != nil {
		return fail(err)
	}
	if !os.SameFile(info, current) {
		return fail(errors.New("release cache directory changed during locking"))
	}
	return file, nil
}

func verifySignedAutomationRelease(directory, publicKey, signer string) (*automationRelease, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	info, err := os.Lstat(directory)
	if err != nil || !info.IsDir() {
		return nil, errors.New("local release directory unavailable or unsafe")
	}
	manifest, err := signedReleaseMetadata(ctx, directory, publicKey, signer)
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(directory)
	if err != nil {
		return nil, err
	}
	if len(entries) != len(manifest.Assets)+3 {
		return nil, errors.New("unexpected local release inventory")
	}
	expected := map[string]bool{"release-manifest.json": true, "release-manifest.json.minisig": true, "checksums.txt.minisig": true}
	for _, asset := range manifest.Assets {
		expected[asset.Name] = true
	}
	for _, entry := range entries {
		if !expected[entry.Name()] {
			return nil, errors.New("unexpected local release asset")
		}
	}
	return verifyAutomationRelease(directory, manifest.Version)
}

func signedReleaseMetadata(ctx context.Context, directory, key, signer string) (*automationRelease, error) {
	if strings.TrimSpace(key) == "" {
		return nil, errors.New("trusted minisign public key required")
	}
	for _, name := range []string{"release-manifest.json", "checksums.txt"} {
		for _, file := range []string{name, name + ".minisig"} {
			info, err := os.Lstat(filepath.Join(directory, file))
			if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > githubMetadataLimit {
				return nil, errors.New("signed release metadata unavailable or unsafe")
			}
		}
		verifyContext, cancel := context.WithTimeout(ctx, 30*time.Second)
		command := exec.CommandContext(
			verifyContext,
			signer,
			"-Vm",
			filepath.Join(directory, name),
			"-x",
			filepath.Join(directory, name+".minisig"),
			"-P",
			key,
		)
		err := command.Run()
		cancel()
		if err != nil {
			return nil, fmt.Errorf("minisign verification failed for %s", name)
		}
	}
	raw, err := os.ReadFile(filepath.Join(directory, "release-manifest.json"))
	if err != nil {
		return nil, err
	}
	var manifest automationRelease
	if json.Unmarshal(raw, &manifest) != nil || manifest.SchemaVersion != 1 || !stableReleaseTag.MatchString(manifest.Version) ||
		!regexp.MustCompile(`^[a-f0-9]{40}$`).MatchString(manifest.SourceCommit) ||
		manifest.DatabaseSchemaMin <= 0 ||
		manifest.DatabaseSchemaMax < manifest.DatabaseSchemaMin {
		return nil, errors.New("invalid signed release manifest")
	}
	if !hasAutomationCapability(&manifest, "ansible-deploy-v1") {
		return nil, errors.New("signed release lacks ansible-deploy-v1 capability")
	}
	// Keep this contract aligned with scripts/build-release-manifest.sh.
	required := map[string]bool{
		"ultra-install-linux-amd64": true, "ultra-install-linux-arm64": true,
		"ultra-relay-linux-amd64": true, "ultra-relay-linux-arm64": true,
		"ultra-bot-linux-amd64": true, "ultra-bot-linux-arm64": true,
		"ultra-client-linux-amd64": true, "ultra-client-linux-arm64": true,
		"ultra-recovery.tar.gz": true, "ultra-ansible.tar.gz": true,
		"ultra-ansible-runtime-linux-amd64.tar.gz": true,
		"ultra-ansible-runtime-linux-arm64.tar.gz": true,
		"mobile-bootstrap.sh":                      true, "checksums.txt": true,
		"ssh-direct-socket.py": true,
	}
	if len(manifest.Assets) != len(required) {
		return nil, errors.New("signed manifest differs from published asset inventory")
	}
	rows := map[string]string{}
	var total int64
	for _, asset := range manifest.Assets {
		if !required[asset.Name] || !githubAssetName.MatchString(asset.Name) || asset.Name == "release-manifest.json" ||
			strings.HasSuffix(asset.Name, ".minisig") ||
			rows[asset.Name] != "" ||
			!githubSHA.MatchString(asset.SHA) ||
			asset.Size <= 0 ||
			asset.Size > githubAssetLimit {
			return nil, errors.New("invalid signed manifest asset")
		}
		total += asset.Size
		if total > githubBundleLimit {
			return nil, errors.New("signed manifest exceeds bundle size limit")
		}
		rows[asset.Name] = asset.SHA
	}
	if rows["checksums.txt"] == "" {
		return nil, errors.New("signed manifest lacks checksums")
	}
	checksums, err := os.ReadFile(filepath.Join(directory, "checksums.txt"))
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(checksums)
	if hex.EncodeToString(digest[:]) != rows["checksums.txt"] {
		return nil, errors.New("signed checksums differ from manifest")
	}
	seen := map[string]bool{}
	scanner := bufio.NewScanner(strings.NewReader(string(checksums)))
	for scanner.Scan() {
		line := scanner.Text()
		if len(line) < 67 || line[64:66] != "  " || !githubSHA.MatchString(line[:64]) {
			return nil, errors.New("invalid signed checksum row")
		}
		name := line[66:]
		if name == "checksums.txt" || seen[name] || rows[name] != line[:64] {
			return nil, errors.New("signed checksum inventory mismatch")
		}
		seen[name] = true
	}
	if scanner.Err() != nil || len(seen) != len(rows)-1 {
		return nil, errors.New("incomplete signed checksum inventory")
	}
	return &manifest, nil
}
