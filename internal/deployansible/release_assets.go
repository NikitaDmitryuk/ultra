package deployansible

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
)

// releaseAssetExporter retains embedded playbooks and adds only the external
// release payload. The caller supplies the digest from its verified manifest;
// keeping the archive out of embed avoids duplicating it in every Go binary.
func releaseAssetExporter(variables map[string]any, base func(string) error) (func(string) error, error) {
	source, sourceOK := variables["ultra_ansible_bundle_source"].(string)
	digest, digestOK := variables["ultra_ansible_bundle_sha256"].(string)
	_, sourcePresent := variables["ultra_ansible_bundle_source"]
	_, digestPresent := variables["ultra_ansible_bundle_sha256"]
	if !sourcePresent && !digestPresent {
		return base, nil
	}
	expected, err := hex.DecodeString(digest)
	if !sourceOK || !digestOK || !filepath.IsAbs(source) || err != nil || len(expected) != sha256.Size {
		return nil, errors.New("verified Ansible release bundle required")
	}
	return func(directory string) error {
		if err := base(directory); err != nil {
			return err
		}
		// The base exporter authenticates a pinned anchor before cloning it.
		// Its complete private payload outlives the original release cache.
		present := 0
		for _, name := range releaseAgePaths {
			info, err := os.Lstat(filepath.Join(directory, filepath.FromSlash(name)))
			if os.IsNotExist(err) {
				continue
			}
			if err != nil {
				return err
			}
			if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > 32<<20 {
				return errors.New("invalid pinned age archive")
			}
			present++
		}
		if present == len(releaseAgePaths) {
			return nil
		}
		if present != 0 {
			return errors.New("incomplete pinned age archives")
		}
		return exportReleaseAge(directory, source, digest)
	}, nil
}

var releaseAgePaths = [...]string{
	"roles/age/files/age-v1.4.0-linux-amd64.tar.gz",
	"roles/age/files/age-v1.4.0-linux-arm64.tar.gz",
}

func exportReleaseAge(directory, source, digest string) error {
	info, err := os.Lstat(source)
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > 96<<20 {
		return errors.New("invalid Ansible release bundle")
	}
	file, err := os.Open(source)
	if err != nil {
		return err
	}
	raw, err := io.ReadAll(io.LimitReader(file, (96<<20)+1))
	_ = file.Close()
	sum := sha256.Sum256(raw)
	if err != nil || len(raw) > 96<<20 || hex.EncodeToString(sum[:]) != digest {
		return errors.New("ansible release bundle checksum mismatch")
	}
	zipped, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return err
	}
	defer zipped.Close() //nolint:errcheck
	archive := tar.NewReader(io.LimitReader(zipped, 128<<20))
	required := make(map[string]bool, len(releaseAgePaths))
	for _, name := range releaseAgePaths {
		required[name] = false
	}
	for {
		header, err := archive.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		// Resolve archive-controlled names to a canonical path from the fixed
		// allowlist before any filesystem operation. Do not join header.Name,
		// even after a map membership check: archive paths are untrusted.
		name := ""
		for _, allowed := range releaseAgePaths {
			if header.Name == allowed {
				name = allowed
				break
			}
		}
		if name == "" {
			continue
		}
		seen := required[name]
		if seen || header.Typeflag != tar.TypeReg || header.Size <= 0 || header.Size > 32<<20 {
			return errors.New("invalid bundled age archive")
		}
		data, err := io.ReadAll(archive)
		if err != nil {
			return err
		}
		target := filepath.Join(directory, filepath.FromSlash(name))
		if err = os.MkdirAll(filepath.Dir(target), 0700); err != nil {
			return err
		}
		if current, statErr := os.Lstat(target); statErr == nil && !current.Mode().IsRegular() {
			return errors.New("pinned age archive is not regular")
		}
		if existing, readErr := os.ReadFile(target); readErr == nil {
			if !bytes.Equal(existing, data) {
				return errors.New("pinned age archive changed")
			}
		} else if err = writePrivate(target, data); err != nil {
			return err
		}
		required[name] = true
	}
	for _, found := range required {
		if !found {
			return errors.New("ansible release lacks required age archive")
		}
	}
	return nil
}
