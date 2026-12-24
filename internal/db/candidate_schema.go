package db

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"fmt"
	"reflect"

	"github.com/NikitaDmitryuk/ultra/internal/db/migrations"
)

// CandidateSchemaBinding identifies the embedded migration inputs and the
// currently implemented checks. It is an incomplete inventory, not admission
// evidence; in particular it does not attest to a database's contents or grants.
type CandidateSchemaBinding struct {
	Format     string                     `json:"format"`
	Migrations []CandidateSchemaMigration `json:"migrations"`
	Checks     []CandidateSchemaCheck     `json:"checks"`
	Complete   bool                       `json:"complete"`
}

type CandidateSchemaCheck struct {
	Source string `json:"source"`
	SHA256 string `json:"sha256"`
}

//go:embed existing_schema.go accounting_schema.go pool_schema.go
var candidateCheckSources embed.FS

type CandidateSchemaMigration struct {
	Version int    `json:"version"`
	SHA256  string `json:"sha256"`
}

// EmbeddedCandidateSchemaBinding describes this binary's embedded catalog and
// partial read-only checks. Source hashes conservatively bind even changes that
// do not affect behavior; they do not capture dependencies outside these files.
func EmbeddedCandidateSchemaBinding() (CandidateSchemaBinding, error) {
	catalog, err := migrations.Catalog()
	if err != nil {
		return CandidateSchemaBinding{}, err
	}
	binding := CandidateSchemaBinding{
		Format:     "ultra-candidate-schema-v1",
		Migrations: make([]CandidateSchemaMigration, 0, len(catalog)),
	}
	for _, name := range []string{"existing_schema.go", "accounting_schema.go", "pool_schema.go"} {
		data, err := candidateCheckSources.ReadFile(name)
		if err != nil {
			return CandidateSchemaBinding{}, err
		}
		digest := sha256.Sum256(data)
		binding.Checks = append(binding.Checks, CandidateSchemaCheck{Source: name, SHA256: hex.EncodeToString(digest[:])})
	}
	for _, m := range catalog {
		digest := sha256.Sum256([]byte(m.SQL))
		binding.Migrations = append(binding.Migrations, CandidateSchemaMigration{Version: m.Version, SHA256: hex.EncodeToString(digest[:])})
	}
	return binding, nil
}

// VerifyCandidateSchemaBinding checks the inventory against this binary. A
// successful comparison is not schema compatibility or admission.
func VerifyCandidateSchemaBinding(binding CandidateSchemaBinding) error {
	expected, err := EmbeddedCandidateSchemaBinding()
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(binding, expected) {
		return fmt.Errorf("candidate schema binding does not match embedded catalog and check inventory")
	}
	return nil
}
