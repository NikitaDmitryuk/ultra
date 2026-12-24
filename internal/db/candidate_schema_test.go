package db

import (
	"encoding/json"
	"reflect"
	"testing"
)

func TestCandidateSchemaBinding(t *testing.T) {
	first, err := EmbeddedCandidateSchemaBinding()
	if err != nil {
		t.Fatal(err)
	}
	second, err := EmbeddedCandidateSchemaBinding()
	if err != nil || !reflect.DeepEqual(first, second) || len(first.Migrations) == 0 || first.Complete {
		t.Fatalf("non-deterministic or incomplete binding: %v", err)
	}
	encoded, err := json.Marshal(first)
	if err != nil {
		t.Fatal(err)
	}
	var decoded CandidateSchemaBinding
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatal(err)
	}
	if err := VerifyCandidateSchemaBinding(decoded); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*CandidateSchemaBinding){
		func(b *CandidateSchemaBinding) { b.Migrations[0].SHA256 = "changed" },
		func(b *CandidateSchemaBinding) { b.Migrations[0].Version++ },
		func(b *CandidateSchemaBinding) { b.Migrations = b.Migrations[:len(b.Migrations)-1] },
		func(b *CandidateSchemaBinding) { b.Checks[0].SHA256 = "changed" },
		func(b *CandidateSchemaBinding) { b.Complete = true },
		func(b *CandidateSchemaBinding) { b.Format = "other" },
	} {
		var b CandidateSchemaBinding
		if err := json.Unmarshal(encoded, &b); err != nil {
			t.Fatal(err)
		}
		mutate(&b)
		if VerifyCandidateSchemaBinding(b) == nil {
			t.Fatal("accepted modified binding")
		}
	}
}
