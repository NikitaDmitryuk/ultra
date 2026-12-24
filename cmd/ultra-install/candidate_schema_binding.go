package main

import (
	"encoding/json"
	"io"

	"github.com/NikitaDmitryuk/ultra/internal/db"
)

// writeCandidateSchemaBinding emits an incomplete inventory, not an admission
// or candidate readiness decision. It does not consult configuration or a DB.
func writeCandidateSchemaBinding(w io.Writer) error {
	binding, err := db.EmbeddedCandidateSchemaBinding()
	if err != nil {
		return err
	}
	return json.NewEncoder(w).Encode(binding)
}
