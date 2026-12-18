package main

import (
	"encoding/json"
	"testing"
)

func TestRuntimeHostIdentityRejectsRetiredConfigFields(t *testing.T) {
	store, _ := runtimeHostFixture(t)
	image, err := store.image(store.path(runtimeHostFiles[0]))
	if err != nil {
		t.Fatal(err)
	}
	var current map[string]json.RawMessage
	if err := json.Unmarshal(image.Data, &current); err != nil {
		t.Fatal(err)
	}
	for name, field := range map[string]json.RawMessage{
		"reality":               json.RawMessage(`{}`),
		"mimic_preset":          json.RawMessage(`"apijson"`),
		"legacy_public_enabled": json.RawMessage(`false`),
		"tunnel_transport":      json.RawMessage(`"grpc"`),
	} {
		t.Run(name, func(t *testing.T) {
			doc := make(map[string]json.RawMessage, len(current)+1)
			for key, value := range current {
				doc[key] = value
			}
			doc[name] = field
			raw, err := json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := runtimeHostInstalledIdentity(raw); err == nil {
				t.Fatal("retired configuration accepted by runtime identity check")
			}
		})
	}
}
