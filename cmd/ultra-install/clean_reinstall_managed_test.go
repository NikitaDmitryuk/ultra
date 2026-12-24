package main

import (
	"strings"
	"testing"

	"github.com/NikitaDmitryuk/ultra/internal/cloud"
)

func TestCleanManagedSnapshot(t *testing.T) {
	route := cleanManagedRoute{
		ID:       "00000000-0000-4000-8000-000000000001",
		Address:  "192.0.2.1",
		Port:     443,
		TunnelID: "00000000-0000-4000-8000-000000000002",
		TLSPin:   strings.Repeat("ab", 32),
	}
	op := cloud.Operation{
		ID:         "00000000-0000-4000-8000-000000000003",
		ExitID:     route.ID,
		InstanceID: "instance",
		State:      "ready",
		Phase:      "ready",
	}
	base := cleanManagedSnapshot{
		Routes:             []cleanManagedRoute{route},
		Operations:         []cloud.Operation{op},
		Instances:          []cleanManagedInstance{{ID: "instance", Address: route.Address}},
		RoutesComplete:     true,
		OperationsComplete: true,
		InstancesComplete:  true,
	}
	t.Run("ready is not reconciliation", func(t *testing.T) {
		got := inspectCleanManagedBindings(base)
		if len(got.Bindings) != 1 || got.Bindings[0].Outcome != "unresolved" || len(got.Bindings[0].Blockers) != 1 ||
			got.Bindings[0].Route == nil ||
			got.Bindings[0].Instance == nil {
			t.Fatalf("%+v", got)
		}
	})
	tests := []struct {
		name   string
		change func(*cleanManagedSnapshot)
		want   string
	}{
		{"pending", func(s *cleanManagedSnapshot) { s.Operations[0].State = "pending" }, "operation not terminal ready"},
		{"unknown", func(s *cleanManagedSnapshot) { s.Operations[0].State = "unknown" }, "operation not terminal ready"},
		{"missing route", func(s *cleanManagedSnapshot) { s.Routes = nil }, "operation route linkage missing or ambiguous"},
		{
			"duplicate route",
			func(s *cleanManagedSnapshot) { s.Routes = append(s.Routes, s.Routes[0]) },
			"operation route linkage missing or ambiguous",
		},
		{"bad pin", func(s *cleanManagedSnapshot) { s.Routes[0].TLSPin = "" }, "route identity or TLS pin invalid"},
		{"mismatch", func(s *cleanManagedSnapshot) { s.Instances[0].Address = "192.0.2.2" }, "provider and route address mismatch"},
		{
			"duplicate instance",
			func(s *cleanManagedSnapshot) { s.Instances = append(s.Instances, s.Instances[0]) },
			"provider linkage missing or ambiguous",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := base
			s.Routes = append([]cleanManagedRoute(nil), base.Routes...)
			s.Operations = append([]cloud.Operation(nil), base.Operations...)
			s.Instances = append([]cleanManagedInstance(nil), base.Instances...)
			tt.change(&s)
			got := inspectCleanManagedBindings(s)
			if !strings.Contains(strings.Join(got.Bindings[0].Blockers, ";"), tt.want) {
				t.Fatalf("%+v", got)
			}
		})
	}
	t.Run("incomplete", func(t *testing.T) {
		got := inspectCleanManagedBindings(cleanManagedSnapshot{})
		if len(got.Blockers) != 3 {
			t.Fatalf("%+v", got)
		}
	})
	t.Run("orphans block", func(t *testing.T) {
		s := base
		s.Operations = nil
		got := inspectCleanManagedBindings(s)
		if len(got.Blockers) != 2 {
			t.Fatalf("%+v", got)
		}
	})
	t.Run("evidence is retained not proof", func(t *testing.T) {
		s := base
		s.Evidence = []cleanManagedEvidence{
			{OperationID: op.ID, Reference: "private-reference"},
			{OperationID: "unknown", Reference: "other-reference"},
		}
		got := inspectCleanManagedBindings(s)
		if len(got.Bindings[0].Evidence) != 1 || len(got.UnlinkedEvidence) != 1 || len(got.Blockers) != 1 ||
			got.Bindings[0].Outcome != "unresolved" {
			t.Fatalf("%+v", got)
		}
	})
}
