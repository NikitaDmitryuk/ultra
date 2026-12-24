package main

import (
	"context"
	"errors"
	"testing"

	"github.com/NikitaDmitryuk/ultra/internal/cloud"
)

type cleanManagedFakeDB struct {
	ops []cloud.Operation
	err error
}

func (f cleanManagedFakeDB) List(context.Context) ([]cloud.Operation, error) { return f.ops, f.err }

type cleanManagedFakeProvider struct {
	instances []cloud.Instance
	err       error
}

func (f cleanManagedFakeProvider) Instances(context.Context) ([]cloud.Instance, error) {
	return f.instances, f.err
}

func TestCleanManagedSourcesReadOnly(t *testing.T) {
	db := cleanManagedFakeDB{ops: []cloud.Operation{{InstanceID: "known"}}}
	provider := cleanManagedFakeProvider{instances: []cloud.Instance{
		{ID: "known", IP: "192.0.2.1"},
		{ID: "orphan", Tags: []string{"ultra-operation-unknown"}},
		{ID: "other"},
	}}
	s := collectCleanManagedSources(context.Background(), db, provider)
	if !s.OperationsComplete || s.RoutesComplete || s.InstancesComplete || len(s.Instances) != 2 || s.Instances[1].ID != "orphan" {
		t.Fatalf("unexpected observation: %+v", s)
	}
	if got := inspectCleanManagedBindings(s); len(got.Blockers) == 0 || got.Bindings[0].Outcome != "unresolved" {
		t.Fatalf("unexpected admission: %+v", got)
	}
	failed := collectCleanManagedSources(
		context.Background(),
		cleanManagedFakeDB{ops: db.ops, err: errors.New("db")},
		cleanManagedFakeProvider{instances: provider.instances, err: errors.New("provider")},
	)
	if failed.OperationsComplete || failed.InstancesComplete || len(failed.Operations) != 0 || len(failed.Instances) != 0 {
		t.Fatalf("partial failure accepted: %+v", failed)
	}
}
