package main

import (
	"errors"
	"testing"

	"github.com/NikitaDmitryuk/ultra/internal/auth"
	"github.com/NikitaDmitryuk/ultra/internal/exits"
)

type exitRunnerCloser struct {
	err   error
	calls int
}

func (r *exitRunnerCloser) Close() error {
	r.calls++
	return r.err
}

func TestCloseExitRunner(t *testing.T) {
	want := errors.New("close failed")
	for _, closeErr := range []error{nil, want} {
		runner := &exitRunnerCloser{err: closeErr}
		err := closeExitRunner(runner)
		if !errors.Is(err, closeErr) || (closeErr == nil && err != nil) {
			t.Fatalf("close error = %v, want %v", err, closeErr)
		}
		if runner.calls != 1 {
			t.Fatalf("Close called %d times", runner.calls)
		}
	}
}

func TestAutoAndLocationEffectiveRoutes(t *testing.T) {
	pref := "b"
	owner := auth.User{UUID: "auto", PreferredExitID: &pref, Routes: []auth.RouteCredential{{UUID: "location", ExitID: &pref}}}
	users := auth.ExpandRoutes([]auth.User{owner})
	nodes := []exits.Node{{ID: "a", Enabled: true}, {ID: "b", Enabled: true}}
	got := applyEffectiveUserExits(users, nodes, "a", map[string]exits.Health{"a": {Eligible: true}, "b": {}})
	if got[0].EffectiveExitID != "a" || got[1].EffectiveExitID != "a" {
		t.Fatal(got)
	}
	if users[0].EffectiveExitID != "" || users[1].EffectiveExitID != "" {
		t.Fatal("mutated manager cache")
	}
	got = applyEffectiveUserExits(users, nodes[:1], "a", nil)
	if got[0].EffectiveExitID != "a" || got[1].EffectiveExitID != auth.BlockedExit {
		t.Fatal("deleted location escaped", got)
	}
}
