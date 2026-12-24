package cloud

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
)

func TestCleanReinstallGateModes(t *testing.T) {
	for _, mode := range []CleanReinstallMode{0, 99, CleanReinstallOrdinary, CleanReinstallCandidate} {
		g := NewCleanReinstallGate(mode)
		called := false
		err := g.Run(func() error { called = true; return nil })
		if (err == nil) != (mode == CleanReinstallOrdinary) || called != (mode == CleanReinstallOrdinary) {
			t.Fatalf("mode %d: called=%v err=%v", mode, called, err)
		}
		if err := g.SetCandidateEnabled(true); (err == nil) != (mode == CleanReinstallCandidate) {
			t.Fatalf("mode %d: enable: %v", mode, err)
		}
		called = false
		err = g.Run(func() error { called = true; return nil })
		if (err == nil) != (mode == CleanReinstallOrdinary || mode == CleanReinstallCandidate) || called != (err == nil) {
			t.Fatalf("mode %d after enable: called=%v err=%v", mode, called, err)
		}
	}
	var zero CleanReinstallGate
	var nilGate *CleanReinstallGate
	for _, g := range []*CleanReinstallGate{&zero, nilGate} {
		if !errors.Is(g.Run(func() error { t.Fatal("called"); return nil }), ErrCleanReinstallAdmission) ||
			!errors.Is(g.SetCandidateEnabled(true), ErrCleanReinstallAdmission) {
			t.Fatal("invalid gate admitted")
		}
	}
	if !errors.Is(NewCleanReinstallGate(CleanReinstallOrdinary).Run(nil), ErrCleanReinstallAdmission) {
		t.Fatal("nil callback admitted")
	}
}

func TestCleanReinstallGateSerialization(t *testing.T) {
	g := NewCleanReinstallGate(CleanReinstallCandidate)
	if err := g.SetCandidateEnabled(true); err != nil {
		t.Fatal(err)
	}
	entered := make(chan struct{})
	release := make(chan struct{})
	finished := make(chan error, 1)
	go func() { finished <- g.Run(func() error { close(entered); <-release; return nil }) }()
	<-entered
	if g.mu.TryLock() {
		g.mu.Unlock()
		t.Fatal("callback did not hold admission lock")
	}
	paused := make(chan error, 1)
	go func() { paused <- g.SetCandidateEnabled(false) }()
	select {
	case err := <-paused:
		t.Fatalf("pause completed during callback: %v", err)
	default:
	}
	close(release)
	if err := <-finished; err != nil {
		t.Fatal(err)
	}
	if err := <-paused; err != nil {
		t.Fatal(err)
	}
	if err := g.Run(func() error { t.Fatal("called after pause"); return nil }); !errors.Is(err, ErrCleanReinstallAdmission) {
		t.Fatal(err)
	}
}

func TestCleanReinstallGateConcurrent(t *testing.T) {
	g := NewCleanReinstallGate(CleanReinstallCandidate)
	var active atomic.Int32
	var overlap atomic.Bool
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 100 {
				_ = g.SetCandidateEnabled(true)
				_ = g.Run(func() error {
					if active.Add(1) != 1 {
						overlap.Store(true)
					}
					active.Add(-1)
					return nil
				})
				_ = g.SetCandidateEnabled(false)
			}
		}()
	}
	wg.Wait()
	if overlap.Load() {
		t.Fatal("callbacks overlapped")
	}
	want := errors.New("callback")
	if err := g.SetCandidateEnabled(true); err != nil {
		t.Fatal(err)
	}
	if err := g.Run(func() error { return want }); !errors.Is(err, want) {
		t.Fatalf("callback error: %v", err)
	}
}
