package cloud

import (
	"errors"
	"sync"
)

// CleanReinstallMode must be explicitly selected; its zero value is invalid.
type CleanReinstallMode uint8

const (
	CleanReinstallOrdinary CleanReinstallMode = iota + 1
	CleanReinstallCandidate
)

var ErrCleanReinstallAdmission = errors.New("clean reinstall admission closed")

// CleanReinstallGate is an in-process primitive, not a production fence. It
// does not persist state or isolate other processes. Callbacks must not reenter it.
type CleanReinstallGate struct {
	mu      sync.Mutex
	mode    CleanReinstallMode
	enabled bool
}

func NewCleanReinstallGate(mode CleanReinstallMode) *CleanReinstallGate {
	return &CleanReinstallGate{mode: mode}
}

// SetCandidateEnabled serializes transitions with admitted callbacks. The caller
// is responsible for verifying all prerequisites before enabling a candidate.
func (g *CleanReinstallGate) SetCandidateEnabled(enabled bool) error {
	if g == nil {
		return ErrCleanReinstallAdmission
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.mode != CleanReinstallCandidate {
		return ErrCleanReinstallAdmission
	}
	g.enabled = enabled
	return nil
}

// Run checks admission while holding the same lock throughout the callback.
func (g *CleanReinstallGate) Run(fn func() error) error {
	if g == nil || fn == nil {
		return ErrCleanReinstallAdmission
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.mode != CleanReinstallOrdinary && (g.mode != CleanReinstallCandidate || !g.enabled) {
		return ErrCleanReinstallAdmission
	}
	return fn()
}
