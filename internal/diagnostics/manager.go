package diagnostics

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	MaxArtifactBytes = 32 << 20
	MaxTotalBytes    = 64 << 20
	Retention        = 10 * time.Minute
	StartInterval    = 10 * time.Second
)

var (
	ErrInvalid              = errors.New("invalid_request")
	ErrActive               = errors.New("capture_active")
	ErrNotFound             = errors.New("capture_not_found")
	ErrArtifactLimit        = errors.New("artifact_limit")
	ErrUnavailable          = errors.New("diagnostics_unavailable")
	ErrInterfaceUnavailable = errors.New("interface_unavailable")
	ErrStorageUnavailable   = errors.New("storage_unavailable")
	ErrRateLimited          = errors.New("rate_limited")

	// Runtime recorders are process-wide even if there are multiple managers.
	captureSlot sync.Mutex
)

type Request struct {
	Kind            string `json:"kind"`
	DurationSeconds int    `json:"duration_seconds"`
	InterfaceName   string `json:"interface_name,omitempty"`
}

type Capture struct {
	Request
	ID                string     `json:"id"`
	State             string     `json:"state"`
	StartedAt         time.Time  `json:"started_at"`
	ExpectedEndAt     time.Time  `json:"expected_end_at"`
	FinishedAt        *time.Time `json:"finished_at,omitempty"`
	ExpiresAt         *time.Time `json:"expires_at,omitempty"`
	ArtifactSizeBytes int64      `json:"artifact_size_bytes"`
	ErrorCode         string     `json:"error_code,omitempty"`
}

type Option struct {
	Kind            string `json:"kind"`
	DurationSeconds []int  `json:"duration_seconds"`
}

type Capabilities struct {
	Kinds                []Option    `json:"kinds"`
	Interfaces           []Interface `json:"interfaces"`
	Captures             []Capture   `json:"captures"`
	MaxArtifactSizeBytes int         `json:"max_artifact_size_bytes"`
	MaxTotalSizeBytes    int         `json:"max_total_size_bytes"`
	RetentionSeconds     int         `json:"retention_seconds"`
}

func options() []Option {
	return []Option{
		{"cpu", []int{10, 30}},
		{"trace", []int{5, 10}},
		{"block", []int{5, 10}},
		{"mutex", []int{5, 10}},
		{"network", []int{10, 30, 60}},
	}
}

type entry struct {
	Capture
	file   *os.File
	cancel context.CancelFunc
	expiry *time.Timer
}

// Manager owns artifact storage, capture state, and the lifetime of the recorder.
type Manager struct {
	mu        sync.Mutex
	wg        sync.WaitGroup
	log       *slog.Logger
	dir       string
	entries   map[string]*entry
	active    *entry
	download  *entry
	removed   *entry // downloaded artifact whose metadata was deleted mid-transfer
	retained  int64
	lastStart time.Time
	closed    bool
}

// New uses an owner-only directory dedicated to the current relay. The caller
// must hold exclusive ownership of the associated relay state while using it.
func New(dir string, log *slog.Logger) (*Manager, error) {
	if err := os.Mkdir(dir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, ErrUnavailable
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
		return nil, ErrUnavailable
	}
	files, err := os.ReadDir(dir)
	if err != nil {
		return nil, ErrUnavailable
	}
	for _, file := range files {
		id, ok := strings.CutSuffix(file.Name(), ".artifact")
		if ok && ValidID(id) {
			if err := os.Remove(filepath.Join(dir, file.Name())); err != nil {
				return nil, ErrUnavailable
			}
		}
	}
	if log == nil {
		log = slog.Default()
	}
	return &Manager{dir: dir, log: log, entries: make(map[string]*entry)}, nil
}

func ValidID(id string) bool {
	if len(id) != 36 {
		return false
	}
	for i, char := range id {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if char != '-' {
				return false
			}
		} else if (char < '0' || char > '9') && (char < 'a' || char > 'f') {
			return false
		}
	}
	return true
}

func captureID() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", ErrUnavailable
	}
	raw[6] = raw[6]&0x0f | 0x40
	raw[8] = raw[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", raw[:4], raw[4:6], raw[6:8], raw[8:10], raw[10:]), nil
}

func (m *Manager) Capabilities() Capabilities {
	available := interfaces()
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	captures := make([]Capture, 0, len(m.entries))
	for _, e := range m.entries {
		if unexpired(e, now) {
			captures = append(captures, e.Capture)
		}
	}
	slices.SortFunc(captures, func(a, b Capture) int { return b.StartedAt.Compare(a.StartedAt) })
	return Capabilities{
		Kinds: options(), Interfaces: available, Captures: captures,
		MaxArtifactSizeBytes: MaxArtifactBytes, MaxTotalSizeBytes: MaxTotalBytes,
		RetentionSeconds: int(Retention.Seconds()),
	}
}

func validRequest(req Request) bool {
	if (req.Kind == "network") != (req.InterfaceName != "") {
		return false
	}
	for _, option := range options() {
		if req.Kind == option.Kind {
			return slices.Contains(option.DurationSeconds, req.DurationSeconds)
		}
	}
	return false
}

func (m *Manager) Start(req Request) (Capture, error) {
	if !validRequest(req) {
		return Capture{}, ErrInvalid
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return Capture{}, ErrUnavailable
	}
	if !captureSlot.TryLock() {
		return Capture{}, ErrActive
	}
	started := false
	defer func() {
		if !started {
			captureSlot.Unlock()
		}
	}()
	now := time.Now()
	if now.Sub(m.lastStart) < StartInterval {
		return Capture{}, ErrRateLimited
	}
	limit := min(int64(MaxArtifactBytes), MaxTotalBytes-m.retained)
	if limit <= 0 {
		return Capture{}, ErrStorageUnavailable
	}
	var network networkWindow
	if req.Kind == "network" {
		var err error
		network, err = startNetwork(req.InterfaceName)
		if err != nil {
			return Capture{}, ErrInterfaceUnavailable
		}
	}

	id, err := captureID()
	if err != nil {
		return Capture{}, err
	}
	file, err := m.openArtifact(id)
	if err != nil {
		return Capture{}, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	now = time.Now()
	window := time.Duration(req.DurationSeconds) * time.Second
	e := &entry{
		Capture: Capture{
			Request: req, ID: id, State: "running",
			StartedAt: now.UTC(), ExpectedEndAt: now.Add(window).UTC(),
		},
		file: file, cancel: cancel,
	}
	m.lastStart = now
	m.entries[id], m.active = e, e
	started = true
	m.log.Info("diagnostic capture started", "id", id, "kind", req.Kind)
	m.wg.Go(func() {
		m.run(ctx, e, network, now.Add(window), limit)
	})
	return e.Capture, nil
}

func (m *Manager) openArtifact(id string) (*os.File, error) {
	path := filepath.Join(m.dir, id+".artifact")
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		return nil, ErrStorageUnavailable
	}
	// The open descriptor keeps the private artifact readable. A process
	// crash releases its disk space without requiring a future cleanup run.
	if err := os.Remove(path); err != nil {
		_ = file.Close()
		return nil, ErrStorageUnavailable
	}
	return file, nil
}

func (m *Manager) run(ctx context.Context, e *entry, network networkWindow, deadline time.Time, limit int64) {
	writer := &limitedWriter{dst: e.file, limit: limit, failed: make(chan struct{})}
	var err error
	switch e.Kind {
	case "cpu", "trace":
		err = recordProfile(ctx, e.Kind, writer, deadline)
	case "block", "mutex":
		err = recordSynchronization(ctx, e.Kind, writer, deadline)
	case "network":
		err = network.record(ctx, writer, deadline)
	}

	size, writeErr := writer.result()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.active = nil
	captureSlot.Unlock()
	now := time.Now().UTC()
	expires := now.Add(Retention)
	e.FinishedAt, e.ExpiresAt = &now, &expires

	switch {
	case ctx.Err() != nil:
		e.State = "cancelled"
	case writeErr != nil:
		e.State = "failed"
		e.ErrorCode = ErrStorageUnavailable.Error()
		if errors.Is(writeErr, ErrArtifactLimit) {
			e.ErrorCode = ErrArtifactLimit.Error()
		}
	case err != nil || size == 0:
		e.State = "failed"
		e.ErrorCode = ErrUnavailable.Error()
		if errors.Is(err, ErrInterfaceUnavailable) {
			e.ErrorCode = ErrInterfaceUnavailable.Error()
		}
	default:
		e.State = "completed"
		e.ArtifactSizeBytes = size
		m.retained += size
	}
	e.cancel()
	if e.State != "completed" {
		_ = e.file.Close()
		e.file = nil
	}
	m.log.Info("diagnostic capture finished", "id", e.ID, "kind", e.Kind, "state", e.State, "code", e.ErrorCode)
	e.expiry = time.AfterFunc(Retention, func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		m.removeLocked(e)
	})
}

func unexpired(e *entry, now time.Time) bool {
	return e != nil && (e.ExpiresAt == nil || now.Before(*e.ExpiresAt))
}

func (m *Manager) Status(id string) (Capture, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e := m.entries[id]
	if !unexpired(e, time.Now()) {
		return Capture{}, ErrNotFound
	}
	return e.Capture, nil
}

// Cancel returns true while the recorder is still stopping. Deleting any
// terminal or absent capture is idempotent.
func (m *Manager) Cancel(id string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	e := m.entries[id]
	if e == nil {
		return false
	}
	if e == m.active {
		e.cancel()
		return true
	}
	m.removeLocked(e)
	return false
}

type Artifact struct {
	Reader    *io.SectionReader
	Name      string
	MediaType string
	close     func()
}

func (a *Artifact) Close() { a.close() }

func (m *Manager) Open(id string) (*Artifact, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e := m.entries[id]
	if m.closed || !unexpired(e, time.Now()) {
		return nil, ErrNotFound
	}
	if e.ErrorCode == ErrArtifactLimit.Error() {
		return nil, ErrArtifactLimit
	}
	if e.State != "completed" {
		return nil, ErrNotFound
	}
	if m.download != nil {
		return nil, ErrRateLimited
	}
	m.download = e
	ext, mediaType := "."+e.Kind+".pprof", "application/octet-stream"
	switch e.Kind {
	case "trace":
		ext = ".trace"
	case "block", "mutex":
		ext, mediaType = "."+e.Kind+".zip", "application/zip"
	case "network":
		ext, mediaType = ".network.json", "application/json"
	}
	return &Artifact{
		Reader: io.NewSectionReader(e.file, 0, e.ArtifactSizeBytes),
		Name:   "relay-" + e.ID + ext, MediaType: mediaType,
		close: sync.OnceFunc(func() {
			m.mu.Lock()
			defer m.mu.Unlock()
			m.download = nil
			if m.removed == e {
				m.closeFileLocked(e)
				m.removed = nil
			}
		}),
	}, nil
}

func (m *Manager) removeLocked(e *entry) {
	if m.entries[e.ID] != e {
		return
	}
	delete(m.entries, e.ID)
	e.expiry.Stop()
	if m.download == e {
		m.removed = e
		return
	}
	m.closeFileLocked(e)
}

func (m *Manager) closeFileLocked(e *entry) {
	if e.file != nil {
		_ = e.file.Close()
		e.file = nil
		m.retained -= e.ArtifactSizeBytes
	}
}

func (m *Manager) Close() {
	m.mu.Lock()
	m.closed = true
	if m.active != nil {
		m.active.cancel()
	}
	m.mu.Unlock()
	m.wg.Wait()
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, e := range m.entries {
		m.removeLocked(e)
	}
	if m.removed != nil {
		m.closeFileLocked(m.removed)
	}
}

// limitedWriter serializes writes from runtime recorders and caps stored bytes.
type limitedWriter struct {
	mu     sync.Mutex
	dst    io.Writer
	limit  int64
	size   int64
	err    error
	failed chan struct{}
}

func (w *limitedWriter) Write(data []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.err != nil {
		return 0, w.err
	}
	if int64(len(data)) > w.limit-w.size {
		w.err = ErrArtifactLimit
		close(w.failed)
		return 0, w.err
	}
	n, err := w.dst.Write(data)
	w.size += int64(n)
	if err == nil && n != len(data) {
		err = io.ErrShortWrite
	}
	if err != nil {
		w.err = err
		close(w.failed)
	}
	return n, err
}

func (w *limitedWriter) result() (int64, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.size, w.err
}
