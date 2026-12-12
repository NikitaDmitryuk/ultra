package auth

import (
	"context"
	"log/slog"
	"sync"
	"time"
)

// DBUserRepo is the subset of db.UserRepo used by DBManager.
// Declared here to avoid an import cycle (auth → db → auth).
type DBUserRepo interface {
	Add(ctx context.Context, kind, name string) (User, error)
	Rename(ctx context.Context, id, name string) (User, error)
	Remove(ctx context.Context, id string) error
	Purge(ctx context.Context, id string) error
	Enable(ctx context.Context, id string) error
	SetPreferredExit(ctx context.Context, id string, exitID *string) (User, error)
	RotateUUID(ctx context.Context, id string) (string, error)
	List(ctx context.Context) ([]User, error)
	ListAll(ctx context.Context) ([]User, error)
	Lookup(ctx context.Context, id string) (User, bool, error)
}

// DBManager is a UserManager backed by PostgreSQL (via DBUserRepo).
// It maintains an in-memory cache so List/Lookup are non-blocking reads.
// The cache is refreshed after every write; Xray is notified via onChange.
type DBManager struct {
	mu   sync.RWMutex
	repo DBUserRepo
	log  *slog.Logger

	cacheActive []User
	cacheAll    []User
	byID        map[string]User

	onChange func([]User)
	// ApplyChange is configured before serving requests; errors are observable by preferences API.
	ApplyChange func([]User) error
}

// Ensure DBManager satisfies UserManager at compile time.
var _ UserManager = (*DBManager)(nil)

// NewDBManager creates a DBManager, pre-loads the user list from the DB, and returns.
// onChange is called after any mutation with the updated user list (same contract as Manager).
func NewDBManager(repo DBUserRepo, onChange func([]User), log *slog.Logger) (*DBManager, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return NewDBManagerContext(ctx, repo, onChange, log)
}

func NewDBManagerContext(ctx context.Context, repo DBUserRepo, onChange func([]User), log *slog.Logger) (*DBManager, error) {
	if log == nil {
		log = slog.Default()
	}

	m := &DBManager{
		repo:     repo,
		log:      log,
		byID:     make(map[string]User),
		onChange: onChange,
	}
	if err := m.refresh(ctx); err != nil {
		return nil, err
	}
	return m, nil
}

func (m *DBManager) Refresh(ctx context.Context) error { return m.refresh(ctx) }

// refresh reloads the full user list from the DB into the in-memory cache.
func (m *DBManager) refresh(ctx context.Context) error {
	_, err := m.RefreshSnapshot(ctx)
	return err
}

// RefreshSnapshot returns the same users loaded into the cache by this call.
func (m *DBManager) RefreshSnapshot(ctx context.Context) ([]User, error) {
	users, err := m.repo.ListAll(ctx)
	if err != nil {
		return nil, err
	}
	byID := make(map[string]User, len(users))
	active := make([]User, 0, len(users))
	for _, u := range users {
		if u.Kind == "" {
			u.Kind = "vless"
		}
		byID[u.UUID] = u
		if u.IsActive && u.Kind == "vless" {
			active = append(active, u)
		}
	}
	m.mu.Lock()
	m.cacheAll = users
	m.cacheActive = active
	m.byID = byID
	m.mu.Unlock()
	return users, nil
}

func (m *DBManager) notify() error {
	if m.ApplyChange != nil {
		if err := m.ApplyChange(m.List()); err != nil {
			m.log.Warn("user routing application failed", "code", "route_apply_failed")
			return ErrRouteApply
		}
		return nil
	}
	if m.onChange == nil {
		return nil
	}
	m.mu.RLock()
	cp := append([]User(nil), m.cacheActive...)
	m.mu.RUnlock()
	m.onChange(cp)
	return nil
}

// AddUser inserts a VLESS user and triggers an Xray reload.
func (m *DBManager) AddUser(kind, name string) (User, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if kind != "" && kind != "vless" {
		return User{}, ErrInvalidUserKind
	}
	u, err := m.repo.Add(ctx, kind, name)
	if err != nil {
		return User{}, err
	}
	if err := m.refresh(ctx); err != nil {
		m.log.Warn("db refresh after AddUser failed", "err", err)
	}
	if err := m.notify(); err != nil {
		return u, err
	}
	return u, nil
}

// RenameUser updates the display name and triggers an Xray reload.
func (m *DBManager) RenameUser(id, name string) (User, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	u, err := m.repo.Rename(ctx, id, name)
	if err != nil {
		return User{}, err
	}
	if err := m.refresh(ctx); err != nil {
		m.log.Warn("db refresh after RenameUser failed", "err", err)
	}
	if err := m.notify(); err != nil {
		return u, err
	}
	return u, nil
}

// RemoveUser soft-deletes a user and triggers an Xray reload.
func (m *DBManager) RemoveUser(id string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, ok, err := m.repo.Lookup(ctx, id)
	if err != nil {
		return err
	}
	if !ok {
		return ErrUserNotFound
	}
	if err := m.repo.Remove(ctx, id); err != nil {
		return err
	}
	if err := m.refresh(ctx); err != nil {
		m.log.Warn("db refresh after RemoveUser failed", "err", err)
	}
	return m.notify()
}

// PurgeUser permanently removes a user (and cascades all related history) and
// triggers an Xray reload so the UUID stops being a valid client immediately.
func (m *DBManager) PurgeUser(id string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, ok, err := m.repo.Lookup(ctx, id)
	if err != nil {
		return err
	}
	if !ok {
		return ErrUserNotFound
	}
	if err := m.repo.Purge(ctx, id); err != nil {
		return err
	}
	if err := m.refresh(ctx); err != nil {
		m.log.Warn("db refresh after PurgeUser failed", "err", err)
	}
	return m.notify()
}

// EnableUser restores a disabled user and triggers an Xray reload.
func (m *DBManager) EnableUser(id string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if u, ok := m.Lookup(id); ok && u.Kind != "" && u.Kind != "vless" {
		return ErrUnsupportedForKind
	}
	if err := m.repo.Enable(ctx, id); err != nil {
		return err
	}
	if err := m.refresh(ctx); err != nil {
		m.log.Warn("db refresh after EnableUser failed", "err", err)
	}
	return m.notify()
}

// SetPreferredExit updates a VLESS user's preferred exit location and triggers an Xray reload.
func (m *DBManager) SetPreferredExit(id string, exitID *string) (User, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	u, err := m.repo.SetPreferredExit(ctx, id, exitID)
	if err != nil {
		return User{}, err
	}
	if m.ApplyChange != nil {
		if err := m.ApplyChange(m.List()); err != nil {
			return u, ErrRouteApply
		}
	} else {
		if err := m.refresh(ctx); err != nil {
			return u, ErrRouteApply
		}
		if err := m.notify(); err != nil {
			return u, err
		}
	}
	return u, nil
}

// RotateUUID reissues a user's UUID and triggers an Xray reload.
func (m *DBManager) RotateUUID(id string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	newUUID, err := m.repo.RotateUUID(ctx, id)
	if err != nil {
		return "", err
	}
	if err := m.refresh(ctx); err != nil {
		m.log.Warn("db refresh after RotateUUID failed", "err", err)
	}
	if err := m.notify(); err != nil {
		return newUUID, err
	}
	return newUUID, nil
}

// List returns a copy of the cached user list (non-blocking).
func (m *DBManager) List() []User {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]User, len(m.cacheActive))
	copy(out, m.cacheActive)
	return out
}

// ListAll returns both active and disabled users.
func (m *DBManager) ListAll() []User {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]User, len(m.cacheAll))
	copy(out, m.cacheAll)
	return out
}

// Lookup returns a single user from the cache (non-blocking).
func (m *DBManager) Lookup(id string) (User, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	u, ok := m.byID[id]
	return u, ok
}

// Close is a no-op for DBManager (no background goroutine to stop).
func (m *DBManager) Close() {}
