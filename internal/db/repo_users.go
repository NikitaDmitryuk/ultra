package db

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"time"

	"github.com/NikitaDmitryuk/ultra/internal/auth"
	"github.com/NikitaDmitryuk/ultra/internal/db/sqlc"
	"github.com/NikitaDmitryuk/ultra/internal/subscriptionkey"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/xtls/xray-core/common/uuid"
)

// UserRepo handles user CRUD against PostgreSQL.
type UserRepo struct {
	db            *DB
	subscriptions *SubscriptionRepo
}

// NewUserRepo creates a UserRepo backed by db.
func NewUserRepo(db *DB, subscriptions ...*SubscriptionRepo) *UserRepo {
	r := &UserRepo{db: db}
	if len(subscriptions) > 0 {
		r.subscriptions = subscriptions[0]
	}
	return r
}

func normalizeKind(kind string) string {
	k := strings.TrimSpace(strings.ToLower(kind))
	if k == "" {
		return "vless"
	}
	return k
}

// Add inserts a VLESS user; historical kinds are read-only.
func (r *UserRepo) Add(ctx context.Context, kind, name string) (auth.User, error) {
	if normalizeKind(kind) != "vless" {
		return auth.User{}, auth.ErrInvalidUserKind
	}
	name = strings.TrimSpace(name)
	if name == "" {
		return auth.User{}, auth.ErrEmptyUserName
	}
	id := uuid.New()
	u := auth.User{UUID: (&id).String(), Name: name, Kind: "vless", IsActive: true}
	pgUUID, err := toPGUUID(u.UUID)
	if err != nil {
		return auth.User{}, err
	}
	err = r.db.Queries.InsertVlessUser(ctx, sqlc.InsertVlessUserParams{Uuid: pgUUID, Name: u.Name})
	return u, err
}

// Rename updates the display name of a user.
func (r *UserRepo) Rename(ctx context.Context, id, name string) (auth.User, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return auth.User{}, auth.ErrEmptyUserName
	}
	pgUUID, err := toPGUUID(id)
	if err != nil {
		return auth.User{}, err
	}
	row, err := r.db.Queries.RenameUser(ctx, sqlc.RenameUserParams{Name: name, Uuid: pgUUID})
	if errors.Is(err, pgx.ErrNoRows) {
		return auth.User{}, auth.ErrUserNotFound
	}
	return userFromSQLC(sqlc.GetUserRow(row)), err
}

// Remove soft-deletes a user by UUID (sets is_active=false).
func (r *UserRepo) Remove(ctx context.Context, id string) error {
	pgUUID, err := toPGUUID(id)
	if err != nil {
		return err
	}
	affected, err := r.db.Queries.DisableUser(ctx, pgUUID)
	if err != nil {
		return err
	}
	if affected == 0 {
		return auth.ErrUserNotFound
	}
	return nil
}

// Purge permanently deletes a user row. ON DELETE CASCADE on referencing tables
// (traffic_stats, monthly_traffic, notifications, user_ip_observations,
// user_leak_signals) wipes related history.
func (r *UserRepo) Purge(ctx context.Context, id string) error {
	pgUUID, err := toPGUUID(id)
	if err != nil {
		return err
	}
	source, err := r.db.Queries.GetUserEnrollmentSource(ctx, pgUUID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return auth.ErrUserNotFound
		}
		return err
	}
	if source.Valid {
		return errors.New("enrolled accounts must be disabled, not purged")
	}
	affected, err := r.db.Queries.DeleteUser(ctx, pgUUID)
	if err != nil {
		return err
	}
	if affected == 0 {
		return auth.ErrUserNotFound
	}
	return nil
}

// Enable restores a disabled user by UUID.
func (r *UserRepo) Enable(ctx context.Context, id string) error {
	u, ok, err := r.Lookup(ctx, id)
	if err != nil {
		return err
	}
	if !ok {
		return auth.ErrUserNotFound
	}
	if u.Kind != "vless" {
		return auth.ErrUnsupportedForKind
	}
	pgUUID, err := toPGUUID(id)
	if err != nil {
		return err
	}
	affected, err := r.db.Queries.EnableUser(ctx, pgUUID)
	if err != nil {
		return err
	}
	if affected == 0 {
		return auth.ErrUserNotFound
	}
	return nil
}

// SetPreferredExit stores the user's preferred exit node. nil means Auto.
func (r *UserRepo) SetPreferredExit(ctx context.Context, id string, exitID *string) (auth.User, error) {
	pgUUID, err := toPGUUID(id)
	if err != nil {
		return auth.User{}, err
	}
	pgExitID, err := toPGUUIDPtr(exitID)
	if err != nil {
		return auth.User{}, err
	}
	row, err := r.db.Queries.SetUserPreferredExit(ctx, sqlc.SetUserPreferredExitParams{Uuid: pgUUID, PreferredExitID: pgExitID})
	if errors.Is(err, pgx.ErrNoRows) {
		return auth.User{}, auth.ErrUserNotFound
	}
	if err != nil {
		return auth.User{}, err
	}
	return userFromSQLC(sqlc.GetUserRow(row)), nil
}

// RotateUUID replaces a user's UUID and updates references in related tables.
func (r *UserRepo) RotateUUID(ctx context.Context, id string) (string, error) {
	return r.rotateUUID(ctx, id, nil)
}

var ErrSubscriptionReissuePending = errors.New("subscription reissue awaiting runtime application")

// ReissueManualSubscription replaces the VLESS credential and its subscription atomically.
func (r *UserRepo) ReissueManualSubscription(ctx context.Context, id string) (string, string, error) {
	if r.subscriptions == nil || !r.subscriptions.Ready() {
		return "", "", subscriptionkey.ErrUnavailable
	}
	var revoked string
	next, err := r.rotateUUID(ctx, id, &revoked)
	return next, revoked, err
}

func (r *UserRepo) rotateUUID(ctx context.Context, id string, revoked *string) (string, error) {
	u, ok, err := r.Lookup(ctx, id)
	if err != nil {
		return "", err
	}
	if !ok {
		return "", auth.ErrUserNotFound
	}
	if u.Kind != "vless" {
		return "", auth.ErrUnsupportedForKind
	}

	newID := uuid.New()
	newUUID := (&newID).String()

	tx, err := r.db.Pool.Begin(ctx)
	if err != nil {
		return "", err
	}
	defer tx.Rollback(ctx) //nolint:errcheck

	if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(817365007)`); err != nil {
		return "", err
	}
	if revoked != nil {
		var eligible, pending bool
		err = tx.QueryRow(ctx, `SELECT is_active AND kind='vless' AND enrollment_source IS NULL
			AND NOT EXISTS(SELECT 1 FROM service_access s WHERE s.account_id=users.account_id), member_pending
			FROM users WHERE uuid=$1 FOR UPDATE`, id).Scan(&eligible, &pending)
		if err != nil {
			return "", err
		}
		if !eligible {
			return "", pgx.ErrNoRows
		}
		if pending {
			return "", ErrSubscriptionReissuePending
		}
		if *revoked, err = subscriptionDigestTx(ctx, tx, id); err != nil {
			return "", err
		}
	}
	result, err := r.rotateUUIDTx(ctx, tx, id, newUUID, revoked != nil)
	if err != nil {
		return "", err
	}
	if revoked != nil {
		if _, err = tx.Exec(ctx, `UPDATE users SET member_pending=true WHERE uuid=$1`, newUUID); err != nil {
			return "", err
		}
	}
	return result, tx.Commit(ctx)
}

func (r *UserRepo) rotateUUIDTx(ctx context.Context, tx pgx.Tx, id, newUUID string, reissueManual bool) (string, error) {
	qtx := r.db.Queries.WithTx(tx)
	oldPGUUID := mustPGUUID(id)
	newPGUUID := mustPGUUID(newUUID)
	if err := qtx.SkipLegacyTrafficUUIDMirror(ctx); err != nil {
		return "", err
	}
	if err := observeUUIDRotationStep("clone_user", func() error {
		return qtx.CloneUserForUUIDRotation(ctx, sqlc.CloneUserForUUIDRotationParams{Uuid: oldPGUUID, Uuid_2: newPGUUID})
	}); err != nil {
		return "", err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO traffic_hourly(user_uuid,bucket_start,exit_tag,uplink_bytes,downlink_bytes) SELECT $2,bucket_start,exit_tag,uplink_bytes,downlink_bytes FROM traffic_hourly WHERE user_uuid=$1 ON CONFLICT(user_uuid,bucket_start,exit_tag) DO UPDATE SET uplink_bytes=traffic_hourly.uplink_bytes+EXCLUDED.uplink_bytes,downlink_bytes=traffic_hourly.downlink_bytes+EXCLUDED.downlink_bytes`, oldPGUUID, newPGUUID); err != nil {
		return "", err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM traffic_hourly WHERE user_uuid=$1`, oldPGUUID); err != nil {
		return "", err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO traffic_last_seen(user_uuid,last_seen_at) SELECT $2,last_seen_at FROM traffic_last_seen WHERE user_uuid=$1 ON CONFLICT(user_uuid) DO UPDATE SET last_seen_at=GREATEST(traffic_last_seen.last_seen_at,EXCLUDED.last_seen_at)`, oldPGUUID, newPGUUID); err != nil {
		return "", err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM traffic_last_seen WHERE user_uuid=$1`, oldPGUUID); err != nil {
		return "", err
	}
	if err := observeUUIDRotationStep("traffic_stats", func() error {
		return qtx.MoveTrafficStatsUserUUID(ctx, sqlc.MoveTrafficStatsUserUUIDParams{UserUuid: oldPGUUID, UserUuid_2: newPGUUID})
	}); err != nil {
		return "", err
	}
	if err := observeUUIDRotationStep("user_exit_quotas", func() error {
		return qtx.MoveUserExitQuotasUUID(ctx, sqlc.MoveUserExitQuotasUUIDParams{UserUuid: oldPGUUID, UserUuid_2: newPGUUID})
	}); err != nil {
		return "", err
	}
	if err := observeUUIDRotationStep("daily_route_traffic", func() error {
		return qtx.MoveDailyRouteTrafficUserUUID(ctx, sqlc.MoveDailyRouteTrafficUserUUIDParams{UserUuid: oldPGUUID, UserUuid_2: newPGUUID})
	}); err != nil {
		return "", err
	}
	if err := observeUUIDRotationStep("monthly_traffic", func() error {
		return qtx.MoveMonthlyTrafficUserUUID(ctx, sqlc.MoveMonthlyTrafficUserUUIDParams{UserUuid: oldPGUUID, UserUuid_2: newPGUUID})
	}); err != nil {
		return "", err
	}
	if err := observeUUIDRotationStep("notifications", func() error {
		return qtx.MoveNotificationsUserUUID(ctx, sqlc.MoveNotificationsUserUUIDParams{UserUuid: oldPGUUID, UserUuid_2: newPGUUID})
	}); err != nil {
		return "", err
	}
	if err := observeUUIDRotationStep("user_ip_observations", func() error {
		return qtx.MoveIPObservationsUserUUID(ctx, sqlc.MoveIPObservationsUserUUIDParams{UserUuid: oldPGUUID, UserUuid_2: newPGUUID})
	}); err != nil {
		return "", err
	}
	if err := observeUUIDRotationStep("user_leak_signals", func() error {
		return qtx.MoveLeakSignalsUserUUID(ctx, sqlc.MoveLeakSignalsUserUUIDParams{UserUuid: oldPGUUID, UserUuid_2: newPGUUID})
	}); err != nil {
		return "", err
	}
	var deleted int64
	err := observeUUIDRotationStep("delete_old_user", func() error {
		var e error
		deleted, e = qtx.DeleteUser(ctx, oldPGUUID)
		return e
	})
	if err != nil {
		return "", err
	}
	if deleted == 0 {
		return "", auth.ErrUserNotFound
	}

	if reissueManual {
		err = observeUUIDRotationStep("insert_subscription", func() error {
			return r.subscriptions.insertFresh(ctx, tx, newUUID)
		})
	} else {
		err = observeUUIDRotationStep("prepare_subscription", func() error {
			return r.prepareRotatedSubscription(ctx, tx, newUUID)
		})
	}
	if err != nil {
		return "", err
	}
	if err := observeUUIDRotationStep("credential_notification", func() error {
		return personalCredentialChange(ctx, tx, newUUID, "uuid", personalSuppressed(ctx))
	}); err != nil {
		return "", err
	}
	return newUUID, nil
}

// observeUUIDRotationStep logs slow or failed phases without including UUIDs or raw DB errors.
func observeUUIDRotationStep(stage string, run func() error) error {
	started := time.Now()
	err := run()
	elapsed := time.Since(started)
	if err != nil {
		slog.Warn(
			"UUID rotation step failed",
			"stage",
			stage,
			"duration_ms",
			elapsed.Milliseconds(),
			"failure_class",
			uuidRotationFailureClass(err),
		)
		return err
	}
	if elapsed >= 250*time.Millisecond {
		slog.Warn("slow UUID rotation step", "stage", stage, "duration_ms", elapsed.Milliseconds())
	}
	return nil
}

func uuidRotationFailureClass(err error) string {
	if errors.Is(err, context.Canceled) {
		return "context_canceled"
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "deadline_exceeded"
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return "postgres_" + pgErr.Code
	}
	return "other"
}

// List returns all active users ordered by creation time.
func (r *UserRepo) List(ctx context.Context) ([]auth.User, error) {
	rows, err := r.db.Queries.ListActiveUsers(ctx)
	if err != nil {
		return nil, err
	}
	users := make([]auth.User, 0, len(rows))
	for _, row := range rows {
		users = append(users, userFromSQLC(sqlc.GetUserRow(row)))
	}
	return users, nil
}

// ListAll returns active and disabled users ordered by creation time.
func (r *UserRepo) ListAll(ctx context.Context) ([]auth.User, error) {
	rows, err := r.db.Queries.ListAllUsers(ctx)
	if err != nil {
		return nil, err
	}
	users := make([]auth.User, 0, len(rows))
	for _, row := range rows {
		users = append(users, userFromSQLC(sqlc.GetUserRow(row)))
	}
	users, err = r.attachServices(ctx, users)
	if err != nil {
		return nil, err
	}
	return NewRouteRepo(r.db).Attach(ctx, users)
}

// Lookup returns a single user by UUID (active or disabled).
func (r *UserRepo) Lookup(ctx context.Context, id string) (auth.User, bool, error) {
	pgUUID, err := toPGUUID(id)
	if err != nil {
		return auth.User{}, false, err
	}
	row, err := r.db.Queries.GetUser(ctx, pgUUID)
	if errors.Is(err, pgx.ErrNoRows) {
		return auth.User{}, false, nil
	}
	if err != nil {
		return auth.User{}, false, err
	}
	return userFromSQLC(row), true, nil
}

// userFromSQLC preserves the public nullable fields for all user projections.
func userFromSQLC(row sqlc.GetUserRow) auth.User {
	out := auth.User{
		UUID: fromPGUUID(row.Uuid), AccountID: fromPGUUID(row.AccountID),
		Name: row.Name, Kind: row.Kind, IsActive: row.IsActive,
		Enrolled: row.EnrollmentSource.Valid, DisabledAt: ptrFromPGTime(row.DisabledAt),
		SocksUsername: row.SocksUsername.String, SocksPassword: row.SocksPassword.String,
		LeakPolicy: row.LeakPolicy, PreferredExitID: ptrFromPGUUID(row.PreferredExitID),
	}
	if row.SocksPort.Valid {
		v := int(row.SocksPort.Int32)
		out.SocksPort = &v
	}
	if row.LeakMaxConcurrentIps.Valid {
		v := int(row.LeakMaxConcurrentIps.Int32)
		out.LeakMaxConcurrentIPs = &v
	}
	if row.LeakMaxUniqueIps24h.Valid {
		v := int(row.LeakMaxUniqueIps24h.Int32)
		out.LeakMaxUniqueIPs24h = &v
	}
	if out.Kind == "" {
		out.Kind = "vless"
	}
	return out
}
