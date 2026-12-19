package db

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/NikitaDmitryuk/ultra/internal/auth"
	"github.com/NikitaDmitryuk/ultra/internal/db/sqlc"
	"github.com/NikitaDmitryuk/ultra/internal/runtimestate"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/xtls/xray-core/common/uuid"
)

var ErrEnrollmentDenied = errors.New("enrollment unavailable")

type Member struct {
	SubscriptionReissue *MemberReissue `json:"subscription_reissue,omitempty"`
	LastTrafficAt       *time.Time     `json:"last_traffic_at"`
	UUID                string         `json:"uuid"`
	TelegramID          int64          `json:"telegram_id"`
	Name                string         `json:"name"`
	Active              bool           `json:"active"`
	Source              string         `json:"source"`
	EnrolledAt          time.Time      `json:"enrolled_at"`
	Pending             bool           `json:"pending"`
	PreferredExitID     *string        `json:"preferred_exit_id"`
}
type VPNGroup struct {
	ChatID  int64  `json:"chat_id"`
	Title   string `json:"title"`
	Code    string `json:"code"`
	Enabled bool   `json:"enabled"`
}
type VPNInvite struct {
	RecipientName string     `json:"recipient_name"`
	ID            int64      `json:"id"`
	Recipient     int64      `json:"recipient"`
	CreatedBy     int64      `json:"created_by"`
	CreatedAt     time.Time  `json:"created_at"`
	ExpiresAt     time.Time  `json:"expires_at"`
	UsedAt        *time.Time `json:"used_at"`
	CancelledAt   *time.Time `json:"cancelled_at"`
}
type MemberRepo struct {
	db            *DB
	state         *runtimestate.Store
	Subscriptions *SubscriptionRepo
}

func NewMemberRepo(d *DB) *MemberRepo { return &MemberRepo{db: d} }
func NewRuntimeMemberRepo(d *DB, s *runtimestate.Store) *MemberRepo {
	return &MemberRepo{db: d, state: s}
}
func NewOpaqueToken() (string, error) {
	b := make([]byte, 32)
	if _, e := rand.Read(b); e != nil {
		return "", e
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
func membershipFromRow(row sqlc.ListMembershipRowsRow) (Member, error) {
	m := Member{UUID: fromPGUUID(row.Uuid), TelegramID: row.TelegramID, Name: row.Name,
		Active: row.IsActive, Source: row.Source, EnrolledAt: timeFromPG(row.EnrolledAt), Pending: row.MemberPending}
	if row.PreferredExitID.Valid {
		value := fromPGUUID(row.PreferredExitID)
		m.PreferredExitID = &value
	}
	if row.LastTrafficAt.Valid {
		value := row.LastTrafficAt.Time
		m.LastTrafficAt = &value
	}
	if row.SubscriptionReissue != "" {
		if err := json.Unmarshal([]byte(row.SubscriptionReissue), &m.SubscriptionReissue); err != nil {
			return Member{}, err
		}
	}
	return m, nil
}
func (r *MemberRepo) Get(ctx context.Context, id int64) (Member, error) {
	rows, err := r.db.Queries.ListMembershipRows(ctx, pgtype.Int8{Int64: id, Valid: true})
	if err != nil {
		return Member{}, err
	}
	if len(rows) == 0 {
		return Member{}, pgx.ErrNoRows
	}
	return membershipFromRow(rows[0])
}
func (r *MemberRepo) List(ctx context.Context) ([]Member, error) {
	rows, err := r.db.Queries.ListMembershipRows(ctx, pgtype.Int8{})
	if err != nil {
		return nil, err
	}
	out := make([]Member, 0, len(rows))
	for _, row := range rows {
		m, err := membershipFromRow(row)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, nil
}
func (r *MemberRepo) Group(ctx context.Context) (VPNGroup, error) {
	row, err := r.db.Queries.GetVPNGroup(ctx)
	if errors.Is(err, pgx.ErrNoRows) {
		return VPNGroup{}, nil
	}
	return VPNGroup{ChatID: row.ChatID, Title: row.Title, Code: row.Code, Enabled: row.Enabled}, err
}
func (r *MemberRepo) PutGroup(ctx context.Context, g VPNGroup, actor int64) (VPNGroup, error) {
	if g.ChatID >= 0 || actor <= 0 {
		return g, ErrEnrollmentDenied
	}
	var e error
	g.Code, e = NewOpaqueToken()
	if e != nil {
		return g, e
	}
	tx, e := r.db.Pool.Begin(ctx)
	if e != nil {
		return g, e
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	e = tx.QueryRow(
		ctx,
		`INSERT INTO vpn_group(singleton,chat_id,title,code,enabled,updated_by)
		 VALUES(true,$1,$2,$3,$4,$5)
		 ON CONFLICT(singleton) DO UPDATE SET
		   chat_id=EXCLUDED.chat_id, title=EXCLUDED.title, enabled=EXCLUDED.enabled,
		   updated_by=EXCLUDED.updated_by,
		   code=CASE WHEN vpn_group.chat_id=EXCLUDED.chat_id THEN vpn_group.code ELSE EXCLUDED.code END
		 RETURNING code`,
		g.ChatID,
		g.Title,
		g.Code,
		g.Enabled,
		actor,
	).Scan(&g.Code)
	if e != nil {
		return g, e
	}
	_, e = tx.Exec(ctx, `INSERT INTO vpn_member_audit(actor,action) VALUES($1,'group_configured')`, actor)
	if e != nil {
		return g, e
	}
	return g, tx.Commit(ctx)
}
func (r *MemberRepo) Invite(ctx context.Context, target, actor int64, recipientName ...string) (string, error) {
	name := ""
	if len(recipientName) > 0 {
		runes := []rune(strings.TrimSpace(recipientName[0]))
		name = string(runes[:min(256, len(runes))])
	}
	if target <= 0 || actor <= 0 {
		return "", ErrEnrollmentDenied
	}
	token, e := NewOpaqueToken()
	if e != nil {
		return "", e
	}
	h := sha256.Sum256([]byte(token))
	tx, e := r.db.Pool.Begin(ctx)
	if e != nil {
		return "", e
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	_, e = tx.Exec(
		ctx,
		`INSERT INTO vpn_invites(token_hash,recipient,created_by,expires_at,recipient_name) VALUES($1,$2,$3,NOW()+INTERVAL '7 days',$4)`,
		h[:],
		target,
		actor,
		name,
	)
	if e != nil {
		return "", e
	}
	_, e = tx.Exec(ctx, `INSERT INTO vpn_member_audit(actor,member_id,action) VALUES($1,$2,'invite_created')`, actor, target)
	if e != nil {
		return "", e
	}
	return token, tx.Commit(ctx)
}
func (r *MemberRepo) Invites(ctx context.Context) ([]VPNInvite, error) {
	rows, err := r.db.Queries.ListMembershipInvites(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]VPNInvite, 0, len(rows))
	for _, row := range rows {
		v := VPNInvite{
			ID:            row.ID,
			Recipient:     row.Recipient,
			CreatedBy:     row.CreatedBy,
			CreatedAt:     timeFromPG(row.CreatedAt),
			ExpiresAt:     timeFromPG(row.ExpiresAt),
			RecipientName: row.RecipientName,
		}
		if row.UsedAt.Valid {
			value := row.UsedAt.Time
			v.UsedAt = &value
		}
		if row.CancelledAt.Valid {
			value := row.CancelledAt.Time
			v.CancelledAt = &value
		}
		out = append(out, v)
	}
	return out, nil
}
func (r *MemberRepo) CancelInvite(ctx context.Context, id, actor int64) error {
	tx, e := r.db.Pool.Begin(ctx)
	if e != nil {
		return e
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	_, e = tx.Exec(ctx, `UPDATE vpn_invites SET cancelled_at=NOW() WHERE id=$1 AND used_at IS NULL`, id)
	if e != nil {
		return e
	}
	_, e = tx.Exec(ctx, `INSERT INTO vpn_member_audit(actor,action) VALUES($1,'invite_cancelled')`, actor)
	if e != nil {
		return e
	}
	return tx.Commit(ctx)
}

// Enroll is called only by the authenticated relay API. Group proof is obtained by
// the trusted bot; the current code/chat pair is checked again under a row lock.
func (r *MemberRepo) Enroll(ctx context.Context, id int64, name, source, token string, chatID int64) (Member, error) {
	if id <= 0 || (source != "group" && source != "invite") {
		return Member{}, ErrEnrollmentDenied
	}
	tx, e := r.db.Pool.Begin(ctx)
	if e != nil {
		return Member{}, e
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	if _, e = tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, id); e != nil {
		return Member{}, e
	}
	var existing string
	e = tx.QueryRow(ctx, `SELECT uuid::text FROM users WHERE telegram_id=$1`, id).Scan(&existing)
	if e == nil {
		if e = tx.Commit(ctx); e != nil {
			return Member{}, e
		}
		return r.Get(ctx, id)
	}
	if !errors.Is(e, pgx.ErrNoRows) {
		return Member{}, e
	}
	if source == "group" {
		var allowed bool
		e = tx.QueryRow(ctx, `SELECT enabled AND code=$1 AND chat_id=$2 FROM vpn_group WHERE singleton FOR UPDATE`, token, chatID).
			Scan(&allowed)
		if e != nil || !allowed {
			return Member{}, ErrEnrollmentDenied
		}
	} else {
		h := sha256.Sum256([]byte(token))
		var inviteID int64
		e = tx.QueryRow(ctx, `SELECT id FROM vpn_invites WHERE token_hash=$1 AND recipient=$2 AND expires_at>NOW() AND used_at IS NULL AND cancelled_at IS NULL FOR UPDATE`, h[:], id).Scan(&inviteID)
		if e != nil {
			return Member{}, ErrEnrollmentDenied
		}
		if _, e = tx.Exec(ctx, `UPDATE vpn_invites SET used_at=NOW() WHERE id=$1`, inviteID); e != nil {
			return Member{}, e
		}
	}
	key := uuid.New()
	_, e = tx.Exec(
		ctx,
		`INSERT INTO users(uuid,name,telegram_id,kind,enrollment_source,enrolled_at,member_pending) VALUES($1,$2,$3,'vless',$4,NOW(),true)`,
		key.String(),
		name,
		id,
		source,
	)
	if e != nil {
		return Member{}, e
	}
	_, e = tx.Exec(ctx, `INSERT INTO vpn_member_audit(actor,member_id,action) VALUES($1,$1,'registered')`, id)
	if e != nil {
		return Member{}, e
	}
	_, e = tx.Exec(
		ctx,
		`INSERT INTO vpn_member_notifications(member_id,admin_id) SELECT $1,telegram_id FROM bot_admins ON CONFLICT DO NOTHING`,
		id,
	)
	if e != nil {
		return Member{}, e
	}
	if e = tx.Commit(ctx); e != nil {
		return Member{}, e
	}
	return r.Get(ctx, id)
}

func (r *MemberRepo) Audit(ctx context.Context, actor, id int64, action string) error {
	return r.db.Queries.InsertMemberAudit(
		ctx,
		sqlc.InsertMemberAuditParams{Actor: actor, MemberID: pgtype.Int8{Int64: id, Valid: true}, Action: action},
	)
}

// Snapshot identifies exactly which desired versions a successful application acknowledges.
func (r *MemberRepo) Snapshot(ctx context.Context) (map[string]int64, error) {
	rows, err := r.db.Queries.GetPendingMemberRevisions(ctx)
	if err != nil {
		return nil, err
	}
	out := map[string]int64{}
	for _, row := range rows {
		out[fromPGUUID(row.Uuid)] = row.MemberRevision
	}
	return out, nil
}

// Acknowledge clears only revisions present in the committed runtime input.
func (r *MemberRepo) Acknowledge(ctx context.Context, snapshot map[string]int64, applied []auth.User) error {
	for _, user := range applied {
		revision, pending := snapshot[user.UUID]
		if !pending {
			continue
		}
		id, err := toPGUUID(user.UUID)
		if err != nil {
			return err
		}
		if err = r.db.Queries.AcknowledgeMemberRevision(ctx, sqlc.AcknowledgeMemberRevisionParams{Uuid: id, MemberRevision: revision, IsActive: user.IsActive}); err != nil {
			return err
		}
	}
	return nil
}
func (r *MemberRepo) SetActive(ctx context.Context, id, actor int64, active bool) error {
	tx, e := r.db.Pool.Begin(ctx)
	if e != nil {
		return e
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	result, e := tx.Exec(
		ctx,
		`UPDATE users SET is_active=$2,disabled_at=CASE WHEN $2 THEN NULL ELSE NOW() END WHERE telegram_id=$1 AND enrollment_source IS NOT NULL`,
		id,
		active,
	)
	if e != nil {
		return e
	}
	if result.RowsAffected() != 1 {
		return pgx.ErrNoRows
	}
	action := "disabled"
	if active {
		action = "enabled"
	}
	_, e = tx.Exec(ctx, `INSERT INTO vpn_member_audit(actor,member_id,action) VALUES($1,$2,$3)`, actor, id, action)
	if e != nil {
		return e
	}
	return tx.Commit(ctx)
}

// ExpectedUUID makes an uncertain reset retry safe: an already replaced UUID is not rotated again.
func (r *MemberRepo) Reset(ctx context.Context, id, actor int64, expected string) error {
	_, err := r.ResetSubscription(ctx, id, actor, expected)
	return err
}

func (r *MemberRepo) ResetSubscription(ctx context.Context, id, actor int64, expected string) (string, error) {
	if expected == "" {
		return "", ErrEnrollmentDenied
	}
	tx, e := r.db.Pool.Begin(ctx)
	if e != nil {
		return "", e
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	digest, e := r.resetSubscriptionTx(ctx, tx, id, actor, expected)
	if e != nil {
		return "", e
	}
	e = observeUUIDRotationStep("commit", func() error { return tx.Commit(ctx) })
	return digest, e
}

func (r *MemberRepo) resetSubscriptionTx(ctx context.Context, tx pgx.Tx, id, actor int64, expected string) (string, error) {
	var e error
	if e = observeUUIDRotationStep("lock_member", func() error {
		_, lockErr := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, id)
		return lockErr
	}); e != nil {
		return "", e
	}
	if e = observeUUIDRotationStep("lock_uuid_rotation", func() error {
		_, lockErr := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(817365007)`)
		return lockErr
	}); e != nil {
		return "", e
	}
	var current string
	e = observeUUIDRotationStep("load_member", func() error {
		return tx.QueryRow(ctx, `SELECT uuid::text FROM users WHERE telegram_id=$1 AND enrollment_source IS NOT NULL FOR UPDATE`, id).
			Scan(&current)
	})
	if e != nil {
		return "", e
	}
	if current != expected {
		return "", nil
	}
	var digest string
	e = observeUUIDRotationStep("read_old_subscription", func() error {
		var digestErr error
		digest, digestErr = subscriptionDigestTx(ctx, tx, current)
		return digestErr
	})
	if e != nil {
		return "", e
	}
	nextID := uuid.New()
	next := nextID.String()
	if _, e = NewUserRepo(r.db, r.Subscriptions).rotateUUIDTx(func() context.Context {
		if actor == id {
			return WithPersonalNotificationSuppressed(ctx)
		}
		return ctx
	}(), tx, current, next, false); e != nil {
		return "", e
	}
	e = observeUUIDRotationStep("write_member_audit", func() error {
		_, auditErr := tx.Exec(ctx, `INSERT INTO vpn_member_audit(actor,member_id,action) VALUES($1,$2,'reset')`, actor, id)
		return auditErr
	})
	if e != nil {
		return "", e
	}
	return digest, nil
}

func (r *MemberRepo) ReissueManualSubscription(ctx context.Context, id string) (string, string, error) {
	return NewUserRepo(r.db, r.Subscriptions).ReissueManualSubscription(ctx, id)
}
