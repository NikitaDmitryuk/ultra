package db

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"

	"github.com/NikitaDmitryuk/ultra/internal/subscriptionkey"
	"github.com/jackc/pgx/v5"
	"gorm.io/gorm"
)

var ErrLegacySubscription = errors.New("legacy subscription requires explicit rotation")

type SubscriptionRepo struct {
	db   *DB
	keys *subscriptionkey.Ring
}

func NewSubscriptionRepo(db *DB, keys ...*subscriptionkey.Ring) *SubscriptionRepo {
	r := &SubscriptionRepo{db: db}
	if len(keys) > 0 {
		r.keys = keys[0]
	}
	return r
}
func (r *SubscriptionRepo) Ready() bool { _, _, e := r.keys.Seal("availability", ""); return e == nil }

// GetOrCreate recovers a stable link. Legacy hash-only credentials are never silently replaced.
func (r *SubscriptionRepo) GetOrCreate(ctx context.Context, id string) (string, error) {
	return r.issue(ctx, id, false)
}
func (r *SubscriptionRepo) Rotate(ctx context.Context, id string) (string, error) {
	return r.issue(ctx, id, true)
}

// GetOrReissue recovers a stable subscription link, replacing only credentials
// that cannot be recovered with the configured key ring. The user row lock
// serializes concurrent recovery requests so they all receive the same token.
func (r *SubscriptionRepo) GetOrReissue(ctx context.Context, id string) (string, bool, error) {
	if !r.Ready() {
		return "", false, subscriptionkey.ErrUnavailable
	}
	tx, err := r.db.Pool.Begin(ctx)
	if err != nil {
		return "", false, err
	}
	defer func() { _ = tx.Rollback(ctx) }() //nolint:errcheck
	var active bool
	if err = tx.QueryRow(ctx, `SELECT is_active AND kind='vless' AND NOT EXISTS(SELECT 1 FROM service_access s WHERE s.account_id=users.account_id) FROM users WHERE uuid=$1 FOR UPDATE`, id).Scan(&active); err != nil {
		return "", false, err
	}
	if !active {
		return "", false, pgx.ErrNoRows
	}
	var encrypted []byte
	var version *string
	err = tx.QueryRow(ctx, `SELECT encrypted_token,key_version FROM subscription_tokens WHERE user_uuid=$1`, id).Scan(&encrypted, &version)
	rotated := false
	if err == nil {
		if version == nil || len(encrypted) == 0 {
			err = ErrLegacySubscription
		} else {
			var token string
			token, err = r.keys.Open(id, encrypted, *version)
			if err == nil {
				return token, false, tx.Commit(ctx)
			}
		}
	} else if errors.Is(err, pgx.ErrNoRows) {
		err = nil
	} else {
		return "", false, err
	}
	if err != nil && !errors.Is(err, ErrLegacySubscription) && !errors.Is(err, subscriptionkey.ErrUnavailable) {
		return "", false, err
	}
	rotated = err != nil
	if err := guardPendingMemberReissue(ctx, tx, id); err != nil {
		return "", false, err
	}
	token, err := NewOpaqueToken()
	if err != nil {
		return "", false, err
	}
	sealed, keyVersion, err := r.keys.Seal(id, token)
	if err != nil {
		return "", false, err
	}
	digest := sha256.Sum256([]byte(token))
	_, err = tx.Exec(ctx, `INSERT INTO subscription_tokens(user_uuid,token_hash,encrypted_token,key_version) VALUES($1,$2,$3,$4)
 ON CONFLICT(user_uuid) DO UPDATE SET token_hash=EXCLUDED.token_hash,encrypted_token=EXCLUDED.encrypted_token,key_version=EXCLUDED.key_version`, id, digest[:], sealed, keyVersion)
	if err != nil {
		return "", false, err
	}
	if rotated {
		if err = personalCredentialChange(ctx, tx, id, "subscription_token", personalSuppressed(ctx)); err != nil {
			return "", false, err
		}
	}
	return token, rotated, tx.Commit(ctx)
}

func (r *SubscriptionRepo) issue(ctx context.Context, id string, rotate bool) (string, error) {
	if !r.Ready() {
		return "", subscriptionkey.ErrUnavailable
	}
	tx, err := r.db.Pool.Begin(ctx)
	if err != nil {
		return "", err
	}
	defer func() { _ = tx.Rollback(ctx) }() //nolint:errcheck
	var active bool
	err = tx.QueryRow(ctx, `SELECT is_active AND kind='vless' AND NOT EXISTS(SELECT 1 FROM service_access s WHERE s.account_id=users.account_id) FROM users WHERE uuid=$1 FOR UPDATE`, id).
		Scan(&active)
	if err != nil {
		return "", err
	}
	if !active {
		return "", pgx.ErrNoRows
	}
	if !rotate {
		var encrypted []byte
		var version *string
		err = tx.QueryRow(ctx, `SELECT encrypted_token,key_version FROM subscription_tokens WHERE user_uuid=$1`, id).
			Scan(&encrypted, &version)
		if err == nil {
			if version == nil || len(encrypted) == 0 {
				return "", ErrLegacySubscription
			}
			token, e := r.keys.Open(id, encrypted, *version)
			if e != nil {
				return "", e
			}
			return token, tx.Commit(ctx)
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return "", err
		}
	}
	if err := guardPendingMemberReissue(ctx, tx, id); err != nil {
		return "", err
	}
	token, err := NewOpaqueToken()
	if err != nil {
		return "", err
	}
	encrypted, version, err := r.keys.Seal(id, token)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256([]byte(token))
	_, err = tx.Exec(ctx, `INSERT INTO subscription_tokens(user_uuid,token_hash,encrypted_token,key_version) VALUES($1,$2,$3,$4)
 ON CONFLICT(user_uuid) DO UPDATE SET token_hash=EXCLUDED.token_hash,encrypted_token=EXCLUDED.encrypted_token,key_version=EXCLUDED.key_version`, id, digest[:], encrypted, version)
	if err != nil {
		return "", err
	}
	if rotate {
		if err = personalCredentialChange(ctx, tx, id, "subscription_token", personalSuppressed(ctx)); err != nil {
			return "", err
		}
	}
	return token, tx.Commit(ctx)
}
func (r *SubscriptionRepo) Revoke(ctx context.Context, id string) error {
	tx, e := r.db.Pool.Begin(ctx)
	if e != nil {
		return e
	}
	defer func() { _ = tx.Rollback(ctx) }()
	tag, e := tx.Exec(ctx, `DELETE FROM subscription_tokens WHERE user_uuid=$1`, id)
	if e != nil {
		return e
	}
	if tag.RowsAffected() > 0 {
		if e = personalCredentialChange(ctx, tx, id, "subscription_token", true); e != nil {
			return e
		}
	}
	return tx.Commit(ctx)
}

func (r *SubscriptionRepo) Resolve(ctx context.Context, token string) (string, error) {
	raw, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil || len(raw) != 32 {
		return "", pgx.ErrNoRows
	}
	digest := sha256.Sum256([]byte(token))
	var row struct{ UUID string }
	err = cloudLookupError(r.activeTokens(ctx).Select("u.uuid").Where("t.token_hash = ?", digest[:]).Take(&row).Error)
	return row.UUID, err
}

// IsAdminOwner resolves permissions from the subscription owner, never request metadata.
func (r *SubscriptionRepo) IsAdminOwner(ctx context.Context, id string) (bool, error) {
	var rows []struct{ UUID string }
	err := r.db.orm.WithContext(ctx).
		Table("users AS u").
		Select("u.uuid").
		Joins("JOIN bot_admins a ON a.telegram_id = u.telegram_id").
		Where("u.uuid = ?", id).
		Limit(1).
		Find(&rows).
		Error
	return len(rows) > 0, err
}

// EnqueueIngressNotice deduplicates a rollout notice across retries and concurrent callers.
func (r *SubscriptionRepo) EnqueueIngressNotice(ctx context.Context, key, text string) (int64, error) {
	tx, err := r.db.Pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext($1))`, "ultra-ingress:"+key); err != nil {
		return 0, err
	}
	tag, err := tx.Exec(ctx, `INSERT INTO notifications(user_uuid,telegram_id,type,payload)
 SELECT u.uuid,u.telegram_id,'ingress_migration',jsonb_build_object('text',$2::text,'dedupe_key',$1::text)
 FROM users u JOIN subscription_tokens s ON s.user_uuid=u.uuid
 WHERE u.is_active AND u.kind='vless' AND NOT u.member_pending AND u.telegram_id IS NOT NULL
 AND NOT EXISTS(SELECT 1 FROM notifications n WHERE n.telegram_id=u.telegram_id AND n.type='ingress_migration' AND n.payload->>'dedupe_key'=$1)`, key, text)
	if err != nil {
		return 0, err
	}
	if err = tx.Commit(ctx); err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

// ListActiveTokens decrypts existing eligible subscriptions without issuing any.
// Legacy hash-only tokens cannot be exported and are deliberately skipped.
func (r *SubscriptionRepo) ListActiveTokens(ctx context.Context) ([]string, error) {
	if !r.Ready() {
		return nil, subscriptionkey.ErrUnavailable
	}
	var rows []struct {
		UUID           string
		EncryptedToken []byte
		KeyVersion     string
	}
	e := r.activeTokens(ctx).
		Select("u.uuid, t.encrypted_token, t.key_version").
		Where("t.encrypted_token IS NOT NULL AND t.key_version IS NOT NULL").
		Where("NOT EXISTS (SELECT 1 FROM member_subscription_reissues j WHERE j.expected_uuid=u.uuid AND j.status='pending')").
		Order("u.uuid").
		Find(&rows).
		Error
	if e != nil {
		return nil, e
	}
	out := []string{}
	for _, row := range rows {
		if len(row.EncryptedToken) == 0 {
			continue
		}
		token, e := r.keys.Open(row.UUID, row.EncryptedToken, row.KeyVersion)
		if e != nil {
			return nil, e
		}
		out = append(out, token)
	}
	return out, nil
}

// Build the eligibility predicate once so resolving and exporting tokens agree.
func (r *SubscriptionRepo) activeTokens(ctx context.Context) *gorm.DB {
	services := r.db.orm.Table("service_access AS s").Select("1").Where("s.account_id = u.account_id")
	return r.db.orm.WithContext(ctx).
		Table("subscription_tokens AS t").
		Joins("JOIN users u ON u.uuid = t.user_uuid").
		Where("u.is_active AND u.kind = ? AND NOT u.member_pending", "vless").
		Where("NOT EXISTS (?)", services)
}

// Existing decrypts a current subscription without creating or rotating it.
func (r *SubscriptionRepo) Existing(ctx context.Context, id string) (string, error) {
	var encrypted []byte
	var version *string
	err := r.db.Pool.QueryRow(ctx, `SELECT t.encrypted_token,t.key_version FROM subscription_tokens t JOIN users u ON u.uuid=t.user_uuid WHERE u.uuid=$1 AND u.is_active AND NOT u.member_pending AND u.kind='vless' AND NOT EXISTS(SELECT 1 FROM service_access s WHERE s.account_id=u.account_id)`, id).
		Scan(&encrypted, &version)
	if err != nil {
		return "", err
	}
	if version == nil || len(encrypted) == 0 {
		return "", ErrLegacySubscription
	}
	return r.keys.Open(id, encrypted, *version)
}

// prepareRotatedSubscription is part of the administrative UUID transaction,
// never called from notification generation/delivery. Failure rolls back reset.
func (r *UserRepo) prepareRotatedSubscription(ctx context.Context, tx pgx.Tx, id string) error {
	var opted, eligible bool
	if e := tx.QueryRow(ctx, `SELECT p.credentials,u.telegram_id IS NOT NULL AND u.telegram_id>0 AND u.is_active AND u.kind='vless' AND NOT EXISTS(SELECT 1 FROM service_access s WHERE s.account_id=u.account_id) FROM personal_notification_preferences p JOIN users u USING(account_id) WHERE u.uuid=$1`, id).Scan(&opted, &eligible); e != nil {
		return e
	}
	if !eligible {
		return nil
	}
	if r.subscriptions == nil || !r.subscriptions.Ready() {
		if opted {
			return subscriptionkey.ErrUnavailable
		}
		return nil
	}

	return r.subscriptions.insertFresh(ctx, tx, id)
}

func (r *SubscriptionRepo) insertFresh(ctx context.Context, tx pgx.Tx, id string) error {
	token, e := NewOpaqueToken()
	if e != nil {
		return e
	}
	encrypted, version, e := r.keys.Seal(id, token)
	if e != nil {
		return e
	}
	digest := sha256.Sum256([]byte(token))
	_, e = tx.Exec(
		ctx,
		`INSERT INTO subscription_tokens(user_uuid,token_hash,encrypted_token,key_version) VALUES($1,$2,$3,$4)`,
		id,
		digest[:],
		encrypted,
		version,
	)
	return e
}

// ManualReissueStatus reads the current link only after runtime application.
func (r *SubscriptionRepo) ManualReissueStatus(ctx context.Context, id string, includeLink bool) (bool, string, error) {
	var pending bool
	var encrypted []byte
	var version *string
	err := r.db.Pool.QueryRow(ctx, `SELECT u.member_pending, t.encrypted_token, t.key_version
		FROM users u LEFT JOIN subscription_tokens t ON t.user_uuid=u.uuid
		WHERE u.uuid=$1 AND u.is_active AND u.kind='vless' AND u.enrollment_source IS NULL
		AND NOT EXISTS(SELECT 1 FROM service_access s WHERE s.account_id=u.account_id)`, id).Scan(&pending, &encrypted, &version)
	if err != nil || pending || !includeLink || version == nil || len(encrypted) == 0 {
		return pending, "", err
	}
	token, err := r.keys.Open(id, encrypted, *version)
	if errors.Is(err, subscriptionkey.ErrUnavailable) {
		return false, "", nil
	}
	return false, token, err
}

// Read under the owner row lock so issuance cannot replace the revoked token.
func subscriptionDigestTx(ctx context.Context, tx pgx.Tx, id string) (string, error) {
	var digest string
	err := tx.QueryRow(ctx, `SELECT encode(token_hash, 'hex') FROM subscription_tokens WHERE user_uuid=$1`, id).Scan(&digest)
	if errors.Is(err, pgx.ErrNoRows) {
		err = nil
	}
	return digest, err
}

// Called under the users row lock shared with EnqueueReissue. Keep the token
// digest immutable between durable enqueue and the cache invalidation barrier.
func guardPendingMemberReissue(ctx context.Context, tx pgx.Tx, id string) error {
	var pending bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM member_subscription_reissues WHERE expected_uuid=$1 AND status='pending')`, id).Scan(&pending); err != nil {
		return err
	}
	if pending {
		return ErrSubscriptionReissuePending
	}
	return nil
}
