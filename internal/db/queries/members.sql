-- name: GetMember :one
SELECT uuid::text, telegram_id, name, is_active, enrollment_source, enrolled_at, member_pending,
 preferred_exit_id::text FROM users WHERE telegram_id=$1 AND enrollment_source IS NOT NULL;

-- name: ListMembers :many
SELECT uuid::text, telegram_id, name, is_active, enrollment_source, enrolled_at, member_pending,
 preferred_exit_id::text FROM users WHERE enrollment_source IS NOT NULL ORDER BY enrolled_at;

-- name: GetVPNGroup :one
SELECT chat_id, title, code, enabled FROM vpn_group WHERE singleton=true;

-- name: PutVPNGroup :exec
INSERT INTO vpn_group(singleton,chat_id,title,code,enabled,updated_by) VALUES(true,$1,$2,$3,$4,$5)
ON CONFLICT(singleton) DO UPDATE SET chat_id=EXCLUDED.chat_id,title=EXCLUDED.title,
code=EXCLUDED.code,enabled=EXCLUDED.enabled,updated_by=EXCLUDED.updated_by;

-- name: ListVPNInvites :many
SELECT id,recipient,created_by,created_at,expires_at,used_at,cancelled_at FROM vpn_invites ORDER BY id DESC LIMIT 200;

-- name: CancelVPNInvite :execrows
UPDATE vpn_invites SET cancelled_at=NOW() WHERE id=$1 AND used_at IS NULL AND cancelled_at IS NULL;

-- name: ListMembershipRows :many
SELECT users.uuid, COALESCE(users.telegram_id,0)::bigint AS telegram_id,
 users.name, users.is_active, COALESCE(users.enrollment_source,'')::text AS source,
 users.enrolled_at, users.member_pending, users.preferred_exit_id,
 COALESCE((SELECT row_to_json(reissue_status)::text FROM
   (SELECT id AS operation_id,member_id,status,error_code,created_at,finished_at
    FROM member_subscription_reissues WHERE member_id=users.telegram_id
    ORDER BY created_at DESC,id DESC LIMIT 1) reissue_status),'')::text AS subscription_reissue,
 (SELECT MAX(t.updated_at) FROM monthly_traffic AS t
  WHERE t.user_uuid=users.uuid AND t.uplink_bytes+t.downlink_bytes>0)::timestamptz AS last_traffic_at
FROM users
WHERE enrollment_source IS NOT NULL AND (sqlc.narg(telegram_id)::bigint IS NULL OR telegram_id=sqlc.narg(telegram_id))
ORDER BY enrolled_at;

-- name: ListMembershipInvites :many
SELECT i.id,i.recipient,i.created_by,i.created_at,i.expires_at,i.used_at,i.cancelled_at,
 COALESCE(NULLIF(u.name,''),i.recipient_name)::text AS recipient_name
FROM vpn_invites AS i LEFT JOIN users AS u ON u.telegram_id=i.recipient
ORDER BY i.id DESC LIMIT 200;

-- name: InsertMemberAudit :exec
INSERT INTO vpn_member_audit(actor,member_id,action) VALUES($1,$2,$3);

-- name: GetPendingMemberRevisions :many
SELECT uuid,member_revision FROM users WHERE member_pending;

-- name: AcknowledgeMemberRevision :exec
UPDATE users SET member_pending=false WHERE uuid=$1 AND member_revision=$2 AND is_active=$3;
