-- name: EnsureVultrBudget :exec
INSERT INTO exit_traffic_budgets(exit_id,instance_id,monthly_bytes,source)
VALUES($1,$2,$3,'vultr')
ON CONFLICT(exit_id) DO UPDATE SET instance_id=EXCLUDED.instance_id,monthly_bytes=EXCLUDED.monthly_bytes;

-- name: GetUnappliedQuotaSnapshot :many
SELECT user_uuid,exit_id,day,used_bytes,limit_bytes,blocked,reason
FROM user_exit_quotas WHERE NOT applied;

-- name: MarkQuotaSnapshotApplied :exec
UPDATE user_exit_quotas SET applied=true
WHERE user_uuid=$1 AND exit_id=$2 AND day=$3 AND used_bytes=$4
  AND limit_bytes=$5 AND blocked=$6 AND reason=$7;

-- name: HasAvailableQuotaExit :one
SELECT EXISTS(
 SELECT 1 FROM user_exit_quotas AS q
 JOIN exit_nodes AS x ON x.id=q.exit_id
 WHERE q.user_uuid=$1 AND NOT q.blocked AND x.enabled
);

-- name: GetMemberAccountByTelegram :one
SELECT account_id FROM users WHERE telegram_id=$1;

-- name: GetMemberLimits :many
SELECT b.exit_id,
 COALESCE(NULLIF(n.display_name,''),NULLIF(n.city,''),n.name) AS name,
 b.monthly_bytes AS monthly,b.is_fallback AS fallback,
 q.used_bytes AS used,q.limit_bytes AS limit,q.day,q.blocked,q.applied,
 COALESCE(q.reason,'')::text AS reason
FROM exit_traffic_budgets AS b
JOIN exit_nodes AS n ON n.id=b.exit_id
JOIN users AS u ON u.telegram_id=$1
LEFT JOIN user_exit_quotas AS q ON q.user_uuid=u.uuid AND q.exit_id=b.exit_id
WHERE n.enabled AND b.source <> 'vultr'
ORDER BY n.priority,n.id;
