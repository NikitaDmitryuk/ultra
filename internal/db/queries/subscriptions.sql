-- name: ResolveActiveSubscriptionToken :one
SELECT u.uuid FROM subscription_tokens AS t
JOIN users AS u ON u.uuid=t.user_uuid
WHERE u.is_active AND u.kind='vless' AND NOT u.member_pending
  AND NOT EXISTS(SELECT 1 FROM service_access AS s WHERE s.account_id=u.account_id)
  AND t.token_hash=$1;

-- name: IsSubscriptionAdminOwner :one
SELECT EXISTS(SELECT 1 FROM users AS u JOIN bot_admins AS a ON a.telegram_id=u.telegram_id WHERE u.uuid=$1);

-- name: ListActiveSubscriptionTokens :many
SELECT u.uuid,t.encrypted_token,t.key_version
FROM subscription_tokens AS t JOIN users AS u ON u.uuid=t.user_uuid
WHERE u.is_active AND u.kind='vless' AND NOT u.member_pending
  AND NOT EXISTS(SELECT 1 FROM service_access AS s WHERE s.account_id=u.account_id)
  AND t.encrypted_token IS NOT NULL AND t.key_version IS NOT NULL
  AND NOT EXISTS(SELECT 1 FROM member_subscription_reissues AS j WHERE j.expected_uuid=u.uuid AND j.status='pending')
ORDER BY u.uuid;
