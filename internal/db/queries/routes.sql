-- name: AttachRouteCredentials :many
SELECT c.user_uuid, c.uuid, l.id AS location_id, l.name, l.exit_id, c.purpose,
       (l.published AND l.applied AND (c.purpose='ordinary' OR l.gaming_enabled)) AS published
FROM vpn_route_credentials AS c
JOIN vpn_locations AS l ON l.id = c.location_id
ORDER BY l.name, c.uuid;

-- name: AttachBlockedExits :many
SELECT u.uuid, b.exit_id, COALESCE(NULLIF(q.reason, ''), 'quota_pending')::text AS reason
FROM users AS u
CROSS JOIN exit_traffic_budgets AS b
LEFT JOIN user_exit_quotas AS q ON q.user_uuid = u.uuid AND q.exit_id = b.exit_id
WHERE COALESCE(q.blocked, true);

-- name: AttachFallbackExit :many
SELECT exit_id FROM exit_traffic_budgets WHERE is_fallback;

-- name: UnpublishExitRoutes :exec
WITH removed_gaming AS (
 DELETE FROM vpn_route_credentials c USING vpn_locations l
 WHERE c.location_id=l.id AND l.exit_id=$1 AND c.purpose='gaming'
)
UPDATE vpn_locations AS target SET published=false, applied=false, gaming_enabled=false, exit_id=NULL WHERE target.exit_id=$1;

-- name: SetExitPin :exec
UPDATE exit_nodes SET pinned_peer_cert_sha256=$2 WHERE id=$1;

-- name: MarkExitRoutesApplied :exec
UPDATE vpn_locations SET applied=true WHERE exit_id=$1;

-- name: UpsertNodeReplicationState :exec
INSERT INTO node_replication(node_id,state,free_bytes,required_bytes,detail)
VALUES($1,$2,$3,$4,$5)
ON CONFLICT(node_id) DO UPDATE SET state=EXCLUDED.state, detail=EXCLUDED.detail,
 checked_at=NOW(),
 free_bytes=CASE WHEN $3>0 THEN EXCLUDED.free_bytes ELSE node_replication.free_bytes END,
 required_bytes=CASE WHEN $4>0 THEN EXCLUDED.required_bytes ELSE node_replication.required_bytes END;

-- name: MarkManualRoutesApplied :exec
UPDATE vpn_locations SET applied=true WHERE provider_region IS NULL AND published AND NOT applied;
