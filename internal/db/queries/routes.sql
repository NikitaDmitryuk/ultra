-- name: AttachRouteCredentials :many
SELECT c.user_uuid, c.uuid, l.id AS location_id, l.name, l.exit_id, c.purpose,
       (l.published AND CASE WHEN c.purpose='ordinary' THEN l.applied
        ELSE l.gaming_state='enabled' AND l.gaming_applied_generation=l.gaming_generation END) AS published
FROM vpn_route_credentials AS c
JOIN vpn_locations AS l ON l.id = c.location_id
WHERE c.purpose='ordinary' OR (l.published AND l.exit_id IS NOT NULL AND l.gaming_enabled
 AND (l.gaming_state='enabled' OR (l.gaming_state='enabling' AND l.gaming_phase IN ('bridge_pending','provisioning'))))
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
UPDATE vpn_locations AS target SET published=false, applied=false, exit_id=NULL,
 gaming_enabled=false,
 gaming_generation=gaming_generation+CASE WHEN gaming_generation>0 THEN 1 ELSE 0 END,
 gaming_applied_generation=gaming_generation+CASE WHEN gaming_generation>0 THEN 1 ELSE 0 END,
 gaming_state='disabled', gaming_phase='idle', gaming_error_code=''
WHERE target.exit_id=$1;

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

-- name: GetGamingOperation :one
SELECT * FROM vpn_locations WHERE id=$1 AND published AND exit_id IS NOT NULL;

-- name: GetGamingOperationByExit :one
SELECT * FROM vpn_locations WHERE exit_id=$1 AND published
ORDER BY provider_region NULLS LAST,id LIMIT 1;

-- name: ListGamingLocations :many
SELECT * FROM vpn_locations WHERE published AND exit_id IS NOT NULL ORDER BY name,id;

-- name: LockGamingOperation :one
SELECT * FROM vpn_locations WHERE id=$1 AND published AND exit_id IS NOT NULL FOR UPDATE;

-- name: ListPendingGamingOperations :many
SELECT l.* FROM vpn_locations l
 WHERE l.published AND l.exit_id IS NOT NULL AND l.gaming_state IN ('enabling','disabling')
   AND (l.gaming_phase <> 'provisioning' OR (l.applied AND EXISTS (
     SELECT 1 FROM cloud_operations o WHERE o.id=l.exit_id AND o.state='ready'
   )))
 ORDER BY l.id;

-- name: SaveGamingOperation :one
UPDATE vpn_locations SET
 gaming_generation=sqlc.arg(generation),
 gaming_applied_generation=sqlc.arg(applied_generation),
 gaming_enabled=sqlc.arg(desired_enabled), gaming_state=sqlc.arg(state),
 gaming_phase=sqlc.arg(phase), gaming_error_code=sqlc.arg(error_code)
WHERE id=sqlc.arg(location_id) AND gaming_generation=sqlc.arg(expected_generation)
RETURNING *;

-- name: InsertGamingCredentials :exec
INSERT INTO vpn_route_credentials(uuid,user_uuid,location_id,purpose)
SELECT gen_random_uuid(),u.uuid,$1,'gaming' FROM users u WHERE u.kind='vless'
 AND NOT EXISTS(SELECT 1 FROM service_access s WHERE s.account_id=u.account_id)
ON CONFLICT DO NOTHING;

-- name: DeleteGamingCredentials :exec
DELETE FROM vpn_route_credentials WHERE location_id=$1 AND purpose='gaming';

-- name: GetGamingCapabilityRevision :one
SELECT revision FROM gaming_capability_revision WHERE singleton;
