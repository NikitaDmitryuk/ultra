-- name: LockCloudReservation :exec
SELECT pg_advisory_xact_lock(817365005);

-- name: SaveCloudOffer :exec
INSERT INTO cloud_offers(id,actor,expires_at,body) VALUES($1,$2,$3,$4);

-- name: GetCloudOfferBody :one
SELECT body FROM cloud_offers WHERE id=$1;

-- name: ListCloudOperationBodies :many
SELECT body FROM cloud_operations ORDER BY created_at;

-- name: SaveCloudOperation :execrows
UPDATE cloud_operations SET state=$2,body=$3,occupies_slot=$4
WHERE id=$1 AND COALESCE(body->>'reinstall_job_id','')=$5::text
AND COALESCE(body->>'reinstall_target','')=$6::text;

-- name: InsertCloudAudit :exec
INSERT INTO cloud_audit(actor,operation_id,action) VALUES($1,$2,$3);

-- name: InsertCloudEvent :exec
INSERT INTO cloud_operation_events(operation_id,phase,outcome,code,http_status,duration_ms,created_at)
VALUES($1,$2,$3,$4,$5,$6,$7);

-- name: ListCloudEvents :many
SELECT operation_id,phase,outcome,code,http_status,duration_ms,created_at
FROM cloud_operation_events WHERE operation_id=$1 ORDER BY id DESC LIMIT 100;

-- name: CloudOperationBody :one
SELECT body FROM cloud_operations WHERE id=$1;

-- name: CloudReplacementEligible :one
-- Existing JSON can predate canonical persistence, including UUID URN spelling.
SELECT EXISTS(SELECT 1 FROM cloud_operations ready WHERE ready.id=$1 AND ready.state='ready')
 AND NOT EXISTS(SELECT 1 FROM cloud_operations replacement WHERE replacement.occupies_slot AND NULLIF(regexp_replace(replacement.body->'offer'->>'replace_id','^urn:uuid:','','i'),'')::uuid=$1);

-- name: CloudOccupiedSlots :one
SELECT COUNT(*) FROM cloud_operations WHERE occupies_slot;

-- name: CloudOfferValid :one
SELECT expires_at>NOW() AND actor=$2 FROM cloud_offers WHERE id=$1;

-- name: InsertReservedCloudOperation :exec
INSERT INTO cloud_operations(id,state,body) VALUES($1,$2,$3);

-- name: InsertCloudConfirmation :exec
INSERT INTO cloud_audit(actor,operation_id,action) VALUES($1,$2,'confirmed');

-- name: LockCloudWorker :exec
SELECT pg_advisory_lock(817365006);

-- name: UnlockCloudWorker :exec
SELECT pg_advisory_unlock(817365006);

-- name: LockCloudCapacity :exec
-- Keep separate from route/user/traffic locks (817365007).
SELECT pg_advisory_lock(817365011);

-- name: UnlockCloudCapacity :exec
SELECT pg_advisory_unlock(817365011);
