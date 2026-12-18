-- name: ListServiceTargets :many
SELECT account_id, array_to_json(targets) AS targets
FROM service_access;
