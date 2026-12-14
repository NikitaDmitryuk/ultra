-- name: InsertTrafficSample :exec
INSERT INTO traffic_stats(user_uuid, collected_at, uplink_bytes, downlink_bytes,exit_tag)
VALUES($1, $2, $3, $4,$5);

-- name: UpsertMonthlyTraffic :exec
INSERT INTO monthly_traffic(user_uuid, year, month, uplink_bytes, downlink_bytes, updated_at)
VALUES($1, $2, $3, $4, $5, NOW())
ON CONFLICT(user_uuid, year, month) DO UPDATE SET
  uplink_bytes = monthly_traffic.uplink_bytes + EXCLUDED.uplink_bytes,
  downlink_bytes = monthly_traffic.downlink_bytes + EXCLUDED.downlink_bytes,
  updated_at = NOW();

-- name: GetMonthlyAll :many
SELECT user_uuid, year, month, uplink_bytes, downlink_bytes
FROM monthly_traffic WHERE year=$1 AND month=$2 ORDER BY user_uuid;

-- name: GetMonthlyUser :one
SELECT user_uuid, year, month, uplink_bytes, downlink_bytes
FROM monthly_traffic WHERE user_uuid=$1 AND year=$2 AND month=$3;

-- name: GetMonthlyHistory :many
SELECT year, month,
  SUM(uplink_bytes)::bigint AS uplink_bytes,
  SUM(downlink_bytes)::bigint AS downlink_bytes
FROM monthly_traffic
GROUP BY year, month
ORDER BY year DESC, month DESC
LIMIT $1;

-- name: PruneOldTrafficSamples :execrows
DELETE FROM traffic_stats WHERE collected_at < $1;

-- name: GetLastSeenAll :many
SELECT user_uuid, last_seen_at AS last_seen
FROM traffic_last_seen;

-- name: GetTrafficCompactionAllowsDelete :one
SELECT allow_delete FROM traffic_compaction_state WHERE singleton;

-- name: SkipLegacyTrafficUUIDMirror :exec
SELECT set_config('ultra.skip_legacy_traffic_uuid_mirror','on',true);

-- name: TrafficTimeline5m :many
SELECT (date_trunc('hour', bucket_start) + ((extract(minute from bucket_start)::int / 5) * interval '5 minutes'))::timestamptz AS bucket_start,COALESCE(SUM(uplink_bytes),0)::bigint AS uplink_bytes,COALESCE(SUM(downlink_bytes),0)::bigint AS downlink_bytes
FROM traffic_hourly WHERE user_uuid=$1 AND bucket_start>=NOW()-$2::interval GROUP BY 1 ORDER BY 1;

-- name: TrafficTimeline1h :many
SELECT date_trunc('hour', bucket_start)::timestamptz AS bucket_start,COALESCE(SUM(uplink_bytes),0)::bigint AS uplink_bytes,COALESCE(SUM(downlink_bytes),0)::bigint AS downlink_bytes
FROM traffic_hourly WHERE user_uuid=$1 AND bucket_start>=NOW()-$2::interval GROUP BY 1 ORDER BY 1;

-- name: TrafficTimeline6h :many
SELECT ((date_trunc('day', bucket_start AT TIME ZONE 'UTC') + ((extract(hour from bucket_start AT TIME ZONE 'UTC')::int / 6) * interval '6 hours')) AT TIME ZONE 'UTC') AS bucket_start,COALESCE(SUM(uplink_bytes),0)::bigint AS uplink_bytes,COALESCE(SUM(downlink_bytes),0)::bigint AS downlink_bytes
FROM traffic_hourly WHERE user_uuid=$1 AND bucket_start>=NOW()-$2::interval GROUP BY 1 ORDER BY 1;

-- name: TrafficTimeline1d :many
SELECT (date_trunc('day', bucket_start AT TIME ZONE 'UTC') AT TIME ZONE 'UTC') AS bucket_start,COALESCE(SUM(uplink_bytes),0)::bigint AS uplink_bytes,COALESCE(SUM(downlink_bytes),0)::bigint AS downlink_bytes
FROM traffic_hourly WHERE user_uuid=$1 AND bucket_start>=NOW()-$2::interval GROUP BY 1 ORDER BY 1;

-- name: UpsertDailyRouteTraffic :exec
INSERT INTO daily_route_traffic(user_uuid,day,exit_tag,uplink_bytes,downlink_bytes)
VALUES($1,$2,$3,$4,$5)
ON CONFLICT(user_uuid,day,exit_tag) DO UPDATE SET
 uplink_bytes=daily_route_traffic.uplink_bytes+EXCLUDED.uplink_bytes,
 downlink_bytes=daily_route_traffic.downlink_bytes+EXCLUDED.downlink_bytes;
