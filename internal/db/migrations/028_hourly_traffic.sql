-- Compact traffic history asynchronously. New traffic is written directly to hourly buckets.
CREATE TABLE traffic_hourly (
 user_uuid UUID NOT NULL REFERENCES users(uuid) ON DELETE CASCADE,
 bucket_start TIMESTAMPTZ NOT NULL,
 exit_tag TEXT NOT NULL DEFAULT '',
 uplink_bytes BIGINT NOT NULL DEFAULT 0,
 downlink_bytes BIGINT NOT NULL DEFAULT 0,
 PRIMARY KEY(user_uuid,bucket_start,exit_tag)
);
CREATE INDEX traffic_hourly_user_time_idx ON traffic_hourly(user_uuid,bucket_start);
CREATE TABLE traffic_last_seen (
 user_uuid UUID PRIMARY KEY REFERENCES users(uuid) ON DELETE CASCADE,
 last_seen_at TIMESTAMPTZ NOT NULL
);
CREATE TABLE traffic_compaction_state (
 singleton BOOLEAN PRIMARY KEY DEFAULT true CHECK (singleton),
 high_id BIGINT NOT NULL,
 cursor_id BIGINT NOT NULL DEFAULT 0,
 delete_cursor BIGINT NOT NULL DEFAULT 0,
 phase TEXT NOT NULL DEFAULT 'backfill' CHECK (phase IN ('backfill','delete','done'))
);
INSERT INTO traffic_compaction_state(singleton,high_id)
 SELECT true,COALESCE(MAX(id),0) FROM traffic_stats;
