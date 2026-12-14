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
ALTER TABLE traffic_stats ADD COLUMN compacted BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE traffic_compaction_state ADD COLUMN allow_delete BOOLEAN NOT NULL DEFAULT false;

CREATE FUNCTION mirror_legacy_traffic_sample() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    may_delete BOOLEAN;
BEGIN
    INSERT INTO traffic_hourly(user_uuid,bucket_start,exit_tag,uplink_bytes,downlink_bytes)
    VALUES(NEW.user_uuid,date_trunc('hour',NEW.collected_at),NEW.exit_tag,NEW.uplink_bytes,NEW.downlink_bytes)
    ON CONFLICT(user_uuid,bucket_start,exit_tag) DO UPDATE SET
      uplink_bytes=traffic_hourly.uplink_bytes+EXCLUDED.uplink_bytes,
      downlink_bytes=traffic_hourly.downlink_bytes+EXCLUDED.downlink_bytes;

    IF NEW.uplink_bytes+NEW.downlink_bytes>0 THEN
      INSERT INTO traffic_last_seen(user_uuid,last_seen_at) VALUES(NEW.user_uuid,NEW.collected_at)
      ON CONFLICT(user_uuid) DO UPDATE SET last_seen_at=GREATEST(traffic_last_seen.last_seen_at,EXCLUDED.last_seen_at);
    END IF;

    SELECT allow_delete INTO may_delete FROM traffic_compaction_state WHERE singleton;
    IF may_delete THEN
      DELETE FROM traffic_stats WHERE id=NEW.id;
    ELSE
      UPDATE traffic_stats SET compacted=true WHERE id=NEW.id;
    END IF;
    RETURN NULL;
END;
$$;
CREATE TRIGGER traffic_stats_legacy_mirror
AFTER INSERT ON traffic_stats FOR EACH ROW EXECUTE FUNCTION mirror_legacy_traffic_sample();

CREATE FUNCTION move_legacy_traffic_uuid() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF current_setting('ultra.skip_legacy_traffic_uuid_mirror',true)='on' THEN
      RETURN NEW;
    END IF;
    IF NEW.user_uuid = OLD.user_uuid THEN
      RETURN NEW;
    END IF;
    IF NOT OLD.compacted THEN
      RETURN NEW;
    END IF;

    UPDATE traffic_hourly
    SET uplink_bytes=uplink_bytes-OLD.uplink_bytes,
        downlink_bytes=downlink_bytes-OLD.downlink_bytes
    WHERE user_uuid=OLD.user_uuid
      AND bucket_start=date_trunc('hour',OLD.collected_at)
      AND exit_tag=OLD.exit_tag;
    DELETE FROM traffic_hourly
    WHERE user_uuid=OLD.user_uuid
      AND bucket_start=date_trunc('hour',OLD.collected_at)
      AND exit_tag=OLD.exit_tag
      AND uplink_bytes=0 AND downlink_bytes=0;

    INSERT INTO traffic_hourly(user_uuid,bucket_start,exit_tag,uplink_bytes,downlink_bytes)
    VALUES(NEW.user_uuid,date_trunc('hour',NEW.collected_at),NEW.exit_tag,NEW.uplink_bytes,NEW.downlink_bytes)
    ON CONFLICT(user_uuid,bucket_start,exit_tag) DO UPDATE SET
      uplink_bytes=traffic_hourly.uplink_bytes+EXCLUDED.uplink_bytes,
      downlink_bytes=traffic_hourly.downlink_bytes+EXCLUDED.downlink_bytes;

    IF NEW.uplink_bytes+NEW.downlink_bytes>0 THEN
      INSERT INTO traffic_last_seen(user_uuid,last_seen_at) VALUES(NEW.user_uuid,NEW.collected_at)
      ON CONFLICT(user_uuid) DO UPDATE SET last_seen_at=GREATEST(traffic_last_seen.last_seen_at,EXCLUDED.last_seen_at);
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER traffic_stats_uuid_mirror
AFTER UPDATE OF user_uuid ON traffic_stats
FOR EACH ROW EXECUTE FUNCTION move_legacy_traffic_uuid();
