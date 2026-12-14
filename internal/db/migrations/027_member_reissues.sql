-- A pending row is the durable request. Rotation and success commit atomically;
-- a crashed worker releases its row lock and leaves the request pending.
CREATE TABLE member_subscription_reissues (
 id UUID PRIMARY KEY,
 member_id BIGINT NOT NULL CHECK (member_id > 0),
 actor BIGINT NOT NULL CHECK (actor > 0),
 expected_uuid UUID NOT NULL,
 revoked_digest TEXT NOT NULL DEFAULT '',
 cache_invalidated BOOLEAN NOT NULL DEFAULT false,
 status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','succeeded','failed')),
 error_code TEXT NOT NULL DEFAULT '',
 created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
 finished_at TIMESTAMPTZ,
 CHECK ((status = 'pending') = (finished_at IS NULL))
);
CREATE UNIQUE INDEX member_reissue_expected ON member_subscription_reissues(member_id,expected_uuid) WHERE status <> 'failed';
CREATE UNIQUE INDEX member_reissue_pending ON member_subscription_reissues(member_id) WHERE status = 'pending';
CREATE INDEX member_reissue_latest ON member_subscription_reissues(member_id,created_at DESC);
