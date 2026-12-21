ALTER TABLE vpn_locations
 ADD COLUMN gaming_generation BIGINT NOT NULL DEFAULT 0,
 ADD COLUMN gaming_applied_generation BIGINT NOT NULL DEFAULT 0,
 ADD COLUMN gaming_state TEXT NOT NULL DEFAULT 'disabled',
 ADD COLUMN gaming_phase TEXT NOT NULL DEFAULT 'idle',
 ADD COLUMN gaming_error_code TEXT NOT NULL DEFAULT '',
 ADD CONSTRAINT vpn_locations_gaming_generation_check
  CHECK (gaming_applied_generation BETWEEN 0 AND gaming_generation),
 ADD CONSTRAINT vpn_locations_gaming_state_check
  CHECK (gaming_state IN ('disabled','enabling','enabled','disabling','failed')),
 ADD CONSTRAINT vpn_locations_gaming_phase_check
  CHECK (gaming_phase IN ('idle','exit_pending','bridge_pending','cleanup_pending','provisioning')),
 ADD CONSTRAINT vpn_locations_gaming_error_code_check
  CHECK (gaming_error_code IN ('','exit_apply_failed','exit_verify_failed','bridge_apply_failed','exit_cleanup_failed','internal_error'));

-- Preserve Gaming publication and pending cloud provisioning from migration 029.
UPDATE vpn_locations SET
 gaming_generation=1,
 gaming_applied_generation=CASE WHEN applied THEN 1 ELSE 0 END,
 gaming_state=CASE WHEN applied THEN 'enabled' ELSE 'enabling' END,
 gaming_phase=CASE WHEN applied THEN 'idle' ELSE 'provisioning' END
WHERE gaming_enabled;

ALTER TABLE vpn_locations ADD CONSTRAINT vpn_locations_gaming_lifecycle_check CHECK (
 (gaming_state='disabled' AND NOT gaming_enabled AND gaming_phase='idle' AND gaming_generation=gaming_applied_generation)
 OR (gaming_state='enabled' AND gaming_enabled AND gaming_phase='idle' AND gaming_generation=gaming_applied_generation)
 OR (gaming_state IN ('enabling','failed') AND gaming_enabled
  AND gaming_phase IN ('exit_pending','bridge_pending','provisioning') AND gaming_generation>gaming_applied_generation)
 OR (gaming_state IN ('disabling','failed') AND NOT gaming_enabled
  AND gaming_phase IN ('bridge_pending','cleanup_pending') AND gaming_generation>gaming_applied_generation)
);
ALTER TABLE vpn_locations ADD CONSTRAINT vpn_locations_gaming_failure_check
 CHECK ((gaming_state='failed')=(gaming_error_code<>''));

CREATE TABLE gaming_capability_revision (
 singleton BOOLEAN PRIMARY KEY DEFAULT true CHECK (singleton),
 revision BIGINT NOT NULL DEFAULT 0
);
INSERT INTO gaming_capability_revision DEFAULT VALUES;

CREATE FUNCTION revise_gaming_capability() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP='UPDATE' THEN
  IF NEW.gaming_generation=OLD.gaming_generation
   AND NEW.gaming_state=OLD.gaming_state
   AND NEW.gaming_applied_generation=OLD.gaming_applied_generation
   AND (NOT (NEW.gaming_enabled OR OLD.gaming_enabled)
    OR (NEW.published=OLD.published AND NEW.exit_id IS NOT DISTINCT FROM OLD.exit_id)) THEN
   RETURN NULL;
  END IF;
 ELSIF TG_OP='INSERT' THEN
  IF NEW.gaming_generation=0 THEN
   RETURN NULL;
  END IF;
 ELSIF OLD.gaming_generation=0 THEN
  RETURN NULL;
 END IF;
 UPDATE gaming_capability_revision SET revision=revision+1;
 RETURN NULL;
END $$;

CREATE TRIGGER vpn_location_gaming_capability
AFTER INSERT OR UPDATE OF gaming_generation,gaming_applied_generation,gaming_state,published,exit_id OR DELETE ON vpn_locations
FOR EACH ROW EXECUTE FUNCTION revise_gaming_capability();

CREATE OR REPLACE FUNCTION create_vpn_route_credentials() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 PERFORM pg_advisory_xact_lock(817365007);
 IF NEW.kind='vless' THEN
  INSERT INTO vpn_route_credentials(uuid,user_uuid,location_id,purpose)
   SELECT gen_random_uuid(),NEW.uuid,l.id,p.purpose
   FROM vpn_locations l
   CROSS JOIN (VALUES ('ordinary'),('gaming')) p(purpose)
   WHERE l.published AND (p.purpose='ordinary' OR (
    l.exit_id IS NOT NULL AND l.gaming_enabled AND (
     l.gaming_state='enabled' OR (l.gaming_state='enabling' AND l.gaming_phase IN ('bridge_pending','provisioning'))
    )
   ))
    AND NOT EXISTS(SELECT 1 FROM service_access s WHERE s.account_id=NEW.account_id)
   ON CONFLICT DO NOTHING;
 END IF;
 RETURN NEW;
END $$;
