ALTER TABLE vpn_locations ADD COLUMN gaming_enabled BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE vpn_route_credentials ADD COLUMN purpose TEXT NOT NULL DEFAULT 'ordinary'
 CHECK (purpose IN ('ordinary', 'gaming'));
ALTER TABLE vpn_route_credentials DROP CONSTRAINT vpn_route_credentials_user_uuid_location_id_key;
ALTER TABLE vpn_route_credentials ADD CONSTRAINT vpn_route_credentials_user_location_purpose_key
 UNIQUE(user_uuid, location_id, purpose);

CREATE OR REPLACE FUNCTION create_vpn_route_credentials() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 PERFORM pg_advisory_xact_lock(817365007);
 IF NEW.kind='vless' THEN
  INSERT INTO vpn_route_credentials(uuid,user_uuid,location_id,purpose)
   SELECT gen_random_uuid(),NEW.uuid,l.id,p.purpose
   FROM vpn_locations l
   CROSS JOIN (VALUES ('ordinary'),('gaming')) p(purpose)
   WHERE l.published AND (p.purpose='ordinary' OR l.gaming_enabled)
    AND NOT EXISTS(SELECT 1 FROM service_access s WHERE s.account_id=NEW.account_id)
   ON CONFLICT DO NOTHING;
 END IF;
 RETURN NEW;
END $$;
