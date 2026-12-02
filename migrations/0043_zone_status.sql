-- What the signing zone says about itself, for the console's health and gate-setting views (GET /console/v1/health, /gate-settings). The zone is blind to the
-- core and the core to the zone; this table is the one channel from the zone to the business database, and it is read-only information: NOTHING in the core
-- decides from it (a test fails if a code path outside the console reads it).
--
-- One row per checker: the gateway ('gateway') and the two cosigners ('cosigner-b', 'cosigner-c'). heartbeat is when the checker last reported; the zone is
-- "up" when the gateway's heartbeat is younger than 60 s. setting_version, approver_seq and keyset_seq are the versions of the signed Gate setting, approver
-- registry and keyset log the checker has verified and holds in force (NULL: it could not read them at that moment). gate_setting is the effective Gate
-- setting as public data (version, audience, keys with kid and public key, clock limits, wallets with their limits, the operators who signed it): no secret.
CREATE TABLE zone_status (
    name            text        PRIMARY KEY CHECK (name IN ('gateway', 'cosigner-b', 'cosigner-c')),
    heartbeat       timestamptz NOT NULL,
    setting_version bigint,
    approver_seq    bigint,
    keyset_seq      bigint,
    gate_setting    jsonb
);

-- The core reads. The gateway may only upsert ITS OWN row (a row-level policy: it cannot write a cosigner's, nor read anything but the name of its own row). The worker
-- writes the cosigners' rows (what they send on their status topics over their one link out, Kafka) and nothing else: a policy keeps it off the gateway's row.
GRANT SELECT ON zone_status TO qv_core;
-- (Postgres needs SELECT on the conflict column for an upsert, and a SELECT policy for the rows it may conflict with: the gateway reads the name of its own row.)
GRANT INSERT, UPDATE ON zone_status TO qv_gateway;
GRANT SELECT (name) ON zone_status TO qv_gateway;
ALTER TABLE zone_status ENABLE ROW LEVEL SECURITY;
-- FORCE: the policies bind the table's owner too (a role with BYPASSRLS, a superuser, is the only way around them), so the migration role is not a back door.
ALTER TABLE zone_status FORCE ROW LEVEL SECURITY;
CREATE POLICY zone_status_core_read ON zone_status FOR SELECT TO qv_core USING (true);
CREATE POLICY zone_status_gateway_read ON zone_status FOR SELECT TO qv_gateway USING (name = 'gateway');
CREATE POLICY zone_status_gateway_insert ON zone_status FOR INSERT TO qv_gateway WITH CHECK (name = 'gateway');
CREATE POLICY zone_status_gateway_update ON zone_status FOR UPDATE TO qv_gateway USING (name = 'gateway') WITH CHECK (name = 'gateway');
GRANT SELECT, INSERT, UPDATE ON zone_status TO qv_worker;
CREATE POLICY zone_status_worker_read ON zone_status FOR SELECT TO qv_worker USING (name IN ('cosigner-b', 'cosigner-c'));
CREATE POLICY zone_status_worker_insert ON zone_status FOR INSERT TO qv_worker WITH CHECK (name IN ('cosigner-b', 'cosigner-c'));
CREATE POLICY zone_status_worker_update ON zone_status FOR UPDATE TO qv_worker USING (name IN ('cosigner-b', 'cosigner-c')) WITH CHECK (name IN ('cosigner-b', 'cosigner-c'));
