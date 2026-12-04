-- Shard records (V14a): the business side of the zone applier for the change kind `shard_activation`, the same path as `gate_setting` (0046). The GATEWAY pulls approved shard_activation
-- changes through the view zone_shard_changes, verifies them itself, applies them to its guard database, forwards them to the cosigners (qv.zone.apply) and marks the change with
-- zone_shard_change_mark. A change becomes `applied` only when the gateway and both cosigners report the record in zone_status.shard_version (the trigger below): nobody marks it applied on
-- their own word, and the gateway's word alone is never enough. The CORE'S registry of shards (V14b) reads this rule; it never decides from a worker-written row.
ALTER TABLE zone_status ADD COLUMN shard_version bigint;
-- the hash (hex SHA-256 of the change's bytes) of the newest record the checker ENFORCES: next to the version it shows a split (two records at one version)
ALTER TABLE zone_status ADD COLUMN shard_hash text;

CREATE VIEW zone_shard_changes WITH (security_barrier) AS
    SELECT id, org, canonical, hash, approvals, expires_at, (payload ->> 'version')::bigint AS version
    FROM change_requests
    WHERE kind = 'shard_activation' AND status = 'approved' AND zone_applied_at IS NULL AND apply_error IS NULL;

CREATE FUNCTION zone_shard_change_mark(p_id uuid, p_applied boolean, p_error text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE n int;
BEGIN
    IF p_applied AND p_error IS NOT NULL THEN
        RAISE EXCEPTION 'a change is either applied or refused';
    END IF;
    IF NOT p_applied AND (p_error IS NULL OR p_error = '') THEN
        RAISE EXCEPTION 'a refusal needs its reason';
    END IF;
    UPDATE change_requests
       SET zone_applied_at = CASE WHEN p_applied THEN now() END, apply_error = CASE WHEN p_applied THEN NULL ELSE left(p_error, 512) END, updated_at = now()
     WHERE id = p_id AND kind = 'shard_activation' AND status = 'approved' AND zone_applied_at IS NULL AND apply_error IS NULL;
    GET DIAGNOSTICS n = ROW_COUNT;
    RETURN n = 1;
END $$;
REVOKE ALL ON FUNCTION zone_shard_change_mark(uuid, boolean, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION zone_shard_change_mark(uuid, boolean, text) TO qv_gateway;
GRANT SELECT ON zone_shard_changes TO qv_gateway;

-- The zone's shard records are a CHAIN: record v's chain hash is sha256(chain hash of v-1 || the hash of the change's bytes), from the empty string. Each checker reports the version and the chain hash
-- of the newest record it ENFORCES. The core recomputes the chain from the records IT handed to the zone (changes of kind shard_activation with zone_applied_at set and no apply_error, one per
-- version): NULL when a version is missing or held twice. So a checker is "at" a record when its reported chain hash is the core's chain hash for its reported version, whatever newer records it has taken.
CREATE FUNCTION shard_chain_hash(p_upto bigint) RETURNS text LANGUAGE plpgsql STABLE AS $$
DECLARE h bytea := ''::bytea; n int; r bytea; v bigint;
BEGIN
    IF p_upto IS NULL OR p_upto < 1 THEN RETURN ''; END IF;
    FOR v IN 1 .. p_upto LOOP
        SELECT count(*), (array_agg(c.hash))[1] INTO n, r FROM change_requests c
         WHERE c.kind = 'shard_activation' AND c.zone_applied_at IS NOT NULL AND c.apply_error IS NULL AND (c.payload ->> 'version')::bigint = v;
        IF n <> 1 THEN RETURN NULL; END IF;
        h := sha256(h || r);
    END LOOP;
    RETURN encode(h, 'hex');
END $$;
GRANT EXECUTE ON FUNCTION shard_chain_hash(bigint) TO qv_core, qv_worker;

-- Gateway replicas: the 'gateway' row is one row, written by whichever replica reported last, so one replica that failed to reload would hide behind another. Each replica also reports its own shard
-- state in a row 'gateway/<replica>' (through zone_shard_replica_report, the only way the gateway role writes them), and a change is in force only while every replica with a fresh heartbeat agrees.
ALTER TABLE zone_status DROP CONSTRAINT zone_status_name_check;
ALTER TABLE zone_status ADD CONSTRAINT zone_status_name_check CHECK (name IN ('gateway', 'cosigner-b', 'cosigner-c') OR name ~ '^gateway/[A-Za-z0-9.-]{1,63}$');
DROP POLICY zone_status_worker_read_gateway ON zone_status;
CREATE POLICY zone_status_worker_read_gateway ON zone_status FOR SELECT TO qv_worker USING (name = 'gateway' OR name LIKE 'gateway/%');
DO $$ BEGIN
    EXECUTE format('CREATE POLICY zone_status_replica_definer ON zone_status FOR ALL TO %I USING (name LIKE %L) WITH CHECK (name LIKE %L)', current_user, 'gateway/%', 'gateway/%');
END $$;
CREATE FUNCTION zone_shard_replica_report(p_replica text, p_version bigint, p_hash text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
    IF p_replica IS NULL OR p_replica !~ '^[A-Za-z0-9.-]{1,63}$' THEN RAISE EXCEPTION 'a replica name is 1 to 63 of [A-Za-z0-9.-]'; END IF;
    INSERT INTO zone_status (name, heartbeat, shard_version, shard_hash) VALUES ('gateway/' || p_replica, now(), p_version, p_hash)
    ON CONFLICT (name) DO UPDATE SET heartbeat = now(), shard_version = excluded.shard_version, shard_hash = excluded.shard_hash;
END $$;
REVOKE ALL ON FUNCTION zone_shard_replica_report(text, bigint, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION zone_shard_replica_report(text, bigint, text) TO qv_gateway;

-- Does the zone hold THIS record: the change was handed to the zone, and the gateway, both cosigners and every gateway replica reporting within 60 s are at or past its version on the chain the core
-- recomputes (their chain hash is the core's chain hash at their own version, which includes this record). A checker on another record at the version (a split), or one whose chain the core cannot
-- recompute, is not "in force" for this change; one that took newer records first still is.
CREATE FUNCTION shard_change_in_force(p_id uuid) RETURNS boolean LANGUAGE sql STABLE AS $$
    SELECT c.zone_applied_at IS NOT NULL AND c.apply_error IS NULL
       AND (SELECT count(*) FROM zone_status z
             WHERE z.name IN ('gateway', 'cosigner-b', 'cosigner-c') AND z.shard_version >= (c.payload ->> 'version')::bigint AND z.shard_hash IS NOT NULL
               AND z.shard_hash = shard_chain_hash(z.shard_version)) = 3
       AND NOT EXISTS (SELECT 1 FROM zone_status g WHERE g.name LIKE 'gateway/%' AND g.heartbeat > now() - interval '60 seconds'
               AND NOT (g.shard_version >= (c.payload ->> 'version')::bigint AND g.shard_hash IS NOT NULL AND g.shard_hash = shard_chain_hash(g.shard_version)))
      FROM change_requests c WHERE c.id = p_id AND c.kind = 'shard_activation'
$$;
GRANT EXECUTE ON FUNCTION shard_change_in_force(uuid) TO qv_core, qv_worker;

-- the version a new shard record should carry: one above the highest the checkers report (information: the zone checks the version itself)
CREATE FUNCTION shard_next_version() RETURNS bigint LANGUAGE sql STABLE AS $$
    SELECT coalesce(max(shard_version), 0) + 1 FROM zone_status WHERE name IN ('gateway', 'cosigner-b', 'cosigner-c')
$$;
GRANT EXECUTE ON FUNCTION shard_next_version() TO qv_core, qv_worker;

-- the state machine, extended: the zone markers of a shard_activation change are written once on an approved one, and `applied` follows the zone's report
CREATE OR REPLACE FUNCTION change_requests_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.id IS DISTINCT FROM OLD.id OR NEW.org IS DISTINCT FROM OLD.org OR NEW.kind IS DISTINCT FROM OLD.kind
       OR NEW.payload IS DISTINCT FROM OLD.payload OR NEW.canonical IS DISTINCT FROM OLD.canonical OR NEW.hash IS DISTINCT FROM OLD.hash
       OR NEW.requested_by IS DISTINCT FROM OLD.requested_by OR NEW.created_at IS DISTINCT FROM OLD.created_at
       OR NEW.expires_at IS DISTINCT FROM OLD.expires_at OR NEW.idempotency_key IS DISTINCT FROM OLD.idempotency_key
       OR NEW.request_hash IS DISTINCT FROM OLD.request_hash THEN
        RAISE EXCEPTION 'change_requests: only status, approvals and updated_at may change (the zone markers have their own rule)';
    END IF;
    IF (NEW.zone_applied_at IS DISTINCT FROM OLD.zone_applied_at OR NEW.apply_error IS DISTINCT FROM OLD.apply_error OR NEW.zone_result IS DISTINCT FROM OLD.zone_result) THEN
        IF OLD.kind NOT IN ('gate_setting', 'dkg_authorization', 'shard_activation') OR OLD.status <> 'approved' OR OLD.zone_applied_at IS NOT NULL OR OLD.apply_error IS NOT NULL OR OLD.zone_result IS NOT NULL THEN
            RAISE EXCEPTION 'change_requests: the zone markers are written once, on an approved gate_setting, dkg_authorization or shard_activation change';
        END IF;
    END IF;
    IF NEW.status IS DISTINCT FROM OLD.status AND NOT (
           (OLD.status = 'pending' AND NEW.status IN ('approved', 'rejected', 'expired', 'cancelled'))
        OR (OLD.status = 'approved' AND NEW.status IN ('applied', 'expired'))) THEN
        RAISE EXCEPTION 'change_requests: status may not move from % to %', OLD.status, NEW.status;
    END IF;
    IF NEW.status = 'applied' AND OLD.status IS DISTINCT FROM 'applied' AND OLD.kind = 'gate_setting' THEN
        IF OLD.zone_applied_at IS NULL OR NOT COALESCE(gate_change_in_force(OLD.id), false) THEN
            RAISE EXCEPTION 'change_requests: a gate_setting change is applied only when the gateway and every cosigner report its version (zone_status)';
        END IF;
    END IF;
    IF NEW.status = 'applied' AND OLD.status IS DISTINCT FROM 'applied' AND OLD.kind = 'shard_activation' THEN
        IF OLD.zone_applied_at IS NULL OR NOT COALESCE(shard_change_in_force(OLD.id), false) THEN
            RAISE EXCEPTION 'change_requests: a shard_activation change is applied only when the gateway and every cosigner report its record (zone_status.shard_version)';
        END IF;
    END IF;
    IF NEW.status = 'applied' AND OLD.status IS DISTINCT FROM 'applied' AND OLD.kind = 'dkg_authorization' THEN
        IF OLD.zone_applied_at IS NULL OR OLD.zone_result IS NULL THEN
            RAISE EXCEPTION 'change_requests: a dkg_authorization change is applied only after the ceremony runner has marked it (the parties made the key)';
        END IF;
    END IF;
    IF NEW.approvals IS DISTINCT FROM OLD.approvals THEN
        IF OLD.status <> 'pending' THEN
            RAISE EXCEPTION 'change_requests: approvals may change only while the change is pending';
        END IF;
        IF jsonb_typeof(NEW.approvals) <> 'array' OR jsonb_array_length(NEW.approvals) < jsonb_array_length(OLD.approvals) THEN
            RAISE EXCEPTION 'change_requests: approvals may only grow';
        END IF;
        FOR i IN 0 .. jsonb_array_length(OLD.approvals) - 1 LOOP
            IF NEW.approvals -> i ->> 'actor' IS DISTINCT FROM OLD.approvals -> i ->> 'actor' THEN
                RAISE EXCEPTION 'change_requests: approvals may only grow (entry % changed its approver)', i;
            END IF;
        END LOOP;
    END IF;
    RETURN NEW;
END $$;
