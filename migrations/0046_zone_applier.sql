-- The zone applier's side of the business database (V9): how an approved `gate_setting` change reaches the signing zone, and when it counts as applied.
--
-- Flow of a change: the core records it and the operators' approvals (0044); when enough are recorded it is `approved`. The GATEWAY then PULLS it through the view
-- zone_gate_changes (it never sees another kind, another status or another column), verifies it itself, applies it to its guard database, forwards it to the
-- cosigners (which verify it on their own) and records the result with zone_gate_change_mark: `zone_applied_at` when it has applied and forwarded it,
-- `apply_error` when it refused it (never retried blindly: a refusal is an operator's decision). The change becomes `applied` only when the zone itself says so
-- through zone_status (0043): the gateway and both cosigners all report a Gate setting version at or above the change's. The database holds that rule (the
-- trigger below), so no service can mark a change applied on its own word, and the gateway's word alone is never enough.
ALTER TABLE change_requests ADD COLUMN zone_applied_at timestamptz;
ALTER TABLE change_requests ADD COLUMN apply_error text CHECK (apply_error IS NULL OR length(apply_error) <= 512);

-- What the gateway may read: approved gate_setting changes that nobody has marked yet.
CREATE VIEW zone_gate_changes WITH (security_barrier) AS
    SELECT id, org, canonical, hash, approvals, expires_at
    FROM change_requests
    WHERE kind = 'gate_setting' AND status = 'approved' AND zone_applied_at IS NULL AND apply_error IS NULL;

-- The one write the gateway has: the marker of a change in that view, once. It cannot touch any other column or row.
CREATE FUNCTION zone_gate_change_mark(p_id uuid, p_applied boolean, p_error text) RETURNS boolean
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
     WHERE id = p_id AND kind = 'gate_setting' AND status = 'approved' AND zone_applied_at IS NULL AND apply_error IS NULL;
    GET DIAGNOSTICS n = ROW_COUNT;
    RETURN n = 1;
END $$;
REVOKE ALL ON FUNCTION zone_gate_change_mark(uuid, boolean, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION zone_gate_change_mark(uuid, boolean, text) TO qv_gateway;
GRANT SELECT ON zone_gate_changes TO qv_gateway;

-- The zone's report says whether the zone has a change: the gateway and both cosigners all hold a Gate setting version at or above the change's.
-- Callable by the services that move a change (the core, the worker); it reads zone_status as the caller, whose row policies decide what it sees.
CREATE FUNCTION gate_change_in_force(p_id uuid) RETURNS boolean LANGUAGE sql STABLE AS $$
    SELECT (SELECT count(*) FROM zone_status z
             WHERE z.name IN ('gateway', 'cosigner-b', 'cosigner-c') AND z.setting_version >= (c.payload ->> 'version')::bigint) = 3
      FROM change_requests c WHERE c.id = p_id AND c.kind = 'gate_setting'
$$;
GRANT EXECUTE ON FUNCTION gate_change_in_force(uuid) TO qv_core, qv_worker;
-- the worker's reader of the cosigners' topics only writes their rows; to judge a change it must also READ the gateway's (read only)
CREATE POLICY zone_status_worker_read_gateway ON zone_status FOR SELECT TO qv_worker USING (name = 'gateway');

-- the state machine, extended: a gate_setting change is `applied` only when the zone reports its version everywhere
CREATE OR REPLACE FUNCTION change_requests_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.id IS DISTINCT FROM OLD.id OR NEW.org IS DISTINCT FROM OLD.org OR NEW.kind IS DISTINCT FROM OLD.kind
       OR NEW.payload IS DISTINCT FROM OLD.payload OR NEW.canonical IS DISTINCT FROM OLD.canonical OR NEW.hash IS DISTINCT FROM OLD.hash
       OR NEW.requested_by IS DISTINCT FROM OLD.requested_by OR NEW.created_at IS DISTINCT FROM OLD.created_at
       OR NEW.expires_at IS DISTINCT FROM OLD.expires_at OR NEW.idempotency_key IS DISTINCT FROM OLD.idempotency_key
       OR NEW.request_hash IS DISTINCT FROM OLD.request_hash THEN
        RAISE EXCEPTION 'change_requests: only status, approvals and updated_at may change (the zone markers have their own rule)';
    END IF;
    -- the zone markers are written once, only on an approved gate_setting change, and never taken back
    IF (NEW.zone_applied_at IS DISTINCT FROM OLD.zone_applied_at OR NEW.apply_error IS DISTINCT FROM OLD.apply_error) THEN
        IF OLD.kind <> 'gate_setting' OR OLD.status <> 'approved' OR OLD.zone_applied_at IS NOT NULL OR OLD.apply_error IS NOT NULL THEN
            RAISE EXCEPTION 'change_requests: the zone markers are written once, on an approved gate_setting change';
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

-- The worker's flow reads a change and marks it applied (the trigger holds that rule); it moves nothing else. It proposes through change_propose (below), never by
-- writing the table: a table INSERT would let a compromised worker write a row that is already `approved` or `applied`.
GRANT SELECT ON change_requests TO qv_worker;
GRANT UPDATE (status, updated_at) ON change_requests TO qv_worker;

-- The version a new Gate setting change should carry: one above the highest the checkers report. Information for building a proposal; the zone checks the
-- version itself (it must be exactly the next one) whatever this says.
CREATE FUNCTION gate_setting_next_version() RETURNS bigint LANGUAGE sql STABLE AS $$
    SELECT coalesce(max(setting_version), 0) + 1 FROM zone_status WHERE name IN ('gateway', 'cosigner-b', 'cosigner-c')
$$;
GRANT EXECUTE ON FUNCTION gate_setting_next_version() TO qv_core, qv_worker;

-- ---- a row is what its bytes say, and starts where every change starts ----
-- The operators approve the SHA-256 of `canonical` and the zone applies `canonical`; the console shows `payload`. They must be the same thing, whoever inserts.
-- change_canonical_fields reads the seven length-prefixed fields of a "qv-change-v1" statement (internal/change): id, org, kind, requested_by, created_at,
-- expires_at, payload, as text.
CREATE FUNCTION change_canonical_fields(c bytea) RETURNS text[] LANGUAGE plpgsql IMMUTABLE SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE pos int := 14; n int; out text[] := '{}'; i int;
BEGIN
    IF substring(c from 1 for 13) <> '\x71762d6368616e67652d76310a'::bytea THEN
        RAISE EXCEPTION 'change_requests: not a change statement of this version';
    END IF;
    FOR i IN 1 .. 7 LOOP
        IF length(c) < pos + 3 THEN RAISE EXCEPTION 'change_requests: the statement is cut short'; END IF;
        n := (get_byte(c, pos - 1) << 24) | (get_byte(c, pos) << 16) | (get_byte(c, pos + 1) << 8) | get_byte(c, pos + 2);
        pos := pos + 4;
        IF n < 0 OR length(c) < pos - 1 + n THEN RAISE EXCEPTION 'change_requests: the statement is cut short'; END IF;
        out := out || convert_from(substring(c from pos for n), 'UTF8');
        pos := pos + n;
    END LOOP;
    IF length(c) <> pos - 1 THEN RAISE EXCEPTION 'change_requests: the statement has extra bytes'; END IF;
    RETURN out;
END $$;

CREATE FUNCTION change_requests_insert_guard() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE f text[];
BEGIN
    IF NEW.status <> 'pending' OR NEW.approvals <> '[]'::jsonb OR NEW.zone_applied_at IS NOT NULL OR NEW.apply_error IS NOT NULL THEN
        RAISE EXCEPTION 'change_requests: a change starts pending, with no approvals and no zone markers';
    END IF;
    IF NEW.hash <> sha256(NEW.canonical) THEN
        RAISE EXCEPTION 'change_requests: hash is not the SHA-256 of canonical';
    END IF;
    f := change_canonical_fields(NEW.canonical);
    IF f[1] <> NEW.id::text OR f[2] <> NEW.org OR f[3] <> NEW.kind OR f[4] <> NEW.requested_by
       OR f[5] <> extract(epoch FROM NEW.created_at)::bigint::text OR f[6] <> extract(epoch FROM NEW.expires_at)::bigint::text
       OR f[7]::jsonb <> NEW.payload THEN
        RAISE EXCEPTION 'change_requests: the row does not say what its canonical bytes say';
    END IF;
    RETURN NEW;
END $$;
GRANT EXECUTE ON FUNCTION change_canonical_fields(bytea) TO qv_core, qv_worker;
CREATE TRIGGER change_requests_insert_guard BEFORE INSERT ON change_requests FOR EACH ROW EXECUTE FUNCTION change_requests_insert_guard();

-- Proposing a change: the one way in for the worker (and the core's own path). It inserts the row the guard above allows and nothing else.
CREATE FUNCTION change_propose(p_id uuid, p_org text, p_kind text, p_payload jsonb, p_canonical bytea, p_hash bytea, p_requested_by text, p_created timestamptz,
                               p_expires timestamptz, p_key text, p_request_hash bytea) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE n int;
BEGIN
    INSERT INTO change_requests (id, org, kind, payload, canonical, hash, requested_by, created_at, expires_at, idempotency_key, request_hash)
    VALUES (p_id, p_org, p_kind, p_payload, p_canonical, p_hash, p_requested_by, p_created, p_expires, p_key, p_request_hash)
    ON CONFLICT (requested_by, idempotency_key) DO NOTHING;
    GET DIAGNOSTICS n = ROW_COUNT;
    RETURN n = 1;
END $$;
REVOKE ALL ON FUNCTION change_propose(uuid, text, text, jsonb, bytea, bytea, text, timestamptz, timestamptz, text, bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION change_propose(uuid, text, text, jsonb, bytea, bytea, text, timestamptz, timestamptz, text, bytea) TO qv_core, qv_worker;
