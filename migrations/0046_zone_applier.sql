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
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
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

-- The worker's flow proposes a change (as the person who started the flow), reads it and marks it applied (the trigger holds that rule); it moves nothing else.
GRANT SELECT, INSERT ON change_requests TO qv_worker;
GRANT UPDATE (status, updated_at) ON change_requests TO qv_worker;

-- The version a new Gate setting change should carry: one above the highest the checkers report. Information for building a proposal; the zone checks the
-- version itself (it must be exactly the next one) whatever this says.
CREATE FUNCTION gate_setting_next_version() RETURNS bigint LANGUAGE sql STABLE AS $$
    SELECT coalesce(max(setting_version), 0) + 1 FROM zone_status WHERE name IN ('gateway', 'cosigner-b', 'cosigner-c')
$$;
GRANT EXECUTE ON FUNCTION gate_setting_next_version() TO qv_core, qv_worker;
