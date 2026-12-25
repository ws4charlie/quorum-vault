-- PC1: resolving a parked payment (design/PC-parked-resolution-design.md, Revision 1 and 2).
--
-- A parked owner (its reason starts with "parked:") is resolved by a change request of kind parked_release: an admin proposes it, two other people approve it,
-- the signing zone verifies the approvals at the signature level and signs its verdict (zone_parked_mark, prefix qv-parked-verdict-v1), and only then may the
-- core apply it: a parked_resolutions row bound to that verdict, and the ParkedResolve workflow, which runs the owner's cancel and releases the holds only once
-- that cancel settled. The same pattern as a btc_writeoff (0062, 0063).

-- One row per applied parked_release; at most one open resolution per owner.
CREATE TABLE parked_resolutions (
    change_id  uuid PRIMARY KEY REFERENCES change_requests (id),
    owner_kind text NOT NULL CHECK (owner_kind IN ('withdrawal', 'batch', 'sweep', 'to-cold', 'consolidate', 'drain', 'rebalance')),
    owner_id   text NOT NULL,
    chain      text NOT NULL,
    action     text NOT NULL CHECK (action IN ('cancel', 'abandon')),
    reason     text NOT NULL CHECK (reason LIKE 'parked:%'),   -- the parked reason snapshot the change was approved for
    tracks     text[] NOT NULL CHECK (cardinality(tracks) > 0),
    status     text NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'settled', 'settled_as_paid', 'refused', 'expired')),
    result     text,                                           -- the cancel's txid, the paying version's txid, or why it was refused
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    ended_at   timestamptz,
    CHECK ((status = 'open') = (ended_at IS NULL))
);
CREATE UNIQUE INDEX parked_resolutions_one_open ON parked_resolutions (owner_kind, owner_id) WHERE status = 'open';
CREATE INDEX parked_resolutions_open ON parked_resolutions (created_at) WHERE status = 'open';

-- The parked reason of an owner, from its own table ('' when the owner does not exist).
CREATE FUNCTION parked_owner_reason(p_kind text, p_id text, p_chain text) RETURNS text LANGUAGE plpgsql STABLE SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE r text;
BEGIN
    -- '' unless the owner is on p_chain and has not ended (PC1-fix0; the terminal statuses are custody's ownerSpecs)
    CASE p_kind
        WHEN 'withdrawal'  THEN SELECT failure_reason INTO r FROM withdrawals WHERE id = p_id AND chain = p_chain AND status NOT IN ('confirmed', 'failed');
        WHEN 'batch'       THEN SELECT reason INTO r FROM btc_batches WHERE id = p_id AND chain = p_chain AND status NOT IN ('confirmed', 'cancelled', 'discarded');
        WHEN 'sweep'       THEN SELECT failure_reason INTO r FROM sweeps WHERE id = p_id AND chain = p_chain AND status NOT IN ('confirmed', 'failed');
        WHEN 'to-cold'     THEN SELECT failure_reason INTO r FROM cold_moves WHERE id = p_id AND chain = p_chain AND status NOT IN ('confirmed', 'failed');
        WHEN 'consolidate' THEN SELECT failure_reason INTO r FROM consolidations WHERE id = p_id AND chain = p_chain AND status NOT IN ('confirmed', 'failed');
        WHEN 'drain'       THEN SELECT failure_reason INTO r FROM drain_moves WHERE id = p_id AND chain = p_chain AND status NOT IN ('confirmed', 'failed');
        WHEN 'rebalance'   THEN SELECT failure_reason INTO r FROM rebalance_moves WHERE id = p_id AND chain = p_chain AND status NOT IN ('confirmed', 'failed');
        ELSE r := NULL;
    END CASE;
    RETURN COALESCE(r, '');
END $$;

-- The insert guard: a row is written only for the change it names, while that change is an approved parked_release the zone marked verified (and signed)
-- within its approval window, with the payload's owner, chain, action, reason and tracks equal to the row, and while the owner is still parked with exactly
-- that reason. A role that can insert (qv_core) cannot point a row at another change, at another owner, or at an owner whose park changed since approval.
-- The signature itself is checked by the core (custody/parked.go), at the apply and on every Reconcile run.
CREATE FUNCTION parked_resolutions_insert_guard() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE c record;
BEGIN
    SELECT kind, status, payload, expires_at, zone_applied_at, apply_error, zone_verdict_at, zone_verdict_sig INTO c FROM change_requests WHERE id = NEW.change_id;
    IF NOT FOUND OR c.kind <> 'parked_release' THEN
        RAISE EXCEPTION 'parked_resolutions: change % is not a parked_release change', NEW.change_id;
    END IF;
    IF c.status <> 'approved' OR c.zone_applied_at IS NULL OR c.apply_error IS NOT NULL OR c.zone_verdict_sig IS NULL THEN
        RAISE EXCEPTION 'parked_resolutions: change % is not approved and verified by the zone', NEW.change_id;
    END IF;
    IF c.zone_verdict_at IS NULL OR c.zone_verdict_at > c.expires_at THEN
        RAISE EXCEPTION 'parked_resolutions: change % was not verified by the zone within its approval window', NEW.change_id;
    END IF;
    IF NEW.status <> 'open' OR NEW.result IS NOT NULL OR NEW.ended_at IS NOT NULL THEN
        RAISE EXCEPTION 'parked_resolutions: a resolution starts open';
    END IF;
    IF c.payload ->> 'owner_kind' IS DISTINCT FROM NEW.owner_kind OR c.payload ->> 'owner_id' IS DISTINCT FROM NEW.owner_id
       OR c.payload ->> 'chain' IS DISTINCT FROM NEW.chain OR c.payload ->> 'action' IS DISTINCT FROM NEW.action
       OR c.payload ->> 'reason' IS DISTINCT FROM NEW.reason
       OR ARRAY(SELECT jsonb_array_elements_text(c.payload -> 'tracks')) IS DISTINCT FROM NEW.tracks THEN
        RAISE EXCEPTION 'parked_resolutions: the row does not say what change % says', NEW.change_id;
    END IF;
    IF parked_owner_reason(NEW.owner_kind, NEW.owner_id, NEW.chain) IS DISTINCT FROM NEW.reason THEN
        RAISE EXCEPTION 'parked_resolutions: % % is not open on chain %, parked with the reason change % was approved for', NEW.owner_kind, NEW.owner_id, NEW.chain, NEW.change_id;
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER parked_resolutions_insert_guard BEFORE INSERT ON parked_resolutions FOR EACH ROW EXECUTE FUNCTION parked_resolutions_insert_guard();

-- A resolution only ends (open -> settled, settled_as_paid, refused or expired), once; nothing else changes and no row is removed.
CREATE FUNCTION parked_resolutions_update_guard() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'parked_resolutions: rows are never removed';
    END IF;
    IF NEW.change_id IS DISTINCT FROM OLD.change_id OR NEW.owner_kind IS DISTINCT FROM OLD.owner_kind OR NEW.owner_id IS DISTINCT FROM OLD.owner_id
       OR NEW.chain IS DISTINCT FROM OLD.chain OR NEW.action IS DISTINCT FROM OLD.action OR NEW.reason IS DISTINCT FROM OLD.reason
       OR NEW.tracks IS DISTINCT FROM OLD.tracks OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
        RAISE EXCEPTION 'parked_resolutions: only status, result, updated_at and ended_at may change';
    END IF;
    IF NEW.status IS DISTINCT FROM OLD.status AND (OLD.status <> 'open' OR NEW.status = 'open') THEN
        RAISE EXCEPTION 'parked_resolutions: status may not move from % to %', OLD.status, NEW.status;
    END IF;
    IF OLD.status <> 'open' AND (NEW.result IS DISTINCT FROM OLD.result OR NEW.ended_at IS DISTINCT FROM OLD.ended_at) THEN
        RAISE EXCEPTION 'parked_resolutions: an ended resolution does not change';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER parked_resolutions_update_guard BEFORE UPDATE OR DELETE ON parked_resolutions FOR EACH ROW EXECUTE FUNCTION parked_resolutions_update_guard();

GRANT SELECT, INSERT ON parked_resolutions TO qv_core;
-- the insert guard runs as the inserting role (qv_core) and calls this one (PC1-fix1: an e2e found it missing; TestZoneParkedMarkRules checks it)
REVOKE ALL ON FUNCTION parked_owner_reason(text, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION parked_owner_reason(text, text, text) TO qv_core;
GRANT UPDATE (status, result, updated_at, ended_at) ON parked_resolutions TO qv_core;
-- the worker runs ParkedResolve's activities (LoadResolution, EndResolution) and the park guard (custody.park records a park on the open resolution); it
-- never creates a resolution (PC1-fix1: an e2e found these missing; TestZoneParkedMarkRules checks them)
-- the core locks a parked owner (SELECT ... FOR UPDATE: the proposal's guard, the apply) and sets its reason to "parked: resolving <change>" (the apply).
-- It had only SELECT on these five owner tables (0030, 0031); withdrawals and btc_batches it may already update. The narrowest grant: the reason column
-- and updated_at, the two columns the apply writes (PC1-fix3; TestParkedResolutionAsTheRealRoles runs every owner kind as the real roles)
GRANT UPDATE (failure_reason, updated_at) ON sweeps, cold_moves, consolidations, drain_moves, rebalance_moves TO qv_core;
GRANT SELECT ON parked_resolutions TO qv_worker;
GRANT UPDATE (status, result, updated_at, ended_at) ON parked_resolutions TO qv_worker;

-- The change state machine (0063's change_requests_immutable), extended for parked_release exactly as for btc_writeoff:
--   approved -> cancelled: the apply found the owner's park changed, or the zone refused, or the window ended unverified;
--   approved -> applied: only with its parked_resolutions row, and only after the zone verified it;
--   the zone markers and the signed verdict of a parked_release only through zone_parked_mark (GUC qv.zone_parked_mark).
CREATE OR REPLACE FUNCTION change_requests_immutable() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE guc text;
BEGIN
    IF NEW.id IS DISTINCT FROM OLD.id OR NEW.org IS DISTINCT FROM OLD.org OR NEW.kind IS DISTINCT FROM OLD.kind
       OR NEW.payload IS DISTINCT FROM OLD.payload OR NEW.canonical IS DISTINCT FROM OLD.canonical OR NEW.hash IS DISTINCT FROM OLD.hash
       OR NEW.requested_by IS DISTINCT FROM OLD.requested_by OR NEW.created_at IS DISTINCT FROM OLD.created_at
       OR NEW.expires_at IS DISTINCT FROM OLD.expires_at OR NEW.idempotency_key IS DISTINCT FROM OLD.idempotency_key
       OR NEW.request_hash IS DISTINCT FROM OLD.request_hash THEN
        RAISE EXCEPTION 'change_requests: only status, approvals and updated_at may change (the zone markers have their own rule)';
    END IF;
    guc := CASE OLD.kind WHEN 'btc_writeoff' THEN 'qv.zone_writeoff_mark' WHEN 'parked_release' THEN 'qv.zone_parked_mark' END;
    IF (NEW.zone_verdict_at IS DISTINCT FROM OLD.zone_verdict_at OR NEW.zone_verdict_operators IS DISTINCT FROM OLD.zone_verdict_operators
        OR NEW.zone_verdict_kid IS DISTINCT FROM OLD.zone_verdict_kid OR NEW.zone_verdict_sig IS DISTINCT FROM OLD.zone_verdict_sig) THEN
        IF guc IS NULL OR current_setting(guc, true) IS DISTINCT FROM OLD.id::text OR OLD.zone_verdict_sig IS NOT NULL THEN
            RAISE EXCEPTION 'change_requests: the signed zone verdict of a btc_writeoff is written once, only by zone_writeoff_mark (of a parked_release, only by zone_parked_mark)';
        END IF;
    END IF;
    IF (NEW.zone_applied_at IS DISTINCT FROM OLD.zone_applied_at OR NEW.apply_error IS DISTINCT FROM OLD.apply_error OR NEW.zone_result IS DISTINCT FROM OLD.zone_result) THEN
        IF OLD.kind NOT IN ('gate_setting', 'dkg_authorization', 'shard_activation', 'btc_writeoff', 'parked_release') OR OLD.status <> 'approved' OR OLD.zone_applied_at IS NOT NULL OR OLD.apply_error IS NOT NULL OR OLD.zone_result IS NOT NULL THEN
            RAISE EXCEPTION 'change_requests: the zone markers are written once, on an approved gate_setting, dkg_authorization, shard_activation, btc_writeoff or parked_release change';
        END IF;
        IF guc IS NOT NULL AND (NEW.zone_result IS NOT NULL OR current_setting(guc, true) IS DISTINCT FROM OLD.id::text) THEN
            RAISE EXCEPTION 'change_requests: the zone verdict of a % is written only by %', OLD.kind, substr(guc, 4);
        END IF;
    END IF;
    IF NEW.status IS DISTINCT FROM OLD.status AND NOT (
           (OLD.status = 'pending' AND NEW.status IN ('approved', 'rejected', 'expired', 'cancelled'))
        OR (OLD.status = 'approved' AND NEW.status IN ('applied', 'expired'))
        OR (OLD.status = 'approved' AND NEW.status = 'cancelled' AND OLD.kind IN ('btc_writeoff', 'parked_release'))) THEN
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
    IF NEW.status = 'applied' AND OLD.status IS DISTINCT FROM 'applied' AND OLD.kind = 'btc_writeoff' THEN
        IF NOT EXISTS (SELECT 1 FROM btc_writeoffs WHERE change_id = OLD.id) THEN
            RAISE EXCEPTION 'change_requests: a btc_writeoff change is applied only together with its write-off (btc_writeoffs)';
        END IF;
        IF OLD.zone_applied_at IS NULL OR OLD.apply_error IS NOT NULL THEN
            RAISE EXCEPTION 'change_requests: a btc_writeoff change is applied only after the zone verified its approvals (zone_writeoff_mark)';
        END IF;
    END IF;
    IF NEW.status = 'applied' AND OLD.status IS DISTINCT FROM 'applied' AND OLD.kind = 'parked_release' THEN
        IF NOT EXISTS (SELECT 1 FROM parked_resolutions WHERE change_id = OLD.id) THEN
            RAISE EXCEPTION 'change_requests: a parked_release change is applied only together with its resolution (parked_resolutions)';
        END IF;
        IF OLD.zone_applied_at IS NULL OR OLD.apply_error IS NOT NULL THEN
            RAISE EXCEPTION 'change_requests: a parked_release change is applied only after the zone verified its approvals (zone_parked_mark)';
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

-- The zone reads the approved, unmarked parked releases through this view and records its verdict with zone_parked_mark (internal/gateway/parked.go).
CREATE VIEW zone_parked_changes WITH (security_barrier) AS
    SELECT id, org, canonical, hash, approvals, expires_at
    FROM change_requests
    WHERE kind = 'parked_release' AND status = 'approved' AND zone_applied_at IS NULL AND apply_error IS NULL;

-- As zone_writeoff_mark (0062), for a parked_release. The setting qv.zone_parked_mark is not a secret (0063 f): the column-limited UPDATE grants and EXECUTE
-- for qv_gateway alone are the protection.
CREATE FUNCTION zone_parked_mark(p_id uuid, p_ok boolean, p_error text, p_at timestamptz, p_operators text[], p_kid text, p_sig bytea) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE n int;
BEGIN
    IF p_ok AND p_error IS NOT NULL THEN
        RAISE EXCEPTION 'a parked release is either verified or refused';
    END IF;
    IF NOT p_ok AND (p_error IS NULL OR p_error = '') THEN
        RAISE EXCEPTION 'a refusal needs its reason';
    END IF;
    IF p_at IS NULL OR p_operators IS NULL OR p_kid IS NULL OR p_kid = '' OR p_sig IS NULL OR octet_length(p_sig) <> 64 THEN
        RAISE EXCEPTION 'a zone verdict carries its time, operators, kid and a 64-byte signature';
    END IF;
    IF p_ok AND cardinality(p_operators) < 2 THEN
        RAISE EXCEPTION 'a verified parked release names at least two operators';
    END IF;
    PERFORM set_config('qv.zone_parked_mark', p_id::text, true);
    UPDATE change_requests
       SET zone_applied_at = CASE WHEN p_ok THEN now() END, apply_error = CASE WHEN p_ok THEN NULL ELSE left(p_error, 512) END, updated_at = now(),
           zone_verdict_at = p_at, zone_verdict_operators = p_operators, zone_verdict_kid = left(p_kid, 64), zone_verdict_sig = p_sig
     WHERE id = p_id AND kind = 'parked_release' AND status = 'approved' AND zone_applied_at IS NULL AND apply_error IS NULL;
    GET DIAGNOSTICS n = ROW_COUNT;
    PERFORM set_config('qv.zone_parked_mark', '', true);
    RETURN n = 1;
END $$;
REVOKE ALL ON FUNCTION zone_parked_mark(uuid, boolean, text, timestamptz, text[], text, bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION zone_parked_mark(uuid, boolean, text, timestamptz, text[], text, bytea) TO qv_gateway;
GRANT SELECT ON zone_parked_changes TO qv_gateway;
COMMENT ON FUNCTION zone_parked_mark(uuid, boolean, text, timestamptz, text[], text, bytea) IS
    'The only writer of a parked_release''s zone markers and signed verdict (qv_gateway). The qv.zone_parked_mark setting it uses is settable by any role; the column-limited UPDATE grants (0049) are the protection.';
