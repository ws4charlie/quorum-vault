-- The ceremony runner's side of the business database (V13a): how an approved `dkg_authorization` change reaches the signing zone, and when it counts as applied.
--
-- The model of the Gate setting applier (0046), for a DKG: the core records the change and the PARTY ADMINS' signatures (their Ed25519 signatures over the v2 request message of
-- mpc-party, stored in `approvals`; the core only stores them); when M distinct configured admin keys have signed it is `approved`. The CEREMONY RUNNER (a signing-zone service with a
-- caller certificate for party A and no signing key) pulls it through the view zone_dkg_changes, verifies it itself, runs the DKG and records the outcome with zone_dkg_change_mark:
-- `zone_applied_at` and the public result (`zone_result`: keyset, public key, addresses) when the parties made the key, `apply_error` when it refused or the ceremony failed (never
-- retried: a request is used once). The change becomes `applied` only after that marker (the trigger below), so no business-side service can say a ceremony happened.

ALTER TABLE change_requests ADD COLUMN zone_result jsonb CHECK (zone_result IS NULL OR pg_column_size(zone_result) <= 4096);

-- A keyset id is never reused: one dkg_authorization change per keyset id, for good (a rejected or expired change keeps its id spent).
CREATE UNIQUE INDEX change_requests_dkg_keyset ON change_requests ((payload ->> 'keyset_id')) WHERE kind = 'dkg_authorization';

DO $$ BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'qv_ceremony') THEN CREATE ROLE qv_ceremony NOLOGIN; END IF;
END $$;
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM qv_ceremony;
GRANT USAGE ON SCHEMA public TO qv_ceremony;

-- The zone markers are the ceremony runner's alone: the core's UPDATE right is narrowed to the columns its code writes (status, approvals, updated_at), so it cannot write
-- zone_applied_at, apply_error or zone_result (not for a dkg_authorization change, and no longer for a gate_setting one either).
REVOKE UPDATE ON change_requests FROM qv_core;
GRANT UPDATE (status, approvals, updated_at) ON change_requests TO qv_core;

-- A change starts with no zone marker at all, the result included: a row the core (or anyone with INSERT) seeds with a zone_result would sit in the runner's queue with a marker
-- the marker function refuses to write over. The insert guard of 0046, with zone_result added.
CREATE OR REPLACE FUNCTION change_requests_insert_guard() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE f text[];
BEGIN
    IF NEW.status <> 'pending' OR NEW.approvals <> '[]'::jsonb OR NEW.zone_applied_at IS NOT NULL OR NEW.apply_error IS NOT NULL OR NEW.zone_result IS NOT NULL THEN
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

-- What the runner may read: approved dkg_authorization changes that nobody has marked yet. It sees no other kind, status or column.
CREATE VIEW zone_dkg_changes WITH (security_barrier) AS
    SELECT id, org, canonical, hash, approvals, expires_at
    FROM change_requests
    WHERE kind = 'dkg_authorization' AND status = 'approved' AND zone_applied_at IS NULL AND apply_error IS NULL AND zone_result IS NULL;
GRANT SELECT ON zone_dkg_changes TO qv_ceremony;

-- The one write the runner has: the marker of a change in that view, once. A success carries the public result; a refusal carries its reason. Nothing else of any row changes.
CREATE FUNCTION zone_dkg_change_mark(p_id uuid, p_applied boolean, p_result jsonb, p_error text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE n int;
BEGIN
    IF p_applied AND (p_error IS NOT NULL OR p_result IS NULL) THEN
        RAISE EXCEPTION 'a ceremony that worked has a result and no error';
    END IF;
    IF NOT p_applied AND (p_error IS NULL OR p_error = '' OR p_result IS NOT NULL) THEN
        RAISE EXCEPTION 'a refusal has its reason and no result';
    END IF;
    IF p_applied AND (p_result ->> 'keyset_id' IS NULL OR p_result ->> 'public_key' IS NULL OR p_result ->> 'keyset_id' <> (SELECT payload ->> 'keyset_id' FROM change_requests WHERE id = p_id)) THEN
        RAISE EXCEPTION 'the result must name the keyset of the change and its public key';
    END IF;
    UPDATE change_requests
       SET zone_applied_at = CASE WHEN p_applied THEN now() END, zone_result = CASE WHEN p_applied THEN p_result END,
           apply_error = CASE WHEN p_applied THEN NULL ELSE left(p_error, 512) END, updated_at = now()
     WHERE id = p_id AND kind = 'dkg_authorization' AND status = 'approved' AND zone_applied_at IS NULL AND apply_error IS NULL;
    GET DIAGNOSTICS n = ROW_COUNT;
    RETURN n = 1;
END $$;
REVOKE ALL ON FUNCTION zone_dkg_change_mark(uuid, boolean, jsonb, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION zone_dkg_change_mark(uuid, boolean, jsonb, text) TO qv_ceremony;

-- the state machine, extended: the markers of a dkg_authorization change are written once on an approved one, and `applied` follows the runner's marker
CREATE OR REPLACE FUNCTION change_requests_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.id IS DISTINCT FROM OLD.id OR NEW.org IS DISTINCT FROM OLD.org OR NEW.kind IS DISTINCT FROM OLD.kind
       OR NEW.payload IS DISTINCT FROM OLD.payload OR NEW.canonical IS DISTINCT FROM OLD.canonical OR NEW.hash IS DISTINCT FROM OLD.hash
       OR NEW.requested_by IS DISTINCT FROM OLD.requested_by OR NEW.created_at IS DISTINCT FROM OLD.created_at
       OR NEW.expires_at IS DISTINCT FROM OLD.expires_at OR NEW.idempotency_key IS DISTINCT FROM OLD.idempotency_key
       OR NEW.request_hash IS DISTINCT FROM OLD.request_hash THEN
        RAISE EXCEPTION 'change_requests: only status, approvals and updated_at may change (the zone markers have their own rule)';
    END IF;
    -- the zone markers are written once, only on an approved gate_setting or dkg_authorization change, and never taken back
    IF (NEW.zone_applied_at IS DISTINCT FROM OLD.zone_applied_at OR NEW.apply_error IS DISTINCT FROM OLD.apply_error OR NEW.zone_result IS DISTINCT FROM OLD.zone_result) THEN
        IF OLD.kind NOT IN ('gate_setting', 'dkg_authorization') OR OLD.status <> 'approved' OR OLD.zone_applied_at IS NOT NULL OR OLD.apply_error IS NOT NULL OR OLD.zone_result IS NOT NULL THEN
            RAISE EXCEPTION 'change_requests: the zone markers are written once, on an approved gate_setting or dkg_authorization change';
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
