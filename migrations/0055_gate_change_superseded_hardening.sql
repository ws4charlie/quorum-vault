-- V16d (review P3s of #215 on 0054, which is applied and so not edited):
--  1. search_path: every function of 0054 runs with the same pinned path as withdraw_superseded_gate_change (pg_catalog, public, pg_temp), so a caller's
--     search_path cannot put another object in front of the ones it names. gate_change_superseded and gate_change_withdrawals_guard did not have it.
--  2. A malformed version: gate_change_superseded cast the change's payload version with ::bigint, so a payload whose version is not a whole number (the core
--     refuses one at creation, gateway.ValidateGatePayload; a row from elsewhere could still hold one) raised an error in the approval route and in the worker's
--     await_approval on every poll. Now such a change is not superseded (NULL: nothing is withdrawn) and withdraw_superseded_gate_change logs a WARNING in the
--     server log naming the change; the zone stays the last word on it.

-- the payload's version as a bigint when it is a JSON number whose text, as jsonb keeps it, is 1 to 18 decimal digits (non-negative, no sign or fraction;
-- 18 digits always fit a bigint), else NULL: a negative, fractional or 19-digit value is NULL even where a bigint could hold it (jsonb keeps 1e3 as 1000)
CREATE FUNCTION gate_change_payload_version(p jsonb) RETURNS bigint LANGUAGE sql IMMUTABLE SET search_path = pg_catalog, public, pg_temp AS $$
    SELECT CASE WHEN jsonb_typeof(p -> 'version') = 'number' AND (p ->> 'version') ~ '^[0-9]{1,18}$' THEN (p ->> 'version')::bigint END
$$;
REVOKE ALL ON FUNCTION gate_change_payload_version(jsonb) FROM PUBLIC;

CREATE OR REPLACE FUNCTION gate_change_superseded(p_id uuid) RETURNS bigint LANGUAGE sql STABLE SET search_path = pg_catalog, public, pg_temp AS $$
    SELECT z.setting_version FROM change_requests c JOIN zone_status z ON z.name = 'gateway'
     WHERE c.id = p_id AND c.kind = 'gate_setting' AND z.setting_version >= gate_change_payload_version(c.payload)
$$;

ALTER FUNCTION gate_change_withdrawals_guard() SET search_path = pg_catalog, public, pg_temp;

CREATE OR REPLACE FUNCTION withdraw_superseded_gate_change(p_id uuid) RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE k text; st text; exp timestamptz; pl jsonb; zv bigint;
BEGIN
    SELECT kind, status, expires_at, payload INTO k, st, exp, pl FROM change_requests WHERE id = p_id FOR UPDATE;
    IF NOT FOUND OR k <> 'gate_setting' OR st <> 'pending' OR exp <= now() THEN
        RETURN NULL;
    END IF;
    IF gate_change_payload_version(pl) IS NULL THEN
        RAISE WARNING 'withdraw_superseded_gate_change: change % has no whole-number version in its payload (%): not withdrawn', p_id, left(pl ->> 'version', 64);
        RETURN NULL;
    END IF;
    zv := gate_change_superseded(p_id);
    IF zv IS NULL THEN
        RETURN NULL;
    END IF;
    UPDATE change_requests SET status = 'cancelled', updated_at = now() WHERE id = p_id AND status = 'pending';
    INSERT INTO gate_change_withdrawals (change_id, reason, zone_version) VALUES (p_id, 'superseded', zv);
    RETURN zv;
END $$;
