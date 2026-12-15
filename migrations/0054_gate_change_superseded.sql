-- H-gate-change-race: a PENDING gate_setting change whose version the gateway already holds is superseded (a setting applied outside the console after the
-- change was proposed: qv-approvers gate-apply). The zone would refuse it as stale after the operators signed it (gateway.ErrGateVersionStale), so the core
-- withdraws it before another approval (custody.AddChangeApproval) and the worker before the flow waits on (the gate_setting flow's await_approval).
-- Only the gateway's row counts: it is the checker that refuses a stale change, and the worker cannot write it (the cosigners' rows it can). Versions only
-- grow, so the heartbeat's age does not matter.

-- gate_change_superseded: the version the gateway reports when it is at or past the change's version, else NULL (not superseded, not a gate_setting change,
-- no report). Read as the caller. Not granted to any service: it is used inside withdraw_superseded_gate_change and the trigger below, which run as the owner.
CREATE FUNCTION gate_change_superseded(p_id uuid) RETURNS bigint LANGUAGE sql STABLE AS $$
    SELECT z.setting_version FROM change_requests c JOIN zone_status z ON z.name = 'gateway'
     WHERE c.id = p_id AND c.kind = 'gate_setting' AND z.setting_version >= (c.payload ->> 'version')::bigint
$$;
REVOKE ALL ON FUNCTION gate_change_superseded(uuid) FROM PUBLIC;

-- zone_status is FORCE ROW LEVEL SECURITY (0043): its policies bind the owner too, and the owner's only policy so far is for the gateway replicas' rows (0051).
-- The function below runs as the owner and must read the gateway's own row, so the owner gets a read policy for exactly that row. Where the owner is a superuser
-- (compose) RLS does not bind it and the policy is idle; CloudNativePG's initdb owner (kind, production) is a plain role and needs it
-- (TestSupersededWithdrawalOwnerReadsTheGatewayRow checks it is there).
DO $$ BEGIN
    EXECUTE format('CREATE POLICY zone_status_definer_read_gateway ON zone_status FOR SELECT TO %I USING (name = %L)', current_user, 'gateway');
END $$;

-- Why a gate_setting change was withdrawn as superseded, so the flow that proposed it fails with setting_superseded and not change_cancelled (the audit event is
-- in the outbox, which is pruned and which the worker cannot read). The only writer is withdraw_superseded_gate_change: no service has INSERT. The trigger
-- checks the row again (defence in depth): a gate_setting change already cancelled, whose version the gateway reports; zone_version is taken from
-- gate_change_superseded, not from the writer. Never changed or deleted.
CREATE TABLE gate_change_withdrawals (
    change_id    uuid PRIMARY KEY REFERENCES change_requests (id),
    reason       text NOT NULL CHECK (reason = 'superseded'),
    zone_version bigint NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now()
);
GRANT SELECT ON gate_change_withdrawals TO qv_core, qv_worker;

CREATE FUNCTION gate_change_withdrawals_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE zv bigint;
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NOT EXISTS (SELECT 1 FROM change_requests WHERE id = NEW.change_id AND kind = 'gate_setting' AND status = 'cancelled') THEN
            RAISE EXCEPTION 'gate_change_withdrawals: change % is not a cancelled gate_setting change', NEW.change_id;
        END IF;
        zv := gate_change_superseded(NEW.change_id);
        IF zv IS NULL THEN
            RAISE EXCEPTION 'gate_change_withdrawals: the gateway does not report the version of change %', NEW.change_id;
        END IF;
        NEW.zone_version := zv;
        RETURN NEW;
    END IF;
    RAISE EXCEPTION 'gate_change_withdrawals: a withdrawal is never changed or deleted';
END $$;
CREATE TRIGGER gate_change_withdrawals_guard BEFORE INSERT OR UPDATE OR DELETE ON gate_change_withdrawals FOR EACH ROW EXECUTE FUNCTION gate_change_withdrawals_guard();
CREATE TRIGGER gate_change_withdrawals_no_truncate BEFORE TRUNCATE ON gate_change_withdrawals FOR EACH STATEMENT EXECUTE FUNCTION gate_change_withdrawals_guard();

-- withdraw_superseded_gate_change: the one way a change is withdrawn as superseded, called by the core (an approval) and the worker (await_approval) with
-- the change's id only; it decides from the database alone. It locks the change; when it is a gate_setting change, still pending and not past its expiry
-- (an expired one is left to expire), and the gateway reports its version, it cancels it and records the withdrawal, and returns the gateway's version.
-- Otherwise it changes nothing and returns NULL: it cannot cancel another kind, a settled change, or a change the zone has not passed. The caller writes
-- the audit event (change.cancelled, reason superseded) in the same transaction when it gets a version back.
CREATE FUNCTION withdraw_superseded_gate_change(p_id uuid) RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE k text; st text; exp timestamptz; zv bigint;
BEGIN
    SELECT kind, status, expires_at INTO k, st, exp FROM change_requests WHERE id = p_id FOR UPDATE;
    IF NOT FOUND OR k <> 'gate_setting' OR st <> 'pending' OR exp <= now() THEN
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
REVOKE ALL ON FUNCTION withdraw_superseded_gate_change(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION withdraw_superseded_gate_change(uuid) TO qv_core, qv_worker;
