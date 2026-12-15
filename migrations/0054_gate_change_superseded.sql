-- H-gate-change-race: a PENDING gate_setting change whose version the gateway already holds is superseded (a setting applied outside the console after the
-- change was proposed: qv-approvers gate-apply). The zone would refuse it as stale after the operators signed it (gateway.ErrGateVersionStale), so the core withdraws
-- it before another approval (custody.AddChangeApproval, the gate_setting flow's await_approval). Only the gateway's row counts: it is the checker that refuses a
-- stale change, and the worker cannot write it (the cosigners' rows it can). Versions only grow, so the heartbeat's age does not matter.
-- Returns the version the gateway reports when it is at or past the change's version, else NULL (not superseded, not a gate_setting change, no report).
CREATE FUNCTION gate_change_superseded(p_id uuid) RETURNS bigint LANGUAGE sql STABLE AS $$
    SELECT z.setting_version FROM change_requests c JOIN zone_status z ON z.name = 'gateway'
     WHERE c.id = p_id AND c.kind = 'gate_setting' AND z.setting_version >= (c.payload ->> 'version')::bigint
$$;
GRANT EXECUTE ON FUNCTION gate_change_superseded(uuid) TO qv_core, qv_worker;

-- Why a gate_setting change was withdrawn as superseded, so the flow that proposed it fails with setting_superseded and not change_cancelled (the audit event is
-- in the outbox, which is pruned and which the worker cannot read). Written in the transaction that cancels the change (core: the approval route; worker: the
-- flow's await_approval). The row is true by construction: the change must be a gate_setting change already cancelled in this transaction, and the gateway must
-- report its version (zone_version is taken from gate_change_superseded, not from the writer). Never changed or deleted.
CREATE TABLE gate_change_withdrawals (
    change_id    uuid PRIMARY KEY REFERENCES change_requests (id),
    reason       text NOT NULL CHECK (reason = 'superseded'),
    zone_version bigint NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now()
);
GRANT SELECT, INSERT ON gate_change_withdrawals TO qv_core, qv_worker;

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
