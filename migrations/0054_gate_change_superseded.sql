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
