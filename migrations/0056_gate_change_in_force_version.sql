-- V16d fix1 (#219 review P3): gate_change_in_force (0046) cast the change's payload version with ::bigint. 0055 lets a change with a malformed version be
-- approved (it is not superseded), and then GateProgress and MarkGateChangeApplied (the worker's await_apply), and the applied-state trigger, raised 22P02/22003 on
-- every call. Now it reads the version through gate_change_payload_version (0055): a malformed version is never in force (NULL compares as false), so the change
-- stays approved, waits, and the zone (which refuses it) has the last word. The path is pinned as for every function of this path.
CREATE OR REPLACE FUNCTION gate_change_in_force(p_id uuid) RETURNS boolean LANGUAGE sql STABLE SET search_path = pg_catalog, public, pg_temp AS $$
    SELECT (SELECT count(*) FROM zone_status z
             WHERE z.name IN ('gateway', 'cosigner-b', 'cosigner-c') AND z.setting_version >= gate_change_payload_version(c.payload)) = 3
      FROM change_requests c WHERE c.id = p_id AND c.kind = 'gate_setting'
$$;
-- gate_change_in_force runs as its caller (the core, the worker, and the change_requests triggers they fire), so they call the helper too; the console's
-- gate base (internal/console/zoneread) reads the applied version the same way.
GRANT EXECUTE ON FUNCTION gate_change_payload_version(jsonb) TO qv_core, qv_worker;
