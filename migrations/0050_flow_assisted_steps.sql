-- Assisted steps (V13b): a step that waits for a console-admin to confirm that something was done outside the Vault (a config applied and the pods restarted, an
-- IdP client made by hand). The step's definition says it is assisted (flow_steps.assisted, set when the flow is created); the console-admin's confirmation is a row of its own
-- that only the core writes and only for an assisted step (the trigger holds that whatever the code does). The step itself re-verifies what it can after the
-- confirmation: the row says an admin SAID it was done, never that it is.
ALTER TABLE flow_steps ADD COLUMN assisted boolean NOT NULL DEFAULT false;

CREATE TABLE flow_confirmations (
    flow_id      uuid        NOT NULL,
    step         text        NOT NULL,
    confirmed_by text        NOT NULL CHECK (confirmed_by <> ''),
    confirmed_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (flow_id, step),
    FOREIGN KEY (flow_id, step) REFERENCES flow_steps (flow_id, name)
);

CREATE FUNCTION flow_confirmations_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE a boolean;
BEGIN
    SELECT assisted INTO a FROM flow_steps WHERE flow_id = NEW.flow_id AND name = NEW.step;
    IF a IS NOT TRUE THEN
        RAISE EXCEPTION 'step %/% is not an assisted step: nothing to confirm', NEW.flow_id, NEW.step USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER flow_confirmations_guard BEFORE INSERT ON flow_confirmations FOR EACH ROW EXECUTE FUNCTION flow_confirmations_guard();

-- Written by the core (a console-admin's call), read by the worker's step; neither changes or deletes one.
GRANT SELECT, INSERT ON flow_confirmations TO qv_core;
GRANT SELECT ON flow_confirmations TO qv_worker;

-- The Gate registry is written by the core only (0047); the onboarding flow's register step runs in the WORKER. The worker gets one narrow door, like change_propose: this
-- function registers the Gate client and its wallet for ONE running gate_onboarding flow, and takes every value from the flow's own rows, none from the caller: the slug, name and
-- chain from the flow's params, the address from the verify_key step's stored result (verified: true, written only after the key checked out), the partition from the shard_patch
-- step's result once shard_apply is done, the wallet id from the flow's id (a UUIDv4 made from it), the org and the creator from the flow. The worker can therefore not
-- register an arbitrary client or wallet; the Go caller validates the config's rules (the partition is a hot shard of this chain, the shard fits Gate) before it calls.
CREATE FUNCTION gate_onboarding_register(p_flow uuid) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
    f flows%ROWTYPE;
    slug text; v_client text; v_name text; v_chain text; v_addr text; v_part text; v_wid text;
    h bytea; b bytea; cnew boolean; wnew boolean; n int;
BEGIN
    SELECT * INTO f FROM flows WHERE id = p_flow FOR SHARE;
    IF NOT FOUND OR f.kind <> 'gate_onboarding' OR f.status NOT IN ('running', 'waiting') THEN
        RAISE EXCEPTION 'flow % is not a running gate_onboarding flow', p_flow;
    END IF;
    slug := f.params ->> 'slug'; v_name := f.params ->> 'name'; v_chain := f.params ->> 'chain';
    IF slug IS NULL OR slug !~ '^[a-z0-9-]{1,32}$' THEN RAISE EXCEPTION 'flow %: the slug is not valid', p_flow; END IF;
    v_client := 'spiffe://quorumvault/business/agentgate-' || slug;
    SELECT result ->> 'address' INTO v_addr FROM flow_steps WHERE flow_id = p_flow AND name = 'verify_key' AND status = 'done' AND result ->> 'verified' = 'true';
    IF v_addr IS NULL OR v_addr !~ '^0x[0-9a-f]{40}$' THEN RAISE EXCEPTION 'flow %: the key is not verified', p_flow; END IF;
    SELECT result ->> 'partition' INTO v_part FROM flow_steps WHERE flow_id = p_flow AND name = 'shard_patch' AND status = 'done';
    IF v_part IS NULL OR NOT EXISTS (SELECT 1 FROM flow_steps WHERE flow_id = p_flow AND name = 'shard_apply' AND status = 'done') THEN
        RAISE EXCEPTION 'flow %: the shard is not applied', p_flow;
    END IF;
    h := sha256(convert_to('gate-onboarding-wallet:' || p_flow::text, 'UTF8'));
    b := substring(h FROM 1 FOR 16);
    b := set_byte(b, 6, (get_byte(b, 6) & 15) | 64);
    b := set_byte(b, 8, (get_byte(b, 8) & 63) | 128);
    v_wid := encode(substring(b FROM 1 FOR 4), 'hex') || '-' || encode(substring(b FROM 5 FOR 2), 'hex') || '-' || encode(substring(b FROM 7 FOR 2), 'hex') || '-'
          || encode(substring(b FROM 9 FOR 2), 'hex') || '-' || encode(substring(b FROM 11 FOR 6), 'hex');

    INSERT INTO gate_clients (name, cert_not_before, cert_not_after, last_call_at, org, status, registered_at, registered_by)
    VALUES (v_client, 'epoch', 'epoch', 'epoch', f.org, 'active', now(), f.requested_by)
    ON CONFLICT (name) DO UPDATE SET org = EXCLUDED.org, status = 'active', registered_at = now(), registered_by = EXCLUDED.registered_by WHERE gate_clients.registered_at IS NULL;
    GET DIAGNOSTICS n = ROW_COUNT; cnew := n = 1;
    IF cnew THEN
        INSERT INTO outbox (id, topic, key, payload) VALUES (gen_random_uuid(), 'qv.audit', 'gate-client:' || v_client,
            jsonb_build_object('type', 'gate.client_registered', 'id', 'gate-client:' || v_client, 'actor', f.requested_by, 'client', v_client, 'org', f.org, 'flow_id', p_flow::text, 'requested_by', f.requested_by));
    END IF;
    INSERT INTO gate_wallets (wallet_id, org, name, chain, partition, address, gate_client, created_by) VALUES (v_wid, f.org, v_name, v_chain, v_part, v_addr, v_client, f.requested_by)
    ON CONFLICT (wallet_id) DO NOTHING;
    GET DIAGNOSTICS n = ROW_COUNT; wnew := n = 1;
    IF wnew THEN
        INSERT INTO outbox (id, topic, key, payload) VALUES (gen_random_uuid(), 'qv.audit', 'gate-wallet:' || v_wid,
            jsonb_build_object('type', 'gate.wallet_registered', 'id', 'gate-wallet:' || v_wid, 'actor', f.requested_by, 'wallet_id', v_wid, 'name', v_name, 'chain', v_chain,
                               'partition', v_part, 'gate_client', v_client, 'org', f.org, 'flow_id', p_flow::text, 'requested_by', f.requested_by));
    END IF;
    RETURN jsonb_build_object('client', v_client, 'wallet_id', v_wid, 'partition', v_part, 'address', v_addr, 'client_new', cnew, 'wallet_new', wnew);
END $$;
REVOKE ALL ON FUNCTION gate_onboarding_register(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION gate_onboarding_register(uuid) TO qv_worker;
