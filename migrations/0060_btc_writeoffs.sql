-- VW1: the controlled write-off of a Bitcoin output after `resolve spent` (docs/runbooks/btc-books-vs-chain.md "Write the loss off").
--
-- An output the books held and the chain does not (VB2: quarantined, then resolved spent by an admin) is still in the ledger: hot, cold or dep mirrors
-- what the chain holds and is short of it by the output's value. A write-off is a change request of kind btc_writeoff (an admin requests it, two other
-- people approve it); the core applies it in one transaction: a ledger Transfer from loss:<chain>:<asset> to the holding account (request id
-- writeoff:<diff record id>), a row here, and the change to applied. Customer accounts are never touched.

-- The running total of operator losses: a new account kind (allow_negative; the chart of accounts, internal/custody/accounts.go).
ALTER TABLE ledger_accounts DROP CONSTRAINT ledger_accounts_kind_check;
ALTER TABLE ledger_accounts ADD CONSTRAINT ledger_accounts_kind_check CHECK (kind IN ('customer', 'hot', 'cold', 'clearing', 'suspense', 'fee', 'loss'));

-- One write-off per diff record, per change and per ledger transaction. Written once by the core, never changed or removed.
CREATE TABLE btc_writeoffs (
    record_id  text PRIMARY KEY REFERENCES btc_books_chain_diffs (id),
    change_id  uuid NOT NULL UNIQUE REFERENCES change_requests (id),
    ledger_txn text NOT NULL UNIQUE REFERENCES ledger_txns (id),
    chain      text NOT NULL,
    outpoint   text NOT NULL,                                  -- txid:vout
    value      bigint NOT NULL CHECK (value > 0),              -- satoshis
    account    text NOT NULL REFERENCES ledger_accounts (id),  -- hot:<partition>, cold:<partition> or dep:<chain>:<asset>
    applied_at timestamptz NOT NULL DEFAULT now(),
    CHECK (ledger_txn = 'writeoff:' || record_id)
);
CREATE INDEX btc_writeoffs_chain ON btc_writeoffs (chain);

CREATE FUNCTION btc_writeoffs_append_only() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
    RAISE EXCEPTION 'btc_writeoffs is append-only';
END $$;
CREATE TRIGGER btc_writeoffs_no_update_delete BEFORE UPDATE OR DELETE ON btc_writeoffs FOR EACH ROW EXECUTE FUNCTION btc_writeoffs_append_only();

GRANT SELECT, INSERT ON btc_writeoffs TO qv_core;

-- The change state machine, extended for btc_writeoff:
--   approved -> cancelled: the core's apply found the record, the row or the value changed since the request (or the output already written off), so
--     the change ends there with the reason audited (change.cancelled); it never stays approved;
--   approved -> applied: only together with its btc_writeoffs row (the same transaction writes both).
CREATE OR REPLACE FUNCTION change_requests_immutable() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
    IF NEW.id IS DISTINCT FROM OLD.id OR NEW.org IS DISTINCT FROM OLD.org OR NEW.kind IS DISTINCT FROM OLD.kind
       OR NEW.payload IS DISTINCT FROM OLD.payload OR NEW.canonical IS DISTINCT FROM OLD.canonical OR NEW.hash IS DISTINCT FROM OLD.hash
       OR NEW.requested_by IS DISTINCT FROM OLD.requested_by OR NEW.created_at IS DISTINCT FROM OLD.created_at
       OR NEW.expires_at IS DISTINCT FROM OLD.expires_at OR NEW.idempotency_key IS DISTINCT FROM OLD.idempotency_key
       OR NEW.request_hash IS DISTINCT FROM OLD.request_hash THEN
        RAISE EXCEPTION 'change_requests: only status, approvals and updated_at may change (the zone markers have their own rule)';
    END IF;
    IF (NEW.zone_applied_at IS DISTINCT FROM OLD.zone_applied_at OR NEW.apply_error IS DISTINCT FROM OLD.apply_error OR NEW.zone_result IS DISTINCT FROM OLD.zone_result) THEN
        IF OLD.kind NOT IN ('gate_setting', 'dkg_authorization', 'shard_activation') OR OLD.status <> 'approved' OR OLD.zone_applied_at IS NOT NULL OR OLD.apply_error IS NOT NULL OR OLD.zone_result IS NOT NULL THEN
            RAISE EXCEPTION 'change_requests: the zone markers are written once, on an approved gate_setting, dkg_authorization or shard_activation change';
        END IF;
    END IF;
    IF NEW.status IS DISTINCT FROM OLD.status AND NOT (
           (OLD.status = 'pending' AND NEW.status IN ('approved', 'rejected', 'expired', 'cancelled'))
        OR (OLD.status = 'approved' AND NEW.status IN ('applied', 'expired'))
        OR (OLD.status = 'approved' AND NEW.status = 'cancelled' AND OLD.kind = 'btc_writeoff')) THEN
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
