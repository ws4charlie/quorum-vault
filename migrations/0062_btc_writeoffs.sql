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
--   approved -> applied: only together with its btc_writeoffs row (the same transaction writes both), and only after the zone verified it (below);
--   the zone markers (zone_applied_at for verified, apply_error for refused) and the signed verdict (below) only through zone_writeoff_mark.

-- VW1-fix2a: the zone's signed verdict on a btc_writeoff (internal/change/verdict.go). The zone signs org, id, hash, ok, the counted operators' identities and
-- its verify time with its verdict key; the core books, and Reconcile stays clean, only while the signature verifies under a key in its config. NULL on every
-- other kind; written once, with the markers, by zone_writeoff_mark only.
ALTER TABLE change_requests
    ADD COLUMN zone_verdict_at timestamptz,
    ADD COLUMN zone_verdict_operators text[],
    ADD COLUMN zone_verdict_kid text,
    ADD COLUMN zone_verdict_sig bytea;

-- VW1-fix3 P1 (c): a row is written only for the change it names, while that change is an approved btc_writeoff the zone marked verified (and signed), with
-- the payload's chain, record, outpoint, value and account equal to the row, and only after the ledger transaction writeoff:<record> moved exactly the value
-- from loss:<chain>:<asset> to the account. A role that can insert (qv_core) can no longer point a row at an unrelated change or at another record's
-- verified change. The signature itself is checked by the core (custody/writeoff.go), at the apply and on every Reconcile run.
CREATE FUNCTION btc_writeoffs_insert_guard() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE c record; loss text; n int; ok int;
BEGIN
    SELECT kind, status, payload, zone_applied_at, apply_error, zone_verdict_sig INTO c FROM change_requests WHERE id = NEW.change_id;
    IF NOT FOUND OR c.kind <> 'btc_writeoff' THEN
        RAISE EXCEPTION 'btc_writeoffs: change % is not a btc_writeoff change', NEW.change_id;
    END IF;
    IF c.status <> 'approved' OR c.zone_applied_at IS NULL OR c.apply_error IS NOT NULL OR c.zone_verdict_sig IS NULL THEN
        RAISE EXCEPTION 'btc_writeoffs: change % is not approved and verified by the zone', NEW.change_id;
    END IF;
    IF c.payload ->> 'chain' IS DISTINCT FROM NEW.chain OR c.payload ->> 'record' IS DISTINCT FROM NEW.record_id
       OR c.payload ->> 'outpoint' IS DISTINCT FROM NEW.outpoint OR c.payload ->> 'value_sats' IS DISTINCT FROM NEW.value::text
       OR c.payload ->> 'account' IS DISTINCT FROM NEW.account THEN
        RAISE EXCEPTION 'btc_writeoffs: the row does not say what change % says', NEW.change_id;
    END IF;
    loss := 'loss:' || NEW.chain || ':' || (c.payload ->> 'asset');
    SELECT count(*), count(*) FILTER (WHERE (account_id = loss AND amount = -NEW.value) OR (account_id = NEW.account AND amount = NEW.value))
      INTO n, ok FROM ledger_entries WHERE txn_id = NEW.ledger_txn;
    IF n <> 2 OR ok <> 2 THEN
        RAISE EXCEPTION 'btc_writeoffs: ledger transaction % does not move % from % to %', NEW.ledger_txn, NEW.value, loss, NEW.account;
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER btc_writeoffs_insert_guard BEFORE INSERT ON btc_writeoffs FOR EACH ROW EXECUTE FUNCTION btc_writeoffs_insert_guard();

-- VW1-fix3 P3-1: a change starts with no signed zone verdict either (the insert guard of 0049, with the verdict columns of this migration added).
CREATE OR REPLACE FUNCTION change_requests_insert_guard() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE f text[];
BEGIN
    IF NEW.status <> 'pending' OR NEW.approvals <> '[]'::jsonb OR NEW.zone_applied_at IS NOT NULL OR NEW.apply_error IS NOT NULL OR NEW.zone_result IS NOT NULL
       OR NEW.zone_verdict_at IS NOT NULL OR NEW.zone_verdict_operators IS NOT NULL OR NEW.zone_verdict_kid IS NOT NULL OR NEW.zone_verdict_sig IS NOT NULL THEN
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

CREATE OR REPLACE FUNCTION change_requests_immutable() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
    IF NEW.id IS DISTINCT FROM OLD.id OR NEW.org IS DISTINCT FROM OLD.org OR NEW.kind IS DISTINCT FROM OLD.kind
       OR NEW.payload IS DISTINCT FROM OLD.payload OR NEW.canonical IS DISTINCT FROM OLD.canonical OR NEW.hash IS DISTINCT FROM OLD.hash
       OR NEW.requested_by IS DISTINCT FROM OLD.requested_by OR NEW.created_at IS DISTINCT FROM OLD.created_at
       OR NEW.expires_at IS DISTINCT FROM OLD.expires_at OR NEW.idempotency_key IS DISTINCT FROM OLD.idempotency_key
       OR NEW.request_hash IS DISTINCT FROM OLD.request_hash THEN
        RAISE EXCEPTION 'change_requests: only status, approvals and updated_at may change (the zone markers have their own rule)';
    END IF;
    IF (NEW.zone_verdict_at IS DISTINCT FROM OLD.zone_verdict_at OR NEW.zone_verdict_operators IS DISTINCT FROM OLD.zone_verdict_operators
        OR NEW.zone_verdict_kid IS DISTINCT FROM OLD.zone_verdict_kid OR NEW.zone_verdict_sig IS DISTINCT FROM OLD.zone_verdict_sig) THEN
        IF OLD.kind <> 'btc_writeoff' OR current_setting('qv.zone_writeoff_mark', true) IS DISTINCT FROM OLD.id::text OR OLD.zone_verdict_sig IS NOT NULL THEN
            RAISE EXCEPTION 'change_requests: the signed zone verdict of a btc_writeoff is written once, only by zone_writeoff_mark';
        END IF;
    END IF;
    IF (NEW.zone_applied_at IS DISTINCT FROM OLD.zone_applied_at OR NEW.apply_error IS DISTINCT FROM OLD.apply_error OR NEW.zone_result IS DISTINCT FROM OLD.zone_result) THEN
        IF OLD.kind NOT IN ('gate_setting', 'dkg_authorization', 'shard_activation', 'btc_writeoff') OR OLD.status <> 'approved' OR OLD.zone_applied_at IS NOT NULL OR OLD.apply_error IS NOT NULL OR OLD.zone_result IS NOT NULL THEN
            RAISE EXCEPTION 'change_requests: the zone markers are written once, on an approved gate_setting, dkg_authorization, shard_activation or btc_writeoff change';
        END IF;
        -- a write-off's zone verdict is written by zone_writeoff_mark only (the gateway's function), never by an UPDATE of the columns
        IF OLD.kind = 'btc_writeoff' AND (NEW.zone_result IS NOT NULL OR current_setting('qv.zone_writeoff_mark', true) IS DISTINCT FROM OLD.id::text) THEN
            RAISE EXCEPTION 'change_requests: the zone verdict of a btc_writeoff is written only by zone_writeoff_mark';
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
        IF OLD.zone_applied_at IS NULL OR OLD.apply_error IS NOT NULL THEN
            RAISE EXCEPTION 'change_requests: a btc_writeoff change is applied only after the zone verified its approvals (zone_writeoff_mark)';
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

-- VW2: the zone verifies a write-off's approvals at the signature level, independently of the core (internal/gateway/writeoff.go). The gateway reads the approved,
-- unmarked write-offs through this view and records its verdict with zone_writeoff_mark; the core books a write-off only after a mark that verified. Only the
-- gateway's role may call the function, and the trigger above refuses the markers of a btc_writeoff written any other way.
CREATE VIEW zone_writeoff_changes WITH (security_barrier) AS
    SELECT id, org, canonical, hash, approvals, expires_at
    FROM change_requests
    WHERE kind = 'btc_writeoff' AND status = 'approved' AND zone_applied_at IS NULL AND apply_error IS NULL;

-- The signed part (p_at, p_operators, p_kid, p_sig) is stored as given: the database cannot check an Ed25519 signature, the core does (custody/writeoff.go).
CREATE FUNCTION zone_writeoff_mark(p_id uuid, p_ok boolean, p_error text, p_at timestamptz, p_operators text[], p_kid text, p_sig bytea) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE n int;
BEGIN
    IF p_ok AND p_error IS NOT NULL THEN
        RAISE EXCEPTION 'a write-off is either verified or refused';
    END IF;
    IF NOT p_ok AND (p_error IS NULL OR p_error = '') THEN
        RAISE EXCEPTION 'a refusal needs its reason';
    END IF;
    IF p_at IS NULL OR p_operators IS NULL OR p_kid IS NULL OR p_kid = '' OR p_sig IS NULL OR octet_length(p_sig) <> 64 THEN
        RAISE EXCEPTION 'a zone verdict carries its time, operators, kid and a 64-byte signature';
    END IF;
    IF p_ok AND cardinality(p_operators) < 2 THEN
        RAISE EXCEPTION 'a verified write-off names at least two operators';
    END IF;
    PERFORM set_config('qv.zone_writeoff_mark', p_id::text, true);
    UPDATE change_requests
       SET zone_applied_at = CASE WHEN p_ok THEN now() END, apply_error = CASE WHEN p_ok THEN NULL ELSE left(p_error, 512) END, updated_at = now(),
           zone_verdict_at = p_at, zone_verdict_operators = p_operators, zone_verdict_kid = left(p_kid, 64), zone_verdict_sig = p_sig
     WHERE id = p_id AND kind = 'btc_writeoff' AND status = 'approved' AND zone_applied_at IS NULL AND apply_error IS NULL;
    GET DIAGNOSTICS n = ROW_COUNT;
    PERFORM set_config('qv.zone_writeoff_mark', '', true);
    RETURN n = 1;
END $$;
REVOKE ALL ON FUNCTION zone_writeoff_mark(uuid, boolean, text, timestamptz, text[], text, bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION zone_writeoff_mark(uuid, boolean, text, timestamptz, text[], text, bytea) TO qv_gateway;
GRANT SELECT ON zone_writeoff_changes TO qv_gateway;
