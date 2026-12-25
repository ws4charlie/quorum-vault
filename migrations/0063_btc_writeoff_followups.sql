-- VW1b: write-off follow-ups to 0062.

-- (a) The insert guard of 0062, with two more conditions, so a role that can insert (qv_core) cannot skip what the core's apply checks first:
--   - the diff record is still resolved spent (the core's recheck, custody/writeoff.go writeoffRecheck);
--   - the zone verified within the approval window: its signed verdict time is not after expires_at. The core books a change the zone verified in time even
--     after expires_at (the apply timer may run later), so the bound is the verdict's time, not now(); a verdict after the window is a refusal
--     (writeoff_unverified_expired), never something to book.
CREATE OR REPLACE FUNCTION btc_writeoffs_insert_guard() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE c record; d record; loss text; n int; ok int;
BEGIN
    SELECT kind, status, payload, expires_at, zone_applied_at, apply_error, zone_verdict_at, zone_verdict_sig INTO c FROM change_requests WHERE id = NEW.change_id;
    IF NOT FOUND OR c.kind <> 'btc_writeoff' THEN
        RAISE EXCEPTION 'btc_writeoffs: change % is not a btc_writeoff change', NEW.change_id;
    END IF;
    IF c.status <> 'approved' OR c.zone_applied_at IS NULL OR c.apply_error IS NOT NULL OR c.zone_verdict_sig IS NULL THEN
        RAISE EXCEPTION 'btc_writeoffs: change % is not approved and verified by the zone', NEW.change_id;
    END IF;
    IF c.zone_verdict_at IS NULL OR c.zone_verdict_at > c.expires_at THEN
        RAISE EXCEPTION 'btc_writeoffs: change % was not verified by the zone within its approval window', NEW.change_id;
    END IF;
    IF c.payload ->> 'chain' IS DISTINCT FROM NEW.chain OR c.payload ->> 'record' IS DISTINCT FROM NEW.record_id
       OR c.payload ->> 'outpoint' IS DISTINCT FROM NEW.outpoint OR c.payload ->> 'value_sats' IS DISTINCT FROM NEW.value::text
       OR c.payload ->> 'account' IS DISTINCT FROM NEW.account THEN
        RAISE EXCEPTION 'btc_writeoffs: the row does not say what change % says', NEW.change_id;
    END IF;
    SELECT status, resolution, chain, outpoint INTO d FROM btc_books_chain_diffs WHERE id = NEW.record_id;
    IF NOT FOUND OR d.status <> 'resolved' OR d.resolution IS DISTINCT FROM 'spent' OR d.chain <> NEW.chain OR d.outpoint <> NEW.outpoint THEN
        RAISE EXCEPTION 'btc_writeoffs: record % is not resolved spent for %', NEW.record_id, NEW.outpoint;
    END IF;
    loss := 'loss:' || NEW.chain || ':' || (c.payload ->> 'asset');
    SELECT count(*), count(*) FILTER (WHERE (account_id = loss AND amount = -NEW.value) OR (account_id = NEW.account AND amount = NEW.value))
      INTO n, ok FROM ledger_entries WHERE txn_id = NEW.ledger_txn;
    IF n <> 2 OR ok <> 2 THEN
        RAISE EXCEPTION 'btc_writeoffs: ledger transaction % does not move % from % to %', NEW.ledger_txn, NEW.value, loss, NEW.account;
    END IF;
    RETURN NEW;
END $$;

-- (f) What protects the zone's marks. change_requests_immutable (0062) lets the verdict columns and the markers of a btc_writeoff change only while the
-- session setting qv.zone_writeoff_mark names the change; zone_writeoff_mark sets it. That setting is NOT a secret: any role can SET it (a custom GUC), so
-- the trigger check only keeps zone_writeoff_mark's own writes to its own change. What keeps everyone else out is the column-limited UPDATE grant
-- (0049: qv_core may update only status, approvals and updated_at) and EXECUTE on zone_writeoff_mark for qv_gateway alone. A table-wide UPDATE grant
-- to any role would let that role write marks: never grant one (internal/db TestZoneMarksNeedTheColumnGrant guards this for qv_core).
COMMENT ON FUNCTION zone_writeoff_mark(uuid, boolean, text, timestamptz, text[], text, bytea) IS
    'The only writer of a btc_writeoff''s zone markers and signed verdict (qv_gateway). The qv.zone_writeoff_mark setting it uses is settable by any role; the column-limited UPDATE grants (0049) are the protection.';
