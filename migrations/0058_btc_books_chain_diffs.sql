-- VB2: Bitcoin books vs chain. An output the books hold and the chain does not (books vs chain drift) gets its own status, quarantined, and a diff record
-- that says what was seen, where (the pre-sign check of a build, or Reconcile) and how an operator resolved it.
--
-- A quarantined output is reserved by owner kind 'quarantine' with the diff record's id as owner id: the owner invariant of 0013 holds ((status =
-- 'available') = (owner_id IS NULL)), and no builder selects it (every selection reads status = 'available'; btc_utxos_available is partial on it).
-- The books keep its value (the ledger is not touched): Reconcile still reports the difference until an operator resolves it (spent or restored).
ALTER TABLE btc_utxos DROP CONSTRAINT btc_utxos_status_check;
ALTER TABLE btc_utxos ADD CONSTRAINT btc_utxos_status_check CHECK (status IN ('available', 'reserved', 'spent', 'quarantined'));
ALTER TABLE btc_utxos ADD CONSTRAINT btc_utxos_quarantine_owner CHECK (status <> 'quarantined' OR owner_kind = 'quarantine');

CREATE TABLE btc_books_chain_diffs (
    id              text PRIMARY KEY,
    chain           text NOT NULL,
    outpoint        text NOT NULL,           -- txid:vout
    kind            text NOT NULL,           -- what was seen: row_gone_no_attempt (Reconcile), presign_spent, presign_missing (the pre-sign check)
    source          text NOT NULL CHECK (source IN ('presign', 'reconcile', 'migration')),
    status          text NOT NULL CHECK (status IN ('observed', 'quarantined', 'cleared', 'resolved')),
    detail          text NOT NULL DEFAULT '',
    found_by        text,                    -- the owner whose build found it ("<owner_kind> <owner_id>"), pre-sign only
    held_for_resend text,                    -- the cancelled batch whose members the output was held for (owner kind resend), if it was
    first_seen_run  bigint,                  -- Reconcile runs (btc_reconcile_runs) that saw it: the first and the last of the current streak
    last_seen_run   bigint,
    streak_since    timestamptz,             -- when the current streak of Reconcile sightings began, and the chain height then: the streak quarantines
    streak_height   bigint,                  -- only once it is old enough (min_gap) or the chain moved on
    first_seen_at   timestamptz NOT NULL DEFAULT now(),
    last_seen_at    timestamptz NOT NULL DEFAULT now(),
    quarantined_at  timestamptz,
    resolution      text CHECK (resolution IN ('spent', 'restored', 'settled')), -- settled: a transaction of ours that spent it was recorded
    resolved_by     text,
    reason          text,
    resolved_at     timestamptz,
    CHECK ((status = 'resolved') = (resolution IS NOT NULL)),
    CHECK ((status = 'resolved') = (resolved_at IS NOT NULL AND resolved_by IS NOT NULL AND reason IS NOT NULL))
);
-- At most one open record per output: a later sighting updates it.
CREATE UNIQUE INDEX btc_books_chain_diffs_open ON btc_books_chain_diffs (chain, outpoint) WHERE status IN ('observed', 'quarantined');
CREATE INDEX btc_books_chain_diffs_resend ON btc_books_chain_diffs (chain, held_for_resend) WHERE held_for_resend IS NOT NULL;

-- The block a settled transaction of ours is in (its outputs are in the books from then on): Reconcile records nothing from a node below the highest.
ALTER TABLE btc_attempts ADD COLUMN settled_height bigint;
CREATE INDEX btc_attempts_settled_height ON btc_attempts (chain, settled_height) WHERE settled_height IS NOT NULL;

-- The Reconcile run counter per chain: "seen in two consecutive runs" compares run numbers, not times.
CREATE TABLE btc_reconcile_runs (
    chain text PRIMARY KEY,
    run   bigint NOT NULL
);

-- The worker quarantines at build time (pre-sign check); the core runs Reconcile (auto-quarantine) and the operator's resolve (the /v2 API).
GRANT SELECT, INSERT, UPDATE ON btc_books_chain_diffs TO qv_core, qv_worker;
GRANT SELECT, INSERT, UPDATE ON btc_reconcile_runs TO qv_core;

-- The VB1 quarantines (owner kind claimed, owner id "drift:<missing|spent>:<owner_kind> <owner_id>[; held for resend of <batch>]") move onto the new status,
-- each with a diff record.
INSERT INTO btc_books_chain_diffs (id, chain, outpoint, kind, source, status, detail, found_by, held_for_resend, first_seen_at, last_seen_at, quarantined_at)
SELECT 'bcd-' || md5(u.chain || ':' || u.txid || ':' || u.vout || ':vb1'), u.chain, u.txid || ':' || u.vout,
       'presign_' || split_part(u.owner_id, ':', 2), 'migration', 'quarantined', 'moved from the VB1 drift claim: ' || u.owner_id,
       split_part(substr(u.owner_id, length('drift:' || split_part(u.owner_id, ':', 2) || ':') + 1), '; held for resend of ', 1),
       NULLIF(split_part(u.owner_id, '; held for resend of ', 2), ''),
       u.updated_at, u.updated_at, u.updated_at
FROM btc_utxos u
WHERE u.status = 'reserved' AND u.owner_kind = 'claimed' AND u.owner_id LIKE 'drift:%';

UPDATE btc_utxos SET status = 'quarantined', owner_kind = 'quarantine', owner_id = 'bcd-' || md5(chain || ':' || txid || ':' || vout || ':vb1'), updated_at = now()
WHERE status = 'reserved' AND owner_kind = 'claimed' AND owner_id LIKE 'drift:%';
