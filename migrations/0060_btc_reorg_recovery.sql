-- VB5: Bitcoin deep-reorg recovery (docs/runbooks/btc-deep-reorg.md). Settle records the block of a settled transaction by hash as well as height, and
-- an operator's rollback (POST /v2/btc/reorg/rollback) undoes what the books took from blocks the chain no longer has, then lets the scanner read the
-- new chain from the fork point.

-- The block a settled transaction of ours is in, by hash: the rollback finds every settle in an orphaned block by it. A row settled before this
-- migration has the height only; the rollback treats it as orphaned when it is above the fork, and says so in its plan.
ALTER TABLE btc_attempts ADD COLUMN settled_block_hash text;
-- A settle the rollback undid: re-confirming until the transaction (its stored raw form, sent again) is in a block again (reconfirmed), or until an
-- input of it turns out spent by another transaction in the new chain (double_spent: a loss incident with an ALERT, nothing automatic), or until
-- another attempt of the same owner on the same inputs (a fee bump, a cancel) turns out to be the one the new chain mined (replaced: that one is settled).
ALTER TABLE btc_attempts ADD COLUMN reorg_state text CHECK (reorg_state IN ('reconfirming', 'reconfirmed', 'double_spent', 'replaced'));
ALTER TABLE btc_attempts ADD COLUMN reorged_at timestamptz;
-- The "still not re-confirmed" ALERT was given (once per attempt).
ALTER TABLE btc_attempts ADD COLUMN reorg_alerted_at timestamptz;
ALTER TABLE btc_attempts ADD COLUMN reorg_rollback text;
CREATE INDEX btc_attempts_reconfirming ON btc_attempts (chain) WHERE reorg_state = 'reconfirming';

-- The block an output paid from outside (a deposit, a funding) was recorded from: the rollback finds those of the orphaned blocks by it. Outputs recorded
-- before this migration have none (the runbook says how to find them).
ALTER TABLE btc_utxos ADD COLUMN block_height bigint;
CREATE INDEX btc_utxos_block_height ON btc_utxos (chain, block_height) WHERE block_height IS NOT NULL;

-- A deposit the rollback reversed keeps its row (status reorged) and gives its dedup key back to the rescan: reorged_key is the key it had.
ALTER TABLE deposits ADD COLUMN reorged_key text;
CREATE INDEX deposits_reorged_key ON deposits (reorged_key) WHERE reorged_key IS NOT NULL;

-- A withdrawal completed to the customer whose transaction is re-confirming after a rollback ("reorged, re-confirming"); cleared once it is in a block again.
ALTER TABLE withdrawals ADD COLUMN reorged_at timestamptz;

-- Every credit a rollback reversed. The ledger never deletes: the reversal is a ledger transaction of its own, and a credit booked again after the rescan
-- (the same output in the new chain) takes the next generation of its id, base~rN, because ledger transaction ids are idempotency keys.
CREATE TABLE reorg_reversals (
    base_id     text NOT NULL,   -- the credit's id without a generation: a deposit "dep:<dedup key>", a funding "hot-fund:<key>" / "cold-fund:<key>"
    gen         int  NOT NULL CHECK (gen >= 1),
    rollback_id text NOT NULL,
    reversed    text NOT NULL,   -- the ledger transaction reversed
    reversal    text NOT NULL,   -- the ledger transaction that reverses it
    PRIMARY KEY (base_id, gen)
);

-- Every applied rollback, with the plan it carried out (the audit log has the same, as btc_reorg.rolled_back).
CREATE TABLE btc_reorg_rollbacks (
    id          text PRIMARY KEY,
    chain       text   NOT NULL,
    fork_height bigint NOT NULL,
    top_height  bigint NOT NULL,
    by          text   NOT NULL,
    reason      text   NOT NULL,
    plan        jsonb  NOT NULL,
    at          timestamptz NOT NULL DEFAULT now()
);

-- A diff record whose output the rollback removed (it came from an orphaned block) is closed as rolled_back.
ALTER TABLE btc_books_chain_diffs DROP CONSTRAINT btc_books_chain_diffs_resolution_check;
ALTER TABLE btc_books_chain_diffs ADD CONSTRAINT btc_books_chain_diffs_resolution_check CHECK (resolution IN ('spent', 'restored', 'settled', 'rolled_back'));

-- The rollback runs in qv-core (the /v2 admin route): it resets the scan cursor, clears the halt, forgets the orphaned blocks and deferred deposits,
-- removes outputs and reverses deposits. Column grants keep the rest of those tables the worker's.
GRANT UPDATE (next_height, updated_at) ON chain_cursors TO qv_core;
GRANT DELETE ON scan_halts, scanned_blocks, deferred_deposits, btc_utxos TO qv_core;
GRANT UPDATE (status, dedup_key, reorged_key, updated_at) ON deposits TO qv_core;
GRANT SELECT, INSERT ON reorg_reversals, btc_reorg_rollbacks TO qv_core;
-- The scanner (qv-worker) books a credit again under the next generation of its id.
GRANT SELECT ON reorg_reversals TO qv_worker;
