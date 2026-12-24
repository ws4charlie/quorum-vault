-- VB5b: deep-reorg follow-ups (docs/runbooks/btc-deep-reorg.md).

-- obsolete: a re-confirming attempt that can never confirm because a transaction of ours it spends from was replaced or double spent (a CPFP child
-- of a replaced parent). Not a loss of its own: the parent's state says what happened.
ALTER TABLE btc_attempts DROP CONSTRAINT btc_attempts_reorg_state_check;
ALTER TABLE btc_attempts ADD CONSTRAINT btc_attempts_reorg_state_check CHECK (reorg_state IN ('reconfirming', 'reconfirmed', 'double_spent', 'replaced', 'obsolete'));
-- When the worker last looked at a re-confirming attempt: a pass visits the least recently looked at first, so a cap per pass starves none.
ALTER TABLE btc_attempts ADD COLUMN reorg_checked_at timestamptz;

-- source reorg: an output the re-confirm quarantined for a person (the output of our cancel that the new chain mined in place of a payment, or an
-- output of a replaced attempt that the chain will never have).
ALTER TABLE btc_books_chain_diffs DROP CONSTRAINT btc_books_chain_diffs_source_check;
ALTER TABLE btc_books_chain_diffs ADD CONSTRAINT btc_books_chain_diffs_source_check CHECK (source IN ('presign', 'reconcile', 'migration', 'reorg'));
