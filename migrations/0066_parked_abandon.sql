-- PC2: abandon of a parked payment owner (design PC-parked-resolution, Revision 1 R4-R7, Gate decision PC2-gate-step0). 0065 is released with PC1, so
-- every schema change of PC2 is here.

-- An input of an abandoned owner that a transaction of no owner of ours spent at depth: quarantined with a books-vs-chain record of source "abandon"
-- (kind abandon_spent), which VW1 writes off. Reconcile then shows exactly that loss and is clean after the write-off (Gate item 7).
ALTER TABLE btc_books_chain_diffs DROP CONSTRAINT btc_books_chain_diffs_source_check;
ALTER TABLE btc_books_chain_diffs ADD CONSTRAINT btc_books_chain_diffs_source_check CHECK (source IN ('presign', 'reconcile', 'migration', 'reorg', 'abandon'));

-- An applied abandon ends its resolution "abandoned": S named in result, the owner ended, its holds released (Gate: one outcome label of its own).
ALTER TABLE parked_resolutions DROP CONSTRAINT parked_resolutions_status_check;
ALTER TABLE parked_resolutions ADD CONSTRAINT parked_resolutions_status_check CHECK (status IN ('open', 'settled', 'settled_as_paid', 'refused', 'expired', 'abandoned'));
