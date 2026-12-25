-- PC2: abandon of a parked payment owner (design PC-parked-resolution, Revision 1 R4-R7, Gate decision PC2-gate-step0). 0065 is released with PC1, so
-- every schema change of PC2 is here.

-- An input of an abandoned owner that a transaction of no owner of ours spent at depth: quarantined with a books-vs-chain record of source "abandon"
-- (kind abandon_spent), which VW1 writes off. Reconcile then shows exactly that loss and is clean after the write-off (Gate item 7).
ALTER TABLE btc_books_chain_diffs DROP CONSTRAINT btc_books_chain_diffs_source_check;
ALTER TABLE btc_books_chain_diffs ADD CONSTRAINT btc_books_chain_diffs_source_check CHECK (source IN ('presign', 'reconcile', 'migration', 'reorg', 'abandon'));
