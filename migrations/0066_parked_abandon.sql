-- PC2: abandon of a parked payment owner (design PC-parked-resolution, Revision 1 R4-R7, Gate decision PC2-gate-step0). 0065 is released with PC1, so
-- every schema change of PC2 is here.

-- An input of an abandoned owner that a transaction of no owner of ours spent at depth: quarantined with a books-vs-chain record of source "abandon"
-- (kind abandon_spent), which VW1 writes off. Reconcile then shows exactly that loss and is clean after the write-off (Gate item 7).
ALTER TABLE btc_books_chain_diffs DROP CONSTRAINT btc_books_chain_diffs_source_check;
ALTER TABLE btc_books_chain_diffs ADD CONSTRAINT btc_books_chain_diffs_source_check CHECK (source IN ('presign', 'reconcile', 'migration', 'reorg', 'abandon'));

-- An applied abandon ends its resolution "abandoned": S named in result, the owner ended, its holds released (Gate: one outcome label of its own).
ALTER TABLE parked_resolutions DROP CONSTRAINT parked_resolutions_status_check;
ALTER TABLE parked_resolutions ADD CONSTRAINT parked_resolutions_status_check CHECK (status IN ('open', 'settled', 'settled_as_paid', 'refused', 'expired', 'abandoned'));

-- B1 (a): an abandoned batch. Every member is voided (its hold back to the customer; never resent: the zone pays a member again only through a batch that
-- spends the cancel's output, and there is none) and the batch row ends "abandoned", in one transaction. A terminal status: custody's ownerSpecs and the
-- function below name the same ones (CREATE OR REPLACE keeps 0065's grants).
ALTER TABLE btc_batches DROP CONSTRAINT btc_batches_status_check;
ALTER TABLE btc_batches ADD CONSTRAINT btc_batches_status_check CHECK (status IN ('sealed', 'signing', 'broadcast', 'confirmed', 'cancelled', 'discarded', 'abandoned'));
CREATE OR REPLACE FUNCTION parked_owner_reason(p_kind text, p_id text, p_chain text) RETURNS text LANGUAGE plpgsql STABLE SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE r text;
BEGIN
    -- '' unless the owner is on p_chain and has not ended (PC1-fix0; the terminal statuses are custody's ownerSpecs)
    CASE p_kind
        WHEN 'withdrawal'  THEN SELECT failure_reason INTO r FROM withdrawals WHERE id = p_id AND chain = p_chain AND status NOT IN ('confirmed', 'failed');
        WHEN 'batch'       THEN SELECT reason INTO r FROM btc_batches WHERE id = p_id AND chain = p_chain AND status NOT IN ('confirmed', 'cancelled', 'discarded', 'abandoned');
        WHEN 'sweep'       THEN SELECT failure_reason INTO r FROM sweeps WHERE id = p_id AND chain = p_chain AND status NOT IN ('confirmed', 'failed');
        WHEN 'to-cold'     THEN SELECT failure_reason INTO r FROM cold_moves WHERE id = p_id AND chain = p_chain AND status NOT IN ('confirmed', 'failed');
        WHEN 'consolidate' THEN SELECT failure_reason INTO r FROM consolidations WHERE id = p_id AND chain = p_chain AND status NOT IN ('confirmed', 'failed');
        WHEN 'drain'       THEN SELECT failure_reason INTO r FROM drain_moves WHERE id = p_id AND chain = p_chain AND status NOT IN ('confirmed', 'failed');
        WHEN 'rebalance'   THEN SELECT failure_reason INTO r FROM rebalance_moves WHERE id = p_id AND chain = p_chain AND status NOT IN ('confirmed', 'failed');
        ELSE r := NULL;
    END CASE;
    RETURN COALESCE(r, '');
END $$;

-- EVM: the allocation of an abandoned owner. Its nonce n was used by S (a transaction that is none of the owner's versions): "abandoned" counts as used
-- (the counter never goes back, and no reader treats it as open). Only the owner's own row changes; a hole (owner_kind 'hole') is never touched.
ALTER TABLE evm_nonce_allocations DROP CONSTRAINT evm_nonce_allocations_status_check;
ALTER TABLE evm_nonce_allocations ADD CONSTRAINT evm_nonce_allocations_status_check CHECK (status IN ('allocated', 'broadcast', 'confirmed', 'replaced', 'cancelled', 'abandoned'));

-- Solana: the allocation of an abandoned owner. Its value V was consumed by S (a durable-nonce transaction on V that is none of the owner's versions):
-- "abandoned" is a landed value (the allocator waits while a node still shows V, as after confirmed or cancelled), and the account is free again.
ALTER TABLE sol_nonce_allocations DROP CONSTRAINT sol_nonce_allocations_status_check;
ALTER TABLE sol_nonce_allocations ADD CONSTRAINT sol_nonce_allocations_status_check CHECK (status IN ('allocated', 'broadcast', 'confirmed', 'cancelled', 'released', 'abandoned'));
