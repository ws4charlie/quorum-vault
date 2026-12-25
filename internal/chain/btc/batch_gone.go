package btc

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/ws4charlie/quorum-vault/internal/chain"
)

// batchJobPrefix is the core's send track of a batch (custody.OwnerTrack of kind batch; a test pins them equal).
func batchJobPrefix(batchID string) string { return "batch:" + batchID + ":" }

// BatchGone proves that no version of a cancelled batch can have paid (chain.BatchGoneProver): its cancel is buried at Confirmations and conflicts
// with every version. The versions are every send attempt of the batch and every sign job of its send track, signed or not (never only the attempts:
// a version the node refused loses its attempt, but its signature may exist).
func (a *Adapter) BatchGone(ctx context.Context, batchID, cancelTx string) error {
	var raw []byte
	err := a.pool.QueryRow(ctx, `SELECT payload FROM btc_attempts WHERE chain=$1 AND txid=$2 AND owner_kind='batch' AND owner_id=$3 AND kind='cancel'`,
		a.cfg.Chain, cancelTx, batchID).Scan(&raw)
	if err == pgx.ErrNoRows {
		return fmt.Errorf("%w: batch %s: its cancel %s is not a recorded cancel of the batch", chain.ErrBatchMayHavePaid, batchID, cancelTx)
	}
	if err != nil {
		return err
	}
	cp, err := DecodePayload(raw)
	if err != nil {
		return err
	}
	spent := map[string]bool{}
	for _, in := range cp.Inputs {
		spent[fmt.Sprintf("%s:%d", in.TxID, in.Vout)] = true
	}
	rows, err := a.pool.Query(ctx, `SELECT payload FROM btc_attempts WHERE chain=$1 AND owner_kind='batch' AND owner_id=$2 AND kind='send'
		UNION ALL SELECT payload FROM sign_jobs WHERE chain=$1 AND starts_with(id, $3) AND payload IS NOT NULL`, a.cfg.Chain, batchID, batchJobPrefix(batchID))
	if err != nil {
		return err
	}
	payloads, err := pgx.CollectRows(rows, pgx.RowTo[[]byte])
	if err != nil {
		return err
	}
	var versions []string
	seen := map[string]bool{}
	for _, raw := range payloads {
		p, err := DecodePayload(raw)
		if err != nil {
			return err
		}
		built, err := BuildUnsigned(p, a.acct)
		if err != nil {
			return err
		}
		if seen[built.TxID] { // one version is in its attempt row and in one sign job per input (a1, a1.1, ...): asked once
			continue
		}
		seen[built.TxID] = true
		versions = append(versions, built.TxID)
		common := false
		for _, in := range p.Inputs {
			if spent[fmt.Sprintf("%s:%d", in.TxID, in.Vout)] {
				common = true
				break
			}
		}
		if !common {
			return fmt.Errorf("%w: batch %s: version %s shares no input with the cancel %s, so the cancel does not rule it out", chain.ErrBatchMayHavePaid, batchID, built.TxID, cancelTx)
		}
	}
	// A version the chain has is named first (the cancel cannot then be buried).
	for _, v := range versions {
		n, err := a.confirmations(ctx, v)
		if err != nil {
			return fmt.Errorf("%w: %v", chain.ErrNodeUnavailable, err)
		}
		if n > 0 {
			return fmt.Errorf("%w: batch %s: its version %s is in the chain (%d confirmations): it may have paid; see docs/runbooks/btc-deep-reorg.md",
				chain.ErrBatchMayHavePaid, batchID, v, n)
		}
	}
	n, err := a.confirmations(ctx, cancelTx)
	if err != nil {
		return fmt.Errorf("%w: %v", chain.ErrNodeUnavailable, err)
	}
	if n < int64(a.cfg.Confirmations) {
		what := fmt.Sprintf("%d confirmations, %d needed", n, a.cfg.Confirmations)
		if n < 0 {
			what = "not known to the node"
		} else if n == 0 {
			what = "in the mempool only"
		}
		return fmt.Errorf("%w: batch %s: its cancel %s is %s", chain.ErrBatchMayHavePaid, batchID, cancelTx, what)
	}
	return nil
}
