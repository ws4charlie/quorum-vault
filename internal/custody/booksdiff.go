package custody

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sort"
	"strings"
	"sync"

	"github.com/jackc/pgx/v5"

	"github.com/ws4charlie/quorum-vault/internal/chain"
)

// recordBooksChain is what one consistent Reconcile read of a Bitcoin cell leaves behind (VB2, docs/runbooks/btc-books-vs-chain.md):
//   - qv_btc_books_chain_diffs{chain,kind}: how many differences of each kind (chain.DiffKinds) the read found, and
//     qv_btc_books_chain_diff_runs{chain,kind}: in how many consistent reads in a row that kind was above 0 (the alert fires at 2);
//   - the diff records and the auto-quarantine (chain.BooksChainDiffer.RecordReconcileDiffs): a row gone from the chain with no transaction of ours,
//     on an available row, seen in two runs in a row, is quarantined, with one ALERT per output.
//
// A read that is not consistent (skipped) records nothing: "two runs in a row" counts consistent reads.
func (s *Service) recordBooksChain(ctx context.Context, diffs []chain.OutputDiff) error {
	bd, ok := s.Chain.(chain.BooksChainDiffer)
	if !ok {
		return nil
	}
	counts := map[string]int{}
	for _, d := range diffs {
		counts[d.Kind]++
	}
	setBooksChainDiffs(s.Cfg.Chain, counts)
	var quarantined []string
	if err := InTx(ctx, s.Pool, func(tx pgx.Tx) (err error) {
		_, quarantined, err = bd.RecordReconcileDiffs(ctx, tx, diffs)
		return err
	}); err != nil {
		return fmt.Errorf("custody: record the books vs chain differences: %w", err)
	}
	for _, op := range quarantined {
		if _, seen := driftAlerted.LoadOrStore(driftKey{s, op}, true); seen {
			continue
		}
		slog.Error(fmt.Sprintf("ALERT: BTC books vs chain drift: %s (reconcile): the output is gone from the chain and no transaction of ours spends it, in two reads in a row: quarantined", op),
			"chain", s.Cfg.Chain, "outpoint", op, "runbook", "docs/runbooks/btc-books-vs-chain.md")
	}
	return nil
}

type booksChainSample struct {
	n    map[string]int
	runs map[string]int
}

var booksChain = struct {
	sync.Mutex
	byChain map[string]booksChainSample
}{byChain: map[string]booksChainSample{}}

func setBooksChainDiffs(chainName string, counts map[string]int) {
	booksChain.Lock()
	defer booksChain.Unlock()
	old := booksChain.byChain[chainName]
	runs := map[string]int{}
	for _, k := range chain.DiffKinds {
		if counts[k] > 0 {
			runs[k] = old.runs[k] + 1
		}
	}
	booksChain.byChain[chainName] = booksChainSample{n: counts, runs: runs}
}

// WriteBooksChainMetrics writes, for every chain this process has run a consistent Reconcile for, in the Prometheus text format:
//
//	qv_btc_books_chain_diffs{chain,kind}      differences between the output table and the chain at the last consistent read (every kind, 0 included)
//	qv_btc_books_chain_diff_runs{chain,kind}  consistent reads in a row with that kind above 0 (0 when the last one had none)
func WriteBooksChainMetrics(w io.Writer) {
	booksChain.Lock()
	defer booksChain.Unlock()
	var chains []string
	for c := range booksChain.byChain {
		chains = append(chains, c)
	}
	sort.Strings(chains)
	fmt.Fprintln(w, "# HELP qv_btc_books_chain_diffs Differences between the Bitcoin output table and the chain at the last consistent Reconcile read.")
	fmt.Fprintln(w, "# TYPE qv_btc_books_chain_diffs gauge")
	for _, c := range chains {
		for _, k := range chain.DiffKinds {
			fmt.Fprintf(w, "qv_btc_books_chain_diffs{chain=%q,kind=%q} %d\n", c, k, booksChain.byChain[c].n[k])
		}
	}
	fmt.Fprintln(w, "# HELP qv_btc_books_chain_diff_runs Consistent Reconcile reads in a row with differences of this kind.")
	fmt.Fprintln(w, "# TYPE qv_btc_books_chain_diff_runs gauge")
	for _, c := range chains {
		for _, k := range chain.DiffKinds {
			fmt.Fprintf(w, "qv_btc_books_chain_diff_runs{chain=%q,kind=%q} %d\n", c, k, booksChain.byChain[c].runs[k])
		}
	}
}

// ResolveBTCOutput is the operator's answer to a quarantined Bitcoin output (POST /v2/btc/utxos/{outpoint}/resolve, admins only, a passkey step-up,
// docs/runbooks/btc-books-vs-chain.md):
//   - spent: the chain will not give the output back (spent by a transaction we did not make): the row is marked spent and the diff record closed;
//   - restore: the output is on chain after all (a reorg, a node that was behind): the chain is asked again (gettxout, the mempool included) and the
//     restore refused if it does not have it; the row is available again (or held again for the cancelled batch it was held for).
//
// Both are audited (btc_output.resolved: by, reason, the row before and after, the diff record) and idempotent: a second call the same way changes
// nothing and writes no audit row.
func (s *Service) ResolveBTCOutput(ctx context.Context, outpoint, action, actor, reason string) (chain.Resolution, error) {
	bd, ok := s.Chain.(chain.BooksChainDiffer)
	if !ok {
		return chain.Resolution{}, fmt.Errorf("%w: chain %s keeps no output table", ErrInvalid, s.Cfg.Chain)
	}
	switch action {
	case "spent":
		action = chain.ResolveSpent
	case "restore", chain.ResolveRestore:
		action = chain.ResolveRestore
	default:
		return chain.Resolution{}, fmt.Errorf("%w: action must be spent or restore", ErrInvalid)
	}
	if strings.TrimSpace(reason) == "" {
		return chain.Resolution{}, fmt.Errorf("%w: a reason is required", ErrInvalid)
	}
	onChain := false
	if action == chain.ResolveRestore {
		var err error
		if onChain, err = bd.OutputOnChain(ctx, outpoint); err != nil {
			return chain.Resolution{}, err
		}
	}
	var res chain.Resolution
	err := InTx(ctx, s.Pool, func(tx pgx.Tx) (err error) {
		res, err = bd.ResolveQuarantined(ctx, tx, outpoint, action, actor, reason, onChain)
		if err != nil || !res.Changed {
			return err
		}
		return auditEvent(ctx, tx, outpoint, "btc_output.resolved", map[string]any{"chain": s.Cfg.Chain, "by": actor, "reason": reason,
			"resolution": action, "record": res.Record, "before": res.Before, "after": res.After})
	})
	switch {
	case errors.Is(err, chain.ErrNoSuchOutput):
		return res, fmt.Errorf("%w: %s: %v", ErrNotFound, outpoint, err)
	case errors.Is(err, chain.ErrNotQuarantined), errors.Is(err, chain.ErrNotOnChain):
		return res, fmt.Errorf("%w: %s: %v", ErrNotPending, outpoint, err)
	}
	if err == nil && res.Changed {
		slog.Info("btc output resolved", "chain", s.Cfg.Chain, "outpoint", outpoint, "resolution", action, "by", actor, "record", res.Record)
	}
	return res, err
}
