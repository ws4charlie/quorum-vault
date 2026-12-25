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
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ws4charlie/quorum-vault/internal/chain"
	"github.com/ws4charlie/quorum-vault/internal/change"
)

// recordBooksChain is what one consistent Reconcile read of a Bitcoin cell leaves behind (VB2, docs/runbooks/btc-books-vs-chain.md):
//   - the diff records and the auto-quarantine (chain.BooksChainDiffer.RecordReconcileDiffs): a row gone from the chain with no transaction of ours,
//     on an available row, seen in two runs in a row at least BooksChainMinGap apart (or across a new block), is quarantined, with one ALERT per
//     output; a run with more such outputs than BooksChainMaxQuarantine quarantines none and ALERTs once instead;
//   - then, once that is committed: qv_btc_books_chain_diffs{chain,kind} (the differences of each kind, chain.DiffKinds),
//     qv_btc_books_chain_diff_runs{chain,kind} (in how many consistent reads in a row that kind was above 0: the alert fires at 2) and
//     qv_btc_books_chain_last_read_timestamp_seconds{chain} (the stale alert covers a Reconcile that stopped running).
//
// A read that is not consistent (skipped) records nothing: "two runs in a row" counts consistent reads. Neither does a read from a node that is behind
// the books (its height is below what the deposit scan has already read, or below the block of a settled transaction of ours, whose change Settle
// recorded ahead of the scan: a node restored from an old snapshot, or stuck): every output made after its height would read as gone. That is ALERTed, and the last-read timestamp goes stale.
func (s *Service) recordBooksChain(ctx context.Context, view chain.ChainView) error {
	bd, ok := s.Chain.(chain.BooksChainDiffer)
	if !ok {
		return nil
	}
	cur, err := s.Cursor(ctx)
	if err != nil {
		return err
	}
	settled, err := bd.SettledHeight(ctx)
	if err != nil {
		return err
	}
	if view.Height+1 < cur || view.Height < settled {
		if s.nodeBehind.CompareAndSwap(false, true) {
			slog.Error(fmt.Sprintf("ALERT: BTC books vs chain: the node is behind the books (height %d, the deposit scan has read up to %d, a settled transaction of ours is in block %d): Reconcile records no books vs chain difference until it catches up", view.Height, cur-1, settled),
				"chain", s.Cfg.Chain, "node_height", view.Height, "scan_next_height", cur, "settled_height", settled)
		}
		return nil
	}
	s.nodeBehind.Store(false)
	var res chain.RecordResult
	if err := InTx(ctx, s.Pool, func(tx pgx.Tx) (err error) {
		// One record at a time per chain (the core's timer on each replica, GET /v2/reconcile): runs are counted in order.
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('qv-btc-books-chain-record:' || $1))`, s.Cfg.Chain); err != nil {
			return err
		}
		res, err = bd.RecordReconcileDiffs(ctx, tx, view.Diffs, chain.RecordOpts{Height: view.Height, MinGap: s.Cfg.BooksChainMinGap, MaxQuarantine: s.Cfg.BooksChainMaxQuarantine})
		return err
	}); err != nil {
		return fmt.Errorf("custody: record the books vs chain differences: %w", err)
	}
	counts := map[string]int{}
	for _, d := range view.Diffs {
		counts[d.Kind]++
	}
	setBooksChainDiffs(s.Cfg.Chain, counts, s.Now())
	for _, op := range res.Quarantined {
		if _, seen := driftAlerted.LoadOrStore(driftKey{s, op}, true); seen {
			continue
		}
		slog.Error(fmt.Sprintf("ALERT: BTC books vs chain drift: %s (reconcile): the output is gone from the chain and no transaction of ours spends it, in two reads in a row: quarantined", op),
			"chain", s.Cfg.Chain, "outpoint", op)
	}
	if len(res.Capped) == 0 {
		s.capAlerted.Store(false)
	} else if s.capAlerted.CompareAndSwap(false, true) {
		slog.Error(fmt.Sprintf("ALERT: BTC books vs chain: %d outputs are gone from the chain in two reads in a row, more than the %d one run may quarantine: none was quarantined; check the node first (a node restored from an old snapshot reads newer outputs as gone), then each output", len(res.Capped), s.Cfg.BooksChainMaxQuarantine),
			"chain", s.Cfg.Chain, "outputs", strings.Join(res.Capped, ","))
	}
	return nil
}

type booksChainSample struct {
	n    map[string]int
	runs map[string]int
	at   time.Time
}

var booksChain = struct {
	sync.Mutex
	byChain map[string]booksChainSample
}{byChain: map[string]booksChainSample{}}

// booksChainStarted publishes the chain's books-vs-chain gauges at 0 (the last read at Unix time 0) until its first consistent read.
func booksChainStarted(chainName string) {
	booksChain.Lock()
	defer booksChain.Unlock()
	if _, ok := booksChain.byChain[chainName]; !ok {
		booksChain.byChain[chainName] = booksChainSample{}
	}
	writeoffGauge.Lock()
	if _, ok := writeoffGauge.byChain[chainName]; !ok {
		writeoffGauge.byChain[chainName] = writeoffPending{}
	}
	writeoffGauge.Unlock()
}

func setBooksChainDiffs(chainName string, counts map[string]int, at time.Time) {
	booksChain.Lock()
	defer booksChain.Unlock()
	old := booksChain.byChain[chainName]
	runs := map[string]int{}
	for _, k := range chain.DiffKinds {
		if counts[k] > 0 {
			runs[k] = old.runs[k] + 1
		}
	}
	booksChain.byChain[chainName] = booksChainSample{n: counts, runs: runs, at: at}
}

// writeoffPending is what awaits a write-off at a consistent Reconcile read (writeoff.go): resolved spent outputs and their value.
type writeoffPending struct {
	n    int
	sats int64
	// unverifiedSecs is the age of the oldest approved write-off the zone has not verified yet (0: none): the zone is down or behind (VW2).
	unverifiedSecs float64
	// claimed, claimedSecs: outputs held as claimed by a settled payment's intent (VB3b C1, not a legacy drift: quarantine) and how long the oldest has
	// been held (VB3b-fix1 P2-3): an operator frees them with the release cancel.
	claimed     int
	claimedSecs float64
}

var writeoffGauge = struct {
	sync.Mutex
	byChain map[string]writeoffPending
}{byChain: map[string]writeoffPending{}}

// verdictGauge: per chain, how many write-off verdicts failed their signature check at the last Reconcile (writeoffVerdictCheck); verdictKeys: the
// configured zone verdict keys (PublishVerdictKeys).
var verdictGauge = struct {
	sync.Mutex
	invalid map[string]int
	keys    []change.VerdictKey
}{invalid: map[string]int{}}

func setWriteoffVerdictInvalid(chainName string, n int) {
	verdictGauge.Lock()
	defer verdictGauge.Unlock()
	verdictGauge.invalid[chainName] = n
}

// PublishVerdictKeys logs the zone verdict keys' fingerprints and exports them (qv_writeoff_verdict_key_info): a fingerprint that changes for a kid means
// the key behind it was swapped (docs/runbooks/btc-books-vs-chain.md). qv-core calls it at start; the BTC chains' gauge starts at 0 here too.
func PublishVerdictKeys(cfg *Config, log *slog.Logger) {
	verdictGauge.Lock()
	defer verdictGauge.Unlock()
	verdictGauge.keys = append([]change.VerdictKey(nil), cfg.WriteoffVerdictKeys...)
	if cfg.Family == FamilyBTC {
		if _, ok := verdictGauge.invalid[cfg.Chain]; !ok {
			verdictGauge.invalid[cfg.Chain] = 0
		}
	}
	for _, k := range cfg.WriteoffVerdictKeys {
		log.Info("zone verdict key", "chain", cfg.Chain, "kid", k.Kid, "fingerprint", k.Fingerprint())
	}
	if len(cfg.WriteoffVerdictKeys) == 0 && cfg.Family == FamilyBTC {
		log.Info("no zone verdict keys (writeoff_verdict_keys): write-off requests are refused", "chain", cfg.Chain)
	}
}

func writeVerdictMetrics(w io.Writer) {
	verdictGauge.Lock()
	defer verdictGauge.Unlock()
	if len(verdictGauge.keys) > 0 {
		fmt.Fprintln(w, "# HELP qv_writeoff_verdict_key_info The signing zone's write-off verdict public keys this core accepts, by kid and fingerprint (always 1).")
		fmt.Fprintln(w, "# TYPE qv_writeoff_verdict_key_info gauge")
		for _, k := range verdictGauge.keys {
			fmt.Fprintf(w, "qv_writeoff_verdict_key_info{kid=%q,fingerprint=%q} 1\n", k.Kid, k.Fingerprint())
		}
	}
	var chains []string
	for c := range verdictGauge.invalid {
		chains = append(chains, c)
	}
	sort.Strings(chains)
	if len(chains) > 0 {
		fmt.Fprintln(w, "# HELP qv_btc_writeoff_verdict_invalid Bitcoin write-offs whose zone verdict did not verify at the last Reconcile (applied, or approved and marked).")
		fmt.Fprintln(w, "# TYPE qv_btc_writeoff_verdict_invalid gauge")
		for _, c := range chains {
			fmt.Fprintf(w, "qv_btc_writeoff_verdict_invalid{chain=%q} %d\n", c, verdictGauge.invalid[c])
		}
	}
}

func setWriteoffPending(chainName string, wp writeoffPending) {
	writeoffGauge.Lock()
	defer writeoffGauge.Unlock()
	writeoffGauge.byChain[chainName] = wp
}

// WriteBooksChainMetrics writes, for every chain this process has run a consistent Reconcile for, in the Prometheus text format:
//
//	qv_btc_books_chain_diffs{chain,kind}      differences between the output table and the chain at the last consistent read (every kind, 0 included)
//	qv_btc_books_chain_diff_runs{chain,kind}  consistent reads in a row with that kind above 0 (0 when the last one had none)
//	qv_btc_books_chain_last_read_timestamp_seconds{chain}  when that read was made
//	qv_btc_writeoff_pending{chain}       resolved spent outputs still in the ledger (no write-off applied) at that read
//	qv_btc_writeoff_pending_sats{chain}  their value in satoshis
//	qv_btc_writeoff_verdict_invalid{chain}  write-offs whose zone verdict did not verify at the last Reconcile (VW1-fix2a)
//	qv_writeoff_verdict_key_info{kid,fingerprint}  1 per configured zone verdict key
func WriteBooksChainMetrics(w io.Writer) {
	writeVerdictMetrics(w)
	writeParkedMetrics(w) // PC1: parked and stalled owners (parked_metrics.go)
	writeWriteoffMetrics(w)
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
	fmt.Fprintln(w, "# HELP qv_btc_books_chain_last_read_timestamp_seconds Unix time of the last consistent Reconcile read of the Bitcoin books against the chain.")
	fmt.Fprintln(w, "# TYPE qv_btc_books_chain_last_read_timestamp_seconds gauge")
	for _, c := range chains {
		at := int64(0)
		if t := booksChain.byChain[c].at; !t.IsZero() {
			at = t.Unix()
		}
		fmt.Fprintf(w, "qv_btc_books_chain_last_read_timestamp_seconds{chain=%q} %d\n", c, at)
	}
	fmt.Fprintln(w, "# HELP qv_btc_books_chain_diff_runs Consistent Reconcile reads in a row with differences of this kind.")
	fmt.Fprintln(w, "# TYPE qv_btc_books_chain_diff_runs gauge")
	for _, c := range chains {
		for _, k := range chain.DiffKinds {
			fmt.Fprintf(w, "qv_btc_books_chain_diff_runs{chain=%q,kind=%q} %d\n", c, k, booksChain.byChain[c].runs[k])
		}
	}
}

func writeWriteoffMetrics(w io.Writer) {
	writeoffGauge.Lock()
	defer writeoffGauge.Unlock()
	var chains []string
	for c := range writeoffGauge.byChain {
		chains = append(chains, c)
	}
	sort.Strings(chains)
	fmt.Fprintln(w, "# HELP qv_btc_writeoff_pending Resolved spent Bitcoin outputs still in the ledger, awaiting a write-off, at the last consistent Reconcile read.")
	fmt.Fprintln(w, "# TYPE qv_btc_writeoff_pending gauge")
	for _, c := range chains {
		fmt.Fprintf(w, "qv_btc_writeoff_pending{chain=%q} %d\n", c, writeoffGauge.byChain[c].n)
	}
	fmt.Fprintln(w, "# HELP qv_btc_writeoff_pending_sats The value in satoshis of the resolved spent Bitcoin outputs awaiting a write-off.")
	fmt.Fprintln(w, "# TYPE qv_btc_writeoff_pending_sats gauge")
	for _, c := range chains {
		fmt.Fprintf(w, "qv_btc_writeoff_pending_sats{chain=%q} %d\n", c, writeoffGauge.byChain[c].sats)
	}
	fmt.Fprintln(w, "# HELP qv_btc_claimed_outputs Bitcoin outputs held as claimed by a settled payment's intent (the signing zone may still hold them), at the last consistent Reconcile read.")
	fmt.Fprintln(w, "# TYPE qv_btc_claimed_outputs gauge")
	for _, c := range chains {
		fmt.Fprintf(w, "qv_btc_claimed_outputs{chain=%q} %d\n", c, writeoffGauge.byChain[c].claimed)
	}
	fmt.Fprintln(w, "# HELP qv_btc_claimed_oldest_seconds How long the oldest Bitcoin output held as claimed by a settled payment's intent has been held (0: none).")
	fmt.Fprintln(w, "# TYPE qv_btc_claimed_oldest_seconds gauge")
	for _, c := range chains {
		fmt.Fprintf(w, "qv_btc_claimed_oldest_seconds{chain=%q} %g\n", c, writeoffGauge.byChain[c].claimedSecs)
	}
	fmt.Fprintln(w, "# HELP qv_btc_writeoff_unverified_seconds How long the oldest approved Bitcoin write-off has waited for the zone to verify its approvals (0: none waits).")
	fmt.Fprintln(w, "# TYPE qv_btc_writeoff_unverified_seconds gauge")
	for _, c := range chains {
		fmt.Fprintf(w, "qv_btc_writeoff_unverified_seconds{chain=%q} %g\n", c, writeoffGauge.byChain[c].unverifiedSecs)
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

// RunReconcileTimer runs Reconcile every Cfg.ReconcileInterval until ctx ends (qv-core; the books-vs-chain alerts and their runbook assume it), each run
// after applying the approved write-offs still waiting (ApplyApprovedWriteoffs). Runs
// never overlap: a run takes a session advisory lock and a replica that does not get it skips its turn. It returns at once when the interval is 0.
func (s *Service) RunReconcileTimer(ctx context.Context, log *slog.Logger) {
	every := s.Cfg.ReconcileInterval
	if every <= 0 {
		return
	}
	if _, ok := s.Chain.(chain.BooksChainDiffer); ok {
		booksChainStarted(s.Cfg.Chain) // published at 0 from start: the stale alert covers a timer that never gets a consistent read
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		ran, err := s.reconcileOnce(ctx)
		switch {
		case err != nil && ctx.Err() == nil:
			log.Error("reconcile timer: the run failed", "chain", s.Cfg.Chain, "error", err.Error())
		case ran:
			log.Debug("reconcile timer: ran", "chain", s.Cfg.Chain)
		}
	}
}

// reconcileOnce runs Reconcile if this replica takes the timer's lock; false when another replica holds it.
func (s *Service) reconcileOnce(ctx context.Context) (bool, error) {
	conn, err := s.Pool.Acquire(ctx)
	if err != nil {
		return false, err
	}
	defer conn.Release()
	var got bool
	if err := conn.QueryRow(ctx, `SELECT pg_try_advisory_lock(hashtext('qv-reconcile-timer:' || $1))`, s.Cfg.Chain).Scan(&got); err != nil || !got {
		return false, err
	}
	defer func() {
		if _, err := conn.Exec(context.WithoutCancel(ctx), `SELECT pg_advisory_unlock(hashtext('qv-reconcile-timer:' || $1))`, s.Cfg.Chain); err != nil {
			_ = conn.Conn().Close(context.WithoutCancel(ctx)) // a connection that still holds the lock must not go back to the pool
		}
	}()
	// Approved write-offs whose apply did not run after their last approval (writeoff.go) are applied first, so this run already sees them.
	if n, err := s.ApplyApprovedWriteoffs(ctx); err != nil {
		slog.Error("reconcile timer: applying approved btc write-offs failed; the next tick tries again", "chain", s.Cfg.Chain, "error", err.Error())
	} else if n > 0 {
		slog.Info("reconcile timer: applied approved btc write-offs", "chain", s.Cfg.Chain, "changed", n)
	}
	_, err = s.Reconcile(ctx)
	return true, err
}
