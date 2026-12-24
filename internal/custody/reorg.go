package custody

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/ws4charlie/quorum-vault/internal/chain"
	"github.com/ws4charlie/quorum-vault/internal/ledger"
	"github.com/ws4charlie/quorum-vault/internal/outbox"
)

// Deep-reorg recovery (VB5, docs/runbooks/btc-deep-reorg.md). The scanner halts when the chain no longer has a block it read and credited from
// (scan_halts); Reconcile shows the books against the chain. The rollback (POST /v2/btc/reorg/rollback: admins only, a passkey step-up, a person)
// undoes what the books took from the orphaned blocks and lets the scanner read the new chain:
//   - fork point: the highest scanned block the node still has (walked down from the highest, refused deeper than ReorgMaxDepth);
//   - settles of ours in orphaned blocks (by block hash; by height for a row settled before hashes were recorded): their outputs out of the books,
//     their inputs reserved again for their owner, the settle unset and marked re-confirming. The worker sends the stored transaction again and
//     settles it once it is in a block again (ReconfirmReorged); a withdrawal stays completed to the customer, flagged reorged and re-confirming;
//   - deposits and fundings credited from orphaned blocks: the credit reversed in the ledger (a reversal transaction; nothing is deleted), the output
//     taken out of the books. One the books already spend, or a customer balance that no longer covers the credit, is left as it is and flagged;
//   - the scan restarts at the fork: the orphaned blocks and deferred deposits above it are forgotten, the cursor goes back, the halt is cleared.
//
// Without apply it is a dry run: the same work in a transaction that is rolled back, so the plan it returns is what apply would do and nothing changes.
// Apply names the fork height of the dry run it confirms; a fork that moved since is refused. A run that finds nothing to do changes nothing.

// ErrReorgRefused is a rollback that will not run (409): the fork is deeper than the cap, the node is behind the books or still syncing, or the
// state moved since the dry run.
var ErrReorgRefused = errors.New("custody: the reorg rollback is refused")

// errDryRun rolls the dry run's transaction back.
var errDryRun = errors.New("dry run")

// ReorgPlan is what a rollback does (dry run) or did (apply).
type ReorgPlan struct {
	Chain string `json:"chain"`
	chain.ForkPoint
	Depth       uint64                 `json:"depth"` // orphaned blocks the scanner had read
	Applied     bool                   `json:"applied"`
	Changed     bool                   `json:"changed"`
	ID          string                 `json:"rollback_id,omitempty"`
	CursorFrom  uint64                 `json:"cursor_from"`
	CursorTo    uint64                 `json:"cursor_to"`
	Halt        string                 `json:"halt,omitempty"` // the halt it clears
	Settles     []chain.SettleRollback `json:"settles"`
	Deposits    []ReorgCredit          `json:"deposits"`
	Fundings    []ReorgCredit          `json:"fundings"`
	Deferred    int64                  `json:"deferred_dropped"`
	Withdrawals []string               `json:"withdrawals_reconfirming"`
	Flags       []string               `json:"flags"` // what a person must look at
}

// ReorgCredit is one credit from an orphaned block.
type ReorgCredit struct {
	ID       string `json:"id"` // the deposit, or the funding's ledger transaction
	Outpoint string `json:"outpoint"`
	Amount   string `json:"amount"`
	Height   uint64 `json:"height"`
	Action   string `json:"action"` // reversed, kept (an attempt this rollback re-drives spends it), flagged (left as it is)
	Reversal string `json:"reversal,omitempty"`
	Detail   string `json:"detail,omitempty"`
}

// scanLock serializes the scan's transaction and the rollback's per chain.
const scanLock = `SELECT pg_advisory_xact_lock(hashtext('qv-scan:' || $1))`

// genID is a credit's ledger id after n reversals: base, then base~r1, base~r2 (ledger transaction ids are idempotency keys).
func genID(base string, n int) string {
	if n == 0 {
		return base
	}
	return fmt.Sprintf("%s~r%d", base, n)
}

// reversals is how many times a credit with this base id was reversed.
func reversals(ctx context.Context, q interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, base string) (int, error) {
	var n int
	err := q.QueryRow(ctx, `SELECT count(*) FROM reorg_reversals WHERE base_id=$1`, base).Scan(&n)
	return n, err
}

// RollbackReorg plans (apply false) or applies a deep-reorg rollback; see above. forkHeight is required with apply.
func (s *Service) RollbackReorg(ctx context.Context, apply bool, forkHeight *uint64, actor, reason string) (ReorgPlan, error) {
	rr, ok := s.Chain.(chain.ReorgRoller)
	if !ok {
		return ReorgPlan{}, fmt.Errorf("%w: chain %s has no reorg rollback", ErrInvalid, s.Cfg.Chain)
	}
	if apply {
		if strings.TrimSpace(reason) == "" {
			return ReorgPlan{}, fmt.Errorf("%w: a reason is required", ErrInvalid)
		}
		if forkHeight == nil {
			return ReorgPlan{}, fmt.Errorf("%w: apply needs the fork_height of the dry run it confirms", ErrInvalid)
		}
	}
	fp, err := rr.ForkPoint(ctx, s.reorgMaxDepth())
	if errors.Is(err, chain.ErrForkTooDeep) || errors.Is(err, chain.ErrNodeNotReady) {
		return ReorgPlan{}, fmt.Errorf("%w: %v (docs/runbooks/btc-deep-reorg.md)", ErrReorgRefused, err)
	}
	if err != nil {
		return ReorgPlan{}, err
	}
	if apply && *forkHeight != fp.Fork {
		return ReorgPlan{}, fmt.Errorf("%w: the fork point is block %d now, not %d: dry run again", ErrReorgRefused, fp.Fork, *forkHeight)
	}
	settles, err := rr.ReorgSettles(ctx, fp, s.reorgMaxDepth())
	if err != nil {
		return ReorgPlan{}, err
	}
	plan := ReorgPlan{Chain: s.Cfg.Chain, ForkPoint: fp, Depth: fp.Top - fp.Fork, Applied: apply, CursorTo: fp.Fork + 1,
		Settles: []chain.SettleRollback{}, Deposits: []ReorgCredit{}, Fundings: []ReorgCredit{}, Withdrawals: []string{}, Flags: []string{}}
	if !fp.Scanned {
		plan.CursorTo = 0
	}
	id := "reorg-" + uuid.NewString()
	err = InTx(ctx, s.Pool, func(tx pgx.Tx) error {
		p := plan // a retried transaction starts from the same plan
		if err := s.rollbackInTx(ctx, tx, rr, id, settles, &p); err != nil {
			return err
		}
		plan = p
		if !apply {
			return errDryRun
		}
		if !plan.Changed {
			return nil
		}
		plan.ID = id
		if _, err := tx.Exec(ctx, `INSERT INTO btc_reorg_rollbacks (id, chain, fork_height, top_height, by, reason, plan) VALUES ($1,$2,$3,$4,$5,$6,$7)`,
			id, s.Cfg.Chain, int64(fp.Fork), int64(fp.Top), actor, reason, plan); err != nil {
			return err
		}
		return auditEvent(ctx, tx, id, "btc_reorg.rolled_back", map[string]any{"chain": s.Cfg.Chain, "by": actor, "reason": reason, "plan": plan})
	})
	if errors.Is(err, errDryRun) {
		err = nil
	}
	if err != nil {
		return ReorgPlan{}, err
	}
	if apply && plan.Changed {
		slog.Info("btc reorg rolled back", "chain", s.Cfg.Chain, "rollback", id, "fork", fp.Fork, "depth", plan.Depth, "by", actor,
			"settles", len(plan.Settles), "deposits", len(plan.Deposits), "fundings", len(plan.Fundings))
		for _, f := range plan.Flags {
			slog.Error("ALERT: BTC reorg rollback: a person must look: "+f+" (docs/runbooks/btc-deep-reorg.md)", "chain", s.Cfg.Chain, "rollback", id)
		}
	}
	return plan, nil
}

func (s *Service) reorgMaxDepth() int {
	if s.Cfg.ReorgMaxDepth > 0 {
		return s.Cfg.ReorgMaxDepth
	}
	return 100
}

// rollbackInTx is the rollback's work in its transaction, under the scan lock.
func (s *Service) rollbackInTx(ctx context.Context, tx pgx.Tx, rr chain.ReorgRoller, id string, settles []chain.ReorgSettle, p *ReorgPlan) error {
	c := s.Cfg
	if _, err := tx.Exec(ctx, scanLock, c.Chain); err != nil {
		return err
	}
	var cur int64 = -1
	if err := tx.QueryRow(ctx, `SELECT next_height FROM chain_cursors WHERE chain=$1 FOR UPDATE`, c.Chain).Scan(&cur); err != nil && !isNoRows(err) {
		return err
	}
	if cur >= 0 {
		p.CursorFrom = uint64(cur)
	}
	if !p.Scanned {
		p.CursorTo = p.CursorFrom
	}
	// The node was read before this transaction: what it was compared with must still be what the books hold.
	if p.Scanned {
		var top int64
		var hash string
		if err := tx.QueryRow(ctx, `SELECT (SELECT max(height) FROM scanned_blocks WHERE chain=$1), COALESCE((SELECT hash FROM scanned_blocks WHERE chain=$1 AND height=$2), '')`,
			c.Chain, int64(p.Fork)).Scan(&top, &hash); err != nil {
			return err
		}
		if uint64(top) != p.Top || hash != p.Hash {
			return fmt.Errorf("%w: the scan moved while the node was read: dry run again", ErrReorgRefused)
		}
	}
	if err := tx.QueryRow(ctx, `SELECT COALESCE((SELECT reason FROM scan_halts WHERE chain=$1), '')`, c.Chain).Scan(&p.Halt); err != nil {
		return err
	}

	// Settles of ours first, highest first: their inputs are reserved again, and an output of a deposit they spent stays theirs.
	res, err := rr.RollbackSettles(ctx, tx, id, settles)
	if err != nil {
		return err
	}
	reDriven := map[string]bool{}
	settlesChanged := false
	for _, r := range res {
		p.Settles = append(p.Settles, r)
		if r.Action == "skipped" {
			p.Flags = append(p.Flags, fmt.Sprintf("settle %s of %s/%s was skipped: %s", r.TxID, r.OwnerKind, r.OwnerID, r.Detail))
			continue
		}
		settlesChanged = true
		if r.HeightFallback {
			p.Flags = append(p.Flags, fmt.Sprintf("settle %s of %s/%s was found by its height alone (settled before block hashes were recorded)", r.TxID, r.OwnerKind, r.OwnerID))
		}
		for _, o := range r.OutputsFlagged {
			p.Flags = append(p.Flags, fmt.Sprintf("output %s of settle %s is in use and was left in the books", o, r.TxID))
		}
		for _, o := range r.InputsFlagged {
			p.Flags = append(p.Flags, fmt.Sprintf("input %s of settle %s is no longer this owner's spend and was left as it is", o, r.TxID))
		}
		if r.Action != "rolled_back" {
			continue
		}
		reDriven[r.OwnerKind+"/"+r.OwnerID] = true
		var wds []string
		switch r.OwnerKind {
		case "withdrawal":
			wds = []string{r.OwnerID}
		case OwnerKindBatch:
			rows, err := tx.Query(ctx, `SELECT withdrawal_id FROM btc_batch_items WHERE batch_id=$1 ORDER BY position`, r.OwnerID)
			if err != nil {
				return err
			}
			for rows.Next() {
				var w string
				if err := rows.Scan(&w); err != nil {
					rows.Close()
					return err
				}
				wds = append(wds, w)
			}
			rows.Close()
			if err := rows.Err(); err != nil {
				return err
			}
		}
		for _, w := range wds {
			tag, err := tx.Exec(ctx, `UPDATE withdrawals SET reorged_at=now(), updated_at=now() WHERE id=$1 AND status='confirmed' AND reorged_at IS NULL`, w)
			if err != nil {
				return err
			}
			if tag.RowsAffected() == 1 {
				p.Withdrawals = append(p.Withdrawals, w)
				if err := emit(ctx, tx, outbox.TopicWithdrawals, w, "withdrawal.reorged", map[string]any{"tx": r.TxID, "rollback": id,
					"note": "completed to the customer; its transaction is re-confirming after a chain reorganization"}); err != nil {
					return err
				}
			}
		}
	}

	// Deposits credited from the orphaned blocks.
	if p.Scanned {
		rows, err := tx.Query(ctx, `SELECT id, dedup_key, COALESCE(tx_hash,''), amount::text, block_height, status, asset FROM deposits
			WHERE chain=$1 AND block_height > $2 AND status IN ('credited','suspense') ORDER BY block_height DESC, id FOR UPDATE`, c.Chain, int64(p.Fork))
		if err != nil {
			return err
		}
		type dep struct {
			id, key, txh, amount, status, asset string
			height                              int64
		}
		var deps []dep
		for rows.Next() {
			var d dep
			if err := rows.Scan(&d.id, &d.key, &d.txh, &d.amount, &d.height, &d.status, &d.asset); err != nil {
				rows.Close()
				return err
			}
			deps = append(deps, d)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for _, d := range deps {
			cr := ReorgCredit{ID: d.id, Outpoint: strings.TrimPrefix(d.key, c.Chain+":"), Amount: d.amount, Height: uint64(d.height)}
			err := inSavepoint(ctx, tx, func(sp pgx.Tx) error {
				if d.status == "credited" {
					vout, err := voutOfKey(d.key)
					if err != nil {
						return err
					}
					act, holder, err := rr.DropOutput(ctx, sp, d.txh, vout, id, reDriven)
					if err != nil {
						return err
					}
					switch act {
					case chain.DropKept:
						cr.Action, cr.Detail = "kept", "spent again by a transaction this rollback re-drives: "+holder
						return errKeep
					case chain.DropFlagged:
						cr.Action, cr.Detail = "flagged", "its output is in use: "+holder
						return errKeep
					}
				}
				base := "dep:" + d.key
				gen, err := reversals(ctx, sp, base)
				if err != nil {
					return err
				}
				rev, err := s.reverseTxn(ctx, sp, id, "dep-credit:"+d.id)
				if err != nil {
					return err
				}
				if _, err := sp.Exec(ctx, `UPDATE deposits SET status='reorged', reorged_key=dedup_key, dedup_key=dedup_key || '~reorged' || $2, updated_at=now() WHERE id=$1`,
					d.id, fmt.Sprint(gen+1)); err != nil {
					return err
				}
				if _, err := sp.Exec(ctx, `INSERT INTO reorg_reversals (base_id, gen, rollback_id, reversed, reversal) VALUES ($1,$2,$3,$4,$5)`,
					base, gen+1, id, "dep-credit:"+d.id, rev); err != nil {
					return err
				}
				cr.Action, cr.Reversal = "reversed", rev
				return emit(ctx, sp, outbox.TopicDeposits, d.id, "deposit.reorged", map[string]any{"chain": c.Chain, "asset": d.asset, "amount": d.amount,
					"tx": d.txh, "height": d.height, "rollback": id, "reversal": rev})
			})
			if errors.Is(err, errShort) {
				cr.Action, cr.Detail = "flagged", "the credited balance no longer covers it (spent or withdrawn): the credit stands"
			} else if err != nil && !errors.Is(err, errKeep) {
				return err
			}
			switch cr.Action {
			case "flagged":
				p.Flags = append(p.Flags, fmt.Sprintf("deposit %s (%s, block %d): %s", d.id, cr.Outpoint, d.height, cr.Detail))
			case "kept":
				p.Flags = append(p.Flags, fmt.Sprintf("deposit %s (%s, block %d) keeps its credit: %s. If that transaction turns out double spent, reverse this credit by hand",
					d.id, cr.Outpoint, d.height, cr.Detail))
			}
			p.Deposits = append(p.Deposits, cr)
		}
	}

	// Fundings (the operator's own money paid to a hot or cold address) recorded from the orphaned blocks.
	fs, err := rr.FundingsAbove(ctx, tx, p.Fork)
	if err != nil {
		return err
	}
	for _, f := range fs {
		key := fmt.Sprintf("%s:%s:%d", c.Chain, f.TxID, f.Vout)
		base := "hot-fund:" + key
		if f.Cold {
			base = "cold-fund:" + key
		}
		cr := ReorgCredit{Outpoint: fmt.Sprintf("%s:%d", f.TxID, f.Vout), Amount: fmt.Sprint(f.Value), Height: f.Height}
		err := inSavepoint(ctx, tx, func(sp pgx.Tx) error {
			gen, err := reversals(ctx, sp, base)
			if err != nil {
				return err
			}
			cr.ID = genID(base, gen)
			act, holder, err := rr.DropOutput(ctx, sp, f.TxID, f.Vout, id, reDriven)
			if err != nil {
				return err
			}
			switch act {
			case chain.DropKept:
				cr.Action, cr.Detail = "kept", "spent again by a transaction this rollback re-drives: "+holder
				return errKeep
			case chain.DropFlagged:
				cr.Action, cr.Detail = "flagged", "its output is in use: "+holder
				return errKeep
			}
			rev, err := s.reverseTxn(ctx, sp, id, cr.ID)
			if err != nil {
				return err
			}
			if _, err := sp.Exec(ctx, `INSERT INTO reorg_reversals (base_id, gen, rollback_id, reversed, reversal) VALUES ($1,$2,$3,$4,$5)`,
				base, gen+1, id, cr.ID, rev); err != nil {
				return err
			}
			cr.Action, cr.Reversal = "reversed", rev
			typ := "hot.unfunded"
			if f.Cold {
				typ = "cold.unfunded"
			}
			return emit(ctx, sp, outbox.TopicDeposits, cr.ID+"~reorged", typ, map[string]any{"chain": c.Chain, "tx": f.TxID, "vout": f.Vout,
				"amount": cr.Amount, "height": f.Height, "rollback": id, "reversal": rev})
		})
		if errors.Is(err, errShort) {
			cr.Action, cr.Detail = "flagged", "the funded balance no longer covers it: the credit stands"
		} else if err != nil && !errors.Is(err, errKeep) {
			return err
		}
		switch cr.Action {
		case "flagged":
			p.Flags = append(p.Flags, fmt.Sprintf("funding %s (block %d): %s", cr.Outpoint, f.Height, cr.Detail))
		case "kept":
			p.Flags = append(p.Flags, fmt.Sprintf("funding %s (block %d) keeps its credit: %s. If that transaction turns out double spent, reverse this credit by hand",
				cr.Outpoint, f.Height, cr.Detail))
		}
		p.Fundings = append(p.Fundings, cr)
	}

	// The scan restarts at the fork.
	var blocks int64
	if p.Scanned {
		tag, err := tx.Exec(ctx, `DELETE FROM deferred_deposits WHERE chain=$1 AND (deposit->>'BlockHeight')::bigint > $2`, c.Chain, int64(p.Fork))
		if err != nil {
			return err
		}
		p.Deferred = tag.RowsAffected()
		if tag, err = tx.Exec(ctx, `DELETE FROM scanned_blocks WHERE chain=$1 AND height > $2`, c.Chain, int64(p.Fork)); err != nil {
			return err
		}
		blocks = tag.RowsAffected()
		if cur > int64(p.CursorTo) {
			if _, err := tx.Exec(ctx, `UPDATE chain_cursors SET next_height=$2, updated_at=now() WHERE chain=$1`, c.Chain, int64(p.CursorTo)); err != nil {
				return err
			}
		} else {
			p.CursorTo = p.CursorFrom
		}
	}
	if p.Halt != "" {
		if _, err := tx.Exec(ctx, `DELETE FROM scan_halts WHERE chain=$1`, c.Chain); err != nil {
			return err
		}
	}
	p.Changed = settlesChanged || reversedAny(p.Deposits) || reversedAny(p.Fundings) || p.Deferred > 0 || blocks > 0 || p.Halt != "" || p.CursorTo != p.CursorFrom
	return nil
}

var (
	errKeep  = errors.New("left as it is")
	errShort = errors.New("the balance does not cover the reversal")
)

// reverseTxn books the reversal of a ledger transfer (its credited account back to its debited one) and returns its id. ErrInsufficientFunds is errShort.
func (s *Service) reverseTxn(ctx context.Context, tx pgx.Tx, rollbackID, txn string) (string, error) {
	rows, err := tx.Query(ctx, `SELECT account_id, amount::text FROM ledger_entries WHERE txn_id=$1`, txn)
	if err != nil {
		return "", err
	}
	var from, to string
	var amt *big.Int
	n := 0
	for rows.Next() {
		var acct, a string
		if err := rows.Scan(&acct, &a); err != nil {
			rows.Close()
			return "", err
		}
		v, ok := new(big.Int).SetString(a, 10)
		if !ok {
			rows.Close()
			return "", fmt.Errorf("custody: ledger entry of %s: amount %q", txn, a)
		}
		if v.Sign() < 0 {
			from = acct
		} else {
			to, amt = acct, v
		}
		n++
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return "", err
	}
	if n != 2 || from == "" || to == "" {
		return "", fmt.Errorf("custody: the ledger has no transfer %s to reverse (%d entries)", txn, n)
	}
	rev := "reorg-reverse:" + rollbackID + ":" + txn
	err = s.transfer(ctx, tx, rev, to, from, amt, map[string]any{"reverses": txn, "rollback": rollbackID, "kind": "reorg_reversal"})
	if errors.Is(err, ledger.ErrInsufficientFunds) {
		return "", errShort
	}
	return rev, err
}

// voutOfKey is the output index of a Bitcoin dedup key, chain:txid:vout.
func voutOfKey(key string) (uint32, error) {
	i := strings.LastIndexByte(key, ':')
	var v uint32
	if i < 0 {
		return 0, fmt.Errorf("custody: dedup key %q has no output index", key)
	}
	if _, err := fmt.Sscan(key[i+1:], &v); err != nil {
		return 0, fmt.Errorf("custody: dedup key %q: %w", key, err)
	}
	return v, nil
}

// inSavepoint runs fn in a savepoint of tx: an error rolls back only what fn did.
func inSavepoint(ctx context.Context, tx pgx.Tx, fn func(pgx.Tx) error) error {
	sp, err := tx.Begin(ctx)
	if err != nil {
		return err
	}
	if err := fn(sp); err != nil {
		_ = sp.Rollback(ctx)
		return err
	}
	return sp.Commit(ctx)
}

// ReconfirmReorged drives the attempts a rollback marked re-confirming (the worker, at each scan pass): one in a block again at the spend depth is
// settled again (the cell's books only: the ledger kept the settlement); one the node forgot is sent again; one replaced by another attempt of the
// same owner that the new chain mined (a fee bump, a cancel) has that attempt settled instead; and one whose inputs a transaction not of ours spent
// is a loss incident: an ALERT, the attempt marked double_spent, nothing automatic. One still not re-confirmed after reconfirmAlertAfter gets one
// ALERT. An error on one attempt is logged and the next is tried; a pass stops starting new ones after its time budget (a part of the activity's).
// It returns how many settled.
func (s *Service) ReconfirmReorged(ctx context.Context) (int, error) {
	rr, ok := s.Chain.(chain.ReorgRoller)
	if !ok {
		return 0, nil
	}
	st, ok := s.Chain.(chain.Settler)
	if !ok {
		return 0, nil
	}
	atts, err := rr.Reconfirming(ctx)
	if err != nil || len(atts) == 0 {
		return 0, err
	}
	// The age ALERT first, for every attempt (no node call): a pass that stops at its cap or fails on one attempt never hides an old one.
	for _, a := range atts {
		if err := s.reconfirmAgeAlert(ctx, rr, a); err != nil { // logged: the pass goes on (the ALERT is tried again next pass)
			slog.Warn("btc reorg: the age ALERT of one attempt could not be recorded", "chain", s.Cfg.Chain, "tx", a.TxID, "err", err)
		}
	}
	budget := reconfirmBudget
	if dl, ok := ctx.Deadline(); ok {
		budget = min(budget, time.Until(dl)/3)
	}
	// Every attempt runs under what is left of the pass's budget, so one slow node read cannot overrun it; the least recently looked at go first
	// (Reconfirming's order), so the cap starves none.
	pctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	n, failed := 0, 0
	for i, a := range atts {
		if i >= reconfirmMaxPerPass || pctx.Err() != nil {
			slog.Info("btc reorg: re-confirm pass stopped at its budget; the rest wait for the next pass", "chain", s.Cfg.Chain, "done", i, "left", len(atts)-i)
			break
		}
		settled, err := s.reconfirmOne(pctx, rr, st, a)
		if err != nil && pctx.Err() != nil && ctx.Err() == nil { // cut off by the pass's budget, not a failure: it goes first next pass
			slog.Info("btc reorg: re-confirm pass reached its budget during an attempt; the rest wait for the next pass", "chain", s.Cfg.Chain, "tx", a.TxID, "done", i, "left", len(atts)-i)
			break
		}
		if err != nil {
			failed++
			slog.Warn("btc reorg: re-confirm of one attempt failed; the next pass tries again", "chain", s.Cfg.Chain, "owner", a.OwnerKind+"/"+a.OwnerID, "tx", a.TxID, "err", err)
			if pctx.Err() != nil {
				break
			}
			continue
		}
		if settled {
			n++
		}
	}
	if failed > 0 {
		return n, fmt.Errorf("custody: %d re-confirming attempts failed this pass (logged)", failed)
	}
	return n, nil
}

const (
	reconfirmBudget     = 20 * time.Second
	reconfirmMaxPerPass = 50
	reconfirmAlertAfter = time.Hour
)

// reconfirmOne drives one re-confirming attempt; true when something was settled.
func (s *Service) reconfirmOne(ctx context.Context, rr chain.ReorgRoller, st chain.Settler, a chain.ReorgAttempt) (bool, error) {
	rc, err := rr.Reconfirm(ctx, a)
	if err != nil {
		return false, err
	}
	switch rc.State {
	case chain.ReconfirmConfirmed:
		facts, err := st.PrepareSettle(ctx, a.OwnerKind, a.OwnerID, a.TxID)
		if err != nil {
			return false, err
		}
		if err := InTx(ctx, s.Pool, func(tx pgx.Tx) error {
			if err := st.Settle(ctx, tx, a.OwnerKind, a.OwnerID, a.TxID, facts); err != nil {
				return err
			}
			return s.clearReorged(ctx, tx, a, a.TxID)
		}); err != nil {
			return false, err
		}
		slog.Info("btc reorg: a rolled-back settle is in a block again and settled", "chain", s.Cfg.Chain, "owner", a.OwnerKind+"/"+a.OwnerID, "tx", a.TxID)
		return true, nil
	case chain.ReconfirmReplaced:
		facts, err := st.PrepareSettle(ctx, a.OwnerKind, a.OwnerID, rc.Replacement)
		if err != nil {
			return false, err
		}
		// A cancel in the new chain means the payment was not made after all; a fee that differs from the one the ledger booked needs booking.
		var problems []string
		if rc.ReplacementKind == "cancel" {
			problems = append(problems, "the new chain mined our cancel: the payment was not made, though the books show it completed")
		}
		if rc.FeeDelta != 0 {
			problems = append(problems, fmt.Sprintf("its fee differs from the one the ledger booked by %d sats", rc.FeeDelta))
		}
		var held []string
		if err := InTx(ctx, s.Pool, func(tx pgx.Tx) error {
			if err := st.Settle(ctx, tx, a.OwnerKind, a.OwnerID, rc.Replacement, facts); err != nil {
				return err
			}
			var err error
			if held, err = rr.MarkReplaced(ctx, tx, a, rc.Replacement, rc.ReplacementKind); err != nil {
				return err
			}
			if err := s.pointAtReplacement(ctx, tx, a, rc.Replacement, rc.ReplacementKind); err != nil {
				return err
			}
			if err := auditEvent(ctx, tx, a.TxID, "btc_reorg.replaced", map[string]any{"chain": s.Cfg.Chain, "owner_kind": a.OwnerKind, "owner_id": a.OwnerID,
				"replacement": rc.Replacement, "kind": rc.ReplacementKind, "fee_delta": rc.FeeDelta, "detail": rc.Detail, "quarantined": held}); err != nil {
				return err
			}
			if rc.ReplacementKind == "cancel" {
				return nil // the flag stays: a person decides
			}
			return s.clearReorged(ctx, tx, a, rc.Replacement)
		}); err != nil {
			return false, err
		}
		slog.Info("btc reorg: a rolled-back settle was replaced by our own attempt in the new chain, which is settled", "chain", s.Cfg.Chain,
			"owner", a.OwnerKind+"/"+a.OwnerID, "tx", a.TxID, "replacement", rc.Replacement, "kind", rc.ReplacementKind)
		if len(held) > 0 {
			problems = append(problems, "quarantined for a person: "+strings.Join(held, ", "))
		}
		if len(problems) > 0 {
			slog.Error(fmt.Sprintf("ALERT: BTC reorg: %s/%s transaction %s was replaced by %s: %s (docs/runbooks/btc-deep-reorg.md)", a.OwnerKind, a.OwnerID, a.TxID,
				rc.Replacement, strings.Join(problems, "; ")), "chain", s.Cfg.Chain, "tx", a.TxID)
		}
		return true, nil
	case chain.ReconfirmDoubleSpent:
		var held []string
		if err := InTx(ctx, s.Pool, func(tx pgx.Tx) error {
			var err error
			if held, err = rr.MarkDoubleSpent(ctx, tx, a); err != nil {
				return err
			}
			return auditEvent(ctx, tx, a.TxID, "btc_reorg.double_spent", map[string]any{"chain": s.Cfg.Chain, "owner_kind": a.OwnerKind, "owner_id": a.OwnerID, "detail": rc.Detail,
				"quarantined": held})
		}); err != nil {
			return false, err
		}
		q := ""
		if len(held) > 0 {
			q = "; its outputs still in the books are quarantined: " + strings.Join(held, ", ")
		}
		slog.Error(fmt.Sprintf("ALERT: BTC reorg loss incident: %s/%s transaction %s can no longer confirm: %s%s. Nothing else is done automatically (docs/runbooks/btc-deep-reorg.md)",
			a.OwnerKind, a.OwnerID, a.TxID, rc.Detail, q), "chain", s.Cfg.Chain, "tx", a.TxID)
	case chain.ReconfirmObsolete:
		var held []string
		if err := InTx(ctx, s.Pool, func(tx pgx.Tx) error {
			var err error
			if held, err = rr.MarkObsolete(ctx, tx, a); err != nil {
				return err
			}
			return auditEvent(ctx, tx, a.TxID, "btc_reorg.obsolete", map[string]any{"chain": s.Cfg.Chain, "owner_kind": a.OwnerKind, "owner_id": a.OwnerID, "detail": rc.Detail,
				"quarantined": held})
		}); err != nil {
			return false, err
		}
		slog.Warn("btc reorg: the owner's CPFP child of a replaced send can never confirm; the replacement is what the owner paid with",
			"chain", s.Cfg.Chain, "owner", a.OwnerKind+"/"+a.OwnerID, "tx", a.TxID, "detail", rc.Detail, "quarantined", held)
	}
	return false, nil
}

// reconfirmAgeAlert gives the one "still not re-confirmed" ALERT of an attempt waiting longer than reconfirmAlertAfter since its rollback.
func (s *Service) reconfirmAgeAlert(ctx context.Context, rr chain.ReorgRoller, a chain.ReorgAttempt) error {
	if a.Alerted || a.ReorgedAt.IsZero() || time.Since(a.ReorgedAt) <= reconfirmAlertAfter {
		return nil
	}
	first, err := rr.MarkReconfirmAlerted(ctx, a)
	if err != nil || !first {
		return err
	}
	slog.Error(fmt.Sprintf("ALERT: BTC reorg: %s/%s transaction %s is still not re-confirmed %s after the rollback (docs/runbooks/btc-deep-reorg.md)",
		a.OwnerKind, a.OwnerID, a.TxID, time.Since(a.ReorgedAt).Round(time.Minute)), "chain", s.Cfg.Chain, "tx", a.TxID)
	return nil
}

// pointAtReplacement makes the owner's rows name the transaction the new chain mined in place of the rolled-back one: a withdrawal's tx_hash, a
// batch's and its members', and the tx_hash of a sweep, consolidation, move to cold, drain or refill (a send); a batch's cancel_tx (a cancel: the
// tx_hash stays the transfer that was not made, for the person who decides; only a batch has a column for its cancel).
func (s *Service) pointAtReplacement(ctx context.Context, tx pgx.Tx, a chain.ReorgAttempt, replacement, kind string) error {
	var qs []string
	switch {
	case a.OwnerKind == "withdrawal" && kind == "send":
		qs = []string{`UPDATE withdrawals SET tx_hash=$2, updated_at=now() WHERE id=$1 AND tx_hash IS DISTINCT FROM $2`}
	case a.OwnerKind == OwnerKindBatch && kind == "send":
		qs = []string{`UPDATE btc_batches SET tx_hash=$2, updated_at=now() WHERE id=$1 AND tx_hash IS DISTINCT FROM $2`,
			`UPDATE withdrawals SET tx_hash=$2, updated_at=now() WHERE id IN (SELECT withdrawal_id FROM btc_batch_items WHERE batch_id=$1) AND tx_hash IS DISTINCT FROM $2`}
	case a.OwnerKind == OwnerKindBatch && kind == "cancel":
		qs = []string{`UPDATE btc_batches SET cancel_tx=$2, updated_at=now() WHERE id=$1`}
	case kind == "send":
		if table, ok := replacementTables[a.OwnerKind]; ok {
			qs = []string{`UPDATE ` + table + ` SET tx_hash=$2, updated_at=now() WHERE id=$1 AND tx_hash IS DISTINCT FROM $2`}
		}
	}
	for _, q := range qs {
		if _, err := tx.Exec(ctx, q, a.OwnerID, replacement); err != nil {
			return err
		}
	}
	return nil
}

// replacementTables: the table of each other owner kind whose settle a rollback can re-drive, keyed by the owner kind its attempts carry; each row
// names its transaction in tx_hash.
var replacementTables = map[string]string{
	"sweep":              "sweeps",
	OwnerKindConsolidate: "consolidations",
	OwnerKindToCold:      "cold_moves",
	OwnerKindDrain:       "drain_moves",
	"refill":             "refills",
}

// clearReorged ends the "reorged, re-confirming" flag of the withdrawals the owner paid, each only when no attempt that pays it (its own, or its
// batch's) is still re-confirming.
func (s *Service) clearReorged(ctx context.Context, tx pgx.Tx, a chain.ReorgAttempt, txid string) error {
	var cand string
	switch a.OwnerKind {
	case "withdrawal":
		cand = `SELECT $1::text`
	case OwnerKindBatch:
		cand = `SELECT withdrawal_id FROM btc_batch_items WHERE batch_id=$1`
	default:
		return nil
	}
	rows, err := tx.Query(ctx, `UPDATE withdrawals w SET reorged_at=NULL, updated_at=now() WHERE w.id IN (`+cand+`) AND w.reorged_at IS NOT NULL
		AND NOT EXISTS (SELECT 1 FROM btc_attempts t WHERE t.chain=$2 AND t.reorg_state='reconfirming' AND (
			(t.owner_kind='withdrawal' AND t.owner_id=w.id) OR (t.owner_kind=$3 AND t.owner_id IN (SELECT batch_id FROM btc_batch_items WHERE withdrawal_id=w.id))))
		RETURNING w.id`, a.OwnerID, s.Cfg.Chain, OwnerKindBatch)
	if err != nil {
		return err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, id := range ids {
		if err := emit(ctx, tx, outbox.TopicWithdrawals, id+"~reconfirmed~"+txid, "withdrawal.reconfirmed", map[string]any{"withdrawal": id, "tx": txid}); err != nil {
			return err
		}
	}
	return nil
}

// reversedAny: a credit kept or flagged is left as it is, so only a reversal is a change (a second apply that finds only flags changes nothing).
func reversedAny(cs []ReorgCredit) bool {
	for _, c := range cs {
		if c.Action == "reversed" {
			return true
		}
	}
	return false
}
