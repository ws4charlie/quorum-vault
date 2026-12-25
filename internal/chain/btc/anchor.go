package btc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ws4charlie/quorum-vault/internal/chain"
)

// The anchor rule (VB3, docs/runbooks/btc-anchor-rule.md). With anchor_mode on, a withdrawal, a hot-to-cold move, a batch, a drain, a sweep and a
// consolidation are built with the payload's anchor_rule set and the anchor as input 0: the reserved input with the most confirmations, at least
// AnchorMinConfirmations. The zone records it at the intent's first digest; every later digest of the intent must spend it as input 0, so at most one
// version can ever confirm, and a replacement may swap an input that a transaction we did not make spent for a free one (ReplaceGoneInputs). A cancel of
// the intent spends the anchor and may leave such an input out.
//
// The depth is about liveness only: if the anchor's own transaction were reorganized out, every version of the intent would be invalid and nothing would
// pay, which a deeper anchor makes less likely. When no input is deep enough the transaction is built without the rule (the same-set rule, as before).

// anchorFirst moves the deepest input of p to input 0 and sets anchor_rule, when anchor mode is on and that input has at least AnchorMinConfirmations.
// It reads each input's depth from the node (gettxout, blocks only).
func (a *Adapter) anchorFirst(ctx context.Context, p *Payload) error {
	return a.anchorAmong(ctx, p, nil)
}

// anchorAmong is anchorFirst with the anchor chosen among the outpoints of only, when only is not nil (an empty only: no input may be the anchor, so
// the transaction is built without the rule). A batch that pays members of a cancelled batch again must be anchored at the cancel's output: the zone
// checks at the first digest that the batch spends it, and under the anchor rule every later digest keeps only the anchor (VB3-fix1).
func (a *Adapter) anchorAmong(ctx context.Context, p *Payload, only []string) error {
	if !a.cfg.AnchorMode || len(p.Inputs) == 0 {
		return nil
	}
	best, depth := -1, int64(-1)
	for n, in := range p.Inputs {
		if only != nil && !slices.Contains(only, fmt.Sprintf("%s:%d", in.TxID, in.Vout)) {
			continue
		}
		c, err := a.outputDepth(ctx, in.TxID, in.Vout)
		if err != nil {
			return err
		}
		if c > depth {
			best, depth = n, c
		}
	}
	if depth < int64(a.cfg.AnchorMinConfirmations) {
		slog.Warn("btc: no input that may be the anchor is deep enough: built without the anchor rule", "deepest", depth, "need", a.cfg.AnchorMinConfirmations)
		return nil
	}
	p.Inputs[0], p.Inputs[best] = p.Inputs[best], p.Inputs[0]
	p.AnchorRule = true
	return nil
}

// outputDepth is the confirmations of an unspent output in a block (gettxout without the mempool), -1 when the chain has it in no block or it is spent.
func (a *Adapter) outputDepth(ctx context.Context, txid string, vout uint32) (int64, error) {
	var o *struct {
		Confirmations int64 `json:"confirmations"`
	}
	var raw json.RawMessage
	if err := a.rpc.Call(ctx, &raw, "gettxout", txid, vout, false); err != nil {
		return 0, fmt.Errorf("btc: gettxout %s:%d: %w", txid, vout, err)
	}
	if len(raw) == 0 || string(raw) == "null" {
		return -1, nil
	}
	if err := json.Unmarshal(raw, &o); err != nil || o == nil {
		return 0, fmt.Errorf("btc: gettxout %s:%d: %s", txid, vout, raw)
	}
	return o.Confirmations, nil
}

var _ chain.InputReplacer = (*Adapter)(nil)

// ReplaceGoneInputs implements chain.InputReplacer for a withdrawal, a hot-to-cold move and a batch built under the anchor rule (a sweep, a
// consolidation and a drain are only classified: chain.GoneNotReplacedError or *AnchorSpentError). It looks at every input
// of the owner's newest send in blocks (gettxout without the mempool, as Outcome does): the anchor gone is an *AnchorSpentError; each other input gone is
// quarantined (QuarantineInput, books vs chain drift) and dropped; available outputs of the same shard, oldest first, are reserved for the owner until
// the inputs again hold the payments, the fee and the fee-bump reserve (reserve.go); the fee is the next fee over every earlier attempt and every fee the
// node refused (escalate), within the caps. The payments are kept as they are, and the change takes the rest.
func (a *Adapter) ReplaceGoneInputs(ctx context.Context, tx pgx.Tx, ownerKind, ownerID string) (chain.UnsignedTx, []chain.MissingInput, error) {
	swaps := ownerKind == "withdrawal" || ownerKind == "to-cold" || ownerKind == OwnerKindBatch
	if !swaps && ownerKind != "sweep" && ownerKind != OwnerKindConsolidate && ownerKind != OwnerKindDrain {
		return chain.UnsignedTx{}, nil, chain.ErrNotAnchored
	}
	if cancelling, err := a.isCancelling(ctx, tx, ownerKind, ownerID); err != nil {
		return chain.UnsignedTx{}, nil, err
	} else if cancelling {
		return chain.UnsignedTx{}, nil, chain.ErrNotAnchored
	}
	p, oldFee, err := a.lastSend(ctx, tx, ownerKind, ownerID)
	if err != nil {
		return chain.UnsignedTx{}, nil, err
	}
	// A payment keeps its change last; a sweep, a consolidation and a drain have one output (they are only parked, never rebuilt, below).
	if !p.AnchorRule || len(p.Inputs) == 0 || (swaps && len(p.Outputs) < 2) {
		return chain.UnsignedTx{}, nil, chain.ErrNotAnchored
	}
	// Only now the caps: a send without the rule parks at once, even when the fee caps cannot be read.
	if err := a.refreshCaps(ctx); err != nil {
		return chain.UnsignedTx{}, nil, err
	}
	anchor := p.Inputs[0]
	if why, err := a.goneFor(ctx, anchor); err != nil {
		return chain.UnsignedTx{}, nil, err
	} else if why != "" {
		op := fmt.Sprintf("%s:%d", anchor.TxID, anchor.Vout)
		// The anchor of a resend batch is its cancel's output. When the node does not know the cancel any more (a reorganization took it out),
		// that is not a foreign spend: the batch can never confirm, and the old batch may again. Drift, for an operator; no "possible compromise".
		if old, err := a.resendOf(ctx, tx, ownerKind, ownerID, anchor); err != nil {
			return chain.UnsignedTx{}, nil, err
		} else if old != "" && why == "missing" {
			w, foreign, err := a.whyCancelMissing(ctx, tx, anchor.TxID, old)
			if err != nil {
				return chain.UnsignedTx{}, nil, err
			}
			if !foreign {
				return chain.UnsignedTx{}, nil, &chain.GoneNotReplacedError{Anchor: true, Gone: []chain.MissingInput{{Outpoint: op, Why: why}},
					Why: "the anchor is the output of the cancel of batch " + old + ", and the node no longer has that cancel: " + w}
			}
		}
		// VB3b-fix1b limit 5: a release cancel (or a cancel's subset version, Z3) spends the anchor alone. The core never broadcasts it and keeps no
		// attempt of it, but it is ours: on chain (someone sent it, after a reorganization took the payment out), it is no foreign spend.
		if own, err := a.ownCancelOfAnchor(ctx, tx, anchor); err != nil {
			return chain.UnsignedTx{}, nil, err
		} else if own != "" {
			return chain.UnsignedTx{}, nil, &chain.GoneNotReplacedError{Anchor: true, Gone: []chain.MissingInput{{Outpoint: op, Why: why}},
				Why: "the anchor was spent by our own release cancel " + own + " (never broadcast by the core), not by a transaction this system did not make"}
		}
		return chain.UnsignedTx{}, nil, &chain.AnchorSpentError{Outpoint: op}
	}
	kept := []PayloadInput{anchor}
	var gone []chain.MissingInput
	for _, in := range p.Inputs[1:] {
		why, err := a.goneFor(ctx, in)
		if err != nil {
			return chain.UnsignedTx{}, nil, err
		}
		if why == "" {
			kept = append(kept, in)
			continue
		}
		m := chain.MissingInput{Outpoint: fmt.Sprintf("%s:%d", in.TxID, in.Vout), Why: why}
		// The output of a cancelled batch's cancel that this batch spends to pay its members again is never swapped out: it is what keeps the
		// batch from paying them a second time beside the cancelled one (the zone checks it at the first digest only). A batch built under this
		// version has it as the anchor; one signed before that keeps it, and parks.
		if old, err := a.resendOf(ctx, tx, ownerKind, ownerID, in); err != nil {
			return chain.UnsignedTx{}, nil, err
		} else if old != "" {
			return chain.UnsignedTx{}, nil, &chain.GoneNotReplacedError{Gone: []chain.MissingInput{m},
				Why: "it is the output of the cancel of batch " + old + ", which a batch paying its members again never swaps out (they could be paid twice)"}
		}
		gone = append(gone, m)
	}
	if len(gone) == 0 {
		return chain.UnsignedTx{}, nil, chain.ErrNothingGone
	}
	if !swaps {
		// VB3b S1: a sweep's, a consolidation's or a drain's amount is the sum of its inputs, so it is not rebuilt around a gone input. It is cancelled
		// without it: the caller quarantines the gone inputs (books vs chain drift; outside this build, which an error rolls back), and the cancel keeps
		// the anchor and every good input (buildCancel leaves out what is quarantined), so it replaces every version, and its output comes back to the
		// shard; the planner starts a new intent.
		return chain.UnsignedTx{}, nil, &chain.GoneNotReplacedError{Gone: gone, Cancel: true,
			Why: "a " + ownerKind + "'s amount is the sum of its inputs, so it is not rebuilt around a gone input: it is cancelled without it (the anchor and the good inputs back to the shard), then planned again"}
	}
	sh, ok := a.hotByAddr(ctx, tx, p.Outputs[len(p.Outputs)-1].Address)
	if !ok {
		return chain.UnsignedTx{}, nil, chain.ErrNotAnchored
	}
	for _, m := range gone {
		held, holder, err := a.QuarantineInput(ctx, tx, m, ownerKind, ownerID)
		if err != nil {
			return chain.UnsignedTx{}, nil, err
		}
		if !held {
			return chain.UnsignedTx{}, nil, fmt.Errorf("btc: %s %s: the gone input %s could not be quarantined (held by %s)", ownerKind, ownerID, m.Outpoint, holder)
		}
	}

	payments := p.Outputs[:len(p.Outputs)-1]
	var pay uint64
	scripts := make([][]byte, 0, len(p.Outputs))
	for _, o := range payments {
		s, err := OutputScript(o.Address, a.cfg.params)
		if err != nil {
			return chain.UnsignedTx{}, nil, err
		}
		scripts = append(scripts, s)
		pay += o.Value
	}
	scripts = append(scripts, sh.script)
	var sum uint64
	for _, in := range kept {
		sum += in.Value
	}
	enough := func() bool {
		vs := vsize(len(kept), scripts...)
		return sum >= ReserveNeed(pay, a.nextFee(ctx, oldFee, vs), vs, a.caps().MaxTxFeeSats, a.caps().MaxFeeRate)
	}
	for !enough() {
		if len(kept) >= a.cfg.MaxInputs {
			return chain.UnsignedTx{}, nil, fmt.Errorf("%w: %s %s: %d inputs hold %d sats, short of the payments %d, the fee and the reserve, after dropping %d gone input(s)",
				chain.ErrNotEnoughOutputs, ownerKind, ownerID, len(kept), sum, pay, len(gone))
		}
		var txid string
		var vout uint32
		var v int64
		// First an output already reserved for this owner that no input of the replacement holds (left by a replacement the zone refused, which the
		// zone may still hold claimed for this intent), then an available one.
		held := make([]string, 0, len(kept))
		for _, in := range kept {
			held = append(held, fmt.Sprintf("%s:%d", in.TxID, in.Vout))
		}
		err := tx.QueryRow(ctx, `SELECT txid, vout, value FROM btc_utxos WHERE chain=$1 AND partition_id=$2 AND NOT deposit AND path=$3
			AND (status='available' OR (status='reserved' AND owner_kind=$4 AND owner_id=$5 AND NOT (txid || ':' || vout) = ANY($6)))
			ORDER BY status='available', created_at, txid, vout LIMIT 1 FOR UPDATE SKIP LOCKED`, a.cfg.Chain, sh.partition, sh.keyPath(), ownerKind, ownerID, held).Scan(&txid, &vout, &v)
		if errors.Is(err, pgx.ErrNoRows) {
			return chain.UnsignedTx{}, nil, fmt.Errorf("%w: %s %s: no available output of %s to replace %d gone input(s)", chain.ErrNotEnoughOutputs, ownerKind, ownerID, sh.partition, len(gone))
		}
		if err != nil {
			return chain.UnsignedTx{}, nil, err
		}
		// An output already reserved for the owner (a spare) is left as it is: its reservation time says it is older than this build (Drop).
		if _, err := tx.Exec(ctx, `UPDATE btc_utxos SET status='reserved', owner_kind=$4, owner_id=$5, updated_at=now() WHERE chain=$1 AND txid=$2 AND vout=$3 AND status='available'`,
			a.cfg.Chain, txid, vout, ownerKind, ownerID); err != nil {
			return chain.UnsignedTx{}, nil, err
		}
		kept = append(kept, PayloadInput{TxID: txid, Vout: vout, Value: uint64(v), Path: sh.path, Sequence: SequenceRBF, Gen: sh.payloadGen()})
		sum += uint64(v)
	}
	vs := vsize(len(kept), scripts...)
	fee, err := a.escalate(ctx, tx, ownerKind, ownerID, oldFee, vs, a.feeCap(vs), func(fee uint64) error { return a.checkFee(fee, vs) })
	if err != nil {
		return chain.UnsignedTx{}, nil, err
	}
	if sum < pay+fee+DustLimit(KindP2WPKH) {
		return chain.UnsignedTx{}, nil, fmt.Errorf("%w: %d sats cannot pay %d and the fee %d", chain.ErrCannotBump, sum, pay, fee)
	}
	q := Payload{Version: PayloadVersion, AnchorRule: true, Inputs: kept, Outputs: append(append([]PayloadOutput{}, payments...), PayloadOutput{Address: sh.address, Value: sum - pay - fee})}
	built, raw, err := a.record(ctx, tx, ownerKind, ownerID, "send", q, fee)
	if err != nil {
		return chain.UnsignedTx{}, nil, err
	}
	return unsignedOf(a.cfg.Chain, built, raw, sh.partition, q), gone, nil
}

// goneFor says whether an input is gone for good: "spent" when its output is not unspent in a block although its transaction is in one (a block spent
// it), "missing" when the node does not know its transaction (it never confirmed and left the mempool); "" when it is not gone. An output of a
// transaction still in the mempool is not gone, even though gettxout without the mempool has no answer for it (Outcome reads it so): it may still
// confirm, and our own attempt that spends it may still be in the mempool, where the pre-sign check of a replacement would find the anchor spent.
func (a *Adapter) goneFor(ctx context.Context, in PayloadInput) (string, error) {
	d, err := a.outputDepth(ctx, in.TxID, in.Vout)
	if err != nil || d >= 0 {
		return "", err
	}
	c, err := a.confirmations(ctx, in.TxID)
	switch {
	case err != nil:
		return "", fmt.Errorf("btc: getrawtransaction %s: %w", in.TxID, err)
	case c < 0:
		return "missing", nil
	case c == 0:
		return "", nil
	}
	return "spent", nil
}

// resendOf is the cancelled batch whose cancel's output in is, when the owner is another batch spending it (a batch paying that batch's members
// again: HoldForResend holds output 0 of the cancel for them, and BuildBatch spends it); "" otherwise. Any other coin that was once a cancel's output
// is an ordinary coin.
func (a *Adapter) resendOf(ctx context.Context, tx pgx.Tx, ownerKind, ownerID string, in PayloadInput) (string, error) {
	if ownerKind != OwnerKindBatch || in.Vout != 0 {
		return "", nil
	}
	var old string
	err := tx.QueryRow(ctx, `SELECT owner_id FROM btc_attempts WHERE chain=$1 AND txid=$2 AND kind='cancel' AND owner_kind=$3 AND owner_id<>$4 LIMIT 1`,
		a.cfg.Chain, in.TxID, OwnerKindBatch, ownerID).Scan(&old)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	return old, err
}

// DropUnsentReplacement implements chain.InputReplacer: the owner's newest send, if it was never broadcast and an earlier send of the owner was, is
// deleted (as a replacement the node refused is, tx.go).
//   - release (the gateway refused it before claiming anything): every output reserved for the owner that no remaining attempt spends is available
//     again.
//   - otherwise they stay reserved for the owner: the zone may hold them claimed for the intent (the gateway commits its claims before phase 2, so a
//     cosigner's refusal, a signer failure or a partial group leaves them claimed), and set available they would be refused to every other owner
//     (replay_nonce_taken). The owner's next replacement takes them first; Settle releases what is left.
func (a *Adapter) DropUnsentReplacement(ctx context.Context, tx pgx.Tx, ownerKind, ownerID string, release bool) (bool, error) {
	rows, err := tx.Query(ctx, `DELETE FROM btc_attempts a WHERE a.chain=$1 AND a.owner_kind=$2 AND a.owner_id=$3 AND a.kind='send' AND a.broadcast_at IS NULL
		AND a.txid = (SELECT n.txid FROM btc_attempts n WHERE n.chain=$1 AND n.owner_kind=$2 AND n.owner_id=$3 AND n.kind='send' ORDER BY n.created_at DESC, n.txid LIMIT 1)
		AND EXISTS (SELECT 1 FROM btc_attempts b WHERE b.chain=$1 AND b.owner_kind=$2 AND b.owner_id=$3 AND b.kind='send' AND b.txid <> a.txid
			AND b.broadcast_at IS NOT NULL AND b.created_at <= a.created_at) RETURNING a.created_at`, a.cfg.Chain, ownerKind, ownerID)
	if err != nil {
		return false, err
	}
	var built []time.Time
	if built, err = pgx.CollectRows(rows, pgx.RowTo[time.Time]); err != nil || len(built) == 0 {
		return false, err
	}
	if release {
		// Only what this build reserved: an output an earlier dropped version left reserved for the owner and this one reused may still be claimed
		// in the zone (the reuse does not touch its row, so it is older than the build).
		return true, a.releaseUnspentSince(ctx, tx, ownerKind, ownerID, &built[0])
	}
	return true, nil
}

// ownCancelOfAnchor returns the txid of a signed cancel of ours that spends anchor alone (a release cancel, or a cancel's subset version: never an
// attempt, never broadcast by the core) and that the node has in a block, or "" when there is none.
func (a *Adapter) ownCancelOfAnchor(ctx context.Context, tx pgx.Tx, anchor PayloadInput) (string, error) {
	rows, err := tx.Query(ctx, `SELECT DISTINCT payload FROM sign_jobs WHERE chain=$1 AND status='done' AND intent->>'Kind'='cancel'
		AND jsonb_array_length(payload->'inputs') = 1 AND payload->'inputs'->0->>'txid' = $2 AND (payload->'inputs'->0->>'vout')::bigint = $3`,
		a.cfg.Chain, anchor.TxID, int64(anchor.Vout))
	if err != nil {
		return "", err
	}
	payloads, err := pgx.CollectRows(rows, pgx.RowTo[[]byte])
	if err != nil {
		return "", err
	}
	for _, raw := range payloads {
		p, err := DecodePayload(raw)
		if err != nil {
			return "", err
		}
		built, err := BuildUnsigned(p, a.acct)
		if err != nil {
			return "", err
		}
		// By the release's own confirmations (VB3b-fix2 P3), not its output: someone may already have spent that.
		if n, err := a.confirmations(ctx, built.TxID); err != nil {
			return "", err
		} else if n >= 1 {
			return built.TxID, nil
		}
	}
	return "", nil
}

// releaseUnspentSince makes the outputs reserved for the owner that no attempt of the owner spends available again, limited, when since is set, to
// the outputs whose reservation was made at or after since: those a replacement the gateway itself refused reserved (DropUnsentReplacement). What the
// zone may hold claimed is not released here: Settle holds it as claimed by the intent (settleLeftovers, VB3b).
//
// Invariant it relies on (VB3b-fix1 P3-5): a spare an earlier dropped version left reserved for the owner keeps its updated_at until it is
// released, settled or changes owner. The replacement that reuses it does not touch its row (reserve: `AND status='available'`). Every other
// write that refreshes updated_at of a reserved row either changes its status or owner, or re-reserves an input of a remaining attempt after a
// rollback (reorg.go), which the NOT EXISTS below excludes anyway. TestBTCUTXOWritesReviewedForTheSpareInvariant fails on a new write until it is
// reviewed against this.
func (a *Adapter) releaseUnspentSince(ctx context.Context, tx pgx.Tx, ownerKind, ownerID string, since *time.Time) error {
	_, err := tx.Exec(ctx, `UPDATE btc_utxos u SET status='available', owner_kind=NULL, owner_id=NULL, updated_at=now()
		WHERE u.chain=$1 AND u.owner_kind=$2 AND u.owner_id=$3 AND u.status='reserved' AND ($4::timestamptz IS NULL OR u.updated_at >= $4) AND NOT EXISTS (
			SELECT 1 FROM btc_attempts t, jsonb_array_elements(t.payload->'inputs') i
			WHERE t.chain=$1 AND t.owner_kind=$2 AND t.owner_id=$3 AND i->>'txid' = u.txid AND (i->>'vout')::bigint = u.vout)`, a.cfg.Chain, ownerKind, ownerID, since)
	return err
}

// whyCancelMissing says why the node no longer has cancelTxID, the cancel of batch old: the old batch confirmed in its place (a reorganization), or
// neither it nor anything visible took the cancel's inputs (a reorganization or a double spend we cannot tell apart), or (foreign) an input of the
// cancel is spent in a block and the old batch is not: a transaction this system did not make took it, a possible compromise.
func (a *Adapter) whyCancelMissing(ctx context.Context, tx pgx.Tx, cancelTxID, old string) (string, bool, error) {
	// Every attempt of the old batch, its other cancel versions included (a reorganization can mine another version): one confirmed is ours.
	rows, err := tx.Query(ctx, `SELECT txid, kind FROM btc_attempts WHERE chain=$1 AND owner_kind=$2 AND owner_id=$3 AND txid<>$4 AND kind IN ('send','cancel')
		ORDER BY created_at, txid`, a.cfg.Chain, OwnerKindBatch, old, cancelTxID)
	if err != nil {
		return "", false, err
	}
	type att struct{ txid, kind string }
	atts, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (att, error) {
		var x att
		return x, r.Scan(&x.txid, &x.kind)
	})
	if err != nil {
		return "", false, err
	}
	for _, x := range atts {
		if c, err := a.confirmations(ctx, x.txid); err != nil {
			return "", false, err
		} else if c >= 1 && x.kind == "send" {
			return "batch " + old + " confirmed in its place (a reorganization); this batch cannot confirm", false, nil
		} else if c >= 1 {
			return "another version (" + x.txid + ") of the cancel of batch " + old + " confirmed in its place; this batch cannot confirm", false, nil
		}
	}
	var raw []byte
	if err := tx.QueryRow(ctx, `SELECT payload FROM btc_attempts WHERE chain=$1 AND txid=$2 AND kind='cancel'`, a.cfg.Chain, cancelTxID).Scan(&raw); err != nil {
		return "", false, err
	}
	var c Payload
	_ = json.Unmarshal(raw, &c) // a payload that does not parse has no inputs to look at
	for _, in := range c.Inputs {
		if why, err := a.goneFor(ctx, in); err != nil {
			return "", false, err
		} else if why == "spent" {
			return "", true, nil
		}
	}
	return "a reorganization or a double spend; this batch cannot confirm, and batch " + old + " may", false, nil
}
