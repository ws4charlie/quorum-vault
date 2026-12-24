package btc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"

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
	if !a.cfg.AnchorMode || len(p.Inputs) == 0 {
		return nil
	}
	best, depth := -1, int64(-1)
	for n, in := range p.Inputs {
		c, err := a.outputDepth(ctx, in.TxID, in.Vout)
		if err != nil {
			return err
		}
		if c > depth {
			best, depth = n, c
		}
	}
	if depth < int64(a.cfg.AnchorMinConfirmations) {
		slog.Warn("btc: no input is deep enough to anchor the transaction: built without the anchor rule", "deepest", depth, "need", a.cfg.AnchorMinConfirmations)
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

// ReplaceGoneInputs implements chain.InputReplacer for a withdrawal, a hot-to-cold move and a batch built under the anchor rule. It looks at every input
// of the owner's newest send in blocks (gettxout without the mempool, as Outcome does): the anchor gone is an *AnchorSpentError; each other input gone is
// quarantined (QuarantineInput, books vs chain drift) and dropped; available outputs of the same shard, oldest first, are reserved for the owner until
// the inputs again hold the payments, the fee and the fee-bump reserve (reserve.go); the fee is the next fee over every earlier attempt and every fee the
// node refused (escalate), within the caps. The payments are kept as they are, and the change takes the rest.
func (a *Adapter) ReplaceGoneInputs(ctx context.Context, tx pgx.Tx, ownerKind, ownerID string) (chain.UnsignedTx, []chain.MissingInput, error) {
	if ownerKind != "withdrawal" && ownerKind != "to-cold" && ownerKind != OwnerKindBatch {
		return chain.UnsignedTx{}, nil, chain.ErrNotAnchored
	}
	if cancelling, err := a.isCancelling(ctx, tx, ownerKind, ownerID); err != nil {
		return chain.UnsignedTx{}, nil, err
	} else if cancelling {
		return chain.UnsignedTx{}, nil, chain.ErrNotAnchored
	}
	if err := a.refreshCaps(ctx); err != nil {
		return chain.UnsignedTx{}, nil, err
	}
	p, oldFee, err := a.lastSend(ctx, tx, ownerKind, ownerID)
	if err != nil {
		return chain.UnsignedTx{}, nil, err
	}
	if !p.AnchorRule || len(p.Outputs) < 2 {
		return chain.UnsignedTx{}, nil, chain.ErrNotAnchored
	}
	sh, ok := a.hotByAddr(ctx, tx, p.Outputs[len(p.Outputs)-1].Address)
	if !ok {
		return chain.UnsignedTx{}, nil, chain.ErrNotAnchored
	}
	anchor := p.Inputs[0]
	if why, err := a.goneFor(ctx, anchor); err != nil {
		return chain.UnsignedTx{}, nil, err
	} else if why != "" {
		return chain.UnsignedTx{}, nil, &chain.AnchorSpentError{Outpoint: fmt.Sprintf("%s:%d", anchor.TxID, anchor.Vout)}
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
		gone = append(gone, chain.MissingInput{Outpoint: fmt.Sprintf("%s:%d", in.TxID, in.Vout), Why: why})
	}
	if len(gone) == 0 {
		return chain.UnsignedTx{}, nil, chain.ErrNothingGone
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
		err := tx.QueryRow(ctx, `SELECT txid, vout, value FROM btc_utxos WHERE chain=$1 AND partition_id=$2 AND status='available' AND NOT deposit AND path=$3
			ORDER BY created_at, txid, vout LIMIT 1 FOR UPDATE SKIP LOCKED`, a.cfg.Chain, sh.partition, sh.keyPath()).Scan(&txid, &vout, &v)
		if errors.Is(err, pgx.ErrNoRows) {
			return chain.UnsignedTx{}, nil, fmt.Errorf("%w: %s %s: no available output of %s to replace %d gone input(s)", chain.ErrNotEnoughOutputs, ownerKind, ownerID, sh.partition, len(gone))
		}
		if err != nil {
			return chain.UnsignedTx{}, nil, err
		}
		if _, err := tx.Exec(ctx, `UPDATE btc_utxos SET status='reserved', owner_kind=$4, owner_id=$5, updated_at=now() WHERE chain=$1 AND txid=$2 AND vout=$3`,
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
