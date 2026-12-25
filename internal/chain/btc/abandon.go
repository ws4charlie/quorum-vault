package btc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/ws4charlie/quorum-vault/internal/chain"
)

// PC2: the Bitcoin abandon proof (chain.AbandonProver). Every version and every cancel of an owner shares at least one input (the anchor A of an anchored
// owner, or the decider's same-set rule): the common input. The proof is a named transaction S that spends it, in a block at depth >= Confirmations on the
// best chain, S none of this owner's transactions, and the input's funding transaction in the chain. A common input still unspent means cancel, not abandon.

var _ chain.AbandonProver = (*Adapter)(nil)

// diffSourceAbandon is the books-vs-chain record of an input a foreign transaction spent, found by an abandon's release (VW1 writes it off).
const diffSourceAbandon = "abandon"

// abandonVersion is one attempt decoded: its transaction id (without witnesses, so known whether or not it was signed) and its inputs.
type abandonVersion struct {
	id, txid string
	inputs   []string // "<txid>:<vout>"
	may      bool     // a signature may exist
	cpfp     bool     // a CPFP child: ours, but no version of the payment
}

func opOf(in PayloadInput) string { return fmt.Sprintf("%s:%d", in.TxID, in.Vout) }

// decodeVersions decodes every attempt; an attempt whose payloads do not read is refused, never skipped (it could be a version that pays).
func (a *Adapter) decodeVersions(vs []chain.AbandonVersion) ([]abandonVersion, error) {
	var out []abandonVersion
	for _, v := range vs {
		if len(v.Payloads) == 0 {
			continue
		}
		p, err := DecodePayload(v.Payloads[0])
		if err != nil {
			return nil, fmt.Errorf("%w: attempt %s: its payload does not read: %v", chain.ErrAbandonRefused, v.ID, err)
		}
		u, err := BuildUnsigned(p, a.acct)
		if err != nil {
			return nil, fmt.Errorf("%w: attempt %s: its transaction does not build: %v", chain.ErrAbandonRefused, v.ID, err)
		}
		av := abandonVersion{id: v.ID, txid: u.TxID, may: v.MayExist, cpfp: strings.HasPrefix(v.Track, "cpfp:")}
		for _, in := range p.Inputs {
			av.inputs = append(av.inputs, opOf(in))
		}
		out = append(out, av)
	}
	return out, nil
}

// payingVersions are the attempts the common input must be shared by: those that may exist, or every attempt when none may (the owner's own inputs).
func payingVersions(vs []abandonVersion) []abandonVersion {
	var may, all []abandonVersion
	for _, v := range vs {
		if v.cpfp {
			continue
		}
		all = append(all, v)
		if v.may {
			may = append(may, v)
		}
	}
	if len(may) > 0 {
		return may
	}
	return all
}

// commonInput is an input every paying version spends (input 0 of the first first: the anchor of an anchored owner). None: refused, naming a version that
// does not share the first version's inputs (Gate item 1, BatchGone's rule).
func commonInput(vs []abandonVersion) (string, error) {
	pv := payingVersions(vs)
	if len(pv) == 0 {
		return "", fmt.Errorf("%w: the owner has no attempt to prove dead", chain.ErrAbandonRefused)
	}
	for _, op := range pv[0].inputs {
		if lack := lacking(pv, op); lack == "" {
			return op, nil
		}
	}
	lack := lacking(pv, pv[0].inputs[0])
	return "", fmt.Errorf("%w: version %s shares no input with every other version (attempt %s): no single spend can prove them all dead", chain.ErrAbandonRefused, lack, pv[0].id)
}

// lacking is the first paying version that does not spend op, or "".
func lacking(pv []abandonVersion, op string) string {
	for _, v := range pv {
		found := false
		for _, in := range v.inputs {
			if in == op {
				found = true
				break
			}
		}
		if !found {
			return v.id + " (" + v.txid + ")"
		}
	}
	return ""
}

// noVersionMined: a version of ours in the chain means the owner settles as it (never abandon); a node that cannot answer waits.
func (a *Adapter) noVersionMined(ctx context.Context, vs []abandonVersion) error {
	for _, v := range vs {
		if !v.may && !v.cpfp {
			continue
		}
		n, err := a.confirmations(ctx, v.txid)
		if err != nil {
			return fmt.Errorf("%w: %v", chain.ErrNodeUnavailable, err)
		}
		if n > 0 {
			return &chain.AbandonOursError{TxID: v.txid, Version: v.id}
		}
	}
	return nil
}

// fundingInChain: the common input's funding transaction is in the best chain; otherwise refused (an output the chain never had is not "spent").
func (a *Adapter) fundingInChain(ctx context.Context, op string) (int64, error) {
	txid, _, _ := splitOutpoint(op)
	n, err := a.confirmations(ctx, txid)
	if err != nil {
		return 0, fmt.Errorf("%w: %v", chain.ErrNodeUnavailable, err)
	}
	if n <= 0 {
		return 0, fmt.Errorf("%w: the funding transaction %s of %s is not in the chain", chain.ErrAbandonRefused, txid, op)
	}
	return n, nil
}

// fundingFrom is the height to scan from for a spender of an output whose funding has fc confirmations, with tip read before fc: at or below the funding
// block (0 when blocks arrived between the reads and fc exceeds tip).
func fundingFrom(tip, fc int64) uint64 {
	if fc > tip {
		return 0
	}
	return uint64(tip - fc + 1)
}

// unspentOnChain reads gettxout without the mempool: true when the output is still unspent in the best chain.
func (a *Adapter) unspentOnChain(ctx context.Context, op string) (bool, error) {
	txid, vout, _ := splitOutpoint(op)
	var out json.RawMessage
	if err := a.rpc.Call(ctx, &out, "gettxout", txid, vout, false); err != nil {
		return false, fmt.Errorf("%w: %v", chain.ErrNodeUnavailable, err)
	}
	return len(out) != 0 && string(out) != "null", nil
}

// spends says whether t spends op.
func spends(t Tx, op string) bool {
	for _, in := range t.Vin {
		if in.Coinbase == "" && fmt.Sprintf("%s:%d", in.Txid, in.Vout) == op {
			return true
		}
	}
	return false
}

// spenderInBlock reads the block and returns S if it is in it and spends op.
func (a *Adapter) spenderInBlock(ctx context.Context, block, spender, op string) (uint64, bool, error) {
	b, err := a.rpc.GetBlock(ctx, block)
	if err != nil {
		return 0, false, fmt.Errorf("%w: %v", chain.ErrNodeUnavailable, err)
	}
	for _, t := range b.Tx {
		if t.Txid == spender {
			return b.Height, spends(t, op), nil
		}
	}
	return b.Height, false, nil
}

// txBlock is the block of a transaction the node has, with its confirmations (-1 unknown, 0 in the mempool).
func (a *Adapter) txBlock(ctx context.Context, txid string) (string, int64, error) {
	var tx struct {
		Confirmations int64  `json:"confirmations"`
		BlockHash     string `json:"blockhash"`
	}
	err := a.rpc.Call(ctx, &tx, "getrawtransaction", txid, true)
	var re *RPCError
	if errors.As(err, &re) && re.Code == -5 {
		return "", -1, nil
	}
	if err != nil {
		return "", 0, fmt.Errorf("%w: %v", chain.ErrNodeUnavailable, err)
	}
	return tx.BlockHash, tx.Confirmations, nil
}

// scanSpenders looks for the spenders of the outpoints in blocks from..tip (at most max blocks; 0: no bound). It returns the spender and its block for each found,
// and the last height read.
func (a *Adapter) scanSpenders(ctx context.Context, ops map[string]bool, from uint64, tip uint64, max int) (map[string][2]string, map[string]uint64, uint64, error) {
	found := map[string][2]string{}
	heights := map[string]uint64{}
	last := from
	for h, n := from, 0; h <= tip; h, n = h+1, n+1 {
		if max > 0 && n >= max {
			return found, heights, last, nil
		}
		hash, err := a.rpc.BlockHash(ctx, h)
		if err != nil {
			return nil, nil, 0, fmt.Errorf("%w: %v", chain.ErrNodeUnavailable, err)
		}
		b, err := a.rpc.GetBlock(ctx, hash)
		if err != nil {
			return nil, nil, 0, fmt.Errorf("%w: %v", chain.ErrNodeUnavailable, err)
		}
		for _, t := range b.Tx {
			for op := range ops {
				if _, done := found[op]; !done && spends(t, op) {
					found[op], heights[op] = [2]string{t.Txid, b.Hash}, b.Height
				}
			}
		}
		last = h
		if len(found) == len(ops) {
			return found, heights, last, nil
		}
	}
	return found, heights, last, nil
}

// oursSpending is a sign job of any owner of ours whose transaction (spending op) is txid, or a recorded attempt with that txid ("btc_attempts:<kind>:<id>").
// A recorded attempt of THIS owner (q) is the owner's own: ours, settle as it (*chain.AbandonOursError), never "another owner's".
func (a *Adapter) oursSpending(ctx context.Context, q chain.AbandonQuery, op, txid string) (string, error) {
	var kind, id string
	err := a.pool.QueryRow(ctx, `SELECT owner_kind, owner_id FROM btc_attempts WHERE chain=$1 AND txid=$2 ORDER BY (owner_kind=$3 AND owner_id=$4) DESC LIMIT 1`,
		a.cfg.Chain, txid, q.OwnerKind, q.OwnerID).Scan(&kind, &id)
	if err == nil {
		if kind == q.OwnerKind && id == q.OwnerID {
			return "", &chain.AbandonOursError{TxID: txid, Version: "a recorded attempt"}
		}
		return "btc_attempts:" + kind + ":" + id, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return "", err
	}
	itx, vout, _ := splitOutpoint(op)
	rows, err := a.pool.Query(ctx, `SELECT id, payload FROM sign_jobs WHERE chain=$1 AND payload->'inputs' @> jsonb_build_array(jsonb_build_object('txid', $2::text, 'vout', $3::int))
		ORDER BY id`, a.cfg.Chain, itx, vout)
	if err != nil {
		return "", err
	}
	type jp struct {
		id string
		p  []byte
	}
	js, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (jp, error) {
		var j jp
		return j, r.Scan(&j.id, &j.p)
	})
	if err != nil {
		return "", err
	}
	for _, j := range js {
		p, err := DecodePayload(j.p)
		if err != nil {
			continue
		}
		if u, err := BuildUnsigned(p, a.acct); err == nil && u.TxID == txid {
			return j.id, nil
		}
	}
	return "", nil
}

func ownTxids(vs []abandonVersion) map[string]string {
	m := map[string]string{}
	for _, v := range vs {
		m[v.txid] = v.id
	}
	return m
}

// ProveAbandon names S (chain.AbandonProver).
func (a *Adapter) ProveAbandon(ctx context.Context, q chain.AbandonQuery) (chain.AbandonEvidence, error) {
	vs, err := a.decodeVersions(q.Versions)
	if err != nil {
		return chain.AbandonEvidence{}, err
	}
	if err := a.noVersionMined(ctx, vs); err != nil {
		return chain.AbandonEvidence{}, err
	}
	op, err := commonInput(vs)
	if err != nil {
		return chain.AbandonEvidence{}, err
	}
	// the tip BEFORE the funding's confirmations: a block arriving between the two reads can only move the scan's start lower (tip - fc + 1 is at
	// or below the funding block), never past it, so an S in the funding block itself is not missed
	tip, err := a.rpc.BlockCount(ctx)
	if err != nil {
		return chain.AbandonEvidence{}, fmt.Errorf("%w: %v", chain.ErrNodeUnavailable, err)
	}
	fc, err := a.fundingInChain(ctx, op)
	if err != nil {
		return chain.AbandonEvidence{}, err
	}
	if un, err := a.unspentOnChain(ctx, op); err != nil {
		return chain.AbandonEvidence{}, err
	} else if un {
		return chain.AbandonEvidence{}, fmt.Errorf("%w: %s, spent by every version, is unspent on the chain", chain.ErrAbandonCancel, op)
	}
	var s, blk string
	var h uint64
	if q.Spender != "" {
		// the hint: checked by the same rules, never trusted by itself
		bh, n, err := a.txBlock(ctx, q.Spender)
		switch {
		case err != nil:
			return chain.AbandonEvidence{}, err
		case n < 0:
			return chain.AbandonEvidence{}, fmt.Errorf("%w: the hinted spender %s is not known to the node", chain.ErrAbandonRefused, q.Spender)
		case n == 0:
			return chain.AbandonEvidence{}, fmt.Errorf("%w: the hinted spender %s is in the mempool only", chain.ErrAbandonWait, q.Spender)
		case q.Block != "" && bh != q.Block:
			return chain.AbandonEvidence{}, fmt.Errorf("%w: the hinted spender %s is in block %s, not the hinted %s", chain.ErrAbandonRefused, q.Spender, bh, q.Block)
		}
		hh, ok, err := a.spenderInBlock(ctx, bh, q.Spender, op)
		if err != nil {
			return chain.AbandonEvidence{}, err
		}
		if !ok {
			return chain.AbandonEvidence{}, fmt.Errorf("%w: the hinted spender %s does not spend %s", chain.ErrAbandonRefused, q.Spender, op)
		}
		s, blk, h = q.Spender, bh, hh
	} else {
		from := q.From
		if from == 0 {
			from = fundingFrom(tip, fc) // the funding block (or below): S cannot be earlier
		}
		found, heights, last, err := a.scanSpenders(ctx, map[string]bool{op: true}, from, uint64(tip), q.MaxBlocks)
		if err != nil {
			return chain.AbandonEvidence{}, err
		}
		sp, ok := found[op]
		switch {
		case !ok && last < uint64(tip):
			return chain.AbandonEvidence{}, &chain.AbandonScanError{From: from, Reached: last}
		case !ok:
			return chain.AbandonEvidence{}, fmt.Errorf("%w: no transaction in heights %d..%d spends %s", chain.ErrAbandonRefused, from, tip, op)
		}
		s, blk, h = sp[0], sp[1], heights[op]
	}
	if id, ok := ownTxids(vs)[s]; ok {
		return chain.AbandonEvidence{}, &chain.AbandonOursError{TxID: s, Version: id}
	}
	if conf := uint64(tip) - h + 1; conf < a.cfg.Confirmations {
		return chain.AbandonEvidence{}, fmt.Errorf("%w: %s spends %s with %d of %d confirmations", chain.ErrAbandonWait, s, op, conf, a.cfg.Confirmations)
	}
	job, err := a.oursSpending(ctx, q, op, s)
	if err != nil {
		return chain.AbandonEvidence{}, err
	}
	return chain.AbandonEvidence{Spender: s, Block: blk, Height: h, Consumed: op, SpenderJob: job}, nil
}

// RecheckAbandon checks the evidence again (chain.AbandonProver): with the versions as they are now, S in the same block at depth, spending the input every
// version needs; no version of ours in the chain. A reorg that moved S is refused.
func (a *Adapter) RecheckAbandon(ctx context.Context, q chain.AbandonQuery, e chain.AbandonEvidence) error {
	vs, err := a.decodeVersions(q.Versions)
	if err != nil {
		return err
	}
	if err := a.noVersionMined(ctx, vs); err != nil {
		return err
	}
	if lack := lacking(payingVersions(vs), e.Consumed); lack != "" {
		return fmt.Errorf("%w: version %s does not spend %s, the input S consumed", chain.ErrAbandonRefused, lack, e.Consumed)
	}
	if id, ok := ownTxids(vs)[e.Spender]; ok {
		return &chain.AbandonOursError{TxID: e.Spender, Version: id}
	}
	if _, err := a.fundingInChain(ctx, e.Consumed); err != nil {
		return err
	}
	bh, n, err := a.txBlock(ctx, e.Spender)
	switch {
	case err != nil:
		return err
	case n <= 0 || bh != e.Block:
		return fmt.Errorf("%w: %s is no longer in block %s on the best chain (a reorg)", chain.ErrAbandonRefused, e.Spender, e.Block)
	case uint64(n) < a.cfg.Confirmations:
		return fmt.Errorf("%w: %s has %d of %d confirmations", chain.ErrAbandonWait, e.Spender, n, a.cfg.Confirmations)
	}
	if _, ok, err := a.spenderInBlock(ctx, e.Block, e.Spender, e.Consumed); err != nil {
		return err
	} else if !ok {
		return fmt.Errorf("%w: %s in block %s does not spend %s", chain.ErrAbandonRefused, e.Spender, e.Block, e.Consumed)
	}
	job, err := a.oursSpending(ctx, q, e.Consumed, e.Spender)
	if err != nil {
		return err
	}
	if (job == "") != (e.SpenderJob == "") {
		return fmt.Errorf("%w: whose transaction S is changed since the proof (another owner of ours: %v, now %v)", chain.ErrAbandonRefused, e.SpenderJob != "", job != "")
	}
	return nil
}

// PlanAbandonReservation decides every input of every version (Gate, B2): spent at depth by a foreign transaction, spent by another owner of ours, or
// unspent; spent below depth, or a spender the chain does not show, waits. More than one transaction may have spent the inputs: each is found, none
// assumed to be S.
func (a *Adapter) PlanAbandonReservation(ctx context.Context, q chain.AbandonQuery, e chain.AbandonEvidence) (chain.AbandonPlan, error) {
	vs, err := a.decodeVersions(q.Versions)
	if err != nil {
		return chain.AbandonPlan{}, err
	}
	own := ownTxids(vs)
	var p chain.AbandonPlan
	spent := map[string]bool{}
	var order []string
	seen := map[string]bool{}
	for _, v := range vs {
		for _, op := range v.inputs {
			txid, _, _ := splitOutpoint(op)
			if seen[op] || own[txid] != "" { // a CPFP child's input from a version of ours is not a coin of the books yet
				continue
			}
			seen[op] = true
			order = append(order, op)
		}
	}
	tip, err := a.rpc.BlockCount(ctx)
	if err != nil {
		return p, fmt.Errorf("%w: %v", chain.ErrNodeUnavailable, err)
	}
	from := uint64(tip)
	for _, op := range order {
		if op == e.Consumed {
			continue
		}
		un, err := a.unspentOnChain(ctx, op)
		if err != nil {
			return p, err
		}
		if un {
			continue
		}
		fc, err := a.fundingInChain(ctx, op)
		if err != nil {
			if errors.Is(err, chain.ErrAbandonRefused) {
				// the chain never had it: nothing of ours can spend it; the books row (if any) is left to the books-vs-chain path
				continue
			}
			return p, err
		}
		spent[op] = true
		from = min(from, fundingFrom(tip, fc))
	}
	found, heights, _, err := a.scanSpenders(ctx, spent, from, uint64(tip), 0)
	if err != nil {
		return p, err
	}
	for _, op := range order {
		switch {
		case op == e.Consumed:
			act := chain.AbandonSpentForeign
			if e.SpenderJob != "" {
				act = chain.AbandonSpentOurs
			}
			p.Inputs = append(p.Inputs, chain.AbandonInput{Outpoint: op, Action: act, Spender: e.Spender})
		case !spent[op]:
			p.Inputs = append(p.Inputs, chain.AbandonInput{Outpoint: op, Action: chain.AbandonClaimed})
		default:
			sp, ok := found[op]
			if !ok {
				return p, fmt.Errorf("%w: %s is spent but its spender is not in the chain the node shows", chain.ErrAbandonWait, op)
			}
			if conf := uint64(tip) - heights[op] + 1; conf < a.cfg.Confirmations {
				return p, fmt.Errorf("%w: %s was spent by %s with %d of %d confirmations", chain.ErrAbandonWait, op, sp[0], conf, a.cfg.Confirmations)
			}
			if id, mine := own[sp[0]]; mine {
				return p, &chain.AbandonOursError{TxID: sp[0], Version: id}
			}
			job, err := a.oursSpending(ctx, q, op, sp[0])
			if err != nil {
				return p, err
			}
			act := chain.AbandonSpentForeign
			if job != "" {
				act = chain.AbandonSpentOurs
			}
			p.Inputs = append(p.Inputs, chain.AbandonInput{Outpoint: op, Action: act, Spender: sp[0]})
		}
	}
	return p, nil
}

// ApplyAbandonReservation writes the plan in the release's transaction (chain.AbandonProver). Only rows that are the owner's (reserved to it, or claimed under
// its own intent q.IntentID) or available are touched; a row another owner holds, already spent or quarantined, is left alone. Never `available`: that would hand a coin S spent, or one the zone still
// holds for the owner's intent, to the next payment.
func (a *Adapter) ApplyAbandonReservation(ctx context.Context, tx pgx.Tx, q chain.AbandonQuery, e chain.AbandonEvidence, p chain.AbandonPlan, changeID string) error {
	for _, in := range p.Inputs {
		txid, vout, ok := splitOutpoint(in.Outpoint)
		if !ok {
			return fmt.Errorf("btc: bad outpoint %q", in.Outpoint)
		}
		var status, okind, oid string
		err := tx.QueryRow(ctx, `SELECT status, COALESCE(owner_kind,''), COALESCE(owner_id,'') FROM btc_utxos WHERE chain=$1 AND txid=$2 AND vout=$3 FOR UPDATE`,
			a.cfg.Chain, txid, vout).Scan(&status, &okind, &oid)
		if errors.Is(err, pgx.ErrNoRows) {
			continue
		}
		if err != nil {
			return err
		}
		// the owner's: reserved to it, or held under its OWN intent (claimed/<q.IntentID>: an input of an earlier version, freed and held by HoldClaimed).
		// Never a row claimed under another intent.
		mine := status == "available" || (status == "reserved" && okind == q.OwnerKind && oid == q.OwnerID) ||
			(status == "reserved" && q.IntentID != "" && okind == OwnerKindClaimed && oid == q.IntentID)
		if !mine {
			continue
		}
		switch in.Action {
		case chain.AbandonSpentForeign:
			id, err := a.openDiff(ctx, tx, in.Outpoint, sighting{kind: "abandon_spent", source: diffSourceAbandon,
				detail:  fmt.Sprintf("spent by %s, a transaction of no owner of ours (the abandon of %s %s, change %s)", in.Spender, q.OwnerKind, q.OwnerID, changeID),
				foundBy: q.OwnerKind + " " + q.OwnerID}, true)
			if err != nil {
				return err
			}
			if err := a.quarantineRow(ctx, tx, txid, vout, id); err != nil {
				return err
			}
		case chain.AbandonSpentOurs:
			if _, err := tx.Exec(ctx, `UPDATE btc_utxos SET status='spent', updated_at=now() WHERE chain=$1 AND txid=$2 AND vout=$3`, a.cfg.Chain, txid, vout); err != nil {
				return err
			}
		case chain.AbandonClaimed:
			if q.IntentID == "" {
				return fmt.Errorf("btc: the abandon of %s %s has no intent to hold %s under", q.OwnerKind, q.OwnerID, in.Outpoint)
			}
			// a row already held under the intent is left as it is (no updated_at refresh of a reserved row that keeps its owner: releaseUnspentSince)
			if _, err := tx.Exec(ctx, `UPDATE btc_utxos SET status='reserved', owner_kind=$4, owner_id=$5, updated_at=now() WHERE chain=$1 AND txid=$2 AND vout=$3
				AND NOT (status='reserved' AND owner_kind IS NOT DISTINCT FROM $4 AND owner_id IS NOT DISTINCT FROM $5)`,
				a.cfg.Chain, txid, vout, OwnerKindClaimed, q.IntentID); err != nil {
				return err
			}
		default:
			return fmt.Errorf("btc: unknown abandon action %q", in.Action)
		}
	}
	return nil
}
