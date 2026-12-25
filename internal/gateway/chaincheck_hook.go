package gateway

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/btcsuite/btcd/btcutil"

	"github.com/ws4charlie/quorum-vault/internal/chain"
	"github.com/ws4charlie/quorum-vault/internal/gateway/chaincheck"
)

// The zone chain check in the decider (VB4b, design VB §2; docs/runbooks/btc-zone-chain-check.md). Before a party claims a Bitcoin outpoint for the
// first time it asks its OWN node whether the output exists in a block with the pinned value and script and enough confirmations.
//
//   - No call to the node runs inside the guard transaction: replay and admit hold the chain's lock there, and a slow node would stall every other
//     decision of the chain. chainPrecheck runs before guard.Do: it reads which inputs nobody holds (outside the lock, a snapshot) and asks the node
//     about those. chainDecide runs inside, after replay, with the results.
//   - Only a first claim is judged: an input this decision newly claims (Release.NewClaims). That is an input of a new intent nobody holds, an input
//     that newly joins an anchored intent, and a released claim (VB3b Z1/Z3) another intent takes over. A retry, another signature of the same
//     transaction, or a replacement spending inputs the intent already holds is not judged again: an earlier version of the intent may have spent
//     them on chain already.
//   - The snapshot may be stale by the time the lock is held. Inside, only results for inputs that really are first claims there are used. An input
//     that became a first claim after the snapshot has no result: in enforce that is a retryable refusal (chain_recheck), never a signature of an
//     unchecked input; in observe it is logged.
//   - The change of the zone's own signed CPFP parent (signed_parents, vout = its change) is exempt: it is not in a block yet, and the zone signed the
//     transaction that creates it.
//
// Mode observe logs and counts every result and never refuses. Mode enforce refuses a mismatch (missing, value_mismatch, script_mismatch,
// too_few_confirmations) with ReasonChainCheck, and a node that cannot answer (chain_unavailable: down, slow, in initial block download, on another
// network) as a retryable error with an ALERT.

// ErrChainCheckRetry marks a decision the zone chain check could not make now (mode enforce): the party's node could not answer, or an input became
// a first claim after the check ran. It is a retry, never a refusal: the gateway leaves the job to its lease, a cosigner answers unavailable.
var ErrChainCheckRetry = errors.New("zone chain check: decide again later")

// SetChainCheck installs this party's zone chain check (nil: none, as mode off). The gateway and every cosigner install their own (one per party, each
// with its own node); a decider rebuilt by a shard reload gets the same one.
func (d *Decider) SetChainCheck(o *chaincheck.Observer) { d.chainCheck = o }

// chainPre is the check of one job's inputs made before the guard transaction.
type chainPre struct {
	obs     *chaincheck.Observer
	inputs  map[string]chaincheck.Input  // every input of the job, by claim ("txid:vout")
	results map[string]chaincheck.Result // the inputs nobody held at the snapshot, asked of the node
}

// chainInputsCodec gives the check's view of a job's inputs: the outpoint, the pinned value and the script of the input's own key path.
type chainInputsCodec interface {
	ChainInputs(u chain.UnsignedTx) ([]chaincheck.Input, error)
}

// chainPrecheck runs before guard.Do: nil when the check is off or the chain is not Bitcoin.
func (d *Decider) chainPrecheck(ctx context.Context, cc *ChainConfig, codec ChainCodec, u chain.UnsignedTx) (*chainPre, error) {
	o := d.chainCheck
	if !o.Active() || cc.Family != FamilyBTC {
		return nil, nil
	}
	ic, ok := codec.(chainInputsCodec)
	if !ok {
		return nil, fmt.Errorf("zone chain check: the codec of chain %q gives no inputs", cc.Name)
	}
	ins, err := ic.ChainInputs(u)
	if err != nil {
		return nil, reject(ReasonTx, "%v", err)
	}
	pre := &chainPre{obs: o, inputs: map[string]chaincheck.Input{}, results: map[string]chaincheck.Result{}}
	claims := make([]string, len(ins))
	for i, in := range ins {
		claims[i] = in.Outpoint()
		pre.inputs[claims[i]] = in
	}
	free, parents, err := d.guard.chainSnapshot(ctx, cc.Name, claims)
	if err != nil {
		return nil, err
	}
	var ask []chaincheck.Input
	for _, in := range ins {
		if !free[in.Outpoint()] {
			continue
		}
		if v, ok := parents[in.Txid]; ok && v == in.Vout {
			in.OwnSignedParent = true
		}
		ask = append(ask, in)
	}
	for _, r := range o.Evaluate(ctx, ask) {
		pre.results[r.Input.Outpoint()] = r
	}
	if chainCheckAfterPrecheck != nil {
		chainCheckAfterPrecheck()
	}
	return pre, nil
}

// chainCheckAfterPrecheck runs between the check and the guard transaction (tests: a claim that changes in between). Nil outside tests.
var chainCheckAfterPrecheck func()

// chainDecide runs inside the guard transaction, after replay set rel.NewClaims: it judges the first claims with the results of chainPrecheck.
func (d *Decider) chainDecide(ctx context.Context, gt *GuardTx, pre *chainPre, rel *Release, job string) error {
	if pre == nil || len(rel.NewClaims) == 0 {
		return nil
	}
	enforce := pre.obs.Enforce()
	var used []chaincheck.Result
	var late []string
	for _, c := range rel.NewClaims {
		in, known := pre.inputs[c]
		if !known {
			return fmt.Errorf("zone chain check: claim %s is not an input of the job", c) // cannot happen: the claims are the inputs
		}
		// The exemption is read again under the lock: a parent recorded after the snapshot exempts its change too.
		if p, err := gt.Parent(ctx, in.Txid); err != nil {
			return err
		} else if p != nil && p.ChangeVout == in.Vout {
			in.OwnSignedParent = true
			used = append(used, chaincheck.Result{Input: in, Reason: chaincheck.ResultExempt, Err: chaincheck.Exempt})
			continue
		}
		r, ok := pre.results[c]
		if !ok || r.Input.OwnSignedParent {
			late = append(late, c) // a first claim now, held (or exempt) at the snapshot: never asked of the node
			continue
		}
		used = append(used, r)
	}
	pre.obs.Record(job, used)
	if len(late) > 0 && !enforce {
		pre.obs.Log().Warn("zone chain check: inputs became first claims after the check ran and were not checked (observe: not refused)", "job", job, "claims", late)
	}
	if !enforce {
		return nil
	}
	var unavailable error
	for _, r := range used {
		switch r.Reason {
		case chaincheck.ResultOK, chaincheck.ResultExempt:
		case chaincheck.ChainUnavailable:
			if unavailable == nil {
				unavailable = r.Err
			}
		default:
			return reject(ReasonChainCheck, "%s: %v", r.Reason, r.Err) // a mismatch: refused, whatever else the other inputs say
		}
	}
	if unavailable != nil {
		return fmt.Errorf("%w: %s: %v", ErrChainCheckRetry, chaincheck.ChainUnavailable, unavailable)
	}
	if len(late) > 0 {
		pre.obs.Log().Warn("zone chain check: inputs became first claims after the check ran (enforce: retry)", "job", job, "claims", late)
		return fmt.Errorf("%w: %s: %s became first claims after the check ran: the job is decided again", ErrChainCheckRetry, ChainRecheck, strings.Join(late, ", "))
	}
	return nil
}

// ChainRecheck is the text of the retry of an input that became a first claim between the check and the guard transaction.
const ChainRecheck = "chain_recheck"

// chainSnapshot reads, outside the guard's lock, which of claims nobody holds on chain (no claim row, or a released one) and the change outputs of
// the zone's own signed parents among their transactions (txid -> change vout). A snapshot: chainDecide judges again under the lock.
func (g *Guard) chainSnapshot(ctx context.Context, chainName string, claims []string) (map[string]bool, map[string]uint32, error) {
	free := make(map[string]bool, len(claims))
	for _, c := range claims {
		free[c] = true
	}
	rows, err := g.pool.Query(ctx, `SELECT claim FROM exclusive_claims WHERE chain=$1 AND claim = ANY($2) AND kind <> $3`, chainName, claims, ClaimReleased)
	if err != nil {
		return nil, nil, err
	}
	for rows.Next() {
		var c string
		if err := rows.Scan(&c); err != nil {
			rows.Close()
			return nil, nil, err
		}
		free[c] = false
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	txids := make([]string, 0, len(claims))
	for _, c := range claims {
		txid, _, _ := strings.Cut(c, ":")
		txids = append(txids, txid)
	}
	parents := map[string]uint32{}
	prow, err := g.pool.Query(ctx, `SELECT txid, change_vout FROM signed_parents WHERE chain=$1 AND txid = ANY($2)`, chainName, txids)
	if err != nil {
		return nil, nil, err
	}
	defer prow.Close()
	for prow.Next() {
		var txid string
		var vout int32
		if err := prow.Scan(&txid, &vout); err != nil {
			return nil, nil, err
		}
		parents[txid] = uint32(vout)
	}
	return free, parents, prow.Err()
}

// ChainInputs implements chainInputsCodec: each input's outpoint, pinned value and the P2WPKH script of the key the zone derives for it (the key
// Verify checked), input 0 the anchor when the payload asks for the anchor rule.
func (c *BTCCodec) ChainInputs(u chain.UnsignedTx) ([]chaincheck.Input, error) {
	pr, err := c.Verifier.Parse(u)
	if err != nil {
		return nil, fmt.Errorf("zone chain check: %w", err)
	}
	out := make([]chaincheck.Input, len(pr.Payload.Inputs))
	for i, in := range pr.Payload.Inputs {
		script := append([]byte{0x00, 0x14}, btcutil.Hash160(pr.Built.Pubs[i])...) // OP_0 <20-byte key hash>
		out[i] = chaincheck.Input{Txid: in.TxID, Vout: in.Vout, ValueSats: in.Value, Script: script, Anchor: pr.Payload.AnchorRule && i == 0}
	}
	return out, nil
}
