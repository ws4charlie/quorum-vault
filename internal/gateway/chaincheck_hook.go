package gateway

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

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
//   - A cancel (intent kind "cancel": K, K2, K' and the release cancel R) is exempt, never asked of the node (VB4b-fix0): on a cosigner that never
//     recorded the claim (CosignerFreeCancel) its inputs are new claims there; R's anchor is already spent on chain, so the node would answer missing
//     for ever and close the VB3b exit; and a node that is down must not block an emergency cancel. A cancel pays only the zone's own shard. An
//     emergency drain is not exempt.
//
// Mode observe logs and counts every result and never refuses, for any reason. Mode enforce:
//   - value_mismatch and script_mismatch: refused at once (ReasonChainCheck).
//   - missing and too_few_confirmations: a retry while the outpoint's lag_grace runs (a party's node one block behind gives exactly these for a good
//     coin, and a cosigner's refusal after the gateway reserved would drop the version and leave held coins), refused after it.
//   - chain_unavailable (down, slow, in initial block download, on another network) and chain_recheck: a retry with an ALERT.

// ErrChainCheckRetry marks a decision the zone chain check could not make now (mode enforce): the party's node could not answer, or an input became
// a first claim after the check ran. It is a retry, never a refusal: the gateway leaves the job to its lease, a cosigner answers unavailable.
var ErrChainCheckRetry = errors.New("zone chain check: decide again later")

// SetChainCheck installs this party's zone chain check (nil: none, as mode off). The gateway and every cosigner install their own (one per party, each
// with its own node); a decider rebuilt by a shard reload gets the same one.
func (d *Decider) SetChainCheck(o *chaincheck.Observer) { d.chainCheck = o }

// chainPre is the check of one job's inputs made before the guard transaction.
type chainPre struct {
	obs    *chaincheck.Observer
	cancel bool // a cancel: every first claim is exempt, nothing was asked

	inputs  map[string]chaincheck.Input  // every input of the job, by claim ("txid:vout")
	results map[string]chaincheck.Result // the inputs nobody held at the snapshot, asked of the node
}

// chainInputsCodec gives the check's view of a job's inputs: the outpoint, the pinned value and the script of the input's own key path.
type chainInputsCodec interface {
	ChainInputs(u chain.UnsignedTx) ([]chaincheck.Input, error)
}

// chainPrecheck runs before guard.Do: nil when the check is off or the chain is not Bitcoin.
func (d *Decider) chainPrecheck(ctx context.Context, cc *ChainConfig, codec ChainCodec, u chain.UnsignedTx, kind string) (*chainPre, error) {
	o := d.chainCheck
	if !o.Active() || cc.Family != FamilyBTC {
		return nil, nil
	}
	if kind == "cancel" {
		return &chainPre{obs: o, cancel: true}, nil // exempt: nothing is built or asked of the node
	}
	ic, ok := codec.(chainInputsCodec)
	if !ok {
		if !o.Enforce() {
			o.Log().Warn("zone chain check: the codec gives no inputs, not checked (observe: not refused)", "chain", cc.Name)
			return nil, nil
		}
		return nil, fmt.Errorf("%w: the codec of chain %q gives no inputs", ErrChainCheckRetry, cc.Name)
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
// owner is the intent: the lag clock of an outpoint is that intent's (chaincheck.Observer.RecordFor).
func (d *Decider) chainDecide(ctx context.Context, gt *GuardTx, pre *chainPre, rel *Release, job, owner string) error {
	if pre == nil || len(rel.NewClaims) == 0 {
		return nil
	}
	if pre.cancel {
		used := make([]chaincheck.Result, len(rel.NewClaims))
		for i, c := range rel.NewClaims {
			in := chaincheck.Input{Txid: c}
			if k := strings.LastIndexByte(c, ':'); k > 0 {
				if v, err := strconv.ParseUint(c[k+1:], 10, 32); err == nil {
					in = chaincheck.Input{Txid: c[:k], Vout: uint32(v)}
				}
			}
			used[i] = chaincheck.Result{Input: in, Reason: chaincheck.ResultExempt, Err: chaincheck.Exempt}
		}
		pre.obs.RecordFor(job, owner, used)
		return nil
	}
	var used []chaincheck.Result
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
			// a first claim now, held (or exempt) at the snapshot: never asked of the node
			used = append(used, chaincheck.Result{Input: in, Reason: chaincheck.ChainRecheck,
				Err: fmt.Errorf("%s became a first claim after the check ran", c)})
			continue
		}
		used = append(used, r)
	}
	used = pre.obs.RecordFor(job, owner, used)
	if !pre.obs.Enforce() {
		return nil // observe never refuses, for any reason
	}
	var retry []string
	for _, r := range used {
		switch {
		case r.Reason == chaincheck.ResultOK || r.Reason == chaincheck.ResultExempt:
		case r.Pending:
			retry = append(retry, fmt.Sprintf("%s: %s until %s: %v", r.Input.Outpoint(), r.Reason, r.FinalAt.UTC().Format(time.RFC3339), r.Err))
		case r.Reason == chaincheck.ChainUnavailable || r.Reason == chaincheck.ChainRecheck:
			retry = append(retry, fmt.Sprintf("%s: %s: %v", r.Input.Outpoint(), r.Reason, r.Err))
		default:
			return reject(ReasonChainCheck, "%s: %v", r.Reason, r.Err) // a final mismatch: refused, whatever else the other inputs say
		}
	}
	if len(retry) > 0 {
		return fmt.Errorf("%w: %s", ErrChainCheckRetry, strings.Join(retry, "; "))
	}
	return nil
}

// ChainRecheck is the result of an input that became a first claim between the check and the guard transaction.
const ChainRecheck = string(chaincheck.ChainRecheck)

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
