package btce2e

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/ws4charlie/quorum-vault/internal/chain/btc"
	"github.com/ws4charlie/quorum-vault/internal/signjob"
)

// The anchor rule end to end (VB3, docs/runbooks/btc-anchor-rule.md). The drift is real on the chain: a hot output of an unconfirmed transaction of the
// node's wallet is in the books (as a row written for an output that never confirmed). The withdrawal spends it and a deep hot output, and is signed and
// broadcast. Then the wallet replaces its transaction (RBF), which takes our transaction out of the mempool, and the replacement is mined: the
// output is gone from the chain for good, and the outcome of the withdrawal is consumed.
//
// Anchor rule on: the deep output is the anchor; the gone input is quarantined, a free output takes its place under the same intent, and the withdrawal
// pays. Off: the same drift parks the withdrawal as a possible key compromise (the test of the change). Either way, a transaction for the same intent
// that spends none of its inputs is refused by the zone.

type anchorDrift struct {
	s      *system
	w      wd
	dest   string
	gone   string // the drifted outpoint
	anchor string // the deep hot output the withdrawal took (its anchor when the rule is on)
	free   string // a later hot output, free for a replacement
	spare  string // a large hot output no attempt of the withdrawal touches
}

func outpointOf(txid string, vout int) string { return fmt.Sprintf("%s:%d", txid, vout) }

func (s *system) newestHot() string {
	s.t.Helper()
	var txid string
	var vout int
	if err := s.pool.QueryRow(s.ctx, `SELECT txid, vout FROM btc_utxos WHERE chain=$1 AND NOT deposit AND NOT cold ORDER BY created_at DESC LIMIT 1`, s.chain).Scan(&txid, &vout); err != nil {
		s.t.Fatal(err)
	}
	return outpointOf(txid, vout)
}

// walletPayment sends a transaction of the node's wallet that spends from (an output of the wallet worth fromValue), paying pay and fee, the rest
// back to the wallet; it signals replacement. It returns the transaction.
func (s *system) walletPayment(pay map[string]int64, fee int64, from map[string]any, fromValue int64) string {
	s.t.Helper()
	outs := map[string]string{}
	sum := int64(0)
	for a, v := range pay {
		outs[a] = btcAmount(v)
		sum += v
	}
	if rest := fromValue - sum - fee; rest > 0 {
		outs[s.node.fresh()] = btcAmount(rest)
	}
	var unsigned, txid string
	var signed struct {
		Hex      string `json:"hex"`
		Complete bool   `json:"complete"`
	}
	if err := s.node.w.Call(s.ctx, &unsigned, "createrawtransaction", []map[string]any{from}, outs, 0, true); err != nil {
		s.t.Fatal(err)
	}
	if err := s.node.w.Call(s.ctx, &signed, "signrawtransactionwithwallet", unsigned); err != nil || !signed.Complete {
		s.t.Fatalf("sign: %v (complete %v)", err, signed.Complete)
	}
	if err := s.node.w.Call(s.ctx, &txid, "sendrawtransaction", signed.Hex); err != nil {
		s.t.Fatal(err)
	}
	return txid
}

func anchorDriftRun(t *testing.T, anchorMode bool) *anchorDrift {
	return anchorDriftRunWith(t, opts{anchorMode: anchorMode, noEstimate: true}, nil)
}

// anchorDriftRunWith is anchorDriftRun with the system's opts, and beforeReplace run once the first attempt is broadcast, before the wallet replaces its
// payment (the parked-resolution e2e marks the generation compromised in the cosigner there).
func anchorDriftRunWith(t *testing.T, o opts, beforeReplace func(*anchorDrift)) *anchorDrift {
	s := withdrawalSystem(t, o, 4_000_000, 10_000_000)
	anchorMode := o.anchorMode
	d := &anchorDrift{s: s, dest: s.node.fresh()}
	d.anchor = s.newestHot()
	s.fundHot(4_000_000)
	d.free = s.newestHot()
	s.fundHot(10_000_000)
	d.spare = s.newestHot()

	// One confirmed output of the wallet, and a payment of 2,000,000 sats from it to the hot address that is never mined.
	var utxos []struct {
		TxID   string      `json:"txid"`
		Vout   int         `json:"vout"`
		Amount json.Number `json:"amount"`
	}
	if err := s.node.w.Call(s.ctx, &utxos, "listunspent", 1); err != nil {
		t.Fatal(err)
	}
	var from map[string]any
	var fromValue int64
	for _, u := range utxos {
		v, err := btc.Sats(u.Amount.String())
		if err == nil && v.Int64() >= 50_000_000 {
			from, fromValue = map[string]any{"txid": u.TxID, "vout": u.Vout}, v.Int64()
			break
		}
	}
	if from == nil {
		t.Fatal("the wallet has no output of 0.5 BTC")
	}
	ptx := s.walletPayment(map[string]int64{s.hotAddr: 2_000_000}, 2_000, from, fromValue)
	var raw struct {
		Vout []struct {
			N            int `json:"n"`
			ScriptPubKey struct {
				Address string `json:"address"`
			} `json:"scriptPubKey"`
		} `json:"vout"`
	}
	if err := s.node.root.Call(s.ctx, &raw, "getrawtransaction", ptx, true); err != nil {
		t.Fatal(err)
	}
	vout := -1
	for _, o := range raw.Vout {
		if o.ScriptPubKey.Address == s.hotAddr {
			vout = o.N
		}
	}
	var part, path string
	if err := s.pool.QueryRow(s.ctx, `SELECT partition_id, path FROM btc_utxos WHERE chain=$1 AND NOT deposit AND NOT cold LIMIT 1`, s.chain).Scan(&part, &path); err != nil {
		t.Fatal(err)
	}
	if _, err := s.pool.Exec(s.ctx, `INSERT INTO btc_utxos (chain, txid, vout, value, partition_id, path, created_at) VALUES ($1,$2,$3,2000000,$4,$5, now() - interval '1 day')`,
		s.chain, ptx, vout, part, path); err != nil {
		t.Fatal(err)
	}
	d.gone = outpointOf(ptx, vout)

	// The withdrawal takes the drifted output (the oldest row) and the deep one, is signed and broadcast; its transaction is a child of the wallet's.
	d.w = s.withdraw("ini", "k1", "c1", d.dest, 5_000_000)
	s.waitWd(d.w.ID, "broadcast", 90*time.Second)
	ins := d.attemptInputs(1)
	if len(ins) != 2 || !(ins[0] == d.gone || ins[1] == d.gone) || !(ins[0] == d.anchor || ins[1] == d.anchor) {
		t.Fatalf("the first attempt spends %v, want %s and %s", ins, d.gone, d.anchor)
	}
	if anchorMode && ins[0] != d.anchor {
		t.Fatalf("the anchor %s is not input 0 of %v", d.anchor, ins)
	}

	if beforeReplace != nil {
		beforeReplace(d)
	}
	// The wallet replaces its payment: the hot output never existed on the chain, and our transaction leaves the mempool.
	s.walletPayment(map[string]int64{s.node.fresh(): fromValue - 200_000}, 200_000, from, fromValue)
	s.node.mine(1, "")
	return d
}

// attemptInputs is the inputs of the withdrawal's n-th attempt (by creation), in order, as outpoints.
func (d *anchorDrift) attemptInputs(n int) []string {
	d.s.t.Helper()
	var raw []byte
	if err := d.s.pool.QueryRow(d.s.ctx, `SELECT payload FROM btc_attempts WHERE chain=$1 AND owner_kind='withdrawal' AND owner_id=$2 AND kind='send'
		ORDER BY created_at, txid OFFSET $3 LIMIT 1`, d.s.chain, d.w.ID, n-1).Scan(&raw); err != nil {
		d.s.t.Fatalf("attempt %d: %v", n, err)
	}
	p, err := btc.DecodePayload(raw)
	if err != nil {
		d.s.t.Fatal(err)
	}
	var out []string
	for _, in := range p.Inputs {
		out = append(out, outpointOf(in.TxID, int(in.Vout)))
	}
	return out
}

// disjointRefused enqueues a transaction for the withdrawal's intent (its approvals copied) that spends only the spare output, and returns the zone's
// reason for refusing it.
func (d *anchorDrift) disjointRefused() string {
	s := d.s
	s.t.Helper()
	first := "wd:" + d.w.ID + ":a1"
	var j signjob.Job
	var appr []byte
	if err := s.pool.QueryRow(s.ctx, `SELECT partition_id, key_ref, chain, intent, approvals FROM sign_jobs WHERE id=$1`, first).Scan(&j.PartitionID, &j.KeyRef, &j.Chain, &j.Intent, &appr); err != nil {
		s.t.Fatal(err)
	}
	if err := json.Unmarshal(appr, &j.Approvals); err != nil {
		s.t.Fatal(err)
	}
	txid, vs, _ := strings.Cut(d.spare, ":")
	var vout uint32
	fmt.Sscan(vs, &vout)
	p := btc.Payload{Version: btc.PayloadVersion, AnchorRule: true,
		Inputs:  []btc.PayloadInput{{TxID: txid, Vout: vout, Value: 10_000_000, Path: []uint32{1, 0}, Sequence: btc.SequenceRBF}},
		Outputs: []btc.PayloadOutput{{Address: d.dest, Value: 5_000_000}, {Address: s.hotAddr, Value: 4_997_000}}}
	built, err := btc.BuildUnsigned(p, s.acct)
	if err != nil {
		s.t.Fatal(err)
	}
	j.ID, j.Digest, j.Payload = "wd:"+d.w.ID+":disjoint", built.Digests[0], mustJSON(p)
	tx, err := s.pool.Begin(s.ctx)
	if err != nil {
		s.t.Fatal(err)
	}
	if err := signjob.Enqueue(s.ctx, tx, j); err != nil {
		s.t.Fatal(err)
	}
	if err := tx.Commit(s.ctx); err != nil {
		s.t.Fatal(err)
	}
	var status, reason string
	s.waitFor(60*time.Second, "the zone decides the disjoint transaction", func() bool {
		return s.pool.QueryRow(s.ctx, `SELECT status, COALESCE(reject_reason,'') FROM sign_jobs WHERE id=$1`, j.ID).Scan(&status, &reason) == nil &&
			(status == signjob.StatusDone || status == signjob.StatusRejected || status == signjob.StatusFailed)
	})
	if status != "rejected" {
		s.t.Fatalf("the disjoint transaction is %s (%s)", status, reason)
	}
	return reason
}

// Anchor rule on: the gone input is replaced and the withdrawal pays; a disjoint transaction for its intent is refused.
func TestRecoveryAnchorReplacesAGoneInputAndPays(t *testing.T) {
	d := anchorDriftRun(t, true)
	s := d.s
	deadline := time.Now().Add(90 * time.Second)
	for s.count(`SELECT count(*) FROM btc_attempts WHERE chain=$1 AND owner_id=$2 AND kind='send' AND broadcast_at IS NOT NULL`, s.chain, d.w.ID) < 2 {
		if time.Now().After(deadline) {
			t.Fatalf("no replacement was broadcast in 90s:\n%s", d.state())
		}
		time.Sleep(500 * time.Millisecond)
	}
	ins := d.attemptInputs(2)
	if len(ins) != 2 || ins[0] != d.anchor || ins[1] != d.free {
		t.Fatalf("the replacement spends %v, want the anchor %s then the free output %s", ins, d.anchor, d.free)
	}
	s.node.mine(2, "")
	s.waitWd(d.w.ID, "confirmed", 90*time.Second)
	if r := s.received(d.dest, 1); r != 5_000_000 {
		t.Fatalf("received %d", r)
	}
	if st := s.count(`SELECT count(*) FROM btc_utxos WHERE chain=$1 AND txid || ':' || vout = $2 AND status=$3`, s.chain, d.gone, btc.StatusQuarantined); st != 1 {
		t.Fatalf("the gone output %s is not quarantined", d.gone)
	}
	if want := fmt.Sprintf("ALERT: BTC books vs chain drift: %s (withdrawal %s): missing; replaced under the anchor rule", d.gone, d.w.ID); !s.workerLogHas(want) {
		t.Fatalf("no %q in the worker log", want)
	}
	if s.workerLogHas("possible key compromise") {
		t.Fatal("the drift was reported as a possible key compromise")
	}
	if r := d.disjointRefused(); !strings.Contains(r, "replay_anchor") {
		t.Fatalf("the disjoint transaction was refused with %q, want replay_anchor", r)
	}
}

// Anchor rule off (as before the change): the same drift parks the withdrawal, and nothing is paid.
func TestRecoveryAnchorOffTheSameDriftParks(t *testing.T) {
	d := anchorDriftRun(t, false)
	s := d.s
	s.waitFor(90*time.Second, "the withdrawal is parked", func() bool { return strings.HasPrefix(s.getWd(d.w.ID).Reason, "parked:") })
	if !s.workerLogHas("possible key compromise or books vs chain drift") {
		t.Fatal("no ALERT")
	}
	if s.received(d.dest, 0) != 0 {
		t.Fatal("something was paid")
	}
	if r := d.disjointRefused(); !strings.Contains(r, "replay_nonce_changed") {
		t.Fatalf("the disjoint transaction was refused with %q, want replay_nonce_changed", r)
	}
}

// state is the withdrawal's attempts, jobs and status, for a failure message.
func (d *anchorDrift) state() string {
	s := d.s
	var b strings.Builder
	w := s.getWd(d.w.ID)
	fmt.Fprintf(&b, "withdrawal %s %s %q\n", w.ID, w.Status, w.Reason)
	for _, r := range d.rows(`SELECT txid, kind, fee, COALESCE(broadcast_at::text,'-'), payload::text FROM btc_attempts WHERE owner_id=$1 ORDER BY created_at`, d.w.ID) {
		fmt.Fprintf(&b, "attempt %v\n", r)
	}
	for _, r := range d.rows(`SELECT id, status, COALESCE(reject_reason,'') FROM sign_jobs WHERE id LIKE $1 ORDER BY created_at, id`, "wd:"+d.w.ID+"%") {
		fmt.Fprintf(&b, "job %v\n", r)
	}
	if it := s.tc.GetWorkflowHistory(s.ctx, d.w.ID, "", false, 0); it != nil {
		var evs []string
		for it.HasNext() {
			e, err := it.Next()
			if err != nil {
				evs = append(evs, err.Error())
				break
			}
			line := e.GetEventType().String()
			if a := e.GetActivityTaskScheduledEventAttributes(); a != nil {
				line += " " + a.GetActivityType().GetName()
			}
			if c := e.GetActivityTaskCompletedEventAttributes(); c != nil {
				for _, pl := range c.GetResult().GetPayloads() {
					if r := string(pl.GetData()); len(r) < 200 {
						line += " " + r
					}
				}
			}
			if f := e.GetActivityTaskFailedEventAttributes(); f != nil {
				line += " " + f.GetFailure().GetMessage()
			}
			if f := e.GetWorkflowTaskFailedEventAttributes(); f != nil {
				line += " " + f.GetFailure().GetMessage()
			}
			evs = append(evs, line)
		}
		var keep []string
		for _, e := range evs { // the activities and timers, not the workflow tasks
			if !strings.HasPrefix(e, "WorkflowTask") && !strings.HasPrefix(e, "ActivityTaskStarted") {
				keep = append(keep, e)
			}
		}
		evs = keep
		if len(evs) > 60 {
			evs = evs[len(evs)-60:]
		}
		fmt.Fprintf(&b, "history (last %d):\n  %s\n", len(evs), strings.Join(evs, "\n  "))
	}
	for _, r := range d.rows(`SELECT txid || ':' || vout, status, COALESCE(owner_kind,''), COALESCE(owner_id,'') FROM btc_utxos WHERE chain=$1 AND NOT deposit ORDER BY created_at`, s.chain) {
		fmt.Fprintf(&b, "utxo %v\n", r)
	}
	return b.String()
}

func (d *anchorDrift) rows(q string, args ...any) [][]any {
	rs, err := d.s.pool.Query(d.s.ctx, q, args...)
	if err != nil {
		return [][]any{{err.Error()}}
	}
	defer rs.Close()
	var out [][]any
	for rs.Next() {
		v, _ := rs.Values()
		out = append(out, v)
	}
	return out
}
