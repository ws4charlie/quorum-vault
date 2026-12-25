package btce2e

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/ws4charlie/quorum-vault/internal/chain/btc"
)

// VB3b S1 end to end, on a consolidation (a sweep, a consolidation and a drain take the same path: their amount is the sum of their inputs). The
// drift is real on the chain, as in the withdrawal's anchor test: a hot output of an unconfirmed transaction of the node's wallet is in the books.
// The anchored consolidation spends it and deep hot outputs, is signed and broadcast; then the wallet replaces its transaction and the replacement is
// mined: the output is gone for good, the anchor is unspent. The consolidation is not parked: the gone input is quarantined, the consolidation is
// cancelled without it (the anchor and the good inputs back to the shard), the real zone signs the cancel (an anchored cancel may leave out a gone
// input), it is mined, and the consolidation settles with it. No "possible key compromise"; the books balance.
//
// (A sweep's deposit input cannot be made to vanish this way without a ledger credit for a deposit that never was, and an outside spend through the
// zone leaves the cosigner holding the input claimed, so the sweep is refused before it is broadcast.)
func TestConsolidateAnchoredGoneInputIsCancelledWithoutIt(t *testing.T) {
	s := consolidateSystem(t, opts{consolidateAbove: 6, anchorMode: true})
	s.fundHotOutputs(repeat(100_000, 6)...) // at the threshold: nothing is planned yet

	// A wallet payment of 50,000 sats to the hot address that is never mined, recorded in the books (the smallest output, so it is consolidated).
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
		if v, err := btc.Sats(u.Amount.String()); err == nil && v.Int64() >= 50_000_000 {
			from, fromValue = map[string]any{"txid": u.TxID, "vout": u.Vout}, v.Int64()
			break
		}
	}
	if from == nil {
		t.Fatal("the wallet has no output of 0.5 BTC")
	}
	ptx := s.walletPayment(map[string]int64{s.hotAddr: 50_000}, 2_000, from, fromValue)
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
	if _, err := s.pool.Exec(s.ctx, `INSERT INTO btc_utxos (chain, txid, vout, value, partition_id, path, created_at) VALUES ($1,$2,$3,50000,$4,$5, now() - interval '1 day')`,
		s.chain, ptx, vout, part, path); err != nil {
		t.Fatal(err)
	}
	gone := outpointOf(ptx, vout)

	s.waitFor(120*time.Second, "the consolidation is broadcast", func() bool {
		return s.count(`SELECT count(*) FROM btc_attempts WHERE chain=$1 AND owner_kind='consolidate' AND kind='send' AND broadcast_at IS NOT NULL`, s.chain) == 1
	})
	var id string
	var sraw []byte
	if err := s.pool.QueryRow(s.ctx, `SELECT owner_id, payload FROM btc_attempts WHERE chain=$1 AND owner_kind='consolidate' AND kind='send'`, s.chain).Scan(&id, &sraw); err != nil {
		t.Fatal(err)
	}
	p, err := btc.DecodePayload(sraw)
	if err != nil {
		t.Fatal(err)
	}
	var ins []string
	for _, in := range p.Inputs {
		ins = append(ins, outpointOf(in.TxID, int(in.Vout)))
	}
	if !p.AnchorRule || len(ins) < 2 || ins[0] == gone || !contains(ins, gone) {
		t.Fatalf("the consolidation: anchor_rule %v, inputs %v, want the drifted %s among them, not first", p.AnchorRule, ins, gone)
	}

	// The wallet replaces its payment: the output never existed on the chain, and the consolidation leaves the mempool.
	s.walletPayment(map[string]int64{s.node.fresh(): fromValue - 200_000}, 200_000, from, fromValue)
	s.node.mine(1, "")
	s.untilConsolidations(1, 240*time.Second)

	c := s.consolidations()[0]
	var craw []byte
	if err := s.pool.QueryRow(s.ctx, `SELECT payload FROM btc_attempts WHERE chain=$1 AND owner_id=$2 AND kind='cancel' AND txid=$3 AND settled_at IS NOT NULL`, s.chain, id, c.Tx).Scan(&craw); err != nil {
		t.Fatalf("consolidation %+v did not settle with its cancel: %v", c, err)
	}
	cp, err := btc.DecodePayload(craw)
	if err != nil {
		t.Fatal(err)
	}
	var cins []string
	for _, in := range cp.Inputs {
		cins = append(cins, outpointOf(in.TxID, int(in.Vout)))
	}
	if len(cins) != len(ins)-1 || cins[0] != ins[0] || contains(cins, gone) {
		t.Fatalf("the cancel spends %v; want the consolidation's %v without %s, the anchor first", cins, ins, gone)
	}
	if n := s.count(`SELECT count(*) FROM btc_utxos WHERE chain=$1 AND txid || ':' || vout = $2 AND status=$3`, s.chain, gone, btc.StatusQuarantined); n != 1 {
		t.Fatalf("the gone output %s is not quarantined", gone)
	}
	if !s.workerLogHas("cancelling without it") {
		t.Fatal("no ALERT naming the cancel without the gone input")
	}
	if s.workerLogHas("possible key compromise") {
		t.Fatal("the drift was reported as a possible key compromise")
	}
	s.ledgerOK()
}

func contains(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}
