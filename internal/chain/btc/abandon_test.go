package btc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/ws4charlie/quorum-vault/internal/chain"
)

// PC2: the Bitcoin abandon proof against a node that serves blocks with their inputs. The owner's versions are a withdrawal's attempt (two inputs); a
// funding transaction per input is mined first.

// abEnv is a withdrawal w1 built (two inputs, its attempt recorded), the inputs' funding transactions mined.
type abEnv struct {
	*wEnv
	ctx  context.Context
	ins  []string // the attempt's inputs
	txid string   // the attempt
	raw  []byte
	q    chain.AbandonQuery
}

func newAbEnv(t *testing.T) *abEnv {
	e := &abEnv{wEnv: newWEnv(t), ctx: context.Background()}
	f1, f2 := e.fund(100_000), e.fund(100_000)
	u, err := e.build("w1", 150_000, true)
	if err != nil {
		t.Fatal(err)
	}
	e.raw = u.Payload
	e.txid = mustTxID(t, e.wEnv, u)
	for _, in := range e.payload(u).Inputs {
		e.ins = append(e.ins, opOf(in))
	}
	e.node.mineTx(Tx{Txid: f1}, Tx{Txid: f2}) // the funding transactions
	e.sync()
	e.q = chain.AbandonQuery{OwnerKind: "withdrawal", OwnerID: "w1", PartitionID: wPart, IntentID: "w1",
		Versions: []chain.AbandonVersion{{ID: "wd:w1:a1", Track: "wd:w1", Payloads: [][]byte{u.Payload, u.Payload}, MayExist: true}}}
	return e
}

// sync sets every mined transaction's confirmations from its block (the node's getrawtransaction answers from them).
func (e *abEnv) sync() {
	e.node.mu.Lock()
	defer e.node.mu.Unlock()
	tip := len(e.node.blocks) - 1
	for h, b := range e.node.blocks {
		for _, t := range b.Tx {
			e.node.txs[t.Txid] = int64(tip - h + 1)
		}
	}
}

// spend mines a transaction s that spends the outpoints, marks them spent, and buries it under more blocks.
func (e *abEnv) spend(s string, more int, ops ...string) {
	var vin []Vin
	for _, op := range ops {
		txid, vout, _ := splitOutpoint(op)
		vin = append(vin, Vin{Txid: txid, Vout: uint32(vout)})
		e.node.mu.Lock()
		e.node.spent[op] = true
		e.node.mu.Unlock()
	}
	e.node.mineTx(Tx{Txid: s, Vin: vin})
	for i := 0; i < more; i++ {
		e.node.mineTx()
	}
	e.sync()
}

func (e *abEnv) bury(n int) {
	for i := 0; i < n; i++ {
		e.node.mineTx()
	}
	e.sync()
}

func (e *abEnv) prove(t *testing.T) (chain.AbandonEvidence, error) {
	t.Helper()
	return e.a.ProveAbandon(e.ctx, e.q)
}

func depth(e *abEnv) int { return int(e.a.cfg.Confirmations) }

func TestAbandonProofBTC(t *testing.T) {
	t.Run("S at depth: named, of no owner of ours", func(t *testing.T) {
		e := newAbEnv(t)
		e.spend("s1", depth(e)-1, e.ins[0])
		ev, err := e.prove(t)
		if err != nil || ev.Spender != "s1" || ev.Consumed != e.ins[0] || ev.SpenderJob != "" || ev.Height == 0 || !strings.HasPrefix(ev.Block, "hash-") {
			t.Fatalf("%+v %v", ev, err)
		}
		if err := e.a.RecheckAbandon(e.ctx, e.q, ev); err != nil {
			t.Fatalf("recheck: %v", err)
		}
	})
	t.Run("S below depth: waits, then named", func(t *testing.T) {
		e := newAbEnv(t)
		e.spend("s1", depth(e)-2, e.ins[0])
		if _, err := e.prove(t); !errors.Is(err, chain.ErrAbandonWait) || !strings.Contains(err.Error(), fmt.Sprintf("%d of %d confirmations", depth(e)-1, depth(e))) {
			t.Fatalf("below depth: %v", err)
		}
		e.bury(1)
		if ev, err := e.prove(t); err != nil || ev.Spender != "s1" {
			t.Fatalf("%+v %v", ev, err)
		}
	})
	t.Run("the common input unspent: cancel, not abandon", func(t *testing.T) {
		e := newAbEnv(t)
		if _, err := e.prove(t); !errors.Is(err, chain.ErrAbandonCancel) {
			t.Fatalf("%v", err)
		}
	})
	t.Run("the funding transaction not in the chain: refused", func(t *testing.T) {
		e := newAbEnv(t)
		e.spend("s1", depth(e), e.ins[0])
		txid, _, _ := splitOutpoint(e.ins[0])
		delete(e.node.txs, txid)
		if _, err := e.prove(t); !errors.Is(err, chain.ErrAbandonRefused) || !strings.Contains(err.Error(), "funding transaction") {
			t.Fatalf("%v", err)
		}
	})
	t.Run("spent but S not in the scanned chain: refused (never 'not found' as evidence)", func(t *testing.T) {
		e := newAbEnv(t)
		e.node.spent[e.ins[0]] = true
		e.bury(depth(e))
		if _, err := e.prove(t); !errors.Is(err, chain.ErrAbandonRefused) || !strings.Contains(err.Error(), "no transaction in heights") {
			t.Fatalf("%v", err)
		}
	})
	t.Run("a caller's resume height past S: not found, refused", func(t *testing.T) {
		e := newAbEnv(t)
		e.spend("s1", depth(e), e.ins[0])
		e.q.From = uint64(e.node.height())
		if _, err := e.prove(t); !errors.Is(err, chain.ErrAbandonRefused) {
			t.Fatalf("%v", err)
		}
	})
	t.Run("a bounded scan: 503-style resume, then found", func(t *testing.T) {
		e := newAbEnv(t)
		e.bury(5)
		e.spend("s1", depth(e), e.ins[0])
		e.q.MaxBlocks = 2
		_, err := e.prove(t)
		var se *chain.AbandonScanError
		if !errors.As(err, &se) || !errors.Is(err, chain.ErrAbandonWait) {
			t.Fatalf("%v", err)
		}
		e.q.From, e.q.MaxBlocks = se.Reached+1, 0
		if ev, err := e.prove(t); err != nil || ev.Spender != "s1" {
			t.Fatalf("resumed: %+v %v", ev, err)
		}
	})
	t.Run("S is this owner's version: settle as it", func(t *testing.T) {
		e := newAbEnv(t)
		e.spend(e.txid, depth(e), e.ins[0])
		var oe *chain.AbandonOursError
		if _, err := e.prove(t); !errors.As(err, &oe) || oe.TxID != e.txid || oe.Version != "wd:w1:a1" || !strings.HasPrefix(err.Error(), "ours: settle as "+e.txid) {
			t.Fatalf("%v", err)
		}
	})
	t.Run("S is ours with its attempt row deleted, and S a mined R: ours, never abandon (Gate)", func(t *testing.T) {
		e := newAbEnv(t)
		if tag, err := e.a.pool.Exec(e.ctx, `DELETE FROM btc_attempts WHERE txid=$1`, e.txid); err != nil || tag.RowsAffected() != 1 { // the build recorded it
			t.Fatalf("%v %v", tag, err)
		}
		e.spend(e.txid, depth(e), e.ins[0])
		var oe *chain.AbandonOursError
		if _, err := e.prove(t); !errors.As(err, &oe) || oe.TxID != e.txid {
			t.Fatalf("deleted attempt row: %v", err)
		}
		// R: the claim-release of the intent, the common input (the anchor) alone, mined as S
		e2 := newAbEnv(t)
		p := e2.payload(chain.UnsignedTx{Payload: e2.raw})
		p.Inputs = p.Inputs[:1]
		p.Outputs = []PayloadOutput{{Address: e2.hot, Value: p.Inputs[0].Value - 2_000}}
		r, err := BuildUnsigned(p, e2.a.acct)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := jsonMarshal(p)
		e2.q.Versions = append(e2.q.Versions, chain.AbandonVersion{ID: "claim-release:w1:a1", Track: "claim-release:w1", Payloads: [][]byte{raw}, MayExist: true})
		e2.spend(r.TxID, depth(e2), e2.ins[0])
		if _, err := e2.prove(t); !errors.As(err, &oe) || oe.TxID != r.TxID || oe.Version != "claim-release:w1:a1" {
			t.Fatalf("a mined R: %v", err)
		}
	})
	t.Run("S in the funding block itself: found (PC2-fix1b P3-3)", func(t *testing.T) {
		e := &abEnv{wEnv: newWEnv(t), ctx: context.Background()}
		f1, f2 := e.fund(100_000), e.fund(100_000)
		u, err := e.build("w1", 150_000, true)
		if err != nil {
			t.Fatal(err)
		}
		for _, in := range e.payload(u).Inputs {
			e.ins = append(e.ins, opOf(in))
		}
		e.q = chain.AbandonQuery{OwnerKind: "withdrawal", OwnerID: "w1", PartitionID: wPart, IntentID: "w1",
			Versions: []chain.AbandonVersion{{ID: "wd:w1:a1", Track: "wd:w1", Payloads: [][]byte{u.Payload, u.Payload}, MayExist: true}}}
		txid, vout, _ := splitOutpoint(e.ins[0])
		e.node.mu.Lock()
		e.node.spent[e.ins[0]] = true
		e.node.mu.Unlock()
		e.node.mineTx(Tx{Txid: f1}, Tx{Txid: f2}, Tx{Txid: "s-same", Vin: []Vin{{Txid: txid, Vout: uint32(vout)}}}) // the fundings and S in one block
		for i := 0; i < depth(e); i++ {
			e.node.mineTx()
		}
		e.sync()
		if ev, err := e.prove(t); err != nil || ev.Spender != "s-same" {
			t.Fatalf("%+v %v", ev, err)
		}
	})
	t.Run("fundingFrom: at or below the funding block, never negative", func(t *testing.T) {
		if fundingFrom(10, 3) != 8 || fundingFrom(10, 11) != 0 || fundingFrom(10, 12) != 0 {
			t.Fatal(fundingFrom(10, 3), fundingFrom(10, 11), fundingFrom(10, 12))
		}
	})
	t.Run("S is a recorded attempt of THIS owner that no version builds: ours, never 'another owner's' (PC2-fix1b P3-2)", func(t *testing.T) {
		e := newAbEnv(t)
		if _, err := e.a.pool.Exec(e.ctx, `INSERT INTO btc_attempts (chain, txid, owner_kind, owner_id, kind, payload, fee) VALUES ($1,'s-self','withdrawal','w1','send','{}'::jsonb,1000)`,
			e.a.cfg.Chain); err != nil {
			t.Fatal(err)
		}
		e.spend("s-self", depth(e), e.ins[0])
		var oe *chain.AbandonOursError
		if ev, err := e.prove(t); !errors.As(err, &oe) || oe.TxID != "s-self" {
			t.Fatalf("this owner's attempt: %+v %v", ev, err)
		}
	})
	t.Run("S is another owner's transaction: named with its job, no incident needed", func(t *testing.T) {
		e := newAbEnv(t)
		// another owner's attempt that spends the common input
		p := e.payload(chain.UnsignedTx{Payload: e.raw})
		p.Outputs[0].Value -= 500
		u, err := BuildUnsigned(p, e.a.acct)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := jsonMarshal(p)
		e.signJob("sweep:s9:a1", raw)
		e.spend(u.TxID, depth(e), e.ins[0])
		ev, err := e.prove(t)
		if err != nil || ev.Spender != u.TxID || ev.SpenderJob != "sweep:s9:a1" {
			t.Fatalf("%+v %v", ev, err)
		}
	})
	t.Run("a version that shares no input with the others: refused, naming it", func(t *testing.T) {
		e := newAbEnv(t)
		e.spend("s1", depth(e), e.ins[0])
		other := e.fund(90_000)
		p := Payload{Version: PayloadVersion, Inputs: []PayloadInput{{TxID: other, Vout: 0, Value: 90_000, Path: []uint32{1, 0}}}, Outputs: []PayloadOutput{{Address: e.dest, Value: 80_000}}}
		raw, _ := jsonMarshal(p)
		e.q.Versions = append(e.q.Versions, chain.AbandonVersion{ID: "cancel:withdrawal:w1:n2:a1", Track: "cancel:withdrawal:w1:n2", Payloads: [][]byte{raw}, MayExist: true})
		if _, err := e.prove(t); !errors.Is(err, chain.ErrAbandonRefused) || !strings.Contains(err.Error(), "cancel:withdrawal:w1:n2:a1") {
			t.Fatalf("%v", err)
		}
	})
	t.Run("the hint: checked by the same rules", func(t *testing.T) {
		e := newAbEnv(t)
		e.spend("s1", depth(e), e.ins[0])
		e.spend("s2", depth(e), e.ins[1])
		e.q.Spender = "s1"
		if ev, err := e.prove(t); err != nil || ev.Spender != "s1" {
			t.Fatalf("%+v %v", ev, err)
		}
		e.q.Spender = "s2" // spends the other input, not the common one
		if _, err := e.prove(t); !errors.Is(err, chain.ErrAbandonRefused) || !strings.Contains(err.Error(), "does not spend") {
			t.Fatalf("%v", err)
		}
		e.q.Spender = "nope"
		if _, err := e.prove(t); !errors.Is(err, chain.ErrAbandonRefused) {
			t.Fatalf("%v", err)
		}
	})
	t.Run("a reorg after the proof: refused at the re-check", func(t *testing.T) {
		e := newAbEnv(t)
		e.spend("s1", depth(e), e.ins[0])
		ev, err := e.prove(t)
		if err != nil {
			t.Fatal(err)
		}
		e.node.rewindTo(e.node.height() - depth(e) - 1)
		e.node.mineTx(Tx{Txid: "s1", Vin: []Vin{{Txid: strings.Split(e.ins[0], ":")[0]}}}) // S again, in another block
		e.bury(depth(e))
		if err := e.a.RecheckAbandon(e.ctx, e.q, ev); !errors.Is(err, chain.ErrAbandonRefused) || !strings.Contains(err.Error(), "reorg") {
			t.Fatalf("%v", err)
		}
	})
	t.Run("a version mined after the proof: ours at the re-check", func(t *testing.T) {
		e := newAbEnv(t)
		e.spend("s1", depth(e), e.ins[0])
		ev, err := e.prove(t)
		if err != nil {
			t.Fatal(err)
		}
		e.node.txs[e.txid] = 3
		var oe *chain.AbandonOursError
		if err := e.a.RecheckAbandon(e.ctx, e.q, ev); !errors.As(err, &oe) {
			t.Fatalf("%v", err)
		}
	})
	t.Run("the node down: cannot answer, never refused", func(t *testing.T) {
		e := newAbEnv(t)
		e.spend("s1", depth(e), e.ins[0])
		e.node.srv.Close()
		if _, err := e.prove(t); !errors.Is(err, chain.ErrNodeUnavailable) {
			t.Fatalf("%v", err)
		}
	})
}

// PC2 B2 (Gate item 7): after an abandon with a foreign S, the input S spent is quarantined with an "abandon" record (the loss, written off by VW1), an
// input another owner of ours spent is spent, an unspent input is held as claimed/<intent>; none becomes available.
func TestAbandonReservationBTC(t *testing.T) {
	e := newAbEnv(t)
	e.spend("s1", depth(e), e.ins[0])
	ev, err := e.prove(t)
	if err != nil {
		t.Fatal(err)
	}
	// the owner holds both inputs
	if _, err := e.a.pool.Exec(e.ctx, `UPDATE btc_utxos SET status='reserved', owner_kind='withdrawal', owner_id='w1' WHERE chain='btc-t'`); err != nil {
		t.Fatal(err)
	}
	p, err := e.a.PlanAbandonReservation(e.ctx, e.q, ev)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Inputs) != 2 || p.Inputs[0].Action != chain.AbandonSpentForeign || p.Inputs[1].Action != chain.AbandonClaimed {
		t.Fatalf("plan %+v", p)
	}
	tx, err := e.a.pool.Begin(e.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.a.ApplyAbandonReservation(e.ctx, tx, e.q, ev, p, "chg-1"); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(e.ctx); err != nil {
		t.Fatal(err)
	}
	state := func(op string) string {
		txid, vout, _ := splitOutpoint(op)
		var s, k, id string
		e.a.pool.QueryRow(e.ctx, `SELECT status, COALESCE(owner_kind,''), COALESCE(owner_id,'') FROM btc_utxos WHERE txid=$1 AND vout=$2`, txid, vout).Scan(&s, &k, &id)
		return s + "/" + k + "/" + strings.TrimPrefix(id, "bcd-")[:min(len(id), 2)]
	}
	if s := state(e.ins[0]); !strings.HasPrefix(s, "quarantined/quarantine/") {
		t.Fatalf("the input S spent: %s", s)
	}
	if s := state(e.ins[1]); s != "reserved/claimed/w1" {
		t.Fatalf("the unspent input: %s", s)
	}
	var src, kind, detail string
	if err := e.a.pool.QueryRow(e.ctx, `SELECT source, kind, detail FROM btc_books_chain_diffs WHERE outpoint=$1`, e.ins[0]).Scan(&src, &kind, &detail); err != nil || src != "abandon" ||
		kind != "abandon_spent" || !strings.Contains(detail, "s1") || !strings.Contains(detail, "chg-1") {
		t.Fatalf("the record: %s %s %q %v", src, kind, detail, err)
	}
	if e.count("available") != 0 {
		t.Fatalf("an input became available")
	}
}

// PC2-fix1b P2-1: an input of the owner held as claimed/<its own intent> (an earlier version's input, freed and held by HoldClaimed) that S spent is the
// owner's: quarantined with the abandon record. The neighbour: the same row claimed under ANOTHER intent is left alone.
func TestAbandonReservationBTCClaimedInput(t *testing.T) {
	for _, c := range []struct {
		name, intent string
		mine         bool
	}{{"claimed under the owner's own intent: quarantined", "w1", true}, {"claimed under another intent: left alone", "i-other", false}} {
		t.Run(c.name, func(t *testing.T) {
			e := newAbEnv(t)
			e.spend("s1", depth(e), e.ins[0])
			ev, err := e.prove(t)
			if err != nil {
				t.Fatal(err)
			}
			txid, vout, _ := splitOutpoint(e.ins[0])
			if _, err := e.a.pool.Exec(e.ctx, `UPDATE btc_utxos SET status='reserved', owner_kind=$3, owner_id=$4 WHERE txid=$1 AND vout=$2`, txid, vout, OwnerKindClaimed, c.intent); err != nil {
				t.Fatal(err)
			}
			p, err := e.a.PlanAbandonReservation(e.ctx, e.q, ev)
			if err != nil || p.Inputs[0].Action != chain.AbandonSpentForeign {
				t.Fatalf("plan %+v %v", p, err)
			}
			tx, err := e.a.pool.Begin(e.ctx)
			if err != nil {
				t.Fatal(err)
			}
			if err := e.a.ApplyAbandonReservation(e.ctx, tx, e.q, ev, p, "chg-1"); err != nil {
				t.Fatal(err)
			}
			if err := tx.Commit(e.ctx); err != nil {
				t.Fatal(err)
			}
			var st, k, id string
			var diffs int
			e.a.pool.QueryRow(e.ctx, `SELECT status, COALESCE(owner_kind,''), COALESCE(owner_id,'') FROM btc_utxos WHERE txid=$1 AND vout=$2`, txid, vout).Scan(&st, &k, &id)
			e.a.pool.QueryRow(e.ctx, `SELECT count(*) FROM btc_books_chain_diffs WHERE outpoint=$1 AND source='abandon'`, e.ins[0]).Scan(&diffs)
			if c.mine && (st != "quarantined" || diffs != 1) {
				t.Fatalf("own intent's claimed input S spent: %s/%s/%s, %d abandon records", st, k, id, diffs)
			}
			if !c.mine && (st != "reserved" || k != OwnerKindClaimed || id != c.intent || diffs != 0) {
				t.Fatalf("another intent's claimed input was touched: %s/%s/%s, %d abandon records", st, k, id, diffs)
			}
		})
	}
}

// PC2 B2: an input spent below depth waits; an input another owner of ours spent at depth is spent, with no loss.
func TestAbandonReservationBTCOtherSpenders(t *testing.T) {
	e := newAbEnv(t)
	e.spend("s1", depth(e), e.ins[0])
	ev, err := e.prove(t)
	if err != nil {
		t.Fatal(err)
	}
	e.spend("s2", 0, e.ins[1])
	if _, err := e.a.PlanAbandonReservation(e.ctx, e.q, ev); !errors.Is(err, chain.ErrAbandonWait) {
		t.Fatalf("spent below depth: %v", err)
	}
	e.attemptRow("sweep", "s2", "s9", "send", "{}")
	e.bury(depth(e))
	p, err := e.a.PlanAbandonReservation(e.ctx, e.q, ev)
	if err != nil || p.Inputs[1].Action != chain.AbandonSpentOurs || p.Inputs[1].Spender != "s2" {
		t.Fatalf("%+v %v", p, err)
	}
}

func jsonMarshal(p Payload) ([]byte, error) { return json.Marshal(p) }

// signJob writes a sign job of another owner with the payload.
func (e *abEnv) signJob(id string, payload []byte) {
	e.t.Helper()
	for _, q := range []string{
		`INSERT INTO assets (chain, symbol, decimals) VALUES ('btc-t','BTC',8) ON CONFLICT DO NOTHING`,
		`INSERT INTO partitions (id, entity, chain, asset, tier, pool, shard) VALUES ('` + wPart + `','qv-us','btc-t','BTC','hot','omnibus',0) ON CONFLICT DO NOTHING`,
	} {
		if _, err := e.a.pool.Exec(e.ctx, q); err != nil {
			e.t.Fatal(err)
		}
	}
	if _, err := e.a.pool.Exec(e.ctx, `INSERT INTO sign_jobs (id, partition_id, key_ref, chain, intent, digest, payload, status) VALUES ($1, $2, '1/0', 'btc-t', '{}', '\x01', $3::jsonb, 'done')`,
		id, wPart, string(payload)); err != nil {
		e.t.Fatal(err)
	}
}
