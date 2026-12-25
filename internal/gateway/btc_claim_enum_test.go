package gateway

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/ws4charlie/quorum-vault/internal/chain"
	"github.com/ws4charlie/quorum-vault/internal/chain/btc"
	"github.com/ws4charlie/quorum-vault/internal/signjob"
)

// VB3b-fix2. The exit of a held coin must always work. Every reachable combination of
//
//	the owner:       a payment (withdrawal) | a sweep of a deposit-only cell (its rows have no partition: the sink-shard fallback)
//	its cancel K:    absent | refused | submitted (reserved, unsigned) | partly signed | signed | signed, its attempt deleted (the node refused it)
//	K spends:        the anchor A | A and F
//	a later K2:      none | a further version of K spending A alone
//	what settles:    v1 | v2 | K | K2
//	F:               left over directly | quarantined before the settle and restored before it | quarantined before and restored after it
//
// runs through the core (the real btc.Adapter: Settle, QuarantineInput, ResolveQuarantined, BuildClaimRelease, ReleaseClaimed, on the core database)
// and the real deciders of the zone: the gateway (it signs and stores; its sign_jobs are the core's) and a cosigner (its own guard). One assertion for
// each: after at most one release call past the safe depth, every coin the settled transaction left over is available, and a new payment that spends
// them is signed by the gateway and admitted by the cosigner; the release spends the anchor alone (nothing pays twice).
//
// The payment: v1 spends {A, X}, v2 {A, F}. The sweep: v1 spends {A, F} (a sweep is never rebuilt with other inputs, so it has no v2).
func TestBTCHeldCoinExitEnumeration(t *testing.T) {
	ctx := context.Background()
	b := newBTCHarnessSoft(t)
	cosGuard := mustGuard(t, b.harness)
	cos := NewDecider(b.cfg, b.gw.codecs, cosGuard, ModeCosigner, b.clock)
	cosign := func(j signjob.Job) error {
		path, err := btc.ParsePath(j.KeyRef)
		if err != nil {
			t.Fatal(err)
		}
		key, err := b.tree.At(ctx, path)
		if err != nil {
			t.Fatal(err)
		}
		_, err = cos.Decide(ctx, j, key.PublicKey())
		return err
	}
	// The core: the adapter on the harness's core database (the gateway's sign_jobs), a node that only tells its tip.
	var tip atomic.Int64
	tip.Store(200)
	node := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		json.NewDecoder(r.Body).Decode(&req)
		if req.Method == "getblockchaininfo" {
			json.NewEncoder(w).Encode(map[string]any{"id": req.ID, "result": map[string]any{"chain": "regtest", "pruned": false}, "error": nil})
			return
		}
		if req.Method != "getblockcount" {
			json.NewEncoder(w).Encode(map[string]any{"id": req.ID, "result": nil, "error": map[string]any{"code": -32601, "message": "not in this fake: " + req.Method}})
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"id": req.ID, "result": tip.Load(), "error": nil})
	}))
	t.Cleanup(node.Close)
	xpub, _ := b.tree.acct.Neuter()
	core, err := btc.New(ctx, btc.Config{Chain: btcChain, Network: "regtest", RPCURL: node.URL, AccountXpub: xpub.String(), Confirmations: 3,
		HotShards: []btc.HotShardConfig{{PartitionID: btcPartition, Address: b.hot0, Path: []uint32{1, 0}}}, MaxInputs: 3, FallbackFeeRate: 10, MaxFeeRate: 170, MaxTxFeeSats: 50_000}, b.biz)
	if err != nil {
		t.Fatal(err)
	}
	inTx := func(f func(tx pgx.Tx) error) {
		t.Helper()
		tx, err := b.biz.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		if err := f(tx); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}

	type combo struct{ owner, k, kSpends, k2, settles, f string }
	var all []combo
	for _, owner := range []string{"withdrawal", "sweep"} {
		for _, k := range []string{"absent", "refused", "submitted", "partly", "signed", "deleted"} {
			for _, ks := range []string{"A", "AF"} {
				for _, k2 := range []string{"none", "K2"} {
					for _, s := range []string{"v1", "v2", "K", "K2"} {
						for _, f := range []string{"direct", "restore-before", "restore-after"} {
							all = append(all, combo{owner, k, ks, k2, s, f})
						}
					}
				}
			}
		}
	}
	// skip is the one-line reason a combination is not reachable, or "".
	skip := func(c combo) string {
		switch {
		case c.k == "absent" && c.kSpends == "AF":
			return "no K: what it spends is moot (run as K spends A)"
		case c.k2 == "K2" && (c.k == "absent" || c.k == "refused"):
			return "a K2 is a further version of a K the zone recorded; without one it is K itself"
		case c.k == "partly" && c.kSpends == "A":
			return "a one-input K cannot be partly signed"
		case c.settles == "K" && c.k != "signed":
			return "only a fully signed K whose attempt the node kept can confirm"
		case c.settles == "K" && c.k2 == "K2":
			return "K2 replaced K at the node (it pays more): K cannot confirm"
		case c.settles == "K2" && c.k2 == "none":
			return "no K2"
		case c.settles == "v2" && c.owner == "sweep":
			return "a sweep is never rebuilt with other inputs: no v2"
		}
		settledSpendsF := c.settles == "v2" || (c.settles == "v1" && c.owner == "sweep") || (c.settles == "K" && c.kSpends == "AF")
		if c.f != "direct" && settledSpendsF {
			return "the settled transaction spends F: nothing to restore"
		}
		return ""
	}
	skipped := map[string]int{}
	ran := 0
	for n, c := range all {
		if why := skip(c); why != "" {
			skipped[why]++
			continue
		}
		ran++
		name := fmt.Sprintf("%s/K=%s/spends=%s/%s/settles=%s/F=%s", c.owner, c.k, c.kSpends, c.k2, c.settles, c.f)
		ok := t.Run(name, func(t *testing.T) {
			op := func(tag string, value uint64, path ...uint32) btc.PayloadInput {
				h := sha256.Sum256([]byte(fmt.Sprintf("enum-%d-%s", n, tag)))
				return btc.PayloadInput{TxID: hex.EncodeToString(h[:]), Vout: 0, Value: value, Path: path, Sequence: btc.SequenceRBF}
			}
			id := fmt.Sprintf("o%d", n)
			oKind := c.owner
			src := []uint32{1, 0}
			part := btcPartition
			if c.owner == "sweep" {
				src, part = []uint32{0, 5}, "" // a deposit-only cell recorded the outputs without a partition
			}
			a, x, f := op("A", 150_000, src...), op("X", 150_000, src...), op("F", 160_000, src...)
			// The owner's intent and versions.
			var in signjob.Intent
			var approvers []string
			var v1, v2 btc.Payload
			if c.owner == "withdrawal" {
				in = wdIntent(id, b.other, 100_000)
				approvers = []string{"auto"}
				v1 = btc.Payload{Version: 2, AnchorRule: true, Inputs: []btc.PayloadInput{a, x}, Outputs: []btc.PayloadOutput{{Address: b.other, Value: 100_000}, {Address: b.hot0, Value: 300_000 - 100_000 - 10_000}}}
				v2 = btc.Payload{Version: 2, AnchorRule: true, Inputs: []btc.PayloadInput{a, f}, Outputs: []btc.PayloadOutput{{Address: b.other, Value: 100_000}, {Address: b.hot0, Value: 310_000 - 100_000 - 12_000}}}
			} else {
				in = signjob.Intent{Kind: "sweep", ID: id, From: b.dep, To: b.hot0, Amount: "310000"}
				v1 = btc.Payload{Version: 2, AnchorRule: true, Inputs: []btc.PayloadInput{a, f}, Outputs: []btc.PayloadOutput{{Address: b.hot0, Value: 310_000 - 10_000}}}
			}
			cancelOf := func(fee uint64, ins ...btc.PayloadInput) btc.Payload {
				var sum uint64
				for _, i := range ins {
					sum += i.Value
				}
				return btc.Payload{Version: 2, Inputs: append([]btc.PayloadInput{}, ins...), Outputs: []btc.PayloadOutput{{Address: b.hot0, Value: sum - fee}}}
			}
			kIntent := signjob.Intent{Kind: "cancel", ID: "cancel:" + oKind + ":" + id, PartitionID: btcPartition, To: b.hot0, Amount: "0"}
			kTrack := "cancel:" + oKind + ":" + id

			// Each job goes to the gateway (it decides, signs, stores; the core's sign_jobs) and then to the cosigner.
			sign := func(js []signjob.Job) {
				t.Helper()
				for _, j := range js {
					if d := b.run(j); d.Outcome != OutcomeSigned && d.Outcome != OutcomeReplayed {
						t.Fatalf("gateway, job %s: %s %s", j.ID, d.Outcome, d.Reason)
					}
					if err := cosign(j); err != nil {
						t.Fatalf("cosigner, job %s: %v", j.ID, err)
					}
				}
			}
			reserve := func(js []signjob.Job) { // decided and reserved, never signed: the gateway's signer fails; the cosigner admitted it
				t.Helper()
				b.tree.fail.Store(true)
				for _, j := range js {
					if d := b.run(j); d.Outcome == OutcomeSigned || d.Outcome == OutcomeRejected {
						t.Fatalf("failing signer, job %s: %s %s", j.ID, d.Outcome, d.Reason)
					}
					if _, err := b.biz.Exec(ctx, `UPDATE sign_jobs SET status='failed' WHERE id=$1`, j.ID); err != nil {
						t.Fatal(err)
					}
					if err := cosign(j); err != nil {
						t.Fatalf("cosigner, job %s: %v", j.ID, err)
					}
				}
				b.tree.fail.Store(false)
			}
			attempt := func(kind string, p btc.Payload, fee int64) string {
				t.Helper()
				u, err := btc.BuildUnsigned(p, b.acct)
				if err != nil {
					t.Fatal(err)
				}
				raw, _ := json.Marshal(p)
				if _, err := b.biz.Exec(ctx, `INSERT INTO btc_attempts (chain, txid, owner_kind, owner_id, kind, payload, fee) VALUES ($1,$2,$3,$4,$5,$6::jsonb,$7)`,
					btcChain, u.TxID, oKind, id, kind, raw, fee); err != nil {
					t.Fatal(err)
				}
				return u.TxID
			}
			// The books: A, X, F reserved by the owner.
			coins := []btc.PayloadInput{a, f}
			if c.owner == "withdrawal" {
				coins = append(coins, x)
			}
			for _, cn := range coins {
				if _, err := b.biz.Exec(ctx, `INSERT INTO btc_utxos (chain, txid, vout, value, partition_id, path, status, owner_kind, owner_id) VALUES ($1,$2,0,$3,$4,$5,'reserved',$6,$7)`,
					btcChain, cn.TxID, int64(cn.Value), part, btc.PathString(cn.Path), oKind, id); err != nil {
					t.Fatal(err)
				}
			}
			txids := map[string]string{}
			sign(b.jobs(id+":v1", in, v1, approvers...))
			txids["v1"] = attempt("send", v1, 10_000)
			if c.owner == "withdrawal" {
				sign(b.jobs(id+":v2", in, v2, approvers...))
				txids["v2"] = attempt("send", v2, 12_000)
			}
			// K.
			var kp btc.Payload
			if c.kSpends == "AF" {
				kp = cancelOf(14_000, a, f)
			} else {
				kp = cancelOf(14_000, a)
			}
			kj := b.jobs(kTrack+":a1", kIntent, kp)
			switch c.k {
			case "refused": // refused before the zone recorded anything (a rule of the core's queue, or the gateway's policy before its reservation)
				for _, j := range kj {
					b.put(j)
				}
				if _, err := b.biz.Exec(ctx, `UPDATE sign_jobs SET status='rejected', reject_reason='cancel_rate: test' WHERE starts_with(id, $1)`, kTrack+":a1"); err != nil {
					t.Fatal(err)
				}
			case "submitted":
				reserve(kj)
			case "partly":
				sign(kj[:1])
				reserve(kj[1:])
			case "signed", "deleted":
				sign(kj)
			}
			if c.k != "absent" {
				txids["K"] = attempt("cancel", kp, 14_000)
			}
			if c.k2 == "K2" {
				k2 := cancelOf(16_000, a)
				sign(b.jobs(kTrack+":a2", kIntent, k2))
				txids["K2"] = attempt("cancel", k2, 16_000)
			}
			if c.k == "deleted" {
				if _, err := b.biz.Exec(ctx, `DELETE FROM btc_attempts WHERE chain=$1 AND txid=$2`, btcChain, txids["K"]); err != nil {
					t.Fatal(err)
				}
			}
			fop := fmt.Sprintf("%s:0", f.TxID)
			quarantine := func() {
				inTx(func(tx pgx.Tx) error {
					ok, why, err := core.QuarantineInput(ctx, tx, chain.MissingInput{Outpoint: fop, Why: "missing"}, oKind, id)
					if err == nil && !ok {
						err = fmt.Errorf("not quarantined: %s", why)
					}
					return err
				})
			}
			restore := func() {
				inTx(func(tx pgx.Tx) error {
					_, err := core.ResolveQuarantined(ctx, tx, fop, chain.ResolveRestore, "op", "the node has it after all", true)
					return err
				})
			}
			if c.f != "direct" {
				quarantine()
				if c.f == "restore-before" {
					restore()
				}
			}
			// The settle, 3 blocks deep at the tip of 200 (the safe depth is 3).
			settled := txids[c.settles]
			inTx(func(tx pgx.Tx) error {
				return core.Settle(ctx, tx, oKind, id, settled, chain.SettleFacts{Blocks: map[string]chain.BlockRef{settled: {Height: 190, Hash: "blk-" + settled[:8]}}})
			})
			if c.f == "restore-after" {
				restore()
			}
			// What the settled transaction left over: every input of the owner's versions it does not spend.
			var sp btc.Payload
			var raw []byte
			if err := b.biz.QueryRow(ctx, `SELECT payload FROM btc_attempts WHERE chain=$1 AND txid=$2`, btcChain, settled).Scan(&raw); err != nil {
				t.Fatal(err)
			}
			json.Unmarshal(raw, &sp)
			spent := map[string]bool{}
			for _, i := range sp.Inputs {
				spent[fmt.Sprintf("%s:0", i.TxID)] = true
			}
			var left []btc.PayloadInput
			for _, cn := range coins {
				if !spent[fmt.Sprintf("%s:0", cn.TxID)] {
					left = append(left, cn)
				}
			}
			// At most one release call (the route's own steps: build; the zone intent is the owner's cancel's, from its newest job, when it has a
			// cancel version, else the release track's; on its signature the held coins become available).
			var held int
			if err := b.biz.QueryRow(ctx, `SELECT count(*) FROM btc_utxos WHERE chain=$1 AND owner_kind=$2 AND owner_id=$3`, btcChain, btc.OwnerKindClaimed, id).Scan(&held); err != nil {
				t.Fatal(err)
			}
			if held > 0 {
				var rel btc.ClaimRelease
				inTx(func(tx pgx.Tx) (err error) { rel, err = core.BuildClaimRelease(ctx, tx, id); return err })
				var rp btc.Payload
				json.Unmarshal(rel.Unsigned.Payload, &rp)
				if len(rp.Inputs) != 1 || rp.Inputs[0].TxID != a.TxID {
					t.Fatalf("the release spends %v, want the anchor alone", rp.Inputs)
				}
				zi := signjob.Intent{Kind: "cancel", ID: "claim-release:" + id, PartitionID: rel.PartitionID, Chain: btcChain, Asset: "BTC", To: rel.To, Amount: "0"}
				if rel.CancelVersion {
					var ib []byte
					if err := b.biz.QueryRow(ctx, `SELECT intent FROM sign_jobs WHERE starts_with(id, $1) ORDER BY created_at DESC, id DESC LIMIT 1`, kTrack+":").Scan(&ib); err != nil {
						t.Fatal(err)
					}
					zi = signjob.Intent{}
					json.Unmarshal(ib, &zi)
					if zi.To != rel.To || zi.PartitionID != rel.PartitionID {
						t.Fatalf("the cancel pays %s of %s, the release %s of %s", zi.To, zi.PartitionID, rel.To, rel.PartitionID)
					}
				}
				sign(b.jobs("claim-release:"+id+":a1", zi, rp))
				inTx(func(tx pgx.Tx) error { _, err := core.ReleaseClaimed(ctx, tx, id); return err })
			}
			// Every leftover is available, and a new payment spending them is signed.
			if len(left) == 0 {
				return
			}
			for _, l := range left {
				var st string
				var ok *string
				if err := b.biz.QueryRow(ctx, `SELECT status, owner_kind FROM btc_utxos WHERE chain=$1 AND txid=$2 AND vout=0`, btcChain, l.TxID).Scan(&st, &ok); err != nil {
					t.Fatal(err)
				}
				if st != "available" || ok != nil {
					t.Fatalf("leftover %s is %s/%v after the release, want available", l.TxID[:8], st, ok)
				}
			}
			p := op("P", 150_000, 1, 0)
			yIns := append([]btc.PayloadInput{p}, left...)
			var sum uint64
			for _, i := range yIns {
				sum += i.Value
				if i.TxID == a.TxID {
					t.Fatal("the new payment spends the anchor")
				}
			}
			if c.owner == "sweep" { // a deposit output is moved by a sweep of its address
				var sw uint64
				for _, l := range left {
					sw += l.Value
				}
				y := btc.Payload{Version: 2, AnchorRule: true, Inputs: left, Outputs: []btc.PayloadOutput{{Address: b.hot0, Value: sw - 10_000}}}
				sign(b.jobs("y"+id, signjob.Intent{Kind: "sweep", ID: "y" + id, From: b.dep, To: b.hot0, Amount: fmt.Sprint(sw)}, y))
				return
			}
			y := btc.Payload{Version: 2, AnchorRule: true, Inputs: yIns, Outputs: []btc.PayloadOutput{{Address: b.other, Value: 100_000}, {Address: b.hot0, Value: sum - 100_000 - 10_000}}}
			sign(b.jobs("y"+id, wdIntent("y"+id, b.other, 100_000), y, "auto"))
		})
		if !ok {
			break // one failure is enough to read; the rest would only repeat it
		}
	}
	var reasons []string
	for why, k := range skipped {
		reasons = append(reasons, fmt.Sprintf("%3d  %s", k, why))
	}
	sort.Strings(reasons)
	t.Logf("combinations: %d, run %d, skipped %d:\n%s", len(all), ran, len(all)-ran, strings.Join(reasons, "\n"))
	if ran < 100 {
		t.Fatalf("only %d combinations run", ran)
	}
}
