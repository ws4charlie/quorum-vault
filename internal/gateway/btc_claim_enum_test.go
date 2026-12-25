package gateway

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ws4charlie/quorum-vault/internal/chain"
	"github.com/ws4charlie/quorum-vault/internal/chain/btc"
	"github.com/ws4charlie/quorum-vault/internal/custody"
	"github.com/ws4charlie/quorum-vault/internal/signjob"
)

// VB3b-fix2, fix3-tests. The exit of a held coin must always work. Every reachable combination of
//
//	the owner:        a payment (withdrawal) | a hot-to-cold move | a sweep of a deposit-only cell (its rows have no partition: the sink shard)
//	its cancel K:     absent | refused | submitted (reserved, unsigned) | partly signed | signed | signed, its attempt deleted (the node refused it)
//	a later K2:       none | refused | partly signed | signed
//	F quarantined:    never | before K is built | between K and K2 | after the cancels, before the settle
//	F restored:       before the settle | after it
//	what settles:     v1 | v2 | K | K2
//
// runs through the core and the real zone:
//   - the core: the real btc.Adapter on the core database; K is built and enqueued by custody's EnqueueCancel and K2 by EnqueueReplacement on the
//     cancel track (BuildCancel, BuildReplacement: what they spend is the last send's inputs less what is quarantined, paid to cancelShard); the
//     release is custody's ReleaseBTCClaim, the route's own code (cancelIntentOf, the k.To/PartitionID check, the audit);
//   - the zone: the gateway (RunOnce on the core's sign_jobs: it decides, signs, stores) and a cosigner Decider with its own guard.
//
// One assertion for each: after at most one release (two calls of the route: request, then collect) past the safe depth, every coin the settled
// transaction left over is available, and a new payment spending them is signed by the gateway and admitted by the cosigner; the release spends the
// anchor alone, and the new payment never spends it (nothing pays twice).
//
// The payment and the move: v1 spends {A, X}, v2 {A, F}. The sweep: v1 spends {A, F} (a sweep is never rebuilt with other inputs: no v2).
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
	// The core: the adapter on the harness's core database (the gateway's sign_jobs), a node that only tells what the core asks here.
	var tip atomic.Int64
	tip.Store(200)
	node := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		json.NewDecoder(r.Body).Decode(&req)
		switch req.Method {
		case "getblockchaininfo":
			json.NewEncoder(w).Encode(map[string]any{"id": req.ID, "result": map[string]any{"chain": "regtest", "pruned": false}, "error": nil})
		case "getblockcount":
			json.NewEncoder(w).Encode(map[string]any{"id": req.ID, "result": tip.Load(), "error": nil})
		default:
			json.NewEncoder(w).Encode(map[string]any{"id": req.ID, "result": nil, "error": map[string]any{"code": -32601, "message": "not in this fake: " + req.Method}})
		}
	}))
	t.Cleanup(node.Close)
	xpub, _ := b.tree.acct.Neuter()
	core, err := btc.New(ctx, btc.Config{Chain: btcChain, Network: "regtest", RPCURL: node.URL, AccountXpub: xpub.String(), Confirmations: 3,
		HotShards: []btc.HotShardConfig{{PartitionID: btcPartition, Address: b.hot0, Path: []uint32{1, 0}}}, MaxInputs: 3, FallbackFeeRate: 10, MaxFeeRate: 170, MaxTxFeeSats: 50_000}, b.biz)
	if err != nil {
		t.Fatal(err)
	}
	svc := &custody.Service{Pool: b.biz, Chain: core, Cfg: &custody.Config{Chain: btcChain, Native: "BTC", Family: custody.FamilyBTC}, Now: b.clock}
	inTx := func(f func(tx pgx.Tx) error) {
		t.Helper()
		if err := custody.InTx(ctx, b.biz, f); err != nil {
			t.Fatal(err)
		}
	}

	type combo struct{ owner, k, k2, fq, restore, settles string }
	var all []combo
	for _, owner := range []string{"withdrawal", "to-cold", "sweep"} {
		for _, k := range []string{"absent", "refused", "submitted", "partly", "signed", "deleted"} {
			for _, k2 := range []string{"none", "refused", "partly", "signed"} {
				for _, fq := range []string{"never", "before-K", "before-K2", "before-settle"} {
					for _, rs := range []string{"before", "after"} {
						for _, s := range []string{"v1", "v2", "K", "K2"} {
							all = append(all, combo{owner, k, k2, fq, rs, s})
						}
					}
				}
			}
		}
	}
	// quarantinedAt reports whether F is quarantined when the step's cancel is built (BuildCancel then leaves it out).
	quarantinedAt := func(c combo, step string) bool {
		order := map[string]int{"before-K": 0, "before-K2": 1, "before-settle": 2}
		at, ok := order[c.fq]
		return ok && at <= map[string]int{"K": 0, "K2": 1}[step]
	}
	// skip is the one-line reason a combination is not reachable or repeats another, with where the code makes it so; "" runs it.
	skip := func(c combo) string {
		switch {
		case c.fq == "never" && c.restore == "after":
			return "F never quarantined: nothing to restore (run once, as restore before)"
		case c.k2 != "none" && c.k == "absent":
			return "K2 is the next attempt of the cancel track (EnqueueReplacement, custody/txtrack.go:244); with no K there is no track"
		case c.k == "absent" && c.fq == "before-K2":
			return "no K: F quarantined before K2 is F quarantined before the settle (repeats it)"
		case c.k2 == "none" && c.fq == "before-K2":
			return "no K2: F quarantined before K2 is F quarantined before the settle (repeats it)"
		case c.k == "partly" && quarantinedAt(c, "K"):
			return "a partly signed cancel needs two inputs; F quarantined before it is built is left out (chain/btc/bump.go:206)"
		case c.k2 == "partly" && quarantinedAt(c, "K2"):
			return "a partly signed cancel needs two inputs; F quarantined before it is built is left out (chain/btc/bump.go:206)"
		case c.settles == "K" && c.k != "signed":
			return "only a cancel whose every job is done is sent (custody/txtrack.go:178); a deleted attempt is one the node refused; with no K there is none"
		case c.settles == "K2" && c.k2 != "signed":
			return "only a cancel whose every job is done is sent (custody/txtrack.go:178)"
		case c.settles == "v2" && c.owner == "sweep":
			return "a sweep is never rebuilt with other inputs (chain/btc/anchor.go:101): no v2"
		}
		spendsF := c.settles == "v2" || (c.settles == "v1" && c.owner == "sweep") ||
			(c.settles == "K" && !quarantinedAt(c, "K")) || (c.settles == "K2" && !quarantinedAt(c, "K2"))
		if c.fq != "never" && c.restore == "after" && spendsF {
			return "the settled transaction spends F: its settle closes F's quarantine (chain/btc/tx.go:508), nothing to restore after it"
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
		name := fmt.Sprintf("%s/K=%s/K2=%s/Fq=%s/restore=%s/settles=%s", c.owner, c.k, c.k2, c.fq, c.restore, c.settles)
		ok := t.Run(name, func(t *testing.T) {
			op := func(tag string, value uint64, path ...uint32) btc.PayloadInput {
				h := sha256.Sum256([]byte(fmt.Sprintf("enum3-%d-%s", n, tag)))
				return btc.PayloadInput{TxID: hex.EncodeToString(h[:]), Vout: 0, Value: value, Path: path, Sequence: btc.SequenceRBF}
			}
			id := fmt.Sprintf("o%d", n)
			o := custody.Owner{Kind: c.owner, ID: id, PartitionID: btcPartition}
			src, part := []uint32{1, 0}, btcPartition
			if c.owner == "sweep" {
				src, part = []uint32{0, 5}, "" // a deposit-only cell recorded the outputs without a partition
			}
			a, x, f := op("A", 150_000, src...), op("X", 150_000, src...), op("F", 160_000, src...)
			send := func(to string, fee uint64, ins ...btc.PayloadInput) btc.Payload {
				var sum uint64
				for _, i := range ins {
					sum += i.Value
				}
				return btc.Payload{Version: 2, AnchorRule: true, Inputs: ins, Outputs: []btc.PayloadOutput{{Address: to, Value: 100_000}, {Address: b.hot0, Value: sum - 100_000 - fee}}}
			}
			var in signjob.Intent
			var approvers []string
			var v1, v2 btc.Payload
			switch c.owner {
			case "withdrawal":
				in, approvers = wdIntent(id, b.other, 100_000), []string{"auto"}
				in.NotAfter = b.clock().Add(time.Hour).Unix() // fixed once: every version carries the same intent
				v1, v2 = send(b.other, 10_000, a, x), send(b.other, 12_000, a, f)
			case "to-cold":
				in = signjob.Intent{Kind: "to-cold", ID: id, PartitionID: btcPartition, To: b.cold, Amount: "100000"}
				v1, v2 = send(b.cold, 10_000, a, x), send(b.cold, 12_000, a, f)
			case "sweep":
				in = signjob.Intent{Kind: "sweep", ID: id, From: b.dep, To: b.hot0, Amount: "310000"}
				v1 = btc.Payload{Version: 2, AnchorRule: true, Inputs: []btc.PayloadInput{a, f}, Outputs: []btc.PayloadOutput{{Address: b.hot0, Value: 310_000 - 10_000}}}
			}
			ot := custody.OwnerTrack(o)
			kt := custody.CancelTrack(o)

			// The zone: the gateway takes the pending jobs of an attempt (RunOnce), and each then goes to the cosigner. mode: sign | fail (the
			// gateway's signer fails after its decision: reserved, unsigned; the cosigner admitted it) | reject (refused before the zone recorded
			// anything) | partly (input 0 signed, the rest fail).
			runAttempt := func(attempt, mode string) {
				t.Helper()
				for {
					var next string
					err := b.biz.QueryRow(ctx, `SELECT id FROM sign_jobs WHERE status='pending' AND (id=$1 OR starts_with(id, $1 || '.')) ORDER BY id LIMIT 1`, attempt).Scan(&next)
					if errors.Is(err, pgx.ErrNoRows) {
						return
					}
					if err != nil {
						t.Fatal(err)
					}
					if mode == "reject" {
						if _, err := b.biz.Exec(ctx, `UPDATE sign_jobs SET status='rejected', reject_reason='cancel_rate: test' WHERE id=$1`, next); err != nil {
							t.Fatal(err)
						}
						continue
					}
					fail := mode == "fail" || (mode == "partly" && next != attempt)
					b.tree.fail.Store(fail)
					d, ok, err := b.gw.RunOnce(ctx)
					b.tree.fail.Store(false)
					if err != nil || !ok || d.JobID != next {
						t.Fatalf("RunOnce: %v %v took %s, want %s", ok, err, d.JobID, next)
					}
					if fail {
						if d.Outcome == OutcomeSigned || d.Outcome == OutcomeRejected {
							t.Fatalf("failing signer, job %s: %s %s", next, d.Outcome, d.Reason)
						}
						if _, err := b.biz.Exec(ctx, `UPDATE sign_jobs SET status='failed' WHERE id=$1`, next); err != nil {
							t.Fatal(err)
						}
					} else if d.Outcome != OutcomeSigned && d.Outcome != OutcomeReplayed {
						t.Fatalf("gateway, job %s: %s %s", next, d.Outcome, d.Reason)
					}
					j, err := signjob.Get(ctx, b.biz, next)
					if err != nil {
						t.Fatal(err)
					}
					if err := cosign(j); err != nil {
						t.Fatalf("cosigner, job %s: %v", next, err)
					}
				}
			}
			sign := func(js []signjob.Job) {
				t.Helper()
				for _, j := range js {
					b.put(j)
				}
				runAttempt(js[0].ID, "sign")
			}
			attempt := func(p btc.Payload, fee int64) string {
				t.Helper()
				u, err := btc.BuildUnsigned(p, b.acct)
				if err != nil {
					t.Fatal(err)
				}
				raw, _ := json.Marshal(p)
				if _, err := b.biz.Exec(ctx, `INSERT INTO btc_attempts (chain, txid, owner_kind, owner_id, kind, payload, fee, created_at) VALUES ($1,$2,$3,$4,'send',$5::jsonb,$6,$7)`,
					btcChain, u.TxID, c.owner, id, raw, fee, b.clock()); err != nil {
					t.Fatal(err)
				}
				return u.TxID
			}
			// The books: the owner's coins reserved for it.
			coins := []btc.PayloadInput{a, f}
			if c.owner != "sweep" {
				coins = append(coins, x)
			}
			for _, cn := range coins {
				if _, err := b.biz.Exec(ctx, `INSERT INTO btc_utxos (chain, txid, vout, value, partition_id, path, status, owner_kind, owner_id) VALUES ($1,$2,0,$3,$4,$5,'reserved',$6,$7)`,
					btcChain, cn.TxID, int64(cn.Value), part, btc.PathString(cn.Path), c.owner, id); err != nil {
					t.Fatal(err)
				}
			}
			txids := map[string]string{}
			sign(b.jobs(ot.FirstJob(), in, v1, approvers...))
			txids["v1"] = attempt(v1, 10_000)
			if c.owner != "sweep" {
				b.advance(time.Second)
				sign(b.jobs(ot.Replacement(1), in, v2, approvers...))
				txids["v2"] = attempt(v2, 12_000)
			}
			fop := fmt.Sprintf("%s:0", f.TxID)
			quarantine := func() {
				inTx(func(tx pgx.Tx) error {
					ok, why, err := core.QuarantineInput(ctx, tx, chain.MissingInput{Outpoint: fop, Why: "missing"}, c.owner, id)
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
			newestCancel := func() string {
				var txid string
				if err := b.biz.QueryRow(ctx, `SELECT txid FROM btc_attempts WHERE chain=$1 AND owner_kind=$2 AND owner_id=$3 AND kind='cancel' ORDER BY created_at DESC, txid LIMIT 1`, btcChain, c.owner, id).Scan(&txid); err != nil {
					t.Fatal(err)
				}
				return txid
			}
			modeOf := map[string]string{"refused": "reject", "submitted": "fail", "partly": "partly", "signed": "sign", "deleted": "sign"}
			// K, by the production builder.
			if c.fq == "before-K" {
				quarantine()
			}
			if c.k != "absent" {
				b.advance(time.Second)
				kid, err := svc.EnqueueCancel(ctx, o)
				if err != nil || kid != kt.FirstJob() {
					t.Fatalf("EnqueueCancel: %q %v", kid, err)
				}
				runAttempt(kid, modeOf[c.k])
				txids["K"] = newestCancel()
				if c.k == "deleted" {
					if _, err := b.biz.Exec(ctx, `DELETE FROM btc_attempts WHERE chain=$1 AND txid=$2`, btcChain, txids["K"]); err != nil {
						t.Fatal(err)
					}
				}
			}
			// K2, the cancel track's next attempt.
			if c.fq == "before-K2" {
				quarantine()
			}
			if c.k2 != "none" {
				b.advance(time.Second)
				k2id, err := svc.EnqueueReplacement(ctx, o, kt, 1)
				if err != nil {
					t.Fatalf("EnqueueReplacement: %v", err)
				}
				runAttempt(k2id, modeOf[c.k2])
				txids["K2"] = newestCancel()
			}
			if c.fq == "before-settle" {
				quarantine()
			}
			if c.fq != "never" && c.restore == "before" {
				restore()
			}
			// The settle, at height 190 (the tip is 200, the safe depth 3).
			settled := txids[c.settles]
			inTx(func(tx pgx.Tx) error {
				return core.Settle(ctx, tx, c.owner, id, settled, chain.SettleFacts{Blocks: map[string]chain.BlockRef{settled: {Height: 190, Hash: "blk-" + settled[:8]}}})
			})
			if c.fq != "never" && c.restore == "after" {
				restore()
			}
			// What the settled transaction left over.
			var sp btc.Payload
			var raw []byte
			if err := b.biz.QueryRow(ctx, `SELECT payload FROM btc_attempts WHERE chain=$1 AND txid=$2`, btcChain, settled).Scan(&raw); err != nil {
				t.Fatal(err)
			}
			json.Unmarshal(raw, &sp)
			spent := map[string]bool{}
			for _, i := range sp.Inputs {
				spent[i.TxID] = true
			}
			var left []btc.PayloadInput
			for _, cn := range coins {
				if !spent[cn.TxID] {
					left = append(left, cn)
				}
			}
			// At most one release: the route's own code, request then collect.
			var held int
			if err := b.biz.QueryRow(ctx, `SELECT count(*) FROM btc_utxos WHERE chain=$1 AND owner_kind=$2 AND owner_id=$3`, btcChain, btc.OwnerKindClaimed, id).Scan(&held); err != nil {
				t.Fatal(err)
			}
			if held > 0 {
				r, err := svc.ReleaseBTCClaim(ctx, id, "op-alice", "a settled payment left coins held")
				if err != nil || r.State != "pending" {
					t.Fatalf("release request: %+v %v", r, err)
				}
				var rp btc.Payload
				var raw []byte
				if err := b.biz.QueryRow(ctx, `SELECT payload FROM sign_jobs WHERE id=$1`, r.Job).Scan(&raw); err != nil {
					t.Fatal(err)
				}
				json.Unmarshal(raw, &rp)
				if len(rp.Inputs) != 1 || rp.Inputs[0].TxID != a.TxID {
					t.Fatalf("the release spends %v, want the anchor alone", rp.Inputs)
				}
				runAttempt(r.Job, "sign")
				if r, err = svc.ReleaseBTCClaim(ctx, id, "op-alice", "a settled payment left coins held"); err != nil || r.State != "released" {
					t.Fatalf("release collect: %+v %v", r, err)
				}
			}
			// Every leftover is available, and a new payment (for a deposit output, a new sweep) spending them is signed.
			if len(left) == 0 {
				return
			}
			var sum uint64
			for _, l := range left {
				var st string
				var ok *string
				if err := b.biz.QueryRow(ctx, `SELECT status, owner_kind FROM btc_utxos WHERE chain=$1 AND txid=$2 AND vout=0`, btcChain, l.TxID).Scan(&st, &ok); err != nil {
					t.Fatal(err)
				}
				if st != "available" || ok != nil {
					t.Fatalf("leftover %s is %s/%v after the release, want available", l.TxID[:8], st, ok)
				}
				if l.TxID == a.TxID {
					t.Fatal("a leftover is the anchor")
				}
				sum += l.Value
			}
			if c.owner == "sweep" {
				y := btc.Payload{Version: 2, AnchorRule: true, Inputs: left, Outputs: []btc.PayloadOutput{{Address: b.hot0, Value: sum - 10_000}}}
				sign(b.jobs("y"+id, signjob.Intent{Kind: "sweep", ID: "y" + id, From: b.dep, To: b.hot0, Amount: fmt.Sprint(sum)}, y))
				return
			}
			p := op("P", 150_000, 1, 0)
			y := btc.Payload{Version: 2, AnchorRule: true, Inputs: append([]btc.PayloadInput{p}, left...),
				Outputs: []btc.PayloadOutput{{Address: b.other, Value: 100_000}, {Address: b.hot0, Value: sum + p.Value - 100_000 - 10_000}}}
			sign(b.jobs("y"+id, wdIntent("y"+id, b.other, 100_000), y, "auto"))
		})
		if !ok {
			break // one failure is enough to read; the rest would only repeat it
		}
	}
	var reasons []string
	for why, k := range skipped {
		reasons = append(reasons, fmt.Sprintf("%4d  %s", k, why))
	}
	sort.Strings(reasons)
	t.Logf("combinations: %d, run %d, skipped %d:\n%s", len(all), ran, len(all)-ran, strings.Join(reasons, "\n"))
	if ran < 200 {
		t.Fatalf("only %d combinations run", ran)
	}
}
