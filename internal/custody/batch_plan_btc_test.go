package custody

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/btcsuite/btcd/chaincfg"
	"github.com/jackc/pgx/v5"

	"github.com/ws4charlie/quorum-vault/internal/chain"
	"github.com/ws4charlie/quorum-vault/internal/chain/btc"
	"github.com/ws4charlie/quorum-vault/internal/db/dbtest"
)

// Planning and building batches with the real Bitcoin adapter on a real database; only the node is a stand-in.

// txoutNode answers what starting the adapter and the pre-sign check of a build ask: every output is unspent on the chain, except the ones in gone.
type txoutNode struct {
	mu   sync.Mutex
	gone map[string]bool // txid:vout
}

func (n *txoutNode) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
		Params []any           `json:"params"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	n.mu.Lock()
	defer n.mu.Unlock()
	res := "null"
	switch req.Method {
	case "getblockchaininfo":
		res = `{"chain":"regtest"}`
	case "gettxout":
		if !n.gone[fmt.Sprintf("%v:%v", req.Params[0], req.Params[1])] {
			res = `{"confirmations":10}`
		}
	case "getrawtransaction":
		res = `"00"` // known: a gone output was spent
	default: // estimatesmartfee: the adapter falls back to its configured rate
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = fmt.Fprintf(w, `{"result":null,"error":{"code":-32601,"message":"not served"},"id":%s}`, req.ID)
		return
	}
	_, _ = fmt.Fprintf(w, `{"result":%s,"error":null,"id":%s}`, res, req.ID)
}

type btcPlanRig struct {
	t      *testing.T
	s      *Service
	node   *txoutNode
	part   string
	cancel string   // the settled cancel of batch "old"; its output 0 is held for a and b
	ids    []string // a, b (both resend of "old"), p (plain), in queue order
}

func newBTCPlanRig(t *testing.T) *btcPlanRig {
	t.Helper()
	ctx := context.Background()
	g := &btcPlanRig{t: t, node: &txoutNode{gone: map[string]bool{}}, cancel: strings.Repeat("ca", 32)}
	srv := httptest.NewServer(g.node)
	t.Cleanup(srv.Close)
	xpub := xpubFor(t, &chaincfg.RegressionNetParams)
	f := btcFile("regtest", xpub)
	f.Chain.BTC.RPCURL = srv.URL
	cfg, err := f.Build()
	if err != nil {
		t.Fatal(err)
	}
	acct, err := btc.NewAccount("regtest", xpub)
	if err != nil {
		t.Fatal(err)
	}
	hot, _ := acct.Address([]uint32{1, 0})
	g.part = cfg.PartitionKey(cfg.Native, 0).String()
	cfg.BTC.HotShards = []btc.HotShardConfig{{PartitionID: g.part, Address: hot, Path: []uint32{1, 0}}}
	cfg.Batch = map[string]Batching{g.part: {Enabled: true, MaxOutputs: 20, MaxWait: time.Minute, MaxInFlight: 1}}
	pool := dbtest.New(t)
	a, err := btc.New(ctx, cfg.BTC, pool)
	if err != nil {
		t.Fatal(err)
	}
	g.s = New(pool, cfg, a, &fakeReader{})
	if err := g.s.Bootstrap(ctx); err != nil {
		t.Fatal(err)
	}
	if _, _, err := g.s.CreateCustomer(ctx, "ops", "c1", ""); err != nil {
		t.Fatal(err)
	}
	if err := InTx(ctx, pool, func(tx pgx.Tx) error {
		return g.s.transfer(ctx, tx, "pre", depAcct(cfg.Chain, "BTC"), custAcct("c1", cfg.Chain, "BTC"), big.NewInt(10_000_000), nil)
	}); err != nil {
		t.Fatal(err)
	}
	to, _ := acct.Address([]uint32{0, 7})
	g.exec(`INSERT INTO btc_batches (id, chain, partition_id, status, cancel_tx, resend_held) VALUES ('old', $1, $2, 'cancelled', $3, true)`, cfg.Chain, g.part, g.cancel)
	g.exec(`INSERT INTO btc_attempts (chain, txid, owner_kind, owner_id, kind, payload, fee, settled_at) VALUES ($1, $2, 'batch', 'old', 'cancel', '{}', 1000, now())`, cfg.Chain, g.cancel)
	for _, txid := range []string{g.cancel, strings.Repeat("fe", 32)} { // the cancel's output, and a free one
		g.exec(`INSERT INTO btc_utxos (chain, txid, vout, value, partition_id, path) VALUES ($1, $2, 0, 2000000, $3, '1/0')`, cfg.Chain, txid, g.part)
	}
	if err := InTx(ctx, pool, func(tx pgx.Tx) error { return a.HoldForResend(ctx, tx, g.cancel, "old") }); err != nil {
		t.Fatal(err)
	}
	for i, resend := range []string{"old", "old", ""} {
		w, _, err := g.s.RequestWithdrawal(ctx, WithdrawalRequest{Actor: "ini", IdempotencyKey: fmt.Sprint("k", i), Customer: "c1", Asset: "BTC", To: to, Amount: big.NewInt(100_000)})
		if err != nil {
			t.Fatal(err)
		}
		g.exec(`UPDATE withdrawals SET status='approved', queued_at=now() - make_interval(hours => 3 - $2), resend_of=NULLIF($3,''), not_after=$4 WHERE id=$1`,
			w.ID, i, resend, time.Now().Add(24*time.Hour).Unix())
		g.ids = append(g.ids, w.ID)
	}
	return g
}

func (g *btcPlanRig) exec(q string, args ...any) {
	g.t.Helper()
	if _, err := g.s.Pool.Exec(context.Background(), q, args...); err != nil {
		g.t.Fatal(err)
	}
}

func (g *btcPlanRig) str(q string, args ...any) (v string) {
	g.t.Helper()
	if err := g.s.Pool.QueryRow(context.Background(), q, args...).Scan(&v); err != nil {
		g.t.Fatal(err)
	}
	return v
}

// held is the books row of the cancel's output: its status and owner kind.
func (g *btcPlanRig) held() string {
	g.t.Helper()
	return g.str(`SELECT status || '/' || COALESCE(owner_kind,'') FROM btc_utxos WHERE txid=$1 AND vout=0`, g.cancel)
}

// plan runs PlanBatches and returns the members of the one batch it must seal.
func (g *btcPlanRig) plan() (id, members string) {
	g.t.Helper()
	bs, err := g.s.PlanBatches(context.Background(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil || len(bs) != 1 {
		g.t.Fatalf("PlanBatches sealed %+v, %v: want one batch", bs, err)
	}
	return bs[0].ID, g.str(`SELECT string_agg(withdrawal_id, ',' ORDER BY position) FROM btc_batch_items WHERE batch_id=$1`, bs[0].ID)
}

// buildParks builds the batch, wants exactly the withdrawals in parked taken out and parked for the gone hold, and returns the reason they carry. Then
// it builds the batch again and wants p alone in it, signing.
func (g *btcPlanRig) buildParks(batch string, parked []string) string {
	g.t.Helper()
	ctx := context.Background()
	p := g.ids[2]
	_, err := g.s.BuildBatchJob(ctx, batch)
	if !errors.Is(err, ErrMemberRemoved) || !errors.Is(err, chain.ErrResendHoldGone) {
		g.t.Fatalf("build: %v, want the group taken out (ErrMemberRemoved, ErrResendHoldGone)", err)
	}
	var reason string
	for _, id := range parked {
		if b := g.str(`SELECT COALESCE(batch_id,'') FROM withdrawals WHERE id=$1`, id); b != "" {
			g.t.Fatalf("%s is still in batch %s", id, b)
		}
		reason = g.str(`SELECT COALESCE(failure_reason,'') FROM withdrawals WHERE id=$1`, id)
		if !strings.HasPrefix(reason, ParkedPrefix) || !strings.Contains(reason, g.cancel+":0") || !strings.Contains(reason, "an operator checks the chain") {
			g.t.Fatalf("%s: reason %q: want parked, naming the output", id, reason)
		}
	}
	if job, err := g.s.BuildBatchJob(ctx, batch); err != nil || job == "" {
		g.t.Fatalf("the batch built again: %q %v", job, err)
	}
	if m := g.str(`SELECT string_agg(withdrawal_id, ',') FROM btc_batch_items WHERE batch_id=$1`, batch); m != p {
		g.t.Fatalf("the batch built again pays %s, want %s", m, p)
	}
	if st := g.str(`SELECT status FROM withdrawals WHERE id=$1`, p); st != WdSigning {
		g.t.Fatalf("the member behind the group is %q, want signing", st)
	}
	return reason
}

// The chain does not have the output held for a cancelled batch's members. PlanBatches seals them at the head of the queue; the build's pre-sign check
// finds the output gone and quarantines it, parks the group as books vs chain drift, and pays the member behind it. The next plan gives the cancelled
// batch's hold up and leaves the quarantined output quarantined.
func TestPlanBatchesWithTheBTCAdapterParksAGroupWhoseHoldTheChainLost(t *testing.T) {
	g := newBTCPlanRig(t)
	g.node.gone[g.cancel+":0"] = true
	batch, members := g.plan()
	if members != strings.Join(g.ids, ",") {
		t.Fatalf("sealed %s, want %v in queue order", members, g.ids)
	}
	if got := g.held(); got != "reserved/resend" {
		t.Fatalf("the hold after the plan: %s", got)
	}
	reason := g.buildParks(batch, g.ids[:2])
	if !strings.Contains(reason, "held output "+g.cancel+":0 quarantined as books vs chain drift (record bcd-") {
		t.Fatalf("reason %q: want the drift named", reason)
	}
	if bs, err := g.s.PlanBatches(context.Background(), slog.New(slog.NewTextHandler(io.Discard, nil))); err != nil || len(bs) != 0 {
		t.Fatalf("the next plan sealed %+v, %v: the group is parked and p is in a batch", bs, err)
	}
	if got := g.held(); got != "quarantined/quarantine" {
		t.Fatalf("the output after the next plan: %s, want quarantined", got)
	}
	if h := g.str(`SELECT resend_held::text FROM btc_batches WHERE id='old'`); h != "false" {
		t.Fatalf("resend_held %s", h)
	}
}

// With every member of a cancelled batch parked, PlanBatches gives the held output back. One member resumed alone then has no hold: it is parked again,
// and the reason names the output and where the books have it, not as drift (the output is on the chain).
func TestPlanBatchesWithTheBTCAdapterParksALoneMemberWhoseHoldWasReleased(t *testing.T) {
	g := newBTCPlanRig(t)
	g.exec(`UPDATE withdrawals SET failure_reason='parked: by a test' WHERE id = ANY($1)`, g.ids[:2])
	g.exec(`UPDATE withdrawals SET queued_at=NULL WHERE id=$1`, g.ids[2])
	if bs, err := g.s.PlanBatches(context.Background(), slog.New(slog.NewTextHandler(io.Discard, nil))); err != nil || len(bs) != 0 {
		t.Fatalf("a plan with nobody queued: %+v %v", bs, err)
	}
	if got := g.held(); got != "available/" {
		t.Fatalf("the output after every member was parked: %s, want released", got)
	}
	g.exec(`UPDATE withdrawals SET failure_reason=NULL WHERE id=$1`, g.ids[0]) // resumed
	g.exec(`UPDATE withdrawals SET queued_at=now() - interval '1 hour' WHERE id=$1`, g.ids[2])
	batch, members := g.plan()
	if members != g.ids[0]+","+g.ids[2] {
		t.Fatalf("sealed %s", members)
	}
	reason := g.buildParks(batch, g.ids[:1])
	if !strings.Contains(reason, "is not held for it any more (now available)") || !strings.Contains(reason, "no books vs chain drift is recorded") || strings.Contains(reason, "quarantined") {
		t.Fatalf("reason %q: a normal release must not be blamed on drift", reason)
	}
	if n := g.str(`SELECT count(*)::text FROM btc_books_chain_diffs`); n != "0" {
		t.Fatalf("%s diff records", n)
	}
}
