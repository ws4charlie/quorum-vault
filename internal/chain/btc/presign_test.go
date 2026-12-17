package btc

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ws4charlie/quorum-vault/internal/chain"
	"github.com/ws4charlie/quorum-vault/internal/db/dbtest"
	"github.com/ws4charlie/quorum-vault/internal/pki"
	"github.com/ws4charlie/quorum-vault/internal/pki/pkitest"
)

// The check names each input the chain does not have, and why: spent (the node knows the transaction that made it) or missing (it does not).
func TestMissingInputsSaysSpentOrMissing(t *testing.T) {
	e := newWEnv(t)
	spent, missing, fine := e.fund(100_000), e.fund(100_000), e.fund(100_000)
	e.node.txs[spent], e.node.txs[fine] = 3, 3 // the node knows these transactions; missing is unknown to it
	e.node.spent[spent+":0"], e.node.spent[missing+":0"] = true, true
	u, err := e.build("w1", 250_000, false)
	if err != nil {
		t.Fatal(err)
	}
	got, err := e.a.MissingInputs(context.Background(), u)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{spent + ":0": "spent", missing + ":0": "missing"}
	if len(got) != 2 || got[0].Why != want[got[0].Outpoint] || got[1].Why != want[got[1].Outpoint] {
		t.Fatalf("missing %+v, want %v", got, want)
	}
	// The node cannot be asked: an error, nothing named.
	e.node.srv.Close()
	if got, err := e.a.MissingInputs(context.Background(), u); err == nil || got != nil {
		t.Fatalf("node down: %+v %v", got, err)
	}
}

// The quarantine write works under the worker's own role (qv_worker), as the worker runs it: the output goes out of selection, reserved under
// "claimed" with the reason and the owner, and an output that is not available is left alone.
func TestQuarantineInputAsTheWorkerRole(t *testing.T) {
	e := newWEnv(t)
	id := e.fund(100_000)
	other := e.fund(100_000)
	ctx := context.Background()
	if _, err := e.a.pool.Exec(ctx, `UPDATE btc_utxos SET status='reserved', owner_kind='withdrawal', owner_id='w9' WHERE txid=$1`, other); err != nil {
		t.Fatal(err)
	}
	wp, err := pgxpool.New(ctx, pkitest.WithCert(dbtest.ServiceDSN(t, dbtest.DSN(e.a.pool), dbtest.RoleWorker), pki.ZoneBusiness, "worker", pki.ZoneBusiness))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(wp.Close)
	q := func(op string) bool {
		t.Helper()
		var held bool
		tx, err := wp.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		if held, _, err = e.a.QuarantineInput(ctx, tx, chain.MissingInput{Outpoint: op, Why: "spent"}, "withdrawal", "w1"); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		return held
	}
	if !q(id + ":0") {
		t.Fatal("an available output was not quarantined")
	}
	var st, kind, owner string
	if err := e.a.pool.QueryRow(ctx, `SELECT status, owner_kind, owner_id FROM btc_utxos WHERE txid=$1`, id).Scan(&st, &kind, &owner); err != nil {
		t.Fatal(err)
	}
	if st != "reserved" || kind != OwnerKindClaimed || owner != "drift:spent:withdrawal w1" {
		t.Fatalf("quarantined row: %s %s %s", st, kind, owner)
	}
	if q(other + ":0") {
		t.Fatal("an output another owner holds was taken")
	}
	// Out of selection: a build cannot take it (the only other output is held), so there is nothing to pay from.
	if _, err := e.build("w2", 50_000, false); err == nil {
		t.Fatal("a build took a quarantined output")
	}
	// An output the finding owner itself holds (its refused, never signed attempt's, given back when its rebuild step rolled back) is quarantined.
	mine := e.fund(100_000)
	if _, err := e.a.pool.Exec(ctx, `UPDATE btc_utxos SET status='reserved', owner_kind='withdrawal', owner_id='w1' WHERE txid=$1`, mine); err != nil {
		t.Fatal(err)
	}
	if !q(mine + ":0") {
		t.Fatal("an output the finding owner holds was not quarantined")
	}
	if err := e.a.pool.QueryRow(ctx, `SELECT owner_kind, owner_id FROM btc_utxos WHERE txid=$1`, mine).Scan(&kind, &owner); err != nil || kind != OwnerKindClaimed || owner != "drift:spent:withdrawal w1" {
		t.Fatalf("the owner's output: %s %s %v", kind, owner, err)
	}
}

// An output held for a resend (the output of a confirmed cancel of a batch) that the chain does not have is quarantined by the batch build that finds
// it: no resend can spend it. The builder then takes that batch's whole group out (to be parked), naming the quarantined output; it is at the head of
// the batch, as in the queue (the group keeps its queued_at), and the member behind it is paid by the batch built without it, never from the
// quarantined output. An output another owner holds is left alone, and the holder is named.
func TestQuarantineInputTakesAResendHeldOutputAndTheBatchTakesItsGroupOut(t *testing.T) {
	e := newWEnvWith(t, func(c *Config) { c.MaxTxFeeSats = 100_000 })
	ctx := context.Background()
	held := e.fund(100_000)
	if _, err := e.a.pool.Exec(ctx, `UPDATE btc_utxos SET vout=0 WHERE txid=$1`, held); err != nil {
		t.Fatal(err)
	}
	e.holdFor(held, "old")
	other := e.fund(100_000)
	if _, err := e.a.pool.Exec(ctx, `UPDATE btc_utxos SET status='reserved', owner_kind='withdrawal', owner_id='w9' WHERE txid=$1`, other); err != nil {
		t.Fatal(err)
	}
	q := func(op string) (bool, string) {
		t.Helper()
		tx, err := e.a.pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		h, who, err := e.a.QuarantineInput(ctx, tx, chain.MissingInput{Outpoint: op, Why: "spent"}, OwnerKindBatch, "new")
		if err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		return h, who
	}
	if h, who := q(other + ":0"); h || who != "withdrawal/w9" {
		t.Fatalf("another owner's output: held %v, holder %q", h, who)
	}
	if h, who := q("ffff:0"); h || who != "no books row" {
		t.Fatalf("an output not in the books: held %v, holder %q", h, who)
	}
	if h, _ := q(held + ":0"); !h {
		t.Fatal("the resend-held output was not quarantined")
	}
	var kind, owner string
	if err := e.a.pool.QueryRow(ctx, `SELECT owner_kind, owner_id FROM btc_utxos WHERE txid=$1`, held).Scan(&kind, &owner); err != nil || kind != OwnerKindClaimed ||
		owner != "drift:spent:batch new; held for resend of old" {
		t.Fatalf("the resend-held output: %s %s %v", kind, owner, err)
	}
	// The queue order: the cancelled batch's group first, a plain member behind it.
	e.fund(100_000)
	ms := []BatchMember{{ID: "a", To: e.dest, Amount: 10_000, ResendOf: "old"}, {ID: "b", To: e.dest, Amount: 10_000, ResendOf: "old"}, {ID: "p", To: e.dest, Amount: 10_000}}
	var me *chain.BatchMemberError
	_, err := e.buildBatch("next", ms, true)
	if !errors.As(err, &me) || !errors.Is(err, chain.ErrResendHoldGone) || strings.Join(me.Members(), ",") != "a,b" ||
		!strings.Contains(err.Error(), "held output "+held+":0 quarantined as books vs chain drift") {
		t.Fatalf("the group at the head: %v", err)
	}
	if e.count("reserved") != 2 {
		t.Fatalf("reserved %d: the refused build must reserve nothing (the quarantined and the other owner's outputs only)", e.count("reserved"))
	}
	// Built again without the group (custody parks it), the member behind it is paid, never from the quarantined output.
	b, err := e.buildBatch("next2", ms[2:], true)
	if err != nil || b.Funded != 1 {
		t.Fatalf("funded %d, %v: the member behind the group must be paid", b.Funded, err)
	}
	for _, in := range e.payload(b.Tx).Inputs {
		if in.TxID == held {
			t.Fatal("the batch spends the quarantined output")
		}
	}
}
