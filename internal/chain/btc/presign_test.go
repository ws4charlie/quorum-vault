package btc

import (
	"context"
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
		if held, err = e.a.QuarantineInput(ctx, tx, chain.MissingInput{Outpoint: op, Why: "spent"}, "withdrawal", "w1"); err != nil {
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
