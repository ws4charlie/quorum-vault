package sol

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/ws4charlie/quorum-vault/internal/chain"
	"github.com/ws4charlie/quorum-vault/internal/db/dbtest"
)

// PC2: the Solana abandon proof against solana-test-validator (QV_SOL_RPC; skipped without it unless QV_REQUIRE_CHAIN=1). K is the hot key, A its nonce
// account 0 storing V; w1's version is a durable-nonce transfer on V.

type solAb struct {
	t    *testing.T
	ctx  context.Context
	a    *Adapter
	k    edKey
	acct [32]byte
	v    [32]byte
	ours []byte // w1's version: advance A, then transfer
	q    chain.AbandonQuery
}

func newSolAb(t *testing.T) *solAb {
	t.Helper()
	url := os.Getenv("QV_SOL_RPC")
	if url == "" {
		if os.Getenv("QV_REQUIRE_CHAIN") == "1" {
			t.Fatal("sol (QV_REQUIRE_CHAIN=1): QV_SOL_RPC is not set")
		}
		t.Skip("sol: QV_SOL_RPC is not set")
	}
	e := &solAb{t: t, ctx: context.Background(), k: newEdKey()}
	e.a = &Adapter{cfg: &validatedConfig{Config: Config{Chain: "sol-t"}}, rpc: NewRPC(url), pool: dbtest.New(t)}
	var sig string
	if err := e.a.rpc.Call(e.ctx, &sig, "requestAirdrop", Address(e.k.Pub), 2_000_000_000, map[string]any{"commitment": Confirmed}); err != nil {
		t.Fatal(err)
	}
	e.final(sig)
	e.acct = NonceAddress(e.k.Pub, 0)
	e.final(e.send(e.recent(), CreateNonceIxs(e.k.Pub, 0, DefaultNonceRent)...))
	st, err := e.a.rpc.GetNonce(e.ctx, Address(e.acct), Finalized)
	if err != nil {
		t.Fatal(err)
	}
	e.v = st.Value
	e.ours = Compile(e.k.Pub, e.v, AdvanceNonceIx(e.acct, e.k.Pub), TransferIx(e.k.Pub, NonceAddress(e.k.Pub, 9), 1000))
	pl, _ := json.Marshal(Payload{Message: e.ours})
	for _, q := range []string{
		`INSERT INTO sol_nonce_accounts (chain, address, hot_address, idx) VALUES ('sol-t', $1, $2, 0)`,
		`INSERT INTO sol_nonce_allocations (chain, address, hot_address, nonce_value, owner_kind, owner_id, status, payload, price) VALUES ('sol-t', $1, $2, $3, 'withdrawal', 'w1', 'broadcast', $4, 0)`,
	} {
		args := []any{Address(e.acct), Address(e.k.Pub)}
		if strings.Contains(q, "allocations") {
			args = append(args, Address(e.v), pl)
		}
		if _, err := e.a.pool.Exec(e.ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	e.q = chain.AbandonQuery{OwnerKind: "withdrawal", OwnerID: "w1", Versions: []chain.AbandonVersion{{ID: "wd:w1:a1", Payloads: [][]byte{pl}, MayExist: true}}}
	return e
}

func (e *solAb) recent() [32]byte {
	e.t.Helper()
	h, err := e.a.rpc.LatestBlockhash(e.ctx, Confirmed)
	if err != nil {
		e.t.Fatal(err)
	}
	return h
}

func (e *solAb) sendMsg(msg []byte) string {
	e.t.Helper()
	raw := append(append(compactU16(1), e.k.Sign(msg)...), msg...)
	sig, err := e.a.rpc.SendRaw(e.ctx, raw)
	if err != nil {
		e.t.Fatal(err)
	}
	return sig
}

func (e *solAb) send(blockhash [32]byte, ixs ...Ix) string {
	return e.sendMsg(Compile(e.k.Pub, blockhash, ixs...))
}

// final waits until the transaction is finalized.
func (e *solAb) final(sig string) *Transaction {
	e.t.Helper()
	for i := 0; i < 300; i++ {
		if t, err := e.a.rpc.getTransactionAt(e.ctx, sig, Finalized); err == nil && t != nil {
			return t
		}
		time.Sleep(200 * time.Millisecond)
	}
	e.t.Fatalf("%s did not finalize", sig)
	return nil
}

func TestAbandonProofSOL(t *testing.T) {
	t.Run("V still stored: cancel, not abandon", func(t *testing.T) {
		e := newSolAb(t)
		if _, err := e.a.ProveAbandon(e.ctx, e.q); !errors.Is(err, chain.ErrAbandonCancel) {
			t.Fatalf("%v", err)
		}
	})
	t.Run("a FAILED durable-nonce transaction on V is listed with its error and consumed V: S", func(t *testing.T) {
		e := newSolAb(t)
		sig := e.send(e.v, AdvanceNonceIx(e.acct, e.k.Pub), TransferIx(e.k.Pub, NonceAddress(e.k.Pub, 8), 1_000_000_000_000)) // more than K has: fails
		tx := e.final(sig)
		if tx.Meta == nil || len(tx.Meta.Err) == 0 || string(tx.Meta.Err) == "null" {
			t.Fatalf("the transaction did not fail: %+v", tx.Meta)
		}
		// the Gate's two claims: getSignaturesForAddress lists it with err, and the nonce advanced
		list, err := e.a.rpc.Signatures(e.ctx, Address(e.acct), Finalized, "", 10)
		if err != nil || len(list) == 0 || list[0].Signature != sig || len(list[0].Err) == 0 || string(list[0].Err) == "null" {
			t.Fatalf("not listed with its error: %+v %v", list, err)
		}
		var st struct {
			Value []*struct {
				Err any `json:"err"`
			} `json:"value"`
		}
		if err := e.a.rpc.Call(e.ctx, &st, "getSignatureStatuses", []string{sig}, map[string]any{"searchTransactionHistory": true}); err != nil || len(st.Value) != 1 || st.Value[0] == nil || st.Value[0].Err == nil {
			t.Fatalf("searchTransactionHistory: %+v %v", st, err)
		}
		now, _ := e.a.rpc.GetNonce(e.ctx, Address(e.acct), Finalized)
		if now.Value == e.v {
			t.Fatal("a failed durable-nonce transaction did not advance the nonce")
		}
		ev, err := e.a.ProveAbandon(e.ctx, e.q)
		if err != nil || ev.Spender != sig || ev.Height != tx.Slot || ev.Block == "" || ev.SpenderJob != "" || ev.Consumed != Address(e.acct)+":"+Address(e.v) {
			t.Fatalf("%+v %v", ev, err)
		}
		if err := e.a.RecheckAbandon(e.ctx, e.q, ev); err != nil {
			t.Fatalf("recheck: %v", err)
		}
		p, _ := e.a.PlanAbandonReservation(e.ctx, e.q, ev)
		dbtx, _ := e.a.pool.Begin(e.ctx)
		if err := e.a.ApplyAbandonReservation(e.ctx, dbtx, e.q, ev, p, "chg-1"); err != nil {
			t.Fatal(err)
		}
		_ = dbtx.Commit(e.ctx)
		if r, err := e.a.Reservation(e.ctx, e.a.pool, "withdrawal", "w1"); err != nil || r.Open {
			t.Fatalf("still open: %+v %v", r, err)
		}
	})
	t.Run("S is the owner's own version (signed, never recorded): ours", func(t *testing.T) {
		e := newSolAb(t)
		sig := e.sendMsg(e.ours)
		e.final(sig)
		var oe *chain.AbandonOursError
		if _, err := e.a.ProveAbandon(e.ctx, e.q); !errors.As(err, &oe) || oe.TxID != sig || oe.Version != "wd:w1:a1" {
			t.Fatalf("%v", err)
		}
	})
	t.Run("V moved by a transaction that did not sign it: refused with its own reason, naming it, nothing released (Gate B4)", func(t *testing.T) {
		e := newSolAb(t)
		sig := e.send(e.recent(), AdvanceNonceIx(e.acct, e.k.Pub)) // an advance in an ordinary transaction
		e.final(sig)
		_, err := e.a.ProveAbandon(e.ctx, e.q)
		var ue *chain.AbandonUnprovableError
		if !errors.As(err, &ue) || !errors.Is(err, chain.ErrAbandonRefused) || errors.Is(err, chain.ErrNodeUnavailable) || len(ue.Movers) != 1 || ue.Movers[0] != sig ||
			!strings.Contains(err.Error(), sig) || !strings.Contains(err.Error(), "not provable") || !strings.Contains(err.Error(), "nonce authority") {
			t.Fatalf("%v", err)
		}
		if r, err := e.a.Reservation(e.ctx, e.a.pool, "withdrawal", "w1"); err != nil || !r.Open {
			t.Fatalf("the reservation changed: %+v %v", r, err)
		}
		var st string
		if err := e.a.pool.QueryRow(e.ctx, `SELECT status FROM sol_nonce_allocations WHERE owner_id='w1'`).Scan(&st); err != nil || st != "broadcast" {
			t.Fatalf("the allocation is %q (%v)", st, err)
		}
	})
	// the neighbour of B4: the same ordinary advance, but after a durable-nonce transaction signed with V (failed or succeeded): that one is S
	for _, c := range []struct {
		name string
		lam  uint64
		fail bool
	}{{"failed", 1_000_000_000_000, true}, {"succeeded", 1_000_000, false}} { // succeeded: 1_000_000 lamports, above the rent-exempt minimum of a new account
		t.Run("a "+c.name+" durable-nonce transaction on V, then an ordinary advance: S is the durable one", func(t *testing.T) {
			e := newSolAb(t)
			sig := e.send(e.v, AdvanceNonceIx(e.acct, e.k.Pub), TransferIx(e.k.Pub, NonceAddress(e.k.Pub, 7), c.lam)) // not w1's version (another destination)
			tx := e.final(sig)
			if failed := tx.Meta != nil && len(tx.Meta.Err) > 0 && string(tx.Meta.Err) != "null"; failed != c.fail {
				t.Fatalf("failed=%v, want %v: %+v", failed, c.fail, tx.Meta)
			}
			e.final(e.send(e.recent(), AdvanceNonceIx(e.acct, e.k.Pub)))
			ev, err := e.a.ProveAbandon(e.ctx, e.q)
			if err != nil || ev.Spender != sig || ev.Height != tx.Slot || ev.Consumed != Address(e.acct)+":"+Address(e.v) {
				t.Fatalf("%+v %v", ev, err)
			}
			if err := e.a.RecheckAbandon(e.ctx, e.q, ev); err != nil {
				t.Fatalf("recheck: %v", err)
			}
		})
	}
	t.Run("S older than the walk's window: refused, with no advice to give a hint (a hint is compared only after the walk found S)", func(t *testing.T) {
		e := newSolAb(t)
		sig := e.send(e.v, AdvanceNonceIx(e.acct, e.k.Pub), TransferIx(e.k.Pub, NonceAddress(e.k.Pub, 7), 1_000_000))
		e.final(sig)
		e.final(e.send(e.recent(), AdvanceNonceIx(e.acct, e.k.Pub))) // a newer transaction on A: S is now outside a window of 1
		abandonWindow = 1
		t.Cleanup(func() { abandonWindow = AbandonMaxSignatures })
		for _, hint := range []string{"", sig} { // the hint names the real S: still refused, the same way
			q := e.q
			q.Spender = hint
			_, err := e.a.ProveAbandon(e.ctx, q)
			if !errors.Is(err, chain.ErrAbandonRefused) || errors.Is(err, chain.ErrNodeUnavailable) || !strings.Contains(err.Error(), "within the last 1 transactions") ||
				strings.Contains(err.Error(), "hint") {
				t.Fatalf("hint %q: %v", hint, err)
			}
		}
		abandonWindow = AbandonMaxSignatures
		if ev, err := e.a.ProveAbandon(e.ctx, e.q); err != nil || ev.Spender != sig { // inside the window: found
			t.Fatalf("%+v %v", ev, err)
		}
	})
	t.Run("the node cannot answer", func(t *testing.T) {
		e := newSolAb(t)
		e.a.rpc = NewRPC("http://127.0.0.1:1")
		if _, err := e.a.ProveAbandon(e.ctx, e.q); !errors.Is(err, chain.ErrNodeUnavailable) {
			t.Fatalf("%v", err)
		}
	})
}

// edKey is a plain Ed25519 key (soltest imports this package).
type edKey struct {
	Pub  [32]byte
	priv ed25519.PrivateKey
}

func newEdKey() edKey {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	var k edKey
	copy(k.Pub[:], pub)
	k.priv = priv
	return k
}

func (k edKey) Sign(msg []byte) []byte { return ed25519.Sign(k.priv, msg) }
