package evm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/ethclient"
	"github.com/holiman/uint256"

	"github.com/ws4charlie/quorum-vault/internal/chain"
)

// PC2: the EVM abandon proof against a local anvil. w1 is built (its nonce n allocated, not broadcast); S is what uses n.

func (e *tenv) abQuery() chain.AbandonQuery {
	return chain.AbandonQuery{OwnerKind: "withdrawal", OwnerID: "w1", PartitionID: "hot-0", IntentID: "w1",
		Versions: []chain.AbandonVersion{{ID: "wd:w1:a1", Track: "wd:w1", MayExist: true}}}
}

func (e *tenv) abBuild() (chain.UnsignedTx, uint64) {
	e.t.Helper()
	e.mint(e.usdt, e.hot, 1_000_000)
	u := e.buildW("w1", "USDT", e.dest.Hex(), 10)
	return u, payloadOf(e.t, u).Nonce
}

func TestAbandonProofEVM(t *testing.T) {
	t.Run("not used yet: cancel, not abandon", func(t *testing.T) {
		e := newEnv(t)
		e.abBuild()
		if _, err := e.ad.ProveAbandon(e.ctx, e.abQuery()); !errors.Is(err, chain.ErrAbandonCancel) {
			t.Fatalf("%v", err)
		}
	})
	t.Run("S by sender and nonce: below depth waits, at depth named; re-checked; the allocation abandoned; the next owner gets a new nonce", func(t *testing.T) {
		e := newEnv(t)
		_, n := e.abBuild()
		s := e.sendRaw(e.hotKey, &e.dest, big.NewInt(1), nil, 21000) // a transaction of the key that is none of w1's versions
		r := e.receipt(s.Hash())
		if s.Nonce() != n {
			t.Fatalf("S nonce %d, the allocation %d", s.Nonce(), n)
		}
		if _, err := e.ad.ProveAbandon(e.ctx, e.abQuery()); !errors.Is(err, chain.ErrAbandonWait) {
			t.Fatalf("below depth: %v", err)
		}
		e.mine(e.cfg.Confirmations)
		ev, err := e.ad.ProveAbandon(e.ctx, e.abQuery())
		if err != nil || ev.Spender != s.Hash().Hex() || ev.Height != r.BlockNumber.Uint64() || ev.Block != r.BlockHash.Hex() || ev.By != "" || ev.SpenderJob != "" ||
			!strings.HasSuffix(ev.Consumed, ":"+itoa(n)) {
			t.Fatalf("%+v %v", ev, err)
		}
		// the hint: checked by the same rules
		q := e.abQuery()
		q.Spender, q.Block = s.Hash().Hex(), r.BlockHash.Hex()
		if ev2, err := e.ad.ProveAbandon(e.ctx, q); err != nil || ev2 != ev {
			t.Fatalf("hint: %+v %v", ev2, err)
		}
		q.Block = common.Hash{1}.Hex()
		if _, err := e.ad.ProveAbandon(e.ctx, q); !errors.Is(err, chain.ErrAbandonRefused) {
			t.Fatalf("wrong block: %v", err)
		}
		if err := e.ad.RecheckAbandon(e.ctx, e.abQuery(), ev); err != nil {
			t.Fatalf("recheck: %v", err)
		}
		// a hole of the address is never touched
		if _, err := e.pool.Exec(e.ctx, `INSERT INTO evm_nonce_allocations (chain, address, nonce, owner_kind, owner_id, status) VALUES ($1, $2, 900, 'hole', 'withdrawal:w0', 'allocated')`,
			e.cfg.Chain, e.hot.Hex()); err != nil {
			t.Fatal(err)
		}
		p, err := e.ad.PlanAbandonReservation(e.ctx, e.abQuery(), ev)
		if err != nil || len(p.Inputs) != 1 || p.Inputs[0].Action != chain.AbandonSpentForeign {
			t.Fatalf("%+v %v", p, err)
		}
		tx, _ := e.pool.Begin(e.ctx)
		if err := e.ad.ApplyAbandonReservation(e.ctx, tx, e.abQuery(), ev, p, "chg-1"); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(e.ctx); err != nil {
			t.Fatal(err)
		}
		if st := e.allocStatus("w1"); st != "abandoned" {
			t.Fatalf("allocation %s", st)
		}
		if st := e.allocStatus("withdrawal:w0"); st != "allocated" {
			t.Fatalf("the hole changed: %s", st)
		}
		if r, err := e.ad.Reservation(e.ctx, e.pool, "withdrawal", "w1"); err != nil || r.Open {
			t.Fatalf("still open: %+v %v", r, err)
		}
		// abandoned counts as used: the next owner gets a nonce above n
		u2 := e.buildW("w2", "USDT", e.dest.Hex(), 10)
		if n2 := payloadOf(t, u2).Nonce; n2 <= n {
			t.Fatalf("the allocator reused nonce %d (n %d)", n2, n)
		}
	})
	t.Run("a version of ours mined: ours, settle as it", func(t *testing.T) {
		e := newEnv(t)
		u, _ := e.abBuild()
		h := e.mustBroadcast(u)
		e.receipt(common.HexToHash(h))
		e.mine(e.cfg.Confirmations)
		var oe *chain.AbandonOursError
		if _, err := e.ad.ProveAbandon(e.ctx, e.abQuery()); !errors.As(err, &oe) || !strings.EqualFold(oe.TxID, h) {
			t.Fatalf("%v", err)
		}
	})
	t.Run("S by an EIP-7702 authorization of the sender: by=authorization", func(t *testing.T) {
		e := newEnv(t)
		_, n := e.abBuild()
		auth, err := types.SignSetCode(e.hotKey, types.SetCodeAuthorization{ChainID: *uint256.NewInt(e.cfg.ChainID), Address: e.usdt, Nonce: n})
		if err != nil {
			t.Fatal(err)
		}
		from := crypto.PubkeyToAddress(e.deployer.PublicKey)
		dn, _ := e.ec.PendingNonceAt(e.ctx, from)
		tip, feeCap := e.fees()
		stx := types.NewTx(&types.SetCodeTx{ChainID: uint256.NewInt(e.cfg.ChainID), Nonce: dn, GasTipCap: uint256.MustFromBig(tip), GasFeeCap: uint256.MustFromBig(feeCap),
			Gas: 100_000, To: e.dest, AuthList: []types.SetCodeAuthorization{auth}})
		signed, err := types.SignTx(stx, types.LatestSignerForChainID(stx.ChainId()), e.deployer)
		if err != nil {
			t.Fatal(err)
		}
		if err := e.ec.SendTransaction(e.ctx, signed); err != nil {
			t.Skipf("the node does not take type-4 transactions: %v", err)
		}
		e.receipt(signed.Hash())
		e.mine(e.cfg.Confirmations)
		ev, err := e.ad.ProveAbandon(e.ctx, e.abQuery())
		if err != nil || ev.Spender != signed.Hash().Hex() || ev.By != chain.AbandonByAuthorization {
			t.Fatalf("%+v %v", ev, err)
		}
	})
	t.Run("a reorg after the proof: refused at the re-check", func(t *testing.T) {
		e := newEnv(t)
		e.abBuild()
		var snap string
		if err := e.rpc.CallContext(e.ctx, &snap, "evm_snapshot"); err != nil {
			t.Fatal(err)
		}
		s := e.sendRaw(e.hotKey, &e.dest, big.NewInt(1), nil, 21000)
		e.receipt(s.Hash())
		e.mine(e.cfg.Confirmations)
		ev, err := e.ad.ProveAbandon(e.ctx, e.abQuery())
		if err != nil {
			t.Fatal(err)
		}
		var ok bool
		if err := e.rpc.CallContext(e.ctx, &ok, "evm_revert", snap); err != nil || !ok {
			t.Fatalf("revert: %v", err)
		}
		e.mine(e.cfg.Confirmations + 1)
		if err := e.ad.RecheckAbandon(e.ctx, e.abQuery(), ev); !errors.Is(err, chain.ErrAbandonRefused) {
			t.Fatalf("%v", err)
		}
	})
	for _, id := range []uint64{11155111, 84532} { // the test node's chain, and Base Sepolia's (anvil_setChainId; the adapter configured for it)
		t.Run(fmt.Sprintf("an impersonated S (no signature of the hot key) is refused on chain %d", id), func(t *testing.T) { impersonatedRefused(t, id) })
	}
	t.Run("every version must be at (address, n): a version at another nonce or address is refused (PC2-fix1b P3-5)", func(t *testing.T) {
		e := newEnv(t)
		u, n := e.abBuild()
		s := e.sendRaw(e.hotKey, &e.dest, big.NewInt(1), nil, 21000)
		e.receipt(s.Hash())
		e.mine(e.cfg.Confirmations)
		q := e.abQuery()
		q.Versions[0].Payloads = [][]byte{u.Payload}
		if _, err := e.ad.ProveAbandon(e.ctx, q); err != nil {
			t.Fatalf("the version at (hot, %d): %v", n, err)
		}
		p := payloadOf(t, u)
		for _, bad := range []func(*Payload){func(p *Payload) { p.Nonce = n + 1 }, func(p *Payload) { p.From = e.dest.Hex() }} {
			pp := p
			bad(&pp)
			raw, _ := json.Marshal(pp)
			q := e.abQuery()
			q.Versions = append(q.Versions, chain.AbandonVersion{ID: "wd:w1:a2", Track: "wd:w1", Payloads: [][]byte{raw}, MayExist: true})
			if _, err := e.ad.ProveAbandon(e.ctx, q); !errors.Is(err, chain.ErrAbandonRefused) || !strings.Contains(err.Error(), "wd:w1:a2") {
				t.Fatalf("a version at %s/%d: %v", pp.From, pp.Nonce, err)
			}
		}
	})
	t.Run("a node that answers a false from (S signed by another key) is refused, in prove and in recheck", func(t *testing.T) {
		e := newEnv(t)
		_, n := e.abBuild()
		x, _ := crypto.GenerateKey()
		xa := crypto.PubkeyToAddress(x.PublicKey)
		if err := e.rpc.CallContext(e.ctx, nil, "anvil_setBalance", xa, "0xde0b6b3a7640000"); err != nil {
			t.Fatal(err)
		}
		if err := e.rpc.CallContext(e.ctx, nil, "anvil_setNonce", xa, "0x"+new(big.Int).SetUint64(n).Text(16)); err != nil {
			t.Fatal(err)
		}
		sx := e.sendRaw(x, &e.dest, big.NewInt(1), nil, 21000) // X's transaction at nonce n: not the hot key's
		r := e.receipt(sx.Hash())
		e.mine(e.cfg.Confirmations)
		// the lying node: the hot address's nonce passed n in X's block, and X's transaction is "from" the hot address
		lie := liar(t, e.url, e.hot, n, r.BlockNumber.Uint64(), sx.Hash())
		ec, err := ethclient.Dial(lie)
		if err != nil {
			t.Fatal(err)
		}
		a := &Adapter{cfg: e.ad.cfg, pool: e.ad.pool, ec: ec}
		if ev, err := a.ProveAbandon(e.ctx, e.abQuery()); !errors.Is(err, chain.ErrAbandonRefused) {
			t.Errorf("a false from was believed: %+v %v", ev, err)
		}
		ev := chain.AbandonEvidence{Spender: sx.Hash().Hex(), Block: r.BlockHash.Hex(), Height: r.BlockNumber.Uint64(), Consumed: e.hot.Hex() + ":" + itoa(n)}
		if err := a.RecheckAbandon(e.ctx, e.abQuery(), ev); !errors.Is(err, chain.ErrAbandonRefused) {
			t.Fatalf("the re-check believed a false from: %v", err)
		}
	})
	t.Run("the node cannot answer: never refused", func(t *testing.T) {
		e := newEnv(t)
		e.abBuild()
		dead, err := ethclient.Dial("http://127.0.0.1:1")
		if err != nil {
			t.Fatal(err)
		}
		a := &Adapter{cfg: e.ad.cfg, pool: e.ad.pool, ec: dead}
		if _, err := a.ProveAbandon(e.ctx, e.abQuery()); !errors.Is(err, chain.ErrNodeUnavailable) {
			t.Fatalf("%v", err)
		}
	})
}

func itoa(n uint64) string { return new(big.Int).SetUint64(n).String() }

// liar is a node in front of url that lies for one address: its nonce is n+1 from block b on (n before), and the transaction tx is "from" it.
func liar(t *testing.T, url string, addr common.Address, n, b uint64, tx common.Hash) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var req struct {
			ID     json.RawMessage   `json:"id"`
			Method string            `json:"method"`
			Params []json.RawMessage `json:"params"`
		}
		_ = json.Unmarshal(body, &req)
		if req.Method == "eth_getTransactionCount" && len(req.Params) == 2 {
			var who common.Address
			var tag string
			_ = json.Unmarshal(req.Params[0], &who)
			_ = json.Unmarshal(req.Params[1], &tag)
			if who == addr {
				at := ^uint64(0)
				if strings.HasPrefix(tag, "0x") {
					v, _ := new(big.Int).SetString(tag[2:], 16)
					at = v.Uint64()
				}
				nonce := n
				if at >= b {
					nonce = n + 1
				}
				fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":"0x%x"}`, req.ID, nonce)
				return
			}
		}
		resp, err := http.Post(url, "application/json", bytes.NewReader(body))
		if err != nil {
			http.Error(w, err.Error(), 502)
			return
		}
		defer resp.Body.Close()
		out, _ := io.ReadAll(resp.Body)
		if strings.HasPrefix(req.Method, "eth_getBlockBy") || req.Method == "eth_getTransactionByHash" {
			var m map[string]any
			if json.Unmarshal(out, &m) == nil {
				rewriteFrom(m["result"], tx, addr)
				out, _ = json.Marshal(m)
			}
		}
		w.Write(out)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func rewriteFrom(v any, tx common.Hash, addr common.Address) {
	switch x := v.(type) {
	case map[string]any:
		if h, ok := x["hash"].(string); ok && strings.EqualFold(h, tx.Hex()) {
			x["from"] = addr.Hex()
		}
		for _, c := range x {
			rewriteFrom(c, tx, addr)
		}
	case []any:
		for _, c := range x {
			rewriteFrom(c, tx, addr)
		}
	}
}

func impersonatedRefused(t *testing.T, chainID uint64) {
	e := newEnv(t)
	_, n := e.abBuild()
	if chainID != e.cfg.ChainID {
		if err := e.rpc.CallContext(e.ctx, nil, "anvil_setChainId", chainID); err != nil {
			t.Fatal(err)
		}
		back := e.cfg.ChainID
		t.Cleanup(func() { _ = e.rpc.CallContext(context.Background(), nil, "anvil_setChainId", back) }) // the node is shared: the next test checks 11155111
		e.ad.cfg.ChainID = chainID
	}
	if err := e.rpc.CallContext(e.ctx, nil, "anvil_impersonateAccount", e.hot); err != nil {
		t.Fatal(err)
	}
	defer e.rpc.CallContext(e.ctx, nil, "anvil_stopImpersonatingAccount", e.hot)
	var h common.Hash
	if err := e.rpc.CallContext(e.ctx, &h, "eth_sendTransaction", map[string]any{"from": e.hot, "to": e.dest, "value": "0x1", "gas": "0x5208",
		"nonce": "0x" + new(big.Int).SetUint64(n).Text(16)}); err != nil {
		t.Fatal(err)
	}
	r := e.receipt(h)
	e.mine(e.cfg.Confirmations)
	if ev, err := e.ad.ProveAbandon(e.ctx, e.abQuery()); !errors.Is(err, chain.ErrAbandonRefused) {
		t.Errorf("chain %d: an impersonated S was accepted: %+v %v", chainID, ev, err)
	}
	ev := chain.AbandonEvidence{Spender: h.Hex(), Block: r.BlockHash.Hex(), Height: r.BlockNumber.Uint64(), Consumed: e.hot.Hex() + ":" + itoa(n)}
	if err := e.ad.RecheckAbandon(e.ctx, e.abQuery(), ev); !errors.Is(err, chain.ErrAbandonRefused) {
		t.Fatalf("chain %d: the re-check accepted an impersonated S: %v", chainID, err)
	}
}
