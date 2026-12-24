package btc

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	btcecdsa "github.com/btcsuite/btcd/btcec/v2/ecdsa"
	"github.com/btcsuite/btcd/btcutil/hdkeychain"
	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/txscript"
	"github.com/btcsuite/btcd/wire"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/jackc/pgx/v5"

	"github.com/ws4charlie/quorum-vault/internal/chain"
	"github.com/ws4charlie/quorum-vault/internal/db/dbtest"
)

const wPart = "qv-us/btc-t/BTC/hot/omnibus/0"

type wEnv struct {
	t    *testing.T
	a    *Adapter
	node *fakeNode
	priv *hdkeychain.ExtendedKey
	hot  string
	dest string
	n    int
	vs   uint64 // the size of the transaction refuse built last
	cfg  Config // what the adapter was made from, to make another one on the same database (a restart)
}

func newWEnv(t *testing.T) *wEnv { return newWEnvWith(t, nil) }

// newWEnvWith is newWEnv with a change to the config: the adapter, one hot shard, five inputs at most, a fallback rate of 10 sat/vB.
func newWEnvWith(t *testing.T, change func(*Config)) *wEnv {
	t.Helper()
	node := newNode(t)
	m, _ := hdkeychain.NewMaster(bytes.Repeat([]byte{7}, 32), &chaincfg.RegressionNetParams)
	k := m
	for _, n := range []uint32{hdkeychain.HardenedKeyStart + 84, hdkeychain.HardenedKeyStart + 1, hdkeychain.HardenedKeyStart} {
		k, _ = k.Derive(n)
	}
	xpub, _ := k.Neuter()
	acct, _ := NewAccount("regtest", xpub.String())
	hot, _ := acct.Address([]uint32{1, 0})
	dest := foreignDest()
	pool := dbtest.New(t)
	cfg := Config{Chain: "btc-t", Network: "regtest", RPCURL: node.srv.URL, AccountXpub: xpub.String(),
		HotShards: []HotShardConfig{{PartitionID: wPart, Address: hot, Path: []uint32{1, 0}}}, MaxInputs: 5, FallbackFeeRate: 10, MaxFeeRate: 50, MaxTxFeeSats: 25_000}
	if change != nil {
		change(&cfg)
	}
	a, err := New(context.Background(), cfg, pool)
	if err != nil {
		t.Fatal(err)
	}
	return &wEnv{t: t, a: a, node: node, priv: k, hot: hot, dest: dest, cfg: cfg}
}

func foreignDest() string {
	m, _ := hdkeychain.NewMaster(bytes.Repeat([]byte{9}, 32), &chaincfg.RegressionNetParams)
	p, _ := m.Neuter()
	a, _ := NewAccount("regtest", p.String())
	s, _ := a.Address([]uint32{0, 0})
	return s
}

// fund inserts an available output of value sats, older than any inserted after it.
func (e *wEnv) fund(value int64) string {
	e.t.Helper()
	e.n++
	var h [32]byte
	h[0], h[31] = byte(e.n), 0xEE
	id := hex.EncodeToString(h[:])
	if _, err := e.a.pool.Exec(context.Background(), `INSERT INTO btc_utxos (chain, txid, vout, value, partition_id, path, created_at) VALUES ('btc-t',$1,0,$2,$3,'1/0', now() + $4::interval)`,
		id, value, wPart, fmt.Sprintf("%d seconds", e.n)); err != nil {
		e.t.Fatal(err)
	}
	return id
}

func (e *wEnv) build(id string, amount int64, commit bool) (chain.UnsignedTx, error) {
	e.t.Helper()
	tx, err := e.a.pool.Begin(context.Background())
	if err != nil {
		e.t.Fatal(err)
	}
	u, err := e.a.BuildWithdrawal(context.Background(), tx, chain.WithdrawalIntent{ID: id, PartitionID: wPart, Asset: "BTC", To: e.dest, Amount: big.NewInt(amount)})
	if err != nil || !commit {
		tx.Rollback(context.Background())
		return u, err
	}
	if err := tx.Commit(context.Background()); err != nil {
		e.t.Fatal(err)
	}
	return u, nil
}

func (e *wEnv) payload(u chain.UnsignedTx) Payload {
	p, err := DecodePayload(u.Payload)
	if err != nil {
		e.t.Fatal(err)
	}
	return p
}

func (e *wEnv) count(status string) int {
	var n int
	e.a.pool.QueryRow(context.Background(), `SELECT count(*) FROM btc_utxos WHERE chain='btc-t' AND status=$1`, status).Scan(&n)
	return n
}

// The oldest outputs are picked first, the payment is the first output and the change the second, the fee is rate x vsize, and the outputs
// are reserved with the attempt recorded.
func TestBuildWithdrawalSelectsOldestFirstWithChange(t *testing.T) {
	e := newWEnv(t)
	old1, old2 := e.fund(100_000), e.fund(100_000)
	e.fund(100_000)
	u, err := e.build("w1", 150_000, true)
	if err != nil {
		t.Fatal(err)
	}
	p := e.payload(u)
	if len(p.Inputs) != 2 || p.Inputs[0].TxID != old1 || p.Inputs[1].TxID != old2 || len(u.More) != 1 || u.KeyRef.Path != "1/0" || u.KeyRef.PartitionID != wPart {
		t.Fatalf("inputs %+v key %+v", p.Inputs, u.KeyRef)
	}
	fee := uint64(vsize(2, mustScript(t, e.dest), mustScript(t, e.hot))) * 10
	if len(p.Outputs) != 2 || p.Outputs[0].Address != e.dest || p.Outputs[0].Value != 150_000 || p.Outputs[1].Address != e.hot || p.Outputs[1].Value != 200_000-150_000-fee {
		t.Fatalf("outputs %+v, want 150000 to dest and %d change", p.Outputs, 50_000-fee)
	}
	if e.count("reserved") != 2 || e.count("available") != 1 {
		t.Fatalf("reserved %d available %d", e.count("reserved"), e.count("available"))
	}
	var f int64
	e.a.pool.QueryRow(context.Background(), `SELECT fee FROM btc_attempts WHERE chain='btc-t' AND owner_id='w1'`).Scan(&f)
	if uint64(f) != fee {
		t.Fatalf("attempt fee %d, want %d", f, fee)
	}
	if r, _ := e.a.Reservation(context.Background(), e.a.pool, "withdrawal", "w1"); !r.Open {
		t.Fatal("no open reservation")
	}
	// The digest is the first input's, and the signing zone's own rebuild agrees.
	built, _ := BuildUnsigned(p, e.a.acct)
	if !bytes.Equal(built.Digests[0], u.Digest) || !bytes.Equal(built.Digests[1], u.More[0].Digest) {
		t.Fatal("digests")
	}
}

func mustScript(t *testing.T, addr string) []byte {
	s, err := OutputScript(addr, &chaincfg.RegressionNetParams)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// The fee-bump reserve: the inputs must hold the payment, the fee cap for the final size and one dust change. One satoshi less and the build waits
// with chain.ErrFeeReserve (also ErrNotEnoughOutputs) and reserves nothing; at exactly the need it builds, with a change output of fee-cap room.
// (This replaces the old exact-amount and dust-change cases: a withdrawal always has a change output now.)
func TestBuildWithdrawalKeepsTheFeeBumpReserveInChange(t *testing.T) {
	e := newWEnv(t)
	vs := vsize(1, mustScript(t, e.dest), mustScript(t, e.hot))
	need := ReserveNeed(100_000, vs*10, vs, 25_000, 50)
	if want := 100_000 + min(25_000, 50*vs) + 294; need != want {
		t.Fatalf("need %d, want payment + fee cap + dust = %d", need, want)
	}
	e.fund(int64(need - 1))
	if _, err := e.build("short", 100_000, true); !errors.Is(err, chain.ErrFeeReserve) || !errors.Is(err, chain.ErrNotEnoughOutputs) {
		t.Fatalf("one satoshi short of the reserve: %v", err)
	} else if !strings.Contains(err.Error(), "reserve") || !strings.Contains(err.Error(), "releases it") {
		t.Fatalf("the error does not name the reserve and what releases it: %v", err)
	}
	if e.count("available") != 1 || e.count("reserved") != 0 {
		t.Fatal("a build that waits for the reserve reserved outputs")
	}
	e = newWEnv(t) // a shard that holds exactly the need
	e.fund(int64(need))
	u, err := e.build("exact", 100_000, true)
	if err != nil {
		t.Fatal(err)
	}
	p := e.payload(u)
	if len(p.Inputs) != 1 || len(p.Outputs) != 2 || p.Outputs[1].Address != e.hot {
		t.Fatalf("%+v", p)
	}
	fee := vs * 10
	if want := need - 100_000 - fee; p.Outputs[1].Value != want {
		t.Fatalf("change %d, want %d", p.Outputs[1].Value, want)
	}
}

// Too few outputs is a typed, retryable error and reserves nothing (the build rolled back); a fee above the cap is another, final one.
func TestBuildWithdrawalNotEnoughOutputs(t *testing.T) {
	e := newWEnv(t)
	e.fund(50_000)
	if _, err := e.build("w", 100_000, false); !errors.Is(err, chain.ErrNotEnoughOutputs) {
		t.Fatalf("%v", err)
	}
	if e.count("available") != 1 || e.count("reserved") != 0 {
		t.Fatal("a failed build reserved outputs")
	}
	// More inputs than max_inputs would be needed even from the largest outputs: also "not enough" (a consolidation makes room, later).
	e = newWEnv(t)
	for i := 0; i < 6; i++ {
		e.fund(21_000)
	}
	if _, err := e.build("w", 110_000, false); !errors.Is(err, chain.ErrNotEnoughOutputs) {
		t.Fatalf("six small outputs, five inputs at most: %v", err)
	}
	if e.count("reserved") != 0 {
		t.Fatal("a failed build reserved outputs")
	}
	if _, err := e.build("w", 80_000, true); err != nil {
		t.Fatal(err)
	}
}

// The oldest max_inputs outputs are taken while they can carry the payment. When they cannot but the shard holds more, the largest are taken instead:
// the order is decided before anything is reserved. A hot-to-cold move keeps eating the oldest.
func TestBuildWithdrawalFallsBackToTheLargestOutputs(t *testing.T) {
	e := newWEnv(t)
	var small []string
	for i := 0; i < 5; i++ { // the five oldest hold 50,000 in all: max_inputs is 5
		small = append(small, e.fund(10_000))
	}
	big1 := e.fund(200_000)
	e.fund(30_000)

	// A payment the oldest outputs can carry is paid by them, as before.
	u, err := e.build("fits", 15_000, false)
	if err != nil {
		t.Fatal(err)
	}
	in := e.payload(u).Inputs
	if len(in) != 3 || in[0].TxID != small[0] || in[1].TxID != small[1] || in[2].TxID != small[2] {
		t.Fatalf("inputs %+v, want the three oldest", in)
	}

	// The oldest five cannot carry 150,000, though the shard holds more outputs: the largest output pays it alone.
	u, err = e.build("big", 150_000, true)
	if err != nil {
		t.Fatalf("a shard that holds 200,000 in one output could not pay 150,000: %v", err)
	}
	if in := e.payload(u).Inputs; len(in) != 1 || in[0].TxID != big1 {
		t.Fatalf("inputs %+v, want only the largest output %s", in, big1)
	}
	if e.count("reserved") != 1 {
		t.Fatalf("%d outputs reserved, want only the largest", e.count("reserved"))
	}

	// A move to cold keeps eating the oldest, even when the largest could carry it alone.
	e2 := newWEnv(t)
	oldest := e2.fund(10_000)
	for i := 0; i < 5; i++ {
		e2.fund(10_000)
	}
	e2.fund(200_000)
	tx, err := e2.a.pool.Begin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	mu, err := e2.a.BuildWithdrawal(context.Background(), tx, chain.WithdrawalIntent{OwnerKind: "to-cold", ID: "mv", PartitionID: wPart, Asset: "BTC", To: e2.dest, Amount: big.NewInt(20_000)})
	if err != nil {
		tx.Rollback(context.Background())
		t.Fatal(err)
	}
	if err := tx.Commit(context.Background()); err != nil {
		t.Fatal(err)
	}
	if in := e2.payload(mu).Inputs; in[0].TxID != oldest {
		t.Fatalf("a move to cold started with %s, want the oldest %s", in[0].TxID, oldest)
	}
}

// Two builds at once never pick one output (SKIP LOCKED plus reserving at once); many against few: each either builds or waits, and the committed
// transactions share no input.
func TestConcurrentBuildsNeverShareAnOutput(t *testing.T) {
	e := newWEnv(t)
	for i := 0; i < 4; i++ {
		e.fund(100_000)
	}
	var mu sync.Mutex
	used := map[string]string{}
	built, waited := 0, 0
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			id := fmt.Sprintf("c%d", i)
			u, err := e.build(id, 60_000, true)
			mu.Lock()
			defer mu.Unlock()
			if errors.Is(err, chain.ErrNotEnoughOutputs) {
				waited++
				return
			}
			if err != nil {
				t.Errorf("%s: %v", id, err)
				return
			}
			built++
			for _, in := range e.payload(u).Inputs {
				k := fmt.Sprintf("%s:%d", in.TxID, in.Vout)
				if other, dup := used[k]; dup {
					t.Errorf("%s and %s both spend %s", id, other, k)
				}
				used[k] = id
			}
		}(i)
	}
	close(start)
	wg.Wait()
	if built != 4 || waited != 8 {
		t.Fatalf("built %d, waited %d (4 outputs of 100000 fund 4 payments of 60000)", built, waited)
	}
	if e.count("reserved") != 4 {
		t.Fatalf("%d reserved", e.count("reserved"))
	}
}

// Settlement spends the inputs and makes the change an available output; a repeat changes nothing. Release gives reserved outputs back.
func TestSettleAndRelease(t *testing.T) {
	e := newWEnv(t)
	e.fund(100_000)
	u, _ := e.build("w1", 40_000, true)
	p := e.payload(u)
	built, _ := BuildUnsigned(p, e.a.acct)
	settle := func() {
		tx, _ := e.a.pool.Begin(context.Background())
		if err := settle(context.Background(), e.a, tx, "withdrawal", "w1", built.TxID); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	settle()
	settle()
	if e.count("spent") != 1 || e.count("available") != 1 || e.count("reserved") != 0 {
		t.Fatalf("spent %d available %d reserved %d", e.count("spent"), e.count("available"), e.count("reserved"))
	}
	var v int64
	var vout int
	e.a.pool.QueryRow(context.Background(), `SELECT value, vout FROM btc_utxos WHERE chain='btc-t' AND txid=$1`, built.TxID).Scan(&v, &vout)
	if uint64(v) != p.Outputs[1].Value || vout != 1 {
		t.Fatalf("change output %d at %d", v, vout)
	}
	// Release only touches reserved outputs.
	e.fund(100_000)
	if _, err := e.build("w2", 10_000, true); err != nil { // reserves the older of the two available (the change)
		t.Fatal(err)
	}
	if e.count("reserved") == 0 {
		t.Fatal("nothing reserved")
	}
	tx, _ := e.a.pool.Begin(context.Background())
	if ok, err := e.a.ReleaseUnsigned(context.Background(), tx, "withdrawal", "w2"); err != nil || !ok {
		t.Fatal(err)
	}
	tx.Commit(context.Background())
	if e.count("reserved") != 0 || e.count("available") != 2 {
		t.Fatalf("reserved %d available %d", e.count("reserved"), e.count("available"))
	}
}

// softSig signs the digests of a built transaction with the software key of the shard, as the gateway would, and returns 64-byte signatures.
func (e *wEnv) sign(u chain.UnsignedTx) []chain.Signature {
	k, _ := e.priv.Derive(1)
	k, _ = k.Derive(0)
	priv, _ := k.ECPrivKey()
	var out []chain.Signature
	for _, in := range u.Inputs() {
		sig := btcecdsa.Sign(priv, in.Digest)
		r, s := sig.R(), sig.S()
		var b [64]byte
		rb, sb := r.Bytes(), s.Bytes()
		copy(b[:32], rb[:])
		copy(b[32:], sb[:])
		out = append(out, chain.Signature{Bytes: b[:]})
	}
	return out
}

var _ = ecdsa.PublicKey{}
var _ = crypto.S256
var _ = btcec.S256

// Assemble makes a transaction the script interpreter accepts; a signature that does not verify is refused before anything is sent; Broadcast
// records the attempt, sends, and treats "already known" as success.
func TestAssembleBroadcastAndStatus(t *testing.T) {
	e := newWEnv(t)
	e.fund(100_000)
	e.fund(100_000)
	u, err := e.build("w1", 150_000, true)
	if err != nil {
		t.Fatal(err)
	}
	sigs := e.sign(u)
	st, err := e.a.Assemble(u, sigs)
	if err != nil {
		t.Fatal(err)
	}
	var tx wire.MsgTx
	if err := tx.Deserialize(bytes.NewReader(st.Raw)); err != nil {
		t.Fatal(err)
	}
	p := e.payload(u)
	built, _ := BuildUnsigned(p, e.a.acct)
	fetch := map[wire.OutPoint]*wire.TxOut{}
	for i, in := range tx.TxIn {
		fetch[in.PreviousOutPoint] = wire.NewTxOut(int64(p.Inputs[i].Value), built.Scripts[i])
	}
	pf := txscript.NewMultiPrevOutFetcher(fetch)
	hashes := txscript.NewTxSigHashes(&tx, pf)
	for i := range tx.TxIn {
		vm, err := txscript.NewEngine(built.Scripts[i], &tx, i, txscript.StandardVerifyFlags, nil, hashes, int64(p.Inputs[i].Value), pf)
		if err != nil {
			t.Fatal(err)
		}
		if err := vm.Execute(); err != nil {
			t.Fatalf("input %d: %v", i, err)
		}
	}
	// A signature for another digest is refused.
	bad := []chain.Signature{sigs[1], sigs[0]}
	if _, err := e.a.Assemble(u, bad); err == nil {
		t.Fatal("swapped signatures were assembled")
	}
	if _, err := e.a.Assemble(u, sigs[:1]); err == nil {
		t.Fatal("one signature for two inputs")
	}
	// Broadcast: a transaction this cell never built is refused; ours is sent; "already known" is success.
	ctx := context.Background()
	out, err := e.a.Outcome(ctx, "withdrawal", "w1")
	if err != nil || out.State != chain.OutcomeOpen || out.Attempts != 0 {
		t.Fatalf("before broadcast: %+v %v", out, err)
	}
	h, err := e.a.Broadcast(ctx, st)
	if err != nil || h != "sent" && h != built.TxID {
		t.Fatalf("broadcast: %q %v", h, err)
	}
	e.node.sendErr = &RPCError{Code: -27, Message: "Transaction already in block chain"}
	if h, err := e.a.Broadcast(ctx, st); err != nil || h != built.TxID {
		t.Fatalf("a repeat: %q %v", h, err)
	}
	e.node.sendErr = &RPCError{Code: -26, Message: "txn-mempool-conflict"}
	if _, err := e.a.Broadcast(ctx, st); err == nil {
		t.Fatal("a real refusal by the node was swallowed")
	}
	e.node.sendErr = nil
	// Status and outcome follow the node: unknown and shallow are pending, the spend depth confirms.
	if s, _ := e.a.Status(ctx, built.TxID); s != chain.TxPending {
		t.Fatalf("unknown to the node: %s", s)
	}
	e.node.txs[built.TxID] = 0
	if s, _ := e.a.Status(ctx, built.TxID); s != chain.TxPending {
		t.Fatalf("in the mempool: %s", s)
	}
	e.node.txs[built.TxID] = 1
	if s, _ := e.a.Status(ctx, built.TxID); s != chain.TxPending {
		t.Fatalf("one confirmation: %s", s)
	}
	out, _ = e.a.Outcome(ctx, "withdrawal", "w1")
	if out.State != chain.OutcomeOpen || out.Attempts != 1 {
		t.Fatalf("one confirmation: %+v", out)
	}
	e.node.txs[built.TxID] = 2
	out, _ = e.a.Outcome(ctx, "withdrawal", "w1")
	if out.State != chain.OutcomeConfirmed || out.Hash != built.TxID || out.Kind != chain.AttemptSend {
		t.Fatalf("at the spend depth: %+v", out)
	}
	fee, err := e.a.TxFee(ctx, built.TxID)
	if err != nil || fee.Int64() <= 0 {
		t.Fatalf("fee %v %v", fee, err)
	}
	// Raw transactions that are not ours are refused.
	other := tx.Copy()
	other.LockTime = 7
	var buf bytes.Buffer
	other.Serialize(&buf)
	if _, err := e.a.Broadcast(ctx, chain.SignedTx{Raw: buf.Bytes()}); err == nil {
		t.Fatal("a foreign transaction was broadcast")
	}
	_ = time.Second
	_ = pgx.ErrNoRows
}

// A payment to a hot address from outside is funding; the change of our own transaction is not (settlement records it).
func TestScanFindsFundingButNotOurOwnChange(t *testing.T) {
	e := newWEnv(t)
	e.fund(100_000)
	u, _ := e.build("w1", 40_000, true)
	built, _ := BuildUnsigned(e.payload(u), e.a.acct)
	e.node.mine()
	// Block 1: operator funding to the hot address, and our own transaction with its change (the node's txid for it is the one we built).
	e.node.mineTx(Tx{Txid: "operator-tx", Vin: []Vin{{}}, Vout: []Output{hotOut(e.hot, "0.5", 0)}}, Tx{Txid: built.TxID, Vin: []Vin{{}}, Vout: []Output{hotOut(e.dest, "0.0004", 0), hotOut(e.hot, "0.0005", 1)}})
	for e.node.height() < 8 {
		e.node.mine()
	}
	res, err := e.a.Scan(context.Background(), 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Funding) != 1 || res.Funding[0].TxHash != "operator-tx" || res.Funding[0].Amount.Int64() != 50_000_000 || res.Funding[0].PartitionID != wPart || res.Funding[0].Vout != 0 {
		t.Fatalf("funding %+v", res.Funding)
	}
	// Recording is once only.
	tx, _ := e.a.pool.Begin(context.Background())
	first, err := e.a.RecordFunding(context.Background(), tx, res.Funding[0])
	second, err2 := e.a.RecordFunding(context.Background(), tx, res.Funding[0])
	tx.Commit(context.Background())
	if err != nil || err2 != nil || !first || second {
		t.Fatalf("first %v second %v (%v %v)", first, second, err, err2)
	}
}

func hotOut(addr, val string, n uint32) Output {
	var o Output
	o.N = n
	o.Value = jsonNumber(val)
	o.ScriptPubKey.Address = addr
	return o
}
