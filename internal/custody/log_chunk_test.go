package custody

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"

	"github.com/ws4charlie/quorum-vault/internal/chain/evm"
)

// cappedNode is a JSON-RPC node of a provider that answers eth_getLogs for at most maxSpan blocks and refuses more, as RPC plans do.
type cappedNode struct {
	mu      sync.Mutex
	chainID uint64
	maxSpan uint64
	head    uint64
	time    uint64 // of every block
	logs    []types.Log
	calls   int // eth_getLogs answered
	refused int // eth_getLogs refused
	url     string
}

func newCappedNode(t *testing.T, chainID, maxSpan uint64) *cappedNode {
	t.Helper()
	n := &cappedNode{chainID: chainID, maxSpan: maxSpan}
	srv := httptest.NewServer(n)
	t.Cleanup(srv.Close)
	n.url = srv.URL
	return n
}

func (n *cappedNode) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	var req struct {
		ID     json.RawMessage   `json:"id"`
		Method string            `json:"method"`
		Params []json.RawMessage `json:"params"`
	}
	if err := json.Unmarshal(b, &req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	out := map[string]any{"jsonrpc": "2.0", "id": req.ID}
	if res, err := n.answer(req.Method, req.Params); err != nil {
		out["error"] = map[string]any{"code": -32600, "message": err.Error()}
	} else {
		out["result"] = res
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}

func (n *cappedNode) answer(method string, params []json.RawMessage) (any, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	switch method {
	case "eth_chainId":
		return hexutil.Uint64(n.chainID), nil
	case "eth_blockNumber":
		return hexutil.Uint64(n.head), nil
	case "eth_getBlockByNumber":
		var tag string
		_ = json.Unmarshal(params[0], &tag)
		h := n.head
		if strings.HasPrefix(tag, "0x") {
			h = hexutil.MustDecodeUint64(tag)
		}
		hdr := &types.Header{Number: new(big.Int).SetUint64(h), Time: n.time, Difficulty: new(big.Int), BaseFee: big.NewInt(1),
			TxHash: types.EmptyTxsHash, UncleHash: types.EmptyUncleHash, ReceiptHash: types.EmptyReceiptsHash}
		b, err := json.Marshal(hdr)
		if err != nil {
			return nil, err
		}
		m := map[string]any{}
		if err := json.Unmarshal(b, &m); err != nil {
			return nil, err
		}
		m["transactions"], m["uncles"] = []any{}, []any{}
		return m, nil
	case "eth_getLogs":
		var q struct {
			From    hexutil.Uint64   `json:"fromBlock"`
			To      hexutil.Uint64   `json:"toBlock"`
			Address []common.Address `json:"address"`
			Topics  []any            `json:"topics"`
		}
		if err := json.Unmarshal(params[0], &q); err != nil {
			return nil, err
		}
		if span := uint64(q.To-q.From) + 1; span > n.maxSpan {
			n.refused++
			return nil, fmt.Errorf("eth_getLogs is limited to a %d block range", n.maxSpan)
		}
		n.calls++
		out := []types.Log{}
		for _, l := range n.logs {
			if l.BlockNumber >= uint64(q.From) && l.BlockNumber <= uint64(q.To) {
				out = append(out, l)
			}
		}
		return out, nil
	}
	return nil, fmt.Errorf("method %s not supported", method)
}

func (n *cappedNode) set(head, time uint64) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.head, n.time = head, time
}

func (n *cappedNode) counts() (calls, refused int) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.calls, n.refused
}

func (n *cappedNode) emit(l types.Log) {
	n.mu.Lock()
	defer n.mu.Unlock()
	l.TxHash = crypto.Keccak256Hash([]byte(fmt.Sprint("tx", len(n.logs))))
	n.logs = append(n.logs, l)
}

func TestLogChunkConfig(t *testing.T) {
	b := func(v string) (*Config, error) {
		raw := `{"chain":{"name":"evm-t","chain_id":1,"factory":"0x00000000000000000000000000000000000000f1","sweep_destination":"0x00000000000000000000000000000000000000a1",
			"hot_shards":["0x00000000000000000000000000000000000000a1"],"max_tx_fee_wei":"1000",` + v + `"assets":{"ETH":{"decimals":18,"price_wei":"1"}}},
			"withdrawal":{"tiers":{"ETH":[{"min_amount":"0","approvals":1,"auto":true}]}}}`
		return ParseConfig([]byte(raw))
	}
	for v, want := range map[string]uint64{``: 2000, `"log_chunk_blocks":1,`: 1, `"log_chunk_blocks":10,`: 10, `"log_chunk_blocks":10000,`: 10000} {
		c, err := b(v)
		if err != nil {
			t.Fatalf("%q: %v", v, err)
		}
		if got := c.EVM.LogChunk(); got != want {
			t.Errorf("%q: chunk %d, want %d", v, got, want)
		}
	}
	for _, v := range []string{`"log_chunk_blocks":0,`, `"log_chunk_blocks":10001,`} {
		if _, err := b(v); err == nil || !strings.Contains(err.Error(), "log_chunk_blocks") {
			t.Errorf("%q: %v, want a refusal that names the setting", v, err)
		}
	}
	if _, err := b(`"log_chunk_blocks":-1,`); err == nil {
		t.Error("-1 accepted")
	}
}

// A provider that refuses the configured span: the payment is neither booked nor released, even when validBefore has passed, for as long as the logs cannot be
// read; with a span the provider allows, the same payment is found and booked.
func TestX402NothingBookedOrSkippedWhileTheLogsAreRefused(t *testing.T) {
	e := x402World(t)
	ctx := context.Background()
	n := newCappedNode(t, 1, 10)
	n.set(60, 1000)
	e.s.Cfg.EVM.RPCURL = n.url
	rd, err := NewEVMReader(ctx, e.s.Cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(rd.Close)
	e.s.Reader = rd
	a := e.request(t, "p1", 200_000, 7)
	e.zoneSigns(t, "p1")
	n.emit(types.Log{Address: e.s.Cfg.EVM.Assets[x402Asset].Address, BlockNumber: 97, Data: []byte{},
		Topics: []common.Hash{authorizationUsedTopic, common.BytesToHash(e.payer.Bytes()), common.HexToHash(a.Nonce)}})

	e.s.Cfg.EVM.LogChunkBlocks = evm.DefaultLogChunkBlocks
	for _, now := range []uint64{1100, 5000} { // before and after validBefore (1300)
		n.set(130, now)
		res, err := e.s.SettleX402(ctx)
		if err == nil || !strings.Contains(err.Error(), "limited to a 10 block range") || res != (X402Settled{}) {
			t.Fatalf("time %d: settle %+v %v, want the provider's refusal and nothing done", now, res, err)
		}
		if st := e.status(t, "p1"); (st != X402Requested && st != X402Signed) || e.held(t) != 200_000 {
			t.Fatalf("time %d: status %s, held %d: something was booked or released", now, st, e.held(t))
		}
	}
	if _, refused := n.counts(); refused != 2 {
		t.Fatalf("%d refused queries, want 2", refused)
	}

	e.s.Cfg.EVM.LogChunkBlocks = 10
	res, err := e.s.SettleX402(ctx)
	if err != nil || res.Used != 1 || res.Expired != 0 {
		t.Fatalf("with chunk 10: settle %+v %v", res, err)
	}
	if st := e.status(t, "p1"); st != X402Used || e.held(t) != 0 {
		t.Fatalf("with chunk 10: status %s, held %d", st, e.held(t))
	}
	if _, refused := n.counts(); refused != 2 {
		t.Fatalf("chunk 10 was refused (%d in all)", refused)
	}
}

// The deposit scan the same way: a refused span leaves the cursor where it was, and the deposit is credited once the span fits.
func TestDepositScanCursorStaysWhileTheLogsAreRefused(t *testing.T) {
	e := x402World(t)
	ctx := context.Background()
	n := newCappedNode(t, 1, 10)
	n.set(260, 1000)
	to := common.HexToAddress("0x00000000000000000000000000000000000000d1")
	if _, _, err := e.s.CreateCustomer(ctx, "ops", "c1", "CA"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.Pool.Exec(ctx, `INSERT INTO deposit_addresses (customer_id, chain, address, derivation_index, kind) VALUES ('c1',$1,$2,0,'forwarder')`, testChain, to.Hex()); err != nil {
		t.Fatal(err)
	}
	n.emit(types.Log{Address: e.s.Cfg.EVM.Assets[x402Asset].Address, BlockNumber: 233, Data: common.LeftPadBytes(big.NewInt(5000).Bytes(), 32),
		Topics: []common.Hash{crypto.Keccak256Hash([]byte("Transfer(address,address,uint256)")), {}, common.BytesToHash(to.Bytes())}})
	scan := func(chunk uint64) (int, error) {
		cfg := e.s.Cfg.EVM
		cfg.RPCURL, cfg.LogChunkBlocks = n.url, chunk
		a, err := evm.New(ctx, cfg, e.s.Pool)
		if err != nil {
			t.Fatal(err)
		}
		defer a.Close()
		e.s.Chain = a
		return e.s.ScanOnce(ctx)
	}
	state := func() (cur uint64, deposits int) {
		cur, err := e.s.Cursor(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err := e.s.Pool.QueryRow(ctx, `SELECT count(*) FROM deposits WHERE chain=$1`, testChain).Scan(&deposits); err != nil {
			t.Fatal(err)
		}
		return cur, deposits
	}
	if _, err := scan(evm.DefaultLogChunkBlocks); err == nil || !strings.Contains(err.Error(), "limited to a 10 block range") {
		t.Fatalf("chunk 2000: %v, want the provider's refusal", err)
	}
	if cur, d := state(); cur != 200 || d != 0 {
		t.Fatalf("chunk 2000: cursor %d with %d deposits, want 200 and none", cur, d)
	}
	if got, err := scan(10); err != nil || got != 1 {
		t.Fatalf("chunk 10: %d credited, %v", got, err)
	}
	if cur, d := state(); cur != 261 || d != 1 {
		t.Fatalf("chunk 10: cursor %d with %d deposits, want 261 and 1", cur, d)
	}
}
