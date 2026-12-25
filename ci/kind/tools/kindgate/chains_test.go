package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/ethclient"

	"github.com/ws4charlie/quorum-vault/internal/chain/evm"
)

// The pilot's ceiling holds on base (and its stand-in, which shares the code), and base-sepolia's limits are as they were: no rule.
func TestMainnetLimitCeiling(t *testing.T) {
	b := realChains[baseChain]
	if err := b.checkLimits("50000", "500000", "1000000"); err != nil {
		t.Fatalf("the pilot's own limits: %v", err)
	}
	for _, c := range [][3]string{{"50001", "500000", "1000000"}, {"50000", "500001", "1000000"}, {"50000", "500000", "1000001"}, {"0", "1", "1"}, {"-1", "1", "1"}, {"x", "1", "1"}, {"", "1", "1"}} {
		if b.checkLimits(c[0], c[1], c[2]) == nil {
			t.Errorf("base accepted %v", c)
		}
	}
	if err := realChains[sepoliaChain].checkLimits("60000", "600000", "2000000"); err != nil {
		t.Errorf("base-sepolia: %v", err)
	}
}

// The ceiling is wired into the command that writes the configs: refused before any file is read.
func TestCfgRefusesLimitsAboveTheCeiling(t *testing.T) {
	for _, f := range [][2]string{{"-per-payment", "50001"}, {"-per-hour", "500001"}, {"-per-day", "1000001"}} {
		err := cfgSepolia([]string{"-chain", "base", f[0], f[1]})
		if err == nil || !strings.Contains(err.Error(), "ceiling") {
			t.Errorf("%v: got %v, want the ceiling's refusal", f, err)
		}
	}
}

func TestBaseChainID(t *testing.T) {
	b := realChains[baseChain]
	t.Setenv("QV_KIND_BASE_CHAIN_ID", "8453")
	t.Setenv("QV_KIND_BASE_SIM_CHAIN_ID", "31337")
	if id, err := b.chainID(false); err != nil || id != 8453 {
		t.Fatalf("real: %d %v", id, err)
	}
	if id, err := b.chainID(true); err != nil || id != 31337 {
		t.Fatalf("stand-in: %d %v", id, err)
	}
	t.Setenv("QV_KIND_BASE_SIM_CHAIN_ID", "8453")
	if id, err := b.chainID(true); err == nil {
		t.Errorf("a stand-in at Base's own id was accepted (%d)", id)
	}
}

func TestMainnetRPCPort(t *testing.T) {
	for raw, ok := range map[string]bool{"https://x.example.com/k": true, "https://x.example.com:443/k": true, "https://x.example.com:8443/k": false, "http://base.sim.svc:8545": true} {
		ui, err := parseRPCURL(raw)
		if err != nil {
			t.Fatal(err)
		}
		if err := realChains[baseChain].checkURL(ui); (err == nil) != ok {
			t.Errorf("base %s: %v", raw, err)
		}
		if err := realChains[sepoliaChain].checkURL(ui); err != nil {
			t.Errorf("base-sepolia %s: %v", raw, err)
		}
	}
}

// viewABI is what readTokenInfo calls.
const viewABI = `[
{"type":"function","name":"name","stateMutability":"view","inputs":[],"outputs":[{"type":"string"}]},
{"type":"function","name":"version","stateMutability":"view","inputs":[],"outputs":[{"type":"string"}]},
{"type":"function","name":"decimals","stateMutability":"view","inputs":[],"outputs":[{"type":"uint8"}]},
{"type":"function","name":"DOMAIN_SEPARATOR","stateMutability":"view","inputs":[],"outputs":[{"type":"bytes32"}]},
{"type":"function","name":"balanceOf","stateMutability":"view","inputs":[{"name":"a","type":"address"}],"outputs":[{"type":"uint256"}]}]`

func testABI(t *testing.T) abi.ABI {
	a, err := abi.JSON(strings.NewReader(viewABI))
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// fakeNode answers the calls of readTokenInfo for a token with these answers.
type fakeNode struct {
	chainID       uint64
	code          string
	name, version string
	decimals      uint8
	domain        []byte
}

func (n fakeNode) start(t *testing.T) *ethclient.Client {
	a := testABI(t)
	str := func(m, v string) string {
		b, err := a.Methods[m].Outputs.Pack(v)
		if err != nil {
			t.Fatal(err)
		}
		return hexutil.Encode(b)
	}
	word := func(b []byte) string { return hexutil.Encode(common.LeftPadBytes(b, 32)) }
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var q struct {
			ID     json.RawMessage   `json:"id"`
			Method string            `json:"method"`
			Params []json.RawMessage `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&q)
		var res any
		switch q.Method {
		case "eth_chainId":
			res = hexutil.Uint64(n.chainID)
		case "eth_getCode":
			res = n.code
		case "eth_getBalance":
			res = "0x0"
		case "eth_getBlockByNumber":
			z := common.Hash{}.Hex()
			res = map[string]any{"number": "0x10", "hash": z, "parentHash": z, "sha3Uncles": z, "miner": common.Address{}.Hex(), "stateRoot": z, "transactionsRoot": z,
				"receiptsRoot": z, "logsBloom": "0x" + strings.Repeat("00", 256), "difficulty": "0x0", "gasLimit": "0x1", "gasUsed": "0x0", "timestamp": "0x1", "extraData": "0x",
				"mixHash": z, "nonce": "0x0000000000000000"}
		case "eth_call":
			var m map[string]string
			_ = json.Unmarshal(q.Params[0], &m)
			d := m["input"]
			if d == "" {
				d = m["data"]
			}
			switch sel := func(m string) string { return "0x" + hex.EncodeToString(a.Methods[m].ID) }; d[:10] {
			case sel("name"):
				res = str("name", n.name)
			case sel("version"):
				res = str("version", n.version)
			case sel("decimals"):
				res = word([]byte{n.decimals})
			case sel("DOMAIN_SEPARATOR"):
				res = hexutil.Encode(n.domain)
			default:
				res = word(nil)
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": q.ID, "result": res})
	}))
	t.Cleanup(srv.Close)
	ec, err := ethclient.Dial(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	return ec
}

// The token check of a mainnet: the domain is what the contract says, recomputed; anything that does not fit is refused.
func TestReadTokenInfoMainnet(t *testing.T) {
	tok := common.HexToAddress(baseUSDC)
	ds := evm.DomainSeparator("USD Coin", "2", 8453, tok)
	good := fakeNode{chainID: 8453, code: "0x60", name: "USD Coin", version: "2", decimals: 6, domain: ds[:]}
	if got := hex.EncodeToString(ds[:]); got != "02fa7265e7c5d81118673727957699e4d68f74cd74b7db77da710fe8a2c7834f" {
		t.Fatalf("the recomputed domain is %s, not the one Base's USDC answers (docs/runbooks/x402-hot-wallet.md)", got)
	}
	ti, err := readTokenInfo(context.Background(), good.start(t), testABI(t), tok, common.Address{}, 8453, true)
	if err != nil || ti.Name != "USD Coin" || ti.Version != "2" || ti.Decimals != 6 {
		t.Fatalf("good token: %+v %v", ti, err)
	}
	for what, c := range map[string]struct {
		mut  func(*fakeNode)
		want string
	}{
		"another chain id":  {func(n *fakeNode) { n.chainID = 84532 }, "chain id is 84532"},
		"no code":           {func(n *fakeNode) { n.code = "0x" }, "no contract"},
		"18 decimals":       {func(n *fakeNode) { n.decimals = 18 }, "18 decimals"},
		"another name":      {func(n *fakeNode) { n.name = "USDC" }, "DOMAIN_SEPARATOR"},
		"another version":   {func(n *fakeNode) { n.version = "1" }, "DOMAIN_SEPARATOR"},
		"another separator": {func(n *fakeNode) { n.domain = make([]byte, 32) }, "DOMAIN_SEPARATOR"},
	} {
		n := good
		c.mut(&n)
		if _, err := readTokenInfo(context.Background(), n.start(t), testABI(t), tok, common.Address{}, 8453, true); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want %q", what, err, c.want)
		} else if c.want == "DOMAIN_SEPARATOR" && !errors.Is(err, errDomain) {
			t.Errorf("%s: %v", what, err)
		}
	}
}
