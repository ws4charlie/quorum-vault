package main

// The base-sepolia mode of kind-gate (gate.sh --chain base-sepolia, README "Gate on Base Sepolia"): Gate's hot shard 1 on a second EVM chain whose
// node is outside the lane (the real Base Sepolia, or in CI a second anvil that stands in for it). Nothing here deploys, mints or sets a balance on
// that chain; simchain, the stand-in's setup, refuses any node that is not anvil.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"math/big"
	neturl "net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ethereum/go-ethereum"
	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/ethclient"

	"github.com/ws4charlie/quorum-vault/internal/chain/evm"
	"github.com/ws4charlie/quorum-vault/internal/custody"
	"github.com/ws4charlie/quorum-vault/internal/gateway"
)

// readURL reads an RPC URL from a file (it may carry an API key: it is never an argument, never printed).
func readURL(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	u := strings.TrimSpace(string(b))
	if u == "" || strings.ContainsAny(u, " \n\t") {
		return "", fmt.Errorf("%s: want one URL", path)
	}
	return u, nil
}

// stringCall calls a view function that returns one string.
func stringCall(ctx context.Context, ec *ethclient.Client, a abi.ABI, tok common.Address, m string) (string, error) {
	data, err := a.Pack(m)
	if err != nil {
		return "", err
	}
	out, err := ec.CallContract(ctx, callMsg(tok, data), nil)
	if err != nil {
		return "", fmt.Errorf("%s(): %w", m, err)
	}
	v, err := a.Unpack(m, out)
	if err != nil || len(v) != 1 {
		return "", fmt.Errorf("%s(): not a string: %v", m, err)
	}
	s, _ := v[0].(string)
	if s == "" {
		return "", fmt.Errorf("%s(): empty", m)
	}
	return s, nil
}

// tokenInfo is what chaininfo reads: the token's EIP-712 domain fields and decimals, and the wallet's balances.
type tokenInfo struct {
	ChainID  uint64 `json:"chain_id"`
	Name     string `json:"name"`
	Version  string `json:"version"`
	Decimals uint8  `json:"decimals"`
	USDC     string `json:"usdc_balance"`
	ETH      string `json:"eth_balance"`
	Block    uint64 `json:"block"`
}

// readTokenInfo reads the token and the wallet's balances. checkDomain (a mainnet) also recomputes the EIP-712 domain separator from what the contract says and
// refuses one that differs: every signature would be for another domain.
func readTokenInfo(ctx context.Context, ec *ethclient.Client, a abi.ABI, tok, wallet common.Address, chainID uint64, checkDomain bool) (*tokenInfo, error) {
	id, err := ec.ChainID(ctx)
	if err != nil {
		return nil, fmt.Errorf("chain id: %w", err)
	}
	if id.Uint64() != chainID {
		return nil, fmt.Errorf("refusing: the node's chain id is %d, want %d", id, chainID)
	}
	code, err := ec.CodeAt(ctx, tok, nil)
	if err != nil {
		return nil, err
	}
	if len(code) == 0 {
		return nil, fmt.Errorf("refusing: no contract at %s on this chain", tok.Hex())
	}
	ti := &tokenInfo{ChainID: chainID}
	if ti.Name, err = stringCall(ctx, ec, a, tok, "name"); err != nil {
		return nil, err
	}
	if ti.Version, err = stringCall(ctx, ec, a, tok, "version"); err != nil {
		return nil, err
	}
	data, _ := a.Pack("decimals")
	out, err := ec.CallContract(ctx, callMsg(tok, data), nil)
	if err != nil || len(out) != 32 {
		return nil, fmt.Errorf("decimals(): %v", err)
	}
	ti.Decimals = out[31]
	if ti.Decimals != 6 {
		return nil, fmt.Errorf("refusing: %s has %d decimals, want 6 (USDC)", tok.Hex(), ti.Decimals)
	}
	if checkDomain {
		data, _ := a.Pack("DOMAIN_SEPARATOR")
		ds, err := ec.CallContract(ctx, callMsg(tok, data), nil)
		if err != nil {
			return nil, fmt.Errorf("DOMAIN_SEPARATOR(): %w", err)
		}
		if want := evm.DomainSeparator(ti.Name, ti.Version, chainID, tok); !bytes.Equal(ds, want[:]) {
			return nil, fmt.Errorf("%w: it answers %x, (%q, %q, %d, %s) gives %x", errDomain, ds, ti.Name, ti.Version, chainID, tok.Hex(), want)
		}
	}
	h, err := ec.HeaderByNumber(ctx, nil)
	if err != nil {
		return nil, err
	}
	ti.Block = h.Number.Uint64()
	data, _ = a.Pack("balanceOf", wallet)
	out, err = ec.CallContract(ctx, callMsg(tok, data), h.Number) // the same block as the ETH balance and the block printed
	if err != nil {
		return nil, err
	}
	if len(out) != 32 {
		return nil, fmt.Errorf("balanceOf: a %d-byte answer, want 32", len(out))
	}
	bal := new(big.Int).SetBytes(out)
	eth, err := ec.BalanceAt(ctx, wallet, h.Number)
	if err != nil {
		return nil, err
	}
	ti.USDC, ti.ETH = bal.String(), eth.String()
	return ti, nil
}

// checkLogChunk bounds RPC_LOG_CHUNK as the core's log_chunk_blocks does.
func checkLogChunk(n uint64) error {
	if n < 1 || n > evm.MaxLogChunkBlocks {
		return fmt.Errorf("RPC_LOG_CHUNK %d: want 1 to %d", n, evm.MaxLogChunkBlocks)
	}
	return nil
}

// probeLogs asks for the query the core settles x402 payments with (AuthorizationUsed of the token, here of no payer) over span blocks up to head. A provider
// that refuses it would leave every payment unbooked. A chain shorter than span is asked for all it has.
func probeLogs(ctx context.Context, ec *ethclient.Client, tok common.Address, head, span uint64) error {
	if err := checkLogChunk(span); err != nil {
		return err
	}
	from := uint64(0)
	if head+1 > span {
		from = head + 1 - span
	}
	_, err := ec.FilterLogs(ctx, ethereum.FilterQuery{FromBlock: new(big.Int).SetUint64(from), ToBlock: new(big.Int).SetUint64(head), Addresses: []common.Address{tok},
		Topics: [][]common.Hash{{crypto.Keccak256Hash([]byte("AuthorizationUsed(address,bytes32)"))}, {common.Hash{}}}})
	if err != nil {
		return fmt.Errorf("refusing: the RPC provider does not answer eth_getLogs over %d blocks, so payments would never be booked. Give its limit as RPC_LOG_CHUNK=<blocks> (10 on Alchemy's free plan). It says: %w", span, err)
	}
	return nil
}

// hostOf is the host of an RPC URL, for messages: never the rest, which may carry a key.
func hostOf(raw string) string {
	u, err := neturl.Parse(raw)
	if err != nil {
		return "the RPC"
	}
	return u.Hostname()
}

// chaininfo checks the node (chain id, the token has code) and prints the token's domain fields and the wallet's balances (JSON). Read only.
func chaininfo(args []string) (err error) {
	fs := flag.NewFlagSet("chaininfo", flag.ExitOnError)
	rpcFile := fs.String("rpc-file", "", "file with the chain's RPC URL as this machine reaches it")
	tok := fs.String("usdc", "", "the token (default: Circle's USDC on the chain)")
	wallet := fs.String("wallet", common.Address{}.Hex(), "the Gate wallet's address (default: none yet, the zero address)")
	logChunk := fs.Uint64("probe-log-chunk", 0, "also ask the node for the token's logs over this many blocks, and refuse a node that does not allow it (0: no probe)")
	standIn := fs.Bool("stand-in", false, "the node is the in-cluster stand-in (its chain id is the private one of lib.sh), not the real chain")
	chain := chainFlag(fs)
	fs.Parse(args)
	ch, err := chain()
	if err != nil {
		return err
	}
	if *tok == "" {
		*tok = ch.USDC
	}
	sid, err := ch.chainID(*standIn)
	if err != nil {
		return err
	}
	chainID := &sid
	if !common.IsHexAddress(*tok) || !common.IsHexAddress(*wallet) {
		return errors.New("-usdc and -wallet must be addresses")
	}
	url, err := readURL(*rpcFile)
	if err != nil {
		return err
	}
	defer func() { err = scrubURL(err, url) }()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	rc, ec, err := dialChain(ctx, url)
	if err != nil {
		return fmt.Errorf("dial the RPC: %w", err)
	}
	defer rc.Close()
	a, err := tokenABI()
	if err != nil {
		return err
	}
	ti, err := readTokenInfo(ctx, ec, a, common.HexToAddress(*tok), common.HexToAddress(*wallet), *chainID, ch.Mainnet)
	if err != nil {
		return err
	}
	if *logChunk > 0 {
		if err := probeLogs(ctx, ec, common.HexToAddress(*tok), ti.Block, *logChunk); err != nil {
			return fmt.Errorf("%s: %w", hostOf(url), err)
		}
	}
	return json.NewEncoder(os.Stdout).Encode(ti)
}

// simchain sets up the CI stand-in for Base Sepolia on an anvil node: the EIP-3009 mock's runtime code at Circle's address with the real token's name in
// storage (the mock computes DOMAIN_SEPARATOR from its own address and the chain id, so the domain is that of the real token), and, with -to, a
// transfer from a pre-funded account (the "human" with the faucet's USDC) that tops -to up to -amount. It is the smoke case's own step, never
// gate.sh's: kind-gate on base-sepolia mints nothing.
func simchain(args []string) error {
	fs := flag.NewFlagSet("simchain", flag.ExitOnError)
	rpcURL := fs.String("rpc", "", "the stand-in's RPC address as this machine sees it")
	to := fs.String("to", "", "fund this address (optional)")
	amount := fs.String("amount", "0", "the USDC balance -to should hold afterwards (base units)")
	chain := chainFlag(fs)
	fs.Parse(args)
	ch, err := chain()
	if err != nil {
		return err
	}
	want, ok := new(big.Int).SetString(*amount, 10)
	if !ok || want.Sign() < 0 {
		return fmt.Errorf("-amount %q", *amount)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	rc, ec, err := dialChain(ctx, *rpcURL)
	if err != nil {
		return err
	}
	defer rc.Close()
	sid, err := ch.chainID(true)
	if err != nil {
		return err
	}
	if id, err := ec.ChainID(ctx); err != nil || id.Uint64() != sid {
		return fmt.Errorf("refusing: chain id %v, want %d", id, sid)
	}
	tok := common.HexToAddress(ch.USDC)
	a, err := tokenABI()
	if err != nil {
		return err
	}
	// the "human": a fixed-purpose account made here, given gas and the faucet's USDC by anvil (refused by any other node)
	key, _ := crypto.GenerateKey()
	human := crypto.PubkeyToAddress(key.PublicKey)
	if err := rc.CallContext(ctx, nil, "anvil_setBalance", human, (*hexutil.Big)(big.NewInt(1e18))); err != nil {
		return fmt.Errorf("refusing: not an anvil node: %w", err)
	}
	code, err := ec.CodeAt(ctx, tok, nil)
	if err != nil {
		return err
	}
	if len(code) == 0 {
		bin, err := os.ReadFile("internal/chain/evm/testdata/Eip3009Token.bin")
		if err != nil {
			return err
		}
		ctor, _ := a.Pack("", ch.SimToken)
		r, err := send(ctx, ec, key, nil, append(common.FromHex(strings.TrimSpace(string(bin))), ctor...))
		if err != nil {
			return fmt.Errorf("deploy the mock: %w", err)
		}
		rt, err := ec.CodeAt(ctx, r.ContractAddress, nil)
		if err != nil {
			return err
		}
		if err := rc.CallContext(ctx, nil, "anvil_setCode", tok, hexutil.Bytes(rt)); err != nil {
			return err
		}
		// slot 0: `string name` (a short string: the bytes left-aligned, length*2 in the last byte)
		var slot [32]byte
		copy(slot[:], ch.SimToken)
		slot[31] = byte(len(ch.SimToken) * 2)
		if err := rc.CallContext(ctx, nil, "anvil_setStorageAt", tok, common.Hash{}, common.Hash(slot)); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "simchain: the mock token is at %s\n", tok.Hex())
	}
	if *to == "" {
		return nil
	}
	dst := common.HexToAddress(*to)
	have, err := balanceOf(ctx, ec, a, tok, dst)
	if err != nil {
		return err
	}
	d := new(big.Int).Sub(want, have)
	if d.Sign() <= 0 {
		fmt.Fprintf(os.Stderr, "simchain: %s holds %s, nothing sent\n", dst.Hex(), have)
		return nil
	}
	data, _ := a.Pack("mint", human, d)
	if _, err := send(ctx, ec, key, &tok, data); err != nil {
		return fmt.Errorf("faucet: %w", err)
	}
	data, _ = a.Pack("transfer", dst, d)
	if _, err := send(ctx, ec, key, &tok, data); err != nil {
		return fmt.Errorf("transfer: %w", err)
	}
	fmt.Fprintf(os.Stderr, "simchain: the human sent %s USDC base units to %s\n", d, dst.Hex())
	return nil
}

// placeholderFactory is base-sepolia's deposit factory: the chain has no deposits (no deposit address is ever made, so nothing is scanned for, swept
// or computed against it). Both configs require a non-zero address; nothing calls it (a sweep would, and finds no code: sweeping frozen). Deposits on
// that chain would need a factory deployed there with shard 0 as its destination: KS1b deploys nothing on Base Sepolia.
const placeholderFactory = "0x000000000000000000000000000000000000fAc7"

type keysetPub struct {
	Keyset    string `json:"keyset"`
	PublicKey string `json:"public_key"`
	Address   string `json:"address"`
}

func readKeyset(path string) (keysetPub, error) {
	var k keysetPub
	if err := readJSON(path, &k); err != nil || k.Keyset == "" || k.PublicKey == "" || !common.IsHexAddress(k.Address) {
		return k, fmt.Errorf("%s: want {keyset, public_key, address}: %v", path, err)
	}
	k.Address = common.HexToAddress(k.Address).Hex()
	return k, nil
}

// cfgSepolia writes the configs of a real-chain mode (-chain, base-sepolia by default) into -out: the second release's custody config (custody-<chain>.json: shard 0 = keyset
// sep-0, Vault's unfunded sweep destination; shard 1 = hot-1, Gate's; Circle USDC with x402 on shard 1; the gate section), the zone's configs
// (signing.json, cosigner.json: the lane's evm-kind exactly as kind-up made it, so no shard 1 and no x402 there, plus the chain base-sepolia) and the
// gate setting (setting.json, the wallet on base-sepolia). Prints {"partition","wallet_address"}.
func cfgSepolia(args []string) error {
	fs := flag.NewFlagSet("cfg-sepolia", flag.ExitOnError)
	in := fs.String("in", "", "the lane's generated configs (signing.json, cosigner.json, custody-evm.json)")
	out := fs.String("out", "", "output directory")
	rpcFile := fs.String("rpc-url-file", "", "file with the RPC URL the core's pods use (it may carry a key: it goes into the custody config only)")
	walletID := fs.String("wallet-id", "", "Gate's wallet id (lower-case UUID)")
	audience := fs.String("audience", "", "this deployment's name (the credential's audience)")
	kid := fs.String("kid", "", "Gate's key id")
	pubPath := fs.String("pubkey", "", "Gate's Ed25519 public key file")
	ops := fs.String("ops", "", "directory of the zone operators' keys (made once)")
	hot1Path := fs.String("hot1", "", "hot-1.json: Gate's keyset (shard 1)")
	sep0Path := fs.String("sep0", "", "sep-0.json: the keyset of base-sepolia's shard 0 (Vault's sweep destination, never funded)")
	name := fs.String("name", "", "the token's EIP-712 name, as read from the chain (chaininfo)")
	version := fs.String("version", "", "the token's EIP-712 version, as read from the chain (chaininfo)")
	l1fee := fs.String("l1-fee", "", "the custody config's l1_fee: empty (Base Sepolia: required) or none (an anvil stand-in)")
	confirmations := fs.Uint64("confirmations", 300, "blocks (Base: 5 a second) before the core counts an event final")
	startHeight := fs.Uint64("start-height", 0, "the scan's first block (the chain has no deposits: its head when the mode was set up)")
	logChunk := fs.Uint64("log-chunk", evm.DefaultLogChunkBlocks, "blocks per eth_getLogs call (the core's log_chunk_blocks): at most what the RPC provider allows")
	scanInterval := fs.String("scan-interval", "30s", "how often the core scans and settles x402 (each scan is a paid RPC call)")
	perPayment := fs.String("per-payment", "50000", "fast lane and x402: the largest single payment (base units; 50000 = 0.05 USDC)")
	perHour := fs.String("per-hour", "500000", "fast lane: the total in a rolling hour")
	perDay := fs.String("per-day", "1000000", "fast lane: the total in a rolling day")
	chain := chainFlag(fs)
	fs.Parse(args)
	ch, err := chain()
	if err != nil {
		return err
	}
	if err := ch.checkLimits(*perPayment, *perHour, *perDay); err != nil {
		return err
	}
	if err := checkLogChunk(*logChunk); err != nil {
		return err
	}
	if *name == "" || *version == "" {
		return errors.New("-name and -version: the token's own, read from the chain")
	}
	url, err := readURL(*rpcFile)
	if err != nil {
		return err
	}
	ui, err := parseRPCURL(url) // the URL the pods use decides the mode, as in gate.sh (sep_init): the stand-in's chain id only for an in-cluster node
	if err != nil {
		return err
	}
	if err := ch.checkURL(ui); err != nil {
		return err
	}
	sid, err := ch.chainID(ui.StandIn)
	if err != nil {
		return err
	}
	hot1, err := readKeyset(*hot1Path)
	if err != nil {
		return err
	}
	sep0, err := readKeyset(*sep0Path)
	if err != nil {
		return err
	}
	if hot1.Address == sep0.Address {
		return errors.New("hot-1 and sep-0 are the same key")
	}
	pub, err := readPub(*pubPath)
	if err != nil {
		return err
	}
	var gf, cos gateway.File
	var lane custody.File
	for p, v := range map[string]any{"signing.json": &gf, "cosigner.json": &cos, "custody-evm.json": &lane} {
		if err := readJSON(filepath.Join(*in, p), v); err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
	}
	if err := os.MkdirAll(*out, 0o700); err != nil {
		return err
	}
	if _, ok := gf.Chains[ch.Name]; ok {
		return fmt.Errorf("the lane's signing.json already has a chain %s", ch.Name)
	}
	token := common.HexToAddress(ch.USDC).Hex()

	// ---- the core: the second release's own custody config
	cf := custody.File{Entity: lane.Entity,
		Chain: custody.ChainFile{Name: ch.Name, ChainID: sid, RPCURL: url, Confirmations: *confirmations, Factory: placeholderFactory,
			SweepDestination: sep0.Address, HotShards: []string{sep0.Address, hot1.Address}, MaxTxFeeWei: "10000000000000000", L1Fee: *l1fee,
			Assets: map[string]custody.AssetFile{"ETH": {Decimals: 18, MinDeposit: "0", PriceWei: "1"},
				asset: {Address: token, Decimals: 6, MinDeposit: "1000", PriceWei: "300000000"}},
			X402: map[string]custody.X402File{asset: {Name: *name, Version: *version, MaxWindowSeconds: 600, PerPaymentLimit: *perPayment, Shard: gateShard}}},
		// nothing to sweep (no deposits); the scan reads one block number per interval (public RPC limits), and the same interval settles x402
		Sweep:      custody.SweepFile{K: 20, MinSweepWei: "1000000000000000000000", PlanInterval: "30s"},
		Withdrawal: lane.Withdrawal,
		Scan:       custody.ScanFile{Interval: *scanInterval, StartHeight: *startHeight},
		Cold:       custody.ColdFile{PlanInterval: "60s"},
		// Base makes 150 blocks between two scans (30 s), more than the 32 that Reconcile allows by default: its timer would alert on a healthy scan. 600 are 2
		// minutes: two scans in a row may fail
		Reconcile: custody.ReconcileFile{MaxScanLagBlocks: 600},
	}
	if *logChunk != evm.DefaultLogChunkBlocks { // the default stays out of the file: a cluster whose images are older than the setting refuses an unknown field
		cf.Chain.LogChunkBlocks = logChunk
	}
	cf.Withdrawal.Tiers = map[string][]custody.TierFile{"ETH": {{MinAmount: "0", Approvals: 1, Auto: true}}, asset: {{MinAmount: "0", Approvals: 1, Auto: true}}}
	custodyName := "custody-" + ch.Name + ".json"
	custodyPath := filepath.Join(*out, custodyName)
	if err := writeJSON(custodyPath, cf); err != nil {
		return err
	}
	c, err := custody.LoadConfig(custodyPath)
	if err != nil {
		return fmt.Errorf("%s: %w", custodyName, err)
	}
	part := c.PartitionKey(asset, gateShard).String()
	if c.SinkShard != 0 {
		return fmt.Errorf("%s: sweeps land on shard %d, want 0 (shard 1 is Gate's)", custodyName, c.SinkShard)
	}
	cf.Gate = &custody.GateFile{Audience: *audience, Wallets: map[string]custody.GateWalletFile{*walletID: {Partition: part}}}
	if err := writeJSON(custodyPath, cf); err != nil {
		return err
	}
	if _, err := custody.LoadConfig(custodyPath); err != nil {
		return fmt.Errorf("%s: %w", custodyName, err)
	}

	// ---- the zone: evm-kind as the lane made it (no shard 1, no x402), and base-sepolia
	opf, err := operators(*ops)
	if err != nil {
		return err
	}
	laneEVMPart := (&custody.Config{Entity: c.Entity, Chain: lane.Chain.Name}).PartitionKey(c.Native, 0).String()
	if lane.Chain.Name == ch.Name {
		return fmt.Errorf("custody-evm.json is chain %s, want the lane's anvil", ch.Name)
	}
	sep := gateway.ChainFile{
		EVM: &gateway.EVMFile{ChainID: sid, Factory: placeholderFactory, SweepDestination: sep0.Address, HotAddresses: map[string]string{},
			MaxTxFeeWei: "10000000000000000", Tokens: map[string]gateway.TokenFile{asset: {Address: token, Decimals: 6}},
			X402: map[string]gateway.X402File{asset: {Name: *name, Version: *version, MaxWindowSeconds: 600, PerPaymentLimit: *perPayment}}},
		Assets: map[string]gateway.AssetFile{
			"ETH": {AnyDestination: true, PerTxCap: "10000000000000000", DailyCap: "10000000000000000", ToColdDailyCap: "0", RebalanceDailyCap: "0", Tiers: []gateway.TierFile{{MinAmount: "0", Approvals: 1}}},
			asset: {AnyDestination: true, PerTxCap: *perPayment, DailyCap: *perDay, ToColdDailyCap: "0", RebalanceDailyCap: "0", Tiers: []gateway.TierFile{{MinAmount: "0", Approvals: 1}}}},
		SweepsPerHour: 1, WithdrawalsPerHour: 60, CancelsPerHour: 6, ToColdPerHour: 0}
	for _, sym := range []string{c.Native, asset} {
		sep.EVM.HotAddresses[c.PartitionKey(sym, 0).String()] = sep0.Address
		sep.EVM.HotAddresses[c.PartitionKey(sym, gateShard).String()] = hot1.Address
	}
	for fname, f := range map[string]*gateway.File{"signing.json": &gf, "cosigner.json": &cos} {
		f.Chains[ch.Name] = sep
		if s, ok := gf.Signers[laneEVMPart]; ok && f == &gf { // the gateway's signers: the lane's coordinators, each base-sepolia shard with its own keyset
			s0, s1 := s, s
			s0.KeysetID, s0.PublicKey = sep0.Keyset, sep0.PublicKey
			s1.KeysetID, s1.PublicKey = hot1.Keyset, hot1.PublicKey
			for _, sym := range []string{c.Native, asset} {
				f.Signers[c.PartitionKey(sym, 0).String()] = s0
				f.Signers[c.PartitionKey(sym, gateShard).String()] = s1
			}
		} else if f == &gf {
			return fmt.Errorf("signing.json: no signer for the lane's %s", laneEVMPart)
		}
		f.Operators = opf
		f.ChangeOrg = changeOrg
		p := filepath.Join(*out, fname)
		if err := writeJSON(p, f); err != nil {
			return err
		}
		b, _ := os.ReadFile(p)
		if _, err := gateway.ParseConfig(b); err != nil {
			return fmt.Errorf("%s: %w", fname, err)
		}
	}
	if err := writeSetting(*out, *audience, *kid, pub, *walletID, part, *perPayment, *perHour, *perDay); err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(map[string]string{"partition": part, "wallet_address": hot1.Address})
}

// toBook is what seed books for one asset and shard: the chain's balance minus what the books hold (posted is the hot account's posted balance,
// negative for an asset held). It is an error when the chain holds less, unless inFlight (an x402 authorization is open: one used on chain but not yet
// booked makes the chain lower for a moment), when it books nothing.
func toBook(chainBal *big.Int, posted string, inFlight bool) (*big.Int, error) {
	books, ok := new(big.Int).SetString(posted, 10)
	if !ok {
		return nil, fmt.Errorf("posted balance %q is not an integer", posted)
	}
	held := new(big.Int).Neg(books)
	d := new(big.Int).Sub(chainBal, held)
	if d.Sign() < 0 {
		if inFlight {
			return new(big.Int), nil
		}
		return nil, fmt.Errorf("the chain holds %s, the books %s: less on chain than booked (Reconcile shows it); nothing booked", chainBal, held)
	}
	return d, nil
}

// seedRow is one amount the chain holds and the books do not: diff, out of the balance bal at the head.
type seedRow struct {
	sym   string
	shard int
	diff  *big.Int
	bal   *big.Int
}

// isFinal: every balance to book is also the balance confirmations blocks back. Reconcile compares the books with that block, so a transfer that is booked
// earlier is a false difference and an alert.
func isFinal(todo []seedRow, head *big.Int, confirmations uint64, balance func(seedRow, *big.Int) (*big.Int, error)) (bool, error) {
	at := new(big.Int).Sub(head, new(big.Int).SetUint64(confirmations))
	for _, r := range todo {
		if at.Sign() < 0 {
			return false, nil
		}
		b, err := balance(r, at)
		if err != nil {
			return false, err
		}
		if b.Cmp(r.bal) != 0 {
			return false, nil
		}
	}
	return true, nil
}

// seed books what the chain holds and the books do not on base-sepolia's hot shards (the human's faucet funding: the operator's seed step), each
// asset and shard: chain balance minus the hot account, booked with FundHotAsset under an id that names the chain, asset, shard and block. It books
// only while no x402 authorization of the chain is open or waiting to be booked, read before and after the chain (a payment in flight would make the
// difference a lie), and waits up to -wait for that. With authorizations open and nothing to book it warns and books nothing. A chain that holds less
// than the books (with none open) is an error (Reconcile shows it). Every error has the RPC URL replaced (it may carry a key).
func seed(args []string) (err error) {
	fs := flag.NewFlagSet("seed", flag.ExitOnError)
	cfgPath := fs.String("cfg", "", "the base-sepolia custody config")
	rpcFile := fs.String("rpc-file", "", "file with the chain's RPC URL as this machine reaches it")
	dsn := fs.String("dsn", "", "business database DSN of the core's role")
	wait := fs.Duration("wait", 3*time.Minute, "how long to wait for open x402 authorizations to close and for a transfer to become final (a minute each)")
	fs.Parse(args)
	url, err := readURL(*rpcFile)
	if err != nil {
		return err
	}
	defer func() { err = scrubURL(err, url) }()
	ctx, cancel := context.WithTimeout(context.Background(), *wait+2*time.Minute)
	defer cancel()
	svc, closeSvc, err := service(ctx, *cfgPath, url, *dsn)
	if err != nil {
		return fmt.Errorf("the custody service (RPC or database): %w", err)
	}
	defer closeSvc()
	cfg := svc.Cfg
	rc, ec, err := dialChain(ctx, url)
	if err != nil {
		return fmt.Errorf("dial the RPC: %w", err)
	}
	defer rc.Close()
	a, err := tokenABI()
	if err != nil {
		return err
	}
	// the state of the chain's authorizations: open ones (requested, signed) and the count of finished ones
	state := func() (open int, done int, err error) {
		err = svc.Pool.QueryRow(ctx, `SELECT count(*) FILTER (WHERE status IN ('requested','signed')), count(*) FILTER (WHERE status NOT IN ('requested','signed'))
			FROM x402_authorizations WHERE chain=$1`, cfg.Chain).Scan(&open, &done)
		return
	}
	balance := func(as custody.Asset, addr common.Address, height *big.Int) (*big.Int, error) {
		if as.Native() {
			return ec.BalanceAt(ctx, addr, height)
		}
		data, _ := a.Pack("balanceOf", addr)
		out, err := ec.CallContract(ctx, callMsg(as.Address, data), height)
		if err != nil {
			return nil, err
		}
		if len(out) != 32 {
			return nil, fmt.Errorf("balanceOf: a %d-byte answer, want 32", len(out))
		}
		return new(big.Int).SetBytes(out), nil
	}
	deadline := time.Now().Add(*wait)
	told := false
	for try := 0; ; try++ {
		if try > 0 {
			time.Sleep(time.Duration(1+try%3) * time.Second) // 1-3 s between reads
		}
		open, done0, err := state()
		if err != nil {
			return err
		}
		h, err := ec.HeaderByNumber(ctx, nil)
		if err != nil {
			return err
		}
		var todo []seedRow
		for _, sym := range cfg.AssetList {
			as := cfg.Assets[sym]
			for i := range cfg.HotShards {
				chainBal, err := balance(as, cfg.HotShards[i], h.Number)
				if err != nil {
					return fmt.Errorf("%s shard %d: %w", sym, i, err)
				}
				var posted string
				err = svc.Pool.QueryRow(ctx, `SELECT coalesce((SELECT posted::text FROM ledger_accounts WHERE id=$1),'0')`, "hot:"+cfg.PartitionKey(sym, i).String()).Scan(&posted)
				if err != nil {
					return err
				}
				d, err := toBook(chainBal, posted, open > 0)
				if err != nil {
					return fmt.Errorf("%s shard %d: %w", sym, i, err)
				}
				if d.Sign() > 0 {
					todo = append(todo, seedRow{sym, i, d, chainBal})
				}
			}
		}
		if open > 0 {
			if len(todo) == 0 {
				fmt.Printf("books: nothing booked; WARNING: %d x402 authorization(s) of %s are open, so a payment may be in flight: run again once they are used or expired to check\n", open, cfg.Chain)
				return nil
			}
			if time.Now().After(deadline) {
				return fmt.Errorf("refusing: %d x402 authorization(s) of %s still open after %s, and the chain holds more than the books: run again once they are used or expired", open, cfg.Chain, *wait)
			}
			continue
		}
		open2, done1, err := state()
		if err != nil {
			return err
		}
		if open2 > 0 || done1 != done0 {
			continue // an authorization started or finished meanwhile: read again
		}
		if ok, err := isFinal(todo, h.Number, cfg.EVM.Confirmations, func(r seedRow, at *big.Int) (*big.Int, error) {
			return balance(cfg.Assets[r.sym], cfg.HotShards[r.shard], at)
		}); err != nil {
			return err
		} else if !ok {
			if time.Now().After(deadline) {
				return fmt.Errorf("refusing: the transfer to the wallet is not final yet after %s (%d blocks): run again", *wait, cfg.EVM.Confirmations)
			}
			if !told {
				told = true
				fmt.Printf("books: a transfer arrived; waiting until it is final (%d blocks)\n", cfg.EVM.Confirmations)
			}
			continue
		}
		for _, r := range todo {
			id := fmt.Sprintf("kind-gate-seed-%s-%s-%d-b%d", cfg.Chain, strings.ToLower(r.sym), r.shard, h.Number.Uint64())
			if err := svc.FundHotAsset(ctx, id, r.shard, r.sym, r.diff); err != nil {
				return err
			}
			fmt.Printf("books: %s %s base units on hot:%s (on chain, not booked: the operator's seed, block %d)\n", r.diff, r.sym, cfg.PartitionKey(r.sym, r.shard), h.Number)
		}
		if len(todo) == 0 {
			fmt.Println("books: nothing booked (the books hold what the chain holds)")
		}
		return nil
	}
}
