// Command kindgate is the kind lane's helper for onboarding AgentGate (ci/kind/gate.sh) and for its smoke case (ci/kind/smoke/gate.sh). Every key it makes is
// a throwaway made at run time into the lane's gitignored work dir; nothing here is committed.
//
//	kindgate keygen -out DIR                         a Gate Ed25519 key for the smoke case: DIR/gate.key (seed, hex) and DIR/gate.pub (public key, base64url)
//	kindgate usdc   -rpc URL -chain-id ID -state FILE -to ADDR -fund N -pending FILE
//	                                                 deploys the EIP-3009 mock USDC (contracts/test/mocks/Tokens.sol, internal/chain/evm/testdata) once (its address is kept
//	                                                 in -state and reused while the chain still has its code), then mints so that ADDR holds exactly N if it holds less, and
//	                                                 appends "<tx> <amount>" of the mint to -pending (the books must record it: book). Prints the address.
//	kindgate cfg    -in DIR -out DIR -usdc ADDR -wallet-id ID -audience A -kid K -pubkey FILE -ops DIR -hot1 FILE [-per-payment N -per-hour N -per-day N]
//	                                                 from the lane's generated configs (signing.json, cosigner.json, custody-evm.json in -in) writes the Gate versions of them
//	                                                 to -out (Gate's hot shard 1 with keyset hot-1, USDC with x402 on it, the operators section, the core's gate section)
//	                                                 and the gate setting (setting.json).
//	                                                 The two zone operators' keys are made in -ops once. Prints {"partition","wallet_address"}.
//	kindgate cfg-base -in DIR -out DIR -usdc ADDR -audience A -ops DIR [-per-payment N]
//	                                                 the zone base of gate-flow.sh on a lane with no gate.sh Gate (base.go): USDC with x402, the operators and the change
//	                                                 org in the zone's configs, the core's gate section with no wallet; no shard 1, no gate setting. Prints {"usdc"}.
//	kindgate addshard -in DIR -out DIR -hot FILE
//	                                                 the config patch of V13b's gate_onboarding flow, as an admin applies it: from the Gate versions of the configs in -in (signing.json,
//	                                                 cosigner.json, custody.json: gate.sh's output) writes the same with ONE more hot shard (-hot: {keyset, public_key, address}, the keyset
//	                                                 the flow's DKG made): the core's hot_shards, and the zone's signers and hot addresses for the native asset and USDC. Prints {"partition","shard"}.
//	kindgate passkey-assert -ops DIR -challenge HEX -out FILE
//	                                                 answers the challenge as the lane's passkey operator op3 (a software authenticator): the assertion JSON for `qv-approvers attach`
//	kindgate book   -cfg custody.json -rpc URL -dsn DSN -pending FILE
//	                                                 books each mint of -pending that the chain has on the Gate wallet's hot shard (the operator's seed step), once per mint
//	                                                 transaction, then empties the file. The books follow the chain mint by mint, so a top-up while a payment is still being booked keeps them equal.
//	kindgate direct -cfg custody.json -rpc URL -dsn DSN
//	                                                 an x402 job for Gate's shard placed straight into the queue without a credential: succeeds only when the zone
//	                                                 refuses it (credential_missing) and nothing is signed
//
// AgentGate's side of a payment, run in a pod, is ci/kind/tools/kindgatepay.
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ethereum/go-ethereum"
	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/ethclient"
	"github.com/ethereum/go-ethereum/rpc"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ws4charlie/quorum-vault/internal/chain/evm"
	"github.com/ws4charlie/quorum-vault/internal/custody"
	"github.com/ws4charlie/quorum-vault/internal/gateway"
	"github.com/ws4charlie/quorum-vault/internal/webauthn"
	"github.com/ws4charlie/quorum-vault/internal/webauthn/webauthntest"
)

const (
	asset = "USDC" // the lane's x402 asset symbol, in the core's and the zone's config
	// gateShard is the hot shard Gate pays from: its own (keyset hot-1, made by gate.sh), never the lane's shard 0. Gate governs a whole shard (every
	// asset), so Vault's own flows keep shard 0: sweeps land on the sweep destination (shard 0), and a withdrawal takes the shard with the most free
	// balance of its asset, the first on a tie (custody pickShard), and nothing books ETH on shard 1.
	gateShard = 1
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: kindgate keygen|usdc|cfg|cfg-base|book|direct|chaininfo|simchain|cfg-sepolia|seed|urlinfo|backup-seal|backup-open|pause ...")
		os.Exit(2)
	}
	var err error
	args := os.Args[2:]
	switch os.Args[1] {
	case "keygen":
		err = keygen(args)
	case "usdc":
		err = usdc(args)
	case "cfg":
		err = cfg(args)
	case "cfg-base":
		err = cfgBase(args)
	case "addshard":
		err = addShard(args)
	case "book":
		err = book(args)
	case "direct":
		err = direct(args)
	case "chaininfo":
		err = chaininfo(args)
	case "simchain":
		err = simchain(args)
	case "cfg-sepolia":
		err = cfgSepolia(args)
	case "seed":
		err = seed(args)
	case "urlinfo":
		err = urlinfo(args)
	case "backup-seal":
		err = backupSeal(args)
	case "backup-open":
		err = backupOpen(args)
	case "gate-history":
		err = gateHistory(args)
	case "pause":
		err = pauseCmd(args)
	case "passkey-assert":
		err = passkeyAssert(args)
	default:
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "kindgate:", err)
		os.Exit(1)
	}
}

func keygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	out := fs.String("out", "", "output directory")
	fs.Parse(args)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(*out, 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(*out, "gate.key"), []byte(hex.EncodeToString(priv.Seed())+"\n"), 0o600); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(*out, "gate.pub"), []byte(base64.RawURLEncoding.EncodeToString(pub)+"\n"), 0o644)
}

// readPub reads a Gate Ed25519 public key in any of the forms a key tool prints: base64url or base64 (with or without padding), hex, or a PEM
// "PUBLIC KEY" (SPKI). It returns the 32-byte key.
func readPub(path string) (ed25519.PublicKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if blk, _ := pem.Decode(b); blk != nil {
		k, err := x509.ParsePKIXPublicKey(blk.Bytes)
		if pk, ok := k.(ed25519.PublicKey); err == nil && ok && blk.Type == "PUBLIC KEY" {
			return pk, nil
		}
		return nil, fmt.Errorf("%s: PEM block is not an Ed25519 public key (SPKI, OID 1.3.101.112)", path)
	}
	s := strings.TrimSpace(string(b))
	for _, dec := range []func(string) ([]byte, error){base64.RawURLEncoding.DecodeString, base64.URLEncoding.DecodeString, base64.RawStdEncoding.DecodeString, base64.StdEncoding.DecodeString, hex.DecodeString} {
		if k, err := dec(s); err == nil && len(k) == ed25519.PublicKeySize {
			return ed25519.PublicKey(k), nil
		}
	}
	return nil, fmt.Errorf("%s: not a 32-byte Ed25519 public key (base64url, base64, hex or PEM)", path)
}

// ---- usdc ----

func dialChain(ctx context.Context, url string) (*rpc.Client, *ethclient.Client, error) {
	rc, err := rpc.DialContext(ctx, url)
	if err != nil {
		return nil, nil, err
	}
	return rc, ethclient.NewClient(rc), nil
}

func tokenABI() (abi.ABI, error) {
	b, err := os.ReadFile("internal/chain/evm/testdata/Eip3009Token.abi.json")
	if err != nil {
		return abi.ABI{}, err
	}
	return abi.JSON(strings.NewReader(string(b)))
}

func usdc(args []string) error {
	fs := flag.NewFlagSet("usdc", flag.ExitOnError)
	rpcURL := fs.String("rpc", "", "the chain's RPC address as this machine sees it")
	state := fs.String("state", "", "file that keeps the token's address")
	to := fs.String("to", "", "the Gate wallet's address")
	fund := fs.String("fund", "", "the wallet's USDC balance to top up to (base units)")
	chainID := fs.Uint64("chain-id", 0, "the chain id the node must have")
	pending := fs.String("pending", "", "file the mints are appended to, for book")
	fs.Parse(args)
	want, ok := new(big.Int).SetString(*fund, 10)
	if !ok || want.Sign() < 0 {
		return fmt.Errorf("-fund %q is not an amount", *fund)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	rc, ec, err := dialChain(ctx, *rpcURL)
	if err != nil {
		return err
	}
	defer rc.Close()
	if id, err := ec.ChainID(ctx); err != nil || id.Uint64() != *chainID {
		return fmt.Errorf("refusing: chain id %v, want %d (the lane's anvil): %v", id, *chainID, err)
	}
	a, err := tokenABI()
	if err != nil {
		return err
	}
	// a deployer/minter only this run knows: the mock lets anyone mint, and anvil_setBalance gives it gas
	key, _ := crypto.GenerateKey()
	from := crypto.PubkeyToAddress(key.PublicKey)
	if err := rc.CallContext(ctx, nil, "anvil_setBalance", from, (*hexutil.Big)(new(big.Int).Mul(big.NewInt(10), big.NewInt(1e18)))); err != nil {
		return fmt.Errorf("refusing: not an anvil node: %w", err)
	}
	genesis, err := ec.HeaderByNumber(ctx, big.NewInt(0))
	if err != nil {
		return err
	}
	// the state names the chain it belongs to (its genesis hash): a token of another chain, or one the chain no longer has, is deployed again, and the
	// mint journal of that chain is dropped (its mints are not on this chain)
	var st struct {
		Address string `json:"address"`
		Genesis string `json:"genesis"`
	}
	var tok common.Address
	if err := readJSON(*state, &st); err == nil && common.IsHexAddress(st.Address) {
		tok = common.HexToAddress(st.Address)
		code, err := ec.CodeAt(ctx, tok, nil)
		if st.Genesis != genesis.Hash().Hex() || err != nil || len(code) == 0 {
			fmt.Fprintf(os.Stderr, "usdc: %s is not on this chain (a new anvil): deploying again, dropping the old mint journal\n", tok.Hex())
			tok = common.Address{}
			if err := os.Remove(*pending); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
	}
	if tok == (common.Address{}) {
		bin, err := os.ReadFile("internal/chain/evm/testdata/Eip3009Token.bin")
		if err != nil {
			return err
		}
		ctor, err := a.Pack("", "USDC") // EIP-712 name "USDC", version "2", 6 decimals: the domain of Circle's USDC
		if err != nil {
			return err
		}
		r, err := send(ctx, ec, key, nil, append(common.FromHex(strings.TrimSpace(string(bin))), ctor...))
		if err != nil {
			return fmt.Errorf("deploy: %w", err)
		}
		tok = r.ContractAddress
		// a new token: no journal line can be one of its mints (a stale journal from an earlier work dir must never be booked against it)
		if err := os.Remove(*pending); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		st.Address, st.Genesis = tok.Hex(), genesis.Hash().Hex()
		if err := writeJSON(*state, st); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "usdc: deployed %s\n", tok.Hex())
	}
	holder := common.HexToAddress(*to)
	have, err := balanceOf(ctx, ec, a, tok, holder)
	if err != nil {
		return err
	}
	if d := new(big.Int).Sub(want, have); d.Sign() > 0 {
		data, _ := a.Pack("mint", holder, d)
		// the journal line is written before the mint is sent: book books it only once its receipt shows it mined, so a crash on either side of the
		// send leaves the books equal to the chain
		if _, err := sendJournaled(ctx, ec, key, &tok, data, func(h common.Hash) error {
			f, err := os.OpenFile(*pending, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
			if err != nil {
				return err
			}
			_, err = fmt.Fprintf(f, "%s %s\n", h.Hex(), d)
			if cerr := f.Sync(); err == nil {
				err = cerr
			}
			if cerr := f.Close(); err == nil {
				err = cerr
			}
			return err
		}); err != nil {
			return fmt.Errorf("mint: %w", err)
		}
		fmt.Fprintf(os.Stderr, "usdc: minted %s to %s (now %s)\n", d, holder.Hex(), want)
	} else {
		fmt.Fprintf(os.Stderr, "usdc: %s holds %s (>= %s), nothing minted\n", holder.Hex(), have, want)
	}
	fmt.Println(tok.Hex())
	return nil
}

func balanceOf(ctx context.Context, ec *ethclient.Client, a abi.ABI, tok, who common.Address) (*big.Int, error) {
	data, _ := a.Pack("balanceOf", who)
	out, err := ec.CallContract(ctx, callMsg(tok, data), nil)
	if err != nil {
		return nil, err
	}
	return new(big.Int).SetBytes(out), nil
}

// ---- cfg ----

func readJSON(path string, v any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

func writeJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o600)
}

// opKey returns the public key of zone operator name, making its key (hex seed, the form qv-approvers -key reads) in dir once.
func opKey(dir, name string) (string, error) {
	p := filepath.Join(dir, name+".key")
	b, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return "", err
		}
		b = []byte(hex.EncodeToString(priv.Seed()))
		if err := os.WriteFile(p, b, 0o600); err != nil {
			return "", err
		}
	} else if err != nil {
		return "", err
	}
	seed, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(seed) != ed25519.SeedSize {
		return "", fmt.Errorf("%s: not a hex Ed25519 seed", p)
	}
	return hex.EncodeToString(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)), nil
}

func cfg(args []string) error {
	fs := flag.NewFlagSet("cfg", flag.ExitOnError)
	in := fs.String("in", "", "the lane's generated configs (signing.json, cosigner.json, custody-evm.json)")
	out := fs.String("out", "", "output directory")
	tok := fs.String("usdc", "", "the mock USDC's address")
	walletID := fs.String("wallet-id", "", "Gate's wallet id (lower-case UUID)")
	audience := fs.String("audience", "", "this deployment's name (the credential's audience)")
	kid := fs.String("kid", "", "Gate's key id")
	pubPath := fs.String("pubkey", "", "Gate's Ed25519 public key file")
	ops := fs.String("ops", "", "directory of the zone operators' keys (made once)")
	hot1Path := fs.String("hot1", "", "hot-1.json from kindctl dkg: the keyset of Gate's hot shard (keyset, public_key, address)")
	perPayment := fs.String("per-payment", "50000", "fast lane and x402: the largest single payment (base units; 50000 = 0.05 USDC)")
	perHour := fs.String("per-hour", "500000", "fast lane: the total in a rolling hour")
	perDay := fs.String("per-day", "1000000", "fast lane: the total in a rolling day")
	fs.Parse(args)
	var hot1 struct {
		Keyset    string `json:"keyset"`
		PublicKey string `json:"public_key"`
		Address   string `json:"address"`
	}
	if err := readJSON(*hot1Path, &hot1); err != nil || hot1.Keyset == "" || hot1.PublicKey == "" || !common.IsHexAddress(hot1.Address) {
		return fmt.Errorf("-hot1 %s: want {keyset, public_key, address}: %v", *hot1Path, err)
	}
	addr1 := common.HexToAddress(hot1.Address).Hex()
	pub, err := readPub(*pubPath)
	if err != nil {
		return err
	}
	if !common.IsHexAddress(*tok) {
		return fmt.Errorf("-usdc %q is not an address", *tok)
	}
	token := common.HexToAddress(*tok).Hex()
	var gf, cos gateway.File
	var cf custody.File
	for p, v := range map[string]any{"signing.json": &gf, "cosigner.json": &cos, "custody-evm.json": &cf} {
		if err := readJSON(filepath.Join(*in, p), v); err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
	}
	if err := os.MkdirAll(*out, 0o700); err != nil {
		return err
	}

	// ---- the core: Gate's hot shard 1, USDC on the chain, x402 on shard 1, the gate section
	if len(cf.Chain.HotShards) != 1 {
		return fmt.Errorf("custody-evm.json: want the lane's one hot shard, found %d", len(cf.Chain.HotShards))
	}
	cf.Chain.HotShards = append(cf.Chain.HotShards, addr1)
	cf.Chain.Assets[asset] = custody.AssetFile{Address: token, Decimals: 6, MinDeposit: "1000", PriceWei: "300000000"}
	cf.Chain.X402 = map[string]custody.X402File{asset: {Name: "USDC", Version: "2", MaxWindowSeconds: 600, PerPaymentLimit: *perPayment, Shard: gateShard}}
	if cf.Withdrawal.Tiers == nil {
		cf.Withdrawal.Tiers = map[string][]custody.TierFile{}
	}
	cf.Withdrawal.Tiers[asset] = []custody.TierFile{{MinAmount: "0", Approvals: 1, Auto: true}}
	cf.Gate = nil
	custodyPath := filepath.Join(*out, "custody.json")
	if err := writeJSON(custodyPath, cf); err != nil {
		return err
	}
	c, err := custody.LoadConfig(custodyPath)
	if err != nil {
		return fmt.Errorf("custody.json: %w", err)
	}
	part := c.PartitionKey(asset, gateShard).String()
	wallet := addr1
	if c.SinkShard != 0 {
		return fmt.Errorf("custody.json: sweeps land on shard %d, want 0 (shard 1 is Gate's)", c.SinkShard)
	}
	cf.Gate = &custody.GateFile{Audience: *audience, Wallets: map[string]custody.GateWalletFile{*walletID: {Partition: part}}}
	if err := writeJSON(custodyPath, cf); err != nil {
		return err
	}
	if _, err := custody.LoadConfig(custodyPath); err != nil {
		return fmt.Errorf("custody.json: %w", err)
	}

	// ---- the zone: the token, its x402 domain and bounds, the USDC partition of hot shard 0 (the same key), an asset policy, two operators
	opf, err := operators(*ops)
	if err != nil {
		return err
	}
	zone := func(f *gateway.File) error { return zoneUSDC(f, c, token, *perPayment, opf, &hot1Keyset{hot1.Keyset, hot1.PublicKey, addr1}) }
	for name, f := range map[string]*gateway.File{"signing.json": &gf, "cosigner.json": &cos} {
		if err := zone(f); err != nil {
			return err
		}
		p := filepath.Join(*out, name)
		if err := writeJSON(p, f); err != nil {
			return err
		}
		b, _ := os.ReadFile(p)
		if _, err := gateway.ParseConfig(b); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
	}

	// ---- the gate setting the operators sign: Gate's key, the wallet, its fast lane
	if err := writeSetting(*out, *audience, *kid, pub, *walletID, part, *perPayment, *perHour, *perDay); err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(map[string]string{"partition": part, "wallet_address": common.HexToAddress(wallet).Hex()})
}

// hot1Keyset is Gate's hot shard 1 as gate.sh made it (keyset hot-1): its keyset id, public key and address.
type hot1Keyset struct{ Keyset, PublicKey, Address string }

// zoneUSDC adds to one zone config (the gateway's or a cosigner's) what a Gate needs of the zone: the token, its x402 domain and bounds, the USDC partition of hot
// shard 0 (the same key as its ETH partition), an asset policy, the operators and the console's change org. With hot1 (gate.sh) it adds shard 1 with that keyset
// too; without (gate-flow.sh's base, cfg-base) the zone has shard 0 only, and the flow's shards come later as signed records (V14c), never by config.
func zoneUSDC(f *gateway.File, c *custody.Config, token, perPayment string, opf *gateway.OperatorsFile, hot1 *hot1Keyset) error {
	ethPart := c.PartitionKey(c.Native, 0).String()
	for name, ch := range f.Chains {
		if ch.EVM == nil {
			continue
		}
		e := ch.EVM
		if e.Tokens == nil {
			e.Tokens = map[string]gateway.TokenFile{}
		}
		e.Tokens[asset] = gateway.TokenFile{Address: token, Decimals: 6}
		e.X402 = map[string]gateway.X402File{asset: {Name: "USDC", Version: "2", MaxWindowSeconds: 600, PerPaymentLimit: perPayment}}
		hot, ok := e.HotAddresses[ethPart]
		if !ok {
			return fmt.Errorf("zone config: chain %s has no hot address for %s", name, ethPart)
		}
		for _, sym := range []string{c.Native, asset} { // shard 0: the lane's key for every asset; shard 1: Gate's
			e.HotAddresses[c.PartitionKey(sym, 0).String()] = hot
			if hot1 != nil {
				e.HotAddresses[c.PartitionKey(sym, gateShard).String()] = hot1.Address
			}
		}
		if _, ok := e.ColdAddresses["omnibus/token"]; !ok {
			e.ColdAddresses["omnibus/token"] = e.ColdAddresses["omnibus/native"]
		}
		ch.Assets[asset] = gateway.AssetFile{AnyDestination: true, PerTxCap: "10000000", DailyCap: "100000000", ToColdDailyCap: "0", RebalanceDailyCap: "0",
			Tiers: []gateway.TierFile{{MinAmount: "0", Approvals: 1}}}
		f.Chains[name] = ch
	}
	if s, ok := f.Signers[ethPart]; ok { // the gateway's (the cosigner has no signers): shard 0 with the lane's keyset, shard 1 with hot-1, same parties
		for _, sym := range []string{c.Native, asset} {
			f.Signers[c.PartitionKey(sym, 0).String()] = s
			if hot1 != nil {
				s1 := s
				s1.KeysetID, s1.PublicKey = hot1.Keyset, hot1.PublicKey
				f.Signers[c.PartitionKey(sym, gateShard).String()] = s1
			}
		}
	}
	f.Operators = opf
	f.ChangeOrg = changeOrg
	return nil
}

// The passkey operator of the lane (op3): a software authenticator (throwaway, SIMULATED: no hardware, no real user verification), its key in -ops/op3.passkey.
// Its identity and the relying party are fixed names of the lane.
const (
	passkeyOp       = "op3"
	passkeyIdentity = "kind-passkey-operator"
	passkeyRP       = "approve.kind.test"
	passkeyOrigin   = "https://approve.kind.test"
)

// The console's change flow (V9) has two more passkey operators, who approve as the realm's users bob and carol (the dev realm's user ids are their names,
// deploy/keycloak/quorumvault-realm.json: the zone maps an approval's actor, the token's sub, to the operator with that identity). changeOrg is the console org
// of values-kind.yaml: the zone accepts the changes of that org.
const (
	changeOrg  = "tenant-kind-smoke"
	bobSub     = "bob"
	carolSub   = "carol"
	opBob      = "op-bob"
	opCarol    = "op-carol"
	passkeyAlg = webauthn.ES256
)

func passkeyPath(dir, name string) string { return filepath.Join(dir, name+".passkey") }

// loadPasskey returns the passkey operator `name`, making it in dir once.
func loadPasskey(dir, name string) (*webauthntest.Authenticator, error) {
	b, err := os.ReadFile(passkeyPath(dir, name))
	if errors.Is(err, os.ErrNotExist) {
		a, err := webauthntest.NewKey(passkeyAlg, passkeyRP, passkeyOrigin)
		if err != nil {
			return nil, err
		}
		if b, err = a.Marshal(); err != nil {
			return nil, err
		}
		if err := os.WriteFile(passkeyPath(dir, name), b, 0o600); err != nil {
			return nil, err
		}
		return a, nil
	} else if err != nil {
		return nil, err
	}
	return webauthntest.Load(b)
}

// operators makes (once, in dir) the zone operators and returns the operators section: op1 and op2 with Ed25519 keys and op3 with a passkey; two of the
// three sign (the kind lane signs the Gate setting with op1 and op3, so a mixed set goes through the gateway and both cosigners).
func operators(dir string) (*gateway.OperatorsFile, error) {
	opf := &gateway.OperatorsFile{Keys: map[string]gateway.OperatorFile{}, MinOperators: 2}
	for _, n := range []string{"op1", "op2"} {
		k, err := opKey(dir, n)
		if err != nil {
			return nil, err
		}
		opf.Keys[n] = gateway.OperatorFile{PublicKey: k}
	}
	for name, identity := range map[string]string{passkeyOp: passkeyIdentity, opBob: bobSub, opCarol: carolSub} {
		pk, err := loadPasskey(dir, name)
		if err != nil {
			return nil, err
		}
		opf.Keys[name] = gateway.OperatorFile{Scheme: "webauthn", Identity: identity, PublicKey: pk.PublicKeyHex(), Alg: pk.Alg, CredentialID: pk.CredentialIDString(), RPID: passkeyRP, Origins: []string{passkeyOrigin}}
	}
	return opf, nil
}

// passkeyAssert answers a challenge (hex, from `qv-approvers challenge`) as the lane's passkey operator and writes the assertion JSON.
func passkeyAssert(args []string) error {
	fs := flag.NewFlagSet("passkey-assert", flag.ExitOnError)
	ops := fs.String("ops", "", "the zone operators' directory")
	name := fs.String("name", passkeyOp, "the passkey operator: op3, op-bob or op-carol")
	chal := fs.String("challenge", "", "the challenge, hex")
	out := fs.String("out", "", "write the assertion here")
	fs.Parse(args)
	c, err := hex.DecodeString(strings.TrimSpace(*chal))
	if err != nil || len(c) != 32 || *out == "" {
		return errors.New("-challenge (32 bytes of hex) and -out are required")
	}
	a, err := loadPasskey(*ops, *name)
	if err != nil {
		return err
	}
	j, err := json.Marshal((*webauthn.Assertion)(a.Assert(c, webauthntest.Options{})))
	if err != nil {
		return err
	}
	return os.WriteFile(*out, j, 0o600)
}

// writeSetting writes the gate setting the operators sign: Gate's key, the wallet, its fast lane.
func writeSetting(out, audience, kid string, pub ed25519.PublicKey, walletID, part, perPayment, perHour, perDay string) error {
	setting := gateway.GateSettingFile{Audience: audience, SkewSeconds: 30, MaxTTLSeconds: 600,
		Keys: []gateway.GateKeyFile{{KID: kid, PublicKey: base64.RawURLEncoding.EncodeToString(pub)}},
		Wallets: []gateway.GateWalletFile{{WalletID: walletID, Partition: part,
			Limits: map[string]gateway.GateLimitFile{asset: {PerPayment: perPayment, PerHour: perHour, PerDay: perDay}}}}}
	return writeJSON(filepath.Join(out, "setting.json"), setting)
}

// ---- book, direct ----

// service is the custody service of the core's config against the business database, as the core's own role (the operator's seed step and the
// zone test use it from the host).
func service(ctx context.Context, cfgPath, rpcURL, dsn string) (*custody.Service, func(), error) {
	cfg, err := custody.LoadConfig(cfgPath)
	if err != nil {
		return nil, nil, err
	}
	cfg.EVM.RPCURL = rpcURL
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return nil, nil, err
	}
	adapter, err := evm.New(ctx, cfg.EVM, pool)
	if err != nil {
		pool.Close()
		return nil, nil, err
	}
	reader, err := custody.NewEVMReader(ctx, cfg)
	if err != nil {
		adapter.Close()
		pool.Close()
		return nil, nil, err
	}
	return custody.New(pool, cfg, adapter, reader), func() { reader.Close(); adapter.Close(); pool.Close() }, nil
}

// direct places an x402 sign job for Gate's shard straight into the queue, WITHOUT a credential (a core that skips the signing API, as the e2e gate
// test does), and succeeds only when the zone refuses it with credential_missing and nothing is signed: the zone itself governs shard 1, not only the
// core's request check.
func direct(args []string) error {
	fs := flag.NewFlagSet("direct", flag.ExitOnError)
	cfgPath := fs.String("cfg", "", "the core's custody config (with Gate's shard)")
	rpcURL := fs.String("rpc", "", "the chain's RPC address as this machine sees it")
	dsn := fs.String("dsn", "", "business database DSN of the core's role")
	fs.Parse(args)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	svc, closeSvc, err := service(ctx, *cfgPath, *rpcURL, *dsn)
	if err != nil {
		return err
	}
	defer closeSvc()
	payeeKey, _ := crypto.GenerateKey()
	id := "kind-direct-" + hex.EncodeToString(crypto.Keccak256([]byte(time.Now().String()))[:6])
	now := uint64(time.Now().Unix())
	if _, _, err := svc.RequestX402(ctx, custody.X402Request{ID: id, Asset: asset, Partition: svc.Cfg.PartitionKey(asset, gateShard).String(),
		Payee: crypto.PubkeyToAddress(payeeKey.PublicKey).Hex(), Amount: big.NewInt(1000), ValidAfter: now - 60, ValidBefore: now + 240}); err != nil {
		return fmt.Errorf("request: %w", err)
	}
	var status, reason string
	var signed bool
	for i := 0; i < 120; i++ {
		if err := svc.Pool.QueryRow(ctx, `SELECT status, coalesce(reject_reason,''), signature IS NOT NULL FROM sign_jobs WHERE id=$1`, "x402:"+id).Scan(&status, &reason, &signed); err != nil {
			return err
		}
		if status == "rejected" || status == "failed" || status == "done" {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	if status != "rejected" || signed || !strings.Contains(reason, "credential_missing") {
		return fmt.Errorf("job x402:%s: %s (signed %v) %q, want rejected with credential_missing", id, status, signed, reason)
	}
	return json.NewEncoder(os.Stdout).Encode(map[string]string{"job": "x402:" + id, "status": status, "reason": reason})
}

// mintedOK reports whether transaction h is mined and succeeded. It waits a few seconds for one that is sent but not mined yet (anvil mines at once).
func mintedOK(ctx context.Context, url string, h common.Hash) (bool, error) {
	rc, ec, err := dialChain(ctx, url)
	if err != nil {
		return false, err
	}
	defer rc.Close()
	for i := 0; i < 30; i++ {
		r, err := ec.TransactionReceipt(ctx, h)
		if err == nil {
			return r.Status == 1, nil
		}
		if !errors.Is(err, ethereum.NotFound) {
			return false, err
		}
		_, _, err = ec.TransactionByHash(ctx, h)
		if errors.Is(err, ethereum.NotFound) {
			return false, nil // unknown to the node: never sent
		}
		if err != nil {
			return false, err // a failing node is not proof that the mint was never sent
		}
		time.Sleep(200 * time.Millisecond)
	}
	return false, fmt.Errorf("mint %s is still pending", h.Hex())
}

func book(args []string) error {
	fs := flag.NewFlagSet("book", flag.ExitOnError)
	cfgPath := fs.String("cfg", "", "the core's custody config (with USDC)")
	rpcURL := fs.String("rpc", "", "the chain's RPC address as this machine sees it")
	dsn := fs.String("dsn", "", "business database DSN of a role that may book transfers (the core's)")
	pending := fs.String("pending", "", "the mints to book (usdc -pending)")
	shard := fs.Int("shard", gateShard, "the hot shard the mints land on (default Gate's shard 1; V13b's onboarded Gate uses its own)")
	org := fs.String("org", "", "the core's org: when set, the core's REGISTRY of shards is read for it (V14c: a shard a flow added is not in the config)")
	fs.Parse(args)
	b, err := os.ReadFile(*pending)
	if errors.Is(err, os.ErrNotExist) || (err == nil && strings.TrimSpace(string(b)) == "") {
		fmt.Println("books: no mint to book")
		return nil
	} else if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	svc, closeSvc, err := service(ctx, *cfgPath, *rpcURL, *dsn)
	if err != nil {
		return err
	}
	defer closeSvc()
	if *org != "" {
		svc.ChangeCfg.Org = *org
		if err := svc.SyncShards(ctx, nil); err != nil {
			return err
		}
	}
	cfg := svc.Cfg
	part := cfg.PartitionKey(asset, *shard).String()
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		f := strings.Fields(line)
		amt, ok := new(big.Int), false
		if len(f) == 2 {
			amt, ok = amt.SetString(f[1], 10)
		}
		if !ok || amt.Sign() <= 0 {
			return fmt.Errorf("%s: bad line %q", *pending, line)
		}
		// only a mint the chain has: the line is written before the send, so a run that crashed before sending leaves a line with no receipt
		mined, err := mintedOK(ctx, *rpcURL, common.HexToHash(f[0]))
		if err != nil {
			return err
		}
		if !mined {
			fmt.Printf("books: mint %s is not on the chain: dropped\n", f[0])
			continue
		}
		// the mint's transaction names the entry: booking the same mint again books nothing
		if err := svc.FundHotAsset(ctx, "kind-gate-mint-"+strings.ToLower(f[0]), *shard, asset, amt); err != nil {
			return err
		}
		fmt.Printf("books: %s USDC base units on hot:%s (mint %s)\n", amt, part, f[0])
	}
	return os.Remove(*pending)
}

func callMsg(to common.Address, data []byte) ethereum.CallMsg {
	return ethereum.CallMsg{To: &to, Data: data}
}

// send signs and sends one transaction from key and waits for its receipt; a reverted one is an error.
func send(ctx context.Context, ec *ethclient.Client, key *ecdsa.PrivateKey, to *common.Address, data []byte) (*types.Receipt, error) {
	return sendJournaled(ctx, ec, key, to, data, nil)
}

// sendJournaled is send with a hook that gets the signed transaction's hash BEFORE the transaction goes out (the journal of a mint: a crash after the
// send still leaves its record, and book checks the receipt).
func sendJournaled(ctx context.Context, ec *ethclient.Client, key *ecdsa.PrivateKey, to *common.Address, data []byte, before func(common.Hash) error) (*types.Receipt, error) {
	from := crypto.PubkeyToAddress(key.PublicKey)
	id, err := ec.ChainID(ctx)
	if err != nil {
		return nil, err
	}
	nonce, err := ec.PendingNonceAt(ctx, from)
	if err != nil {
		return nil, err
	}
	gas, err := ec.EstimateGas(ctx, ethereum.CallMsg{From: from, To: to, Data: data})
	if err != nil {
		return nil, fmt.Errorf("estimate gas: %w", err)
	}
	h, err := ec.HeaderByNumber(ctx, nil)
	if err != nil {
		return nil, err
	}
	tip := big.NewInt(2e9)
	tx := types.NewTx(&types.DynamicFeeTx{ChainID: id, Nonce: nonce, GasTipCap: tip, GasFeeCap: new(big.Int).Add(new(big.Int).Mul(h.BaseFee, big.NewInt(2)), tip),
		Gas: gas * 12 / 10, To: to, Value: new(big.Int), Data: data})
	signed, err := types.SignTx(tx, types.LatestSignerForChainID(id), key)
	if err != nil {
		return nil, err
	}
	if before != nil {
		if err := before(signed.Hash()); err != nil {
			return nil, err
		}
	}
	if err := ec.SendTransaction(ctx, signed); err != nil {
		return nil, err
	}
	for i := 0; i < 300; i++ {
		if r, err := ec.TransactionReceipt(ctx, signed.Hash()); err == nil {
			if r.Status != 1 {
				return nil, fmt.Errorf("transaction %s reverted", signed.Hash())
			}
			return r, nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return nil, fmt.Errorf("no receipt for %s", signed.Hash())
}

// addShard appends one hot shard to the Gate versions of the configs (see the header).
func addShard(args []string) error {
	fs := flag.NewFlagSet("addshard", flag.ExitOnError)
	in := fs.String("in", "", "the Gate versions of the configs (signing.json, cosigner.json, custody.json)")
	out := fs.String("out", "", "output directory")
	hotPath := fs.String("hot", "", "the new keyset: {keyset, public_key, address}")
	fs.Parse(args)
	var hot struct {
		Keyset    string `json:"keyset"`
		PublicKey string `json:"public_key"`
		Address   string `json:"address"`
	}
	if err := readJSON(*hotPath, &hot); err != nil || hot.Keyset == "" || hot.PublicKey == "" || !common.IsHexAddress(hot.Address) {
		return fmt.Errorf("-hot %s: want {keyset, public_key, address}: %v", *hotPath, err)
	}
	addr := common.HexToAddress(hot.Address).Hex()
	var gf, cos gateway.File
	var cf custody.File
	for p, v := range map[string]any{"signing.json": &gf, "cosigner.json": &cos, "custody.json": &cf} {
		if err := readJSON(filepath.Join(*in, p), v); err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
	}
	if err := os.MkdirAll(*out, 0o700); err != nil {
		return err
	}
	shard := len(cf.Chain.HotShards)
	if shard < 2 {
		return fmt.Errorf("custody.json: want the lane's two shards (0 and Gate's 1), found %d", shard)
	}
	cf.Chain.HotShards = append(cf.Chain.HotShards, addr)
	custodyPath := filepath.Join(*out, "custody.json")
	if err := writeJSON(custodyPath, cf); err != nil {
		return err
	}
	c, err := custody.LoadConfig(custodyPath)
	if err != nil {
		return fmt.Errorf("custody.json: %w", err)
	}
	for name, f := range map[string]*gateway.File{"signing.json": &gf, "cosigner.json": &cos} {
		for cn, ch := range f.Chains {
			if ch.EVM == nil {
				continue
			}
			for _, sym := range []string{c.Native, asset} {
				ch.EVM.HotAddresses[c.PartitionKey(sym, shard).String()] = addr
			}
			f.Chains[cn] = ch
		}
		if f.Signers != nil && name == "signing.json" {
			base, ok := f.Signers[c.PartitionKey(asset, gateShard).String()] // Gate's shard 1 signer: the same parties, another keyset
			if !ok {
				return fmt.Errorf("signing.json: no signer for Gate's shard %d", gateShard)
			}
			for _, sym := range []string{c.Native, asset} {
				sg := base
				sg.KeysetID, sg.PublicKey = hot.Keyset, hot.PublicKey
				f.Signers[c.PartitionKey(sym, shard).String()] = sg
			}
		}
		p := filepath.Join(*out, name)
		if err := writeJSON(p, f); err != nil {
			return err
		}
		b, _ := os.ReadFile(p)
		if _, err := gateway.ParseConfig(b); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
	}
	return json.NewEncoder(os.Stdout).Encode(map[string]any{"partition": c.PartitionKey(asset, shard).String(), "shard": shard})
}
