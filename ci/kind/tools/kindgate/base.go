package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/ethereum/go-ethereum/common"

	"github.com/ws4charlie/quorum-vault/internal/custody"
	"github.com/ws4charlie/quorum-vault/internal/gateway"
)

// cfgBase is `kindgate cfg-base`: the zone base of ci/kind/gate-flow.sh on a lane where no Gate was onboarded by gate.sh. From the lane's generated configs (-in:
// signing.json, cosigner.json, custody-evm.json) it writes to -out the same three files with what the gate_onboarding flow needs of the configs and nothing
// else: USDC with x402 (paid from shard 0 by the core's own x402 path; a Gate's wallet is the flow's shard), the USDC partition of shard 0, the operators and
// the change org on the zone, and the core's gate section with the audience and NO wallet (a flow's wallets live in the core's registry). There is no shard 1
// and no gate setting: the flow adds its shard by a signed record (V14c) and proposes its setting through the console. Prints {"usdc"}.
func cfgBase(args []string) error {
	fs := flag.NewFlagSet("cfg-base", flag.ExitOnError)
	in := fs.String("in", "", "the lane's generated configs (signing.json, cosigner.json, custody-evm.json)")
	out := fs.String("out", "", "output directory")
	tok := fs.String("usdc", "", "the mock USDC's address")
	audience := fs.String("audience", "", "this deployment's name (the credential's audience)")
	ops := fs.String("ops", "", "directory of the zone operators' keys (made once, shared with gate.sh)")
	perPayment := fs.String("per-payment", "50000", "x402: the largest single payment (base units; 50000 = 0.05 USDC)")
	fs.Parse(args)
	if !common.IsHexAddress(*tok) {
		return fmt.Errorf("-usdc %q is not an address", *tok)
	}
	if *in == "" || *out == "" || *audience == "" || *ops == "" {
		return fmt.Errorf("-in, -out, -audience and -ops are required")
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
	if len(cf.Chain.HotShards) != 1 {
		return fmt.Errorf("custody-evm.json: want the lane's one hot shard, found %d", len(cf.Chain.HotShards))
	}
	cf.Chain.Assets[asset] = custody.AssetFile{Address: token, Decimals: 6, MinDeposit: "1000", PriceWei: "300000000"}
	cf.Chain.X402 = map[string]custody.X402File{asset: {Name: "USDC", Version: "2", MaxWindowSeconds: 600, PerPaymentLimit: *perPayment}}
	if cf.Withdrawal.Tiers == nil {
		cf.Withdrawal.Tiers = map[string][]custody.TierFile{}
	}
	cf.Withdrawal.Tiers[asset] = []custody.TierFile{{MinAmount: "0", Approvals: 1, Auto: true}}
	cf.Gate = &custody.GateFile{Audience: *audience, Wallets: map[string]custody.GateWalletFile{}}
	custodyPath := filepath.Join(*out, "custody.json")
	if err := writeJSON(custodyPath, cf); err != nil {
		return err
	}
	c, err := custody.LoadConfig(custodyPath)
	if err != nil {
		return fmt.Errorf("custody.json: %w", err)
	}
	opf, err := operators(*ops)
	if err != nil {
		return err
	}
	for name, f := range map[string]*gateway.File{"signing.json": &gf, "cosigner.json": &cos} {
		if err := zoneUSDC(f, c, token, *perPayment, opf, nil); err != nil {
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
	return json.NewEncoder(os.Stdout).Encode(map[string]string{"usdc": token})
}
