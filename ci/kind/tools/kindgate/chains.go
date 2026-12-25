package main

import (
	"errors"
	"flag"
	"fmt"
	"math/big"
	"os"
)

// realChain is one chain outside the lane that kind-gate can put Gate's hot shard 1 on (gate.sh --chain NAME): its name in the configs, Circle's USDC there,
// and the lib.sh variables that hold the chain's id and the private id of its in-cluster stand-in. The token's EIP-712 name and version are never here: they are
// read from the chain at run time.
type realChain struct {
	Name     string
	Title    string // for messages
	USDC     string
	RealEnv  string
	SimEnv   string
	SimToken string // the EIP-712 name the stand-in's mock token gets (simchain): the real token's, so nothing assumes "USDC"
	// Mainnet: real money. The RPC is https on 443 only, the token's DOMAIN_SEPARATOR() must be the recomputed one, and the limits have the ceiling below.
	Mainnet bool
}

const (
	sepoliaChain = "base-sepolia"
	baseChain    = "base"
	// circleUSDC is Circle's USDC on Base Sepolia, baseUSDC the one on Base mainnet (FiatTokenV2_2, EIP-3009), from
	// https://developers.circle.com/stablecoins/usdc-contract-addresses. TestTokenAddressesChecksum checks the EIP-55 checksum of every address in ci/kind.
	circleUSDC = "0x036CbD53842c5426634e7929541eC2318f3dCF7e"
	baseUSDC   = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
)

var realChains = map[string]realChain{
	sepoliaChain: {Name: sepoliaChain, Title: "Base Sepolia", USDC: circleUSDC, RealEnv: "QV_KIND_SEPOLIA_CHAIN_ID", SimEnv: "QV_KIND_SEPOLIA_SIM_CHAIN_ID", SimToken: "USDC"},
	baseChain:    {Name: baseChain, Title: "Base mainnet", USDC: baseUSDC, RealEnv: "QV_KIND_BASE_CHAIN_ID", SimEnv: "QV_KIND_BASE_SIM_CHAIN_ID", SimToken: "USD Coin", Mainnet: true},
}

// chainFlag adds -chain (default base-sepolia) to a command; call the result after Parse.
func chainFlag(fs *flag.FlagSet) func() (realChain, error) {
	n := fs.String("chain", sepoliaChain, "the chain: base-sepolia or base")
	return func() (realChain, error) {
		rc, ok := realChains[*n]
		if !ok {
			return rc, fmt.Errorf("-chain %q: want base-sepolia or base", *n)
		}
		return rc, nil
	}
}

// chainID is the chain id the mode expects of the node, from lib.sh: the chain's own for the real chain, the stand-in's private id (anvil's own) for the in-cluster
// stand-in. No other file of the lane carries a chain id (kindcfg TestKindChainIDDecidedInLibOnly). The two must differ: a signature made for the stand-in's token
// (Circle's address and domain) must not be valid on the real chain.
func (rc realChain) chainID(standIn bool) (uint64, error) {
	read := func(name string) (uint64, error) {
		v := os.Getenv(name)
		var id uint64
		if _, err := fmt.Sscan(v, &id); err != nil || id == 0 || fmt.Sprint(id) != v {
			return 0, fmt.Errorf("%s %q: run through ci/kind/gate.sh (lib.sh sets it)", name, v)
		}
		return id, nil
	}
	real, err := read(rc.RealEnv)
	if err != nil || !standIn {
		return real, err
	}
	sim, err := read(rc.SimEnv)
	if err != nil {
		return 0, err
	}
	if sim == real {
		return 0, fmt.Errorf("refusing: the stand-in's chain id %d is %s's (%s must be a private id, lib.sh)", sim, rc.Title, rc.SimEnv)
	}
	return sim, nil
}

func sepoliaChainID(standIn bool) (uint64, error) { return realChains[sepoliaChain].chainID(standIn) }

// checkURL is the chain's own rule for the RPC URL on top of parseRPCURL: on a mainnet the real node is reached on 443 only (its egress rule is that port).
func (rc realChain) checkURL(ui urlInfo) error {
	if rc.Mainnet && !ui.StandIn && ui.Port != 443 {
		return fmt.Errorf("the RPC URL's port is %d: %s is reached on 443 only", ui.Port, rc.Title)
	}
	return nil
}

// The pilot's ceiling on a mainnet, in USDC base units: 0.05 per payment, 0.50 per rolling hour, 1.00 per rolling day.
var mainnetCeiling = [3]int64{50000, 500000, 1000000}

// checkLimits refuses limits above the ceiling on a mainnet (and on its stand-in, so the test runs the same rule).
func (rc realChain) checkLimits(perPayment, perHour, perDay string) error {
	if !rc.Mainnet {
		return nil
	}
	for i, s := range []string{perPayment, perHour, perDay} {
		what := [3]string{"per-payment", "per-hour", "per-day"}[i]
		n, ok := new(big.Int).SetString(s, 10)
		if !ok || n.Sign() <= 0 {
			return fmt.Errorf("-%s %q is not a positive amount", what, s)
		}
		if n.Cmp(big.NewInt(mainnetCeiling[i])) > 0 {
			return fmt.Errorf("refusing: -%s %s is above the %s pilot's ceiling of %d base units", what, s, rc.Title, mainnetCeiling[i])
		}
	}
	return nil
}

var errDomain = errors.New("refusing: the token's DOMAIN_SEPARATOR() is not the one of its name(), version(), the chain id and its address")
