package custody

import (
	"context"

	"fmt"
	"github.com/google/uuid"
	"math/big"
	"sort"
	"strings"

	"github.com/ws4charlie/quorum-vault/internal/partition"
)

// What the Gate onboarding flow (V13b, internal/consoleflows) needs to ask of the config and the registry, and the one transaction that registers the client and its wallet.

// OnboardingChain is the chain this core serves (the only chain a Gate wallet can be onboarded on).
func (s *Service) OnboardingChain() string {
	if s.Cfg == nil {
		return ""
	}
	return s.Cfg.Chain
}

// GateTokens are the assets a Gate wallet can have limits in: the tokens of the config's x402 section, with the largest single payment the config allows for each (its
// per_payment_limit). A limit above it is refused when the flow is created.
func (s *Service) GateTokens() map[string]*big.Int {
	out := map[string]*big.Int{}
	if s.Cfg == nil {
		return out
	}
	for sym, t := range s.Cfg.EVM.X402 {
		if t.PerPaymentLimit != nil {
			out[sym] = new(big.Int).Set(t.PerPaymentLimit)
		} else {
			out[sym] = nil
		}
	}
	return out
}

// HotShardCount is the number of hot shards the config defines; the next free index is this number.
func (s *Service) HotShardCount() int {
	if s.Cfg == nil {
		return 0
	}
	return len(s.Cfg.HotShards)
}

// HotPartition is the partition id of hot shard i for asset.
func (s *Service) HotPartition(asset string, i int) string {
	return s.Cfg.PartitionKey(asset, i).String()
}

// HotPartitionKnown reports whether this process's config defines the partition as a hot shard of its chain (the assisted shard step checks it after the admin applied the patch and
// restarted).
func (s *Service) HotPartitionKnown(id string) bool {
	if s.Cfg == nil {
		return false
	}
	k, err := partition.Parse(id)
	if err != nil {
		return false
	}
	return s.Cfg.isHotPartitionOf(id, k.Asset)
}

// GateTokenSymbols are the x402 tokens in order.
func (s *Service) GateTokenSymbols() []string {
	var out []string
	for sym := range s.GateTokens() {
		out = append(out, sym)
	}
	sort.Strings(out)
	return out
}

// OnboardGate registers the Gate client business/agentgate-<slug> (if it is new) and its wallet for the onboarding flow, in ONE transaction: both rows and their audit events, or neither.
// The registry is written by the core only; the worker's step reaches it through the database function gate_onboarding_register (migration 0050), which takes every value from the
// flow's own rows (the slug, name and chain from its params, the address from the verify_key step's result, the partition from the shard patch) and none from the caller. This
// checks the config's rules first (ValidateGateWallet: the partition is a hot shard of this chain with an x402 section, and the shard fits Gate) for the values the function will
// use, which the caller passes only to be checked. A client or wallet that is already registered is left as it is, so a second run changes nothing.
func (s *Service) OnboardGate(ctx context.Context, flowID uuid.UUID, slug string, w GateWalletReg, by string) (clientNew, walletNew bool, err error) {
	name, err := GateClientName(slug)
	if err != nil {
		return false, false, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	w.Client = name
	if err := s.ValidateGateWallet(ctx, s.Pool, w, by); err != nil {
		return false, false, err
	}
	var out struct {
		Client    string `json:"client"`
		WalletID  string `json:"wallet_id"`
		Partition string `json:"partition"`
		Address   string `json:"address"`
		ClientNew bool   `json:"client_new"`
		WalletNew bool   `json:"wallet_new"`
	}
	if err := s.Pool.QueryRow(ctx, `SELECT gate_onboarding_register($1)`, flowID).Scan(&out); err != nil {
		return false, false, err
	}
	// the function's values are the flow's; they must be the ones this process validated
	if out.Client != name || out.WalletID != w.ID || out.Partition != w.Partition || w.Address == nil || out.Address != *w.Address {
		return false, false, fmt.Errorf("custody: the registry function registered %s/%s on %s at %s, not what the flow validated", out.Client, out.WalletID, out.Partition, out.Address)
	}
	return out.ClientNew, out.WalletNew, nil
}

// HotShardAddress is the address of hot shard i in this process's config ("" when there is no such shard).
func (s *Service) HotShardAddress(i int) string {
	if s.Cfg == nil || i < 0 || i >= len(s.Cfg.HotShards) {
		return ""
	}
	return s.Cfg.HotShards[i].Hex()
}

// HotShardIndexOf is the index of the hot shard at address in this process's config.
func (s *Service) HotShardIndexOf(address string) (int, bool) {
	if s.Cfg == nil {
		return 0, false
	}
	for i, a := range s.Cfg.HotShards {
		if strings.EqualFold(a.Hex(), address) {
			return i, true
		}
	}
	return 0, false
}
