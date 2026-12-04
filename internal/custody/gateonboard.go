package custody

import (
	"context"
	"fmt"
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

// OnboardGate registers the Gate client business/agentgate-<slug> (if it is new) and its wallet, bound to it, in ONE transaction: both rows and their audit events, or neither. A client
// or wallet that is already registered is left as it is, so a second run (a crash after the commit, a retry) changes nothing. The validation is RegisterGateClient's and
// RegisterGateWallet's.
func (s *Service) OnboardGate(ctx context.Context, slug string, w GateWalletReg, by string) (clientNew, walletNew bool, err error) {
	name, err := GateClientName(slug)
	if err != nil {
		return false, false, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	w.Client = name
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return false, false, err
	}
	defer tx.Rollback(ctx)
	if clientNew, err = s.RegisterGateClient(ctx, tx, name, by); err != nil {
		return false, false, err
	}
	if walletNew, err = s.RegisterGateWallet(ctx, tx, w, by); err != nil {
		return false, false, err
	}
	return clientNew, walletNew, tx.Commit(ctx)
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
