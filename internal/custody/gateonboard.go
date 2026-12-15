package custody

import (
	"context"
	"errors"
	"fmt"
	"math/big"
	"sort"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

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
	return len(s.Cfg.HotShards) + len(s.Cfg.regShards()) // the configuration's shards, then the registry's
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

// Errors of the onboarding registration (the core's, at the admin's confirmation).
var (
	ErrOnboardSlugTaken      = errors.New("custody: the Gate client is already registered and does not belong to this onboarding")
	ErrOnboardPartitionTaken = errors.New("custody: the partition already belongs to another Gate wallet")
)

// OnboardIn is what the core registers for an onboarding flow (client and wallet) when it registers the flow's shard record.
type OnboardIn struct {
	FlowID      uuid.UUID
	Slug        string
	Wallet      GateWalletReg // the id (the flow's), name, chain, partition, address; the client is set from the slug
	RequestedBy string
}

// OnboardGateIn registers the Gate client business/agentgate-<slug> (new) and its wallet in tx, with their audit events: both rows or neither. It runs in the CORE (the registry is
// written by the core only; the worker has no door to it). It refuses a client that is already registered and has no wallet of this flow (ErrOnboardSlugTaken: an onboarding never attaches a
// wallet to an existing client) and a partition another wallet holds (ErrOnboardPartitionTaken). The wallet's rules are RegisterGateWallet's (the partition is a hot shard of THIS core's
// config, with an x402 section, and fits Gate). A second call for the same flow changes nothing.
func (s *Service) OnboardGateIn(ctx context.Context, tx pgx.Tx, in OnboardIn) (clientNew, walletNew bool, err error) {
	name, err := GateClientName(in.Slug)
	if err != nil {
		return false, false, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	w := in.Wallet
	w.Client = name
	var owned, held bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM gate_clients WHERE name = $1 AND registered_at IS NOT NULL AND registered_at > 'epoch'),
		EXISTS (SELECT 1 FROM gate_wallets WHERE wallet_id = $2)`, name, w.ID).Scan(&held, &owned); err != nil {
		return false, false, err
	}
	if held && !owned {
		return false, false, ErrOnboardSlugTaken
	}
	var other bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM gate_wallets WHERE org = $1 AND partition = $2 AND wallet_id <> $3)`, s.Org(), w.Partition, w.ID).Scan(&other); err != nil {
		return false, false, err
	}
	if other {
		return false, false, ErrOnboardPartitionTaken
	}
	if clientNew, err = s.RegisterGateClient(ctx, tx, name, in.RequestedBy); err != nil {
		return false, false, err
	}
	if walletNew, err = s.RegisterGateWallet(ctx, tx, w, in.RequestedBy); err != nil {
		return false, false, err
	}
	return clientNew, walletNew, nil
}

// DKGChangeIn reads, in tx, the dkg_authorization change a flow proposed (found by the flow's key and requester): its payload, the result the CEREMONY RUNNER marked (zone_result, written
// only by the function zone_dkg_change_mark) and whether the runner has marked it at all.
func (s *Service) DKGChangeIn(ctx context.Context, tx pgx.Tx, requestedBy, key string) (payload, zoneResult []byte, marked bool, err error) {
	var applied bool
	err = tx.QueryRow(ctx, `SELECT payload::text, zone_result::text, zone_applied_at IS NOT NULL AND apply_error IS NULL FROM change_requests
		WHERE requested_by = $1 AND idempotency_key = $2 AND kind = 'dkg_authorization'`, requestedBy, key).Scan(&payload, &zoneResult, &applied)
	if isNoRows(err) {
		return nil, nil, false, fmt.Errorf("%w: no dkg_authorization change for this flow", ErrNotFound)
	}
	return payload, zoneResult, applied, err
}

// GateWalletOf reads the registry row of a wallet id with the Gate client it is bound to and its address (nil when not registered). The worker's steps and the finish of the flow take the
// address and partition from this row, never from a step result.
func GateWalletOf(ctx context.Context, q interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}, org, walletID string) (w GateWalletReg, ok bool, err error) {
	err = q.QueryRow(ctx, `SELECT wallet_id, org, name, chain, partition, address, status, gate_client, created_at, created_by FROM gate_wallets WHERE org = $1 AND wallet_id = $2`, org, walletID).
		Scan(&w.ID, &w.Org, &w.Name, &w.Chain, &w.Partition, &w.Address, &w.Status, &w.Client, &w.CreatedAt, &w.CreatedBy)
	if isNoRows(err) {
		return w, false, nil
	}
	return w, err == nil, err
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
	for _, r := range s.Cfg.regShards() {
		if strings.EqualFold(r.Address.Hex(), address) {
			return r.Index, true
		}
	}
	return 0, false
}
