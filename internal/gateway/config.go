// Package gateway is the signing gateway: it pulls sign jobs, trusts nothing
// in the business database, and independently decides whether to sign.
//
// Everything it trusts comes from a signing-zone config file (this file) and a
// replay-guard database of its own (store.go). The business database supplies
// only the job to look at.
package gateway

import (
	"bytes"
	"cmp"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/ethereum/go-ethereum/common"

	"github.com/ws4charlie/quorum-vault/internal/auth"
	"github.com/ws4charlie/quorum-vault/internal/chain/btc"
	"github.com/ws4charlie/quorum-vault/internal/chain/evm"
	"github.com/ws4charlie/quorum-vault/internal/chain/sol"
	"github.com/ws4charlie/quorum-vault/internal/change"
	"github.com/ws4charlie/quorum-vault/internal/gateway/chaincheck"
	"github.com/ws4charlie/quorum-vault/internal/webauthn"
	"github.com/ws4charlie/quorum-vault/internal/weborigin"
)

// File is the on-disk signing-zone config (JSON). See config.example.json.
type File struct {
	Comment string `json:"_comment,omitempty"`
	// Approvers maps actor name to its Ed25519 public key.
	Approvers map[string]ApproverFile `json:"approvers"`
	// Chains maps chain name to its settings.
	Chains map[string]ChainFile `json:"chains"`
	// Signers maps partition ID to the HSM key that signs for it. Optional for
	// tests, required by cmd/qv-gateway.
	Signers map[string]SignerFile `json:"signers"`
	// MaxIntentAge bounds how far ahead a new withdrawal's not_after may be
	// (Go duration, default "24h"). SignTimeout bounds one signer call and is
	// also how long a reservation counts as "being signed" (default "30s").
	MaxIntentAge string `json:"max_intent_age,omitempty"`
	SignTimeout  string `json:"sign_timeout,omitempty"`
	// MPCRoute turns on the routing of 2-of-3 signatures: health checks of the parties and the operators' preferred pair (route.go). Absent: the
	// legacy order, party A then party B, each coordinator choosing its own peer.
	MPCRoute *MPCRouteFile `json:"mpc_route,omitempty"`
	// Operators is the root of trust of signed approver changes (approvers.go): the operator keys and how many must sign. Absent: approvers change
	// only by editing this file.
	Operators *OperatorsFile `json:"operators,omitempty"`
	// Gate holds the bootstrap key set of Gate credentials (gate.go); the rest of the Gate setting is operator-signed. Absent: no bootstrap keys.
	Gate *GateFile `json:"gate,omitempty"`
	// ChangeOrg is the org of the Vault whose console change requests this zone accepts (change envelopes, gate_envelope.go): an envelope of another org is
	// refused. Absent: the zone accepts no change envelope.
	ChangeOrg string `json:"change_org,omitempty"`
	// WriteoffVerdictKey is the zone's Ed25519 key that signs its verdict on a btc_writeoff (writeoff.go, VW1-fix2a): a key of its own, used for nothing
	// else. Only the gateway reads the file (qv-gateway loads it at start); the core holds the public key by its kid. Absent: write-offs are not verified.
	WriteoffVerdictKey *VerdictKeyFile `json:"writeoff_verdict_key,omitempty"`
	// BTCChainCheck is this party's zone chain check (internal/gateway/chaincheck, VB4): its own wallet-free bitcoind and the mode. Each party's file
	// names its own node; no node is shared. Absent: mode off.
	BTCChainCheck *chaincheck.File `json:"btc_chain_check,omitempty"`
}

// VerdictKeyFile names the verdict key: its kid and the file with its 32-byte seed in hex.
type VerdictKeyFile struct {
	Kid            string `json:"kid"`
	PrivateKeyFile string `json:"private_key_file"`
}

// SignerFile locates a partition's key: in an HSM token (backend "hsm", the default) or in the cb-mpc service
// (backend "mpc": party A's key id and address, in MPC).
type SignerFile struct {
	Backend   string `json:"backend,omitempty"` // "hsm" (default) or "mpc"
	Token     string `json:"token,omitempty"`   // hsm: token label
	KeyID     string `json:"key_id"`            // hsm: CKA_ID, hex; mpc: key id returned by party A's Derive
	PublicKey string `json:"public_key"`        // 65-byte uncompressed secp256k1, hex
	// KeysetID and HardenedPath make an mpc signer for a whole key tree instead of one key (Bitcoin: every input has its own
	// key). The job's key reference picks the key below HardenedPath, and party A derives it on demand. Instead of KeyID and PublicKey.
	KeysetID     string         `json:"keyset_id,omitempty"`
	HardenedPath []uint32       `json:"hardened_path,omitempty"`
	MPC          *MPCSignerFile `json:"mpc,omitempty"`
	// Scheme "ecdsa-2of3" makes an EVM hot shard a 2-of-3 keyset on parties A, B and C (E23-3): keyset_id and public_key (the
	// keyset's key, which the hot address is checked against) and Coordinators instead of mpc: party A first, then party B. The
	// gateway moves to the next coordinator only when the party says nothing had been exchanged yet (see internal/mpcsigner).
	Scheme       string          `json:"scheme,omitempty"`
	Coordinators []MPCSignerFile `json:"coordinators,omitempty"`
	// Deposit (scheme "ed25519-2of3" only, Solana): the 2-party HD Ed25519 keyset the deposit addresses come from. A sweep needs its deposit
	// key's signature next to the hot shard's: keyset_id, hardened_path (the account path m/44'/501'/0') and mpc, as for a Bitcoin key tree.
	Deposit *SignerFile `json:"deposit,omitempty"`
}

// MPCSignerFile is how the gateway reaches party A (the caller port of mpc-party).
type MPCSignerFile struct {
	Name       string `json:"name,omitempty"` // coordinators of a 2-of-3 signer: "A" or "B"
	Address    string `json:"address"`        // host:port of party A's caller port
	CertFile   string `json:"cert_file"`      // the gateway's client certificate (pinned by party A)
	KeyFile    string `json:"key_file"`
	ServerPin  string `json:"server_pin"`  // SHA-256 (hex) of the public key (SPKI) of party A's certificate
	MaxRetries int    `json:"max_retries"` // transport/limit retries inside sign_timeout (default 3)
}

// ApproverFile is one approver. Disabled approvers never count.
type ApproverFile struct {
	PublicKey string `json:"public_key"` // 64 hex chars
	Enabled   bool   `json:"enabled"`
	// Identity is the person this key belongs to, in the same space as an intent's requested_by (the identity provider's "sub"). Default: the
	// approver's name. Keys with one identity are one person: they count once, and none may approve a withdrawal that person requested.
	Identity string `json:"identity,omitempty"`
	// Scheme is how this key signs: "ed25519" (default; PublicKey is 64 hex chars) or "webauthn". A person may have one key of each scheme, with
	// the same Identity: they count as one approver.
	Scheme string `json:"scheme,omitempty"`
	// WebAuthn keys: PublicKey is hex (ES256: the 65-byte uncompressed P-256 point; EdDSA: the 32-byte Ed25519 key); Alg is "ES256" or "EdDSA";
	// CredentialID is base64url; RPID and Origins (exact, e.g. "https://approve.example.com") are what the assertion must name.
	Alg          string   `json:"alg,omitempty"`
	CredentialID string   `json:"credential_id,omitempty"`
	RPID         string   `json:"rp_id,omitempty"`
	Origins      []string `json:"origins,omitempty"`
}

// ChainFile is one chain's verifier config and withdrawal policy.
type ChainFile struct {
	// Family names the kind of chain and so which section below is read, which codec verifies its transactions and how
	// its addresses are written. Default "evm". An unknown family refuses to start.
	Family string   `json:"family,omitempty"`
	EVM    *EVMFile `json:"evm"`
	// BTC is the section of the btc family.
	BTC *BTCFile `json:"btc,omitempty"`
	// SOL is the section of the sol family.
	SOL *SOLFile `json:"sol,omitempty"`
	// Assets maps asset symbol to its withdrawal policy. Every asset the chain
	// verifier knows (including the native one) needs an entry.
	Assets        map[string]AssetFile `json:"assets"`
	SweepsPerHour int                  `json:"sweeps_per_hour"`
	// WithdrawalsPerHour limits how many withdrawals are first signed in a rolling hour on this chain. Required, > 0.
	WithdrawalsPerHour int `json:"withdrawals_per_hour"`
	CancelsPerHour     int `json:"cancels_per_hour"`
	// ToColdPerHour limits hot-to-cold moves; 0 refuses them all.
	ToColdPerHour int `json:"to_cold_per_hour"`
	// DrainsPerHour limits drains (moves of everything a draining hot shard key holds to its successor, keysets.go) first signed in a rolling hour on
	// this chain. Absent: 10; 0 refuses them all. A drain is also bounded by the caps of the signed start-draining record.
	DrainsPerHour *int `json:"drains_per_hour,omitempty"`
	// MaxDrainsPerSource bounds the number of drains signed from one source address in all, planned or emergency (absent or 0: 40). The signed cap counts
	// only the value moved; every transaction also burns gas from the source, so many tiny drains could use up its native balance and strand its tokens.
	// Each drain's fee is at most the zone's fee cap, so this count is the bound on the gas the drains can burn (keysets.go, "The gas of a drain").
	MaxDrainsPerSource int `json:"max_drains_per_source,omitempty"`
	// MaxCancelsPerSource bounds the cancels a COMPROMISED generation's address may have signed in all (absent or 0: 16): a compromised key signs its own
	// zero-value cancel of a nonce the guard claimed, so a refused transaction cannot leave the nonce lane of the old address dead (keysets.go,
	// "The cancel of a compromised generation"). Claims in flight at the mark are few; each cancel burns the gas of a plain transfer.
	MaxCancelsPerSource int `json:"max_cancels_per_source,omitempty"`
	// RebalancePerHour limits moves between hot shards; 0 refuses them all.
	RebalancePerHour int `json:"rebalance_per_hour"`
	// ConsolidationsPerHour limits how many consolidations of a Bitcoin shard are first signed in a rolling hour; 0 refuses them all. A consolidation
	// leaves the money on the same shard, so what it can cost is bounded by this number times max_tx_fee_sats.
	ConsolidationsPerHour int `json:"consolidations_per_hour"`
}

// AssetFile is the withdrawal policy of one (chain, asset), amounts in base units.
type AssetFile struct {
	PerTxCap string     `json:"per_tx_cap"`
	DailyCap string     `json:"daily_cap"` // rolling 24 hours
	Tiers    []TierFile `json:"tiers"`
	// ToColdDailyCap caps what hot-to-cold moves of this asset may carry in a rolling 24 hours. Empty or 0 refuses the moves.
	ToColdDailyCap string `json:"to_cold_daily_cap"`
	// RebalanceDailyCap caps what moves between hot shards may carry in a rolling 24 hours, per asset. Empty or 0 refuses them.
	RebalanceDailyCap string `json:"rebalance_daily_cap"`
	// WithdrawalDestinations lists the only addresses withdrawals of this asset may pay. Either this list or AnyDestination must
	// be set, never both and never neither: an open policy is written down on purpose.
	WithdrawalDestinations []string `json:"withdrawal_destinations,omitempty"`
	AnyDestination         bool     `json:"any_destination,omitempty"`
}

// TierFile: withdrawals of at least MinAmount need Approvals distinct approvers.
type TierFile struct {
	MinAmount string `json:"min_amount"`
	Approvals int    `json:"approvals"`
}

// EVMFile is the JSON form of evm.Config (no RPC: the gateway has no chain access).
type EVMFile struct {
	ChainID          uint64            `json:"chain_id"`
	Factory          string            `json:"factory"`
	SweepDestination string            `json:"sweep_destination"`
	HotAddresses     map[string]string `json:"hot_addresses"` // partition ID -> address
	// ColdAddresses: where hot-to-cold moves may go, "<pool>/native" or "<pool>/token" -> address. Only this zone's config can
	// change it; a move to any other address is refused.
	ColdAddresses map[string]string    `json:"cold_addresses"`
	Tokens        map[string]TokenFile `json:"tokens"`
	NativeAsset   string               `json:"native_asset"`
	MaxTxFeeWei   string               `json:"max_tx_fee_wei"`
	// X402 lists the tokens the hot wallet may sign x402 (EIP-3009) payment authorizations for, by asset symbol (each also in tokens). It holds what the
	// token contract itself uses for its EIP-712 domain, and the zone's own bounds. An authorization is signed only for a token listed here.
	X402 map[string]X402File `json:"x402,omitempty"`
}

// X402File is the x402 section of one token: the EIP-712 domain the token contract uses, and the zone's bounds on an authorization.
type X402File struct {
	Name    string `json:"name"`    // the domain name, as the token's name() / DOMAIN_SEPARATOR use it (Circle USDC: "USDC")
	Version string `json:"version"` // the domain version (Circle USDC: "2")
	// MaxWindowSeconds bounds validBefore - validAfter and how far ahead of the zone's clock validBefore may lie.
	MaxWindowSeconds uint64 `json:"max_window_seconds"`
	// PerPaymentLimit is the most one authorization may pay, in base units.
	PerPaymentLimit string `json:"per_payment_limit"`
}

// BTCFile is the signing-zone config of a Bitcoin chain. Everything the zone trusts about keys and addresses is here.
type BTCFile struct {
	Network     string `json:"network"`      // mainnet, testnet3, signet or regtest
	AccountXpub string `json:"account_xpub"` // m/84'/coin'/0'
	// HotShards maps a partition ID to its pinned hot address and the path it derives at; the address must be the account's key at that path.
	HotShards map[string]HotShardFile `json:"hot_shards"`
	// ColdAddresses: where hot-to-cold moves may go, "<pool>/native" -> address.
	ColdAddresses map[string]string `json:"cold_addresses"`
	MaxTxFeeSats  uint64            `json:"max_tx_fee_sats"`
	MaxFeeRate    uint64            `json:"max_fee_rate"` // satoshis per virtual byte
	MaxInputs     int               `json:"max_inputs"`
	// MaxBatchOutputs and MaxBatchValueSats are the zone's own ceilings on one batch (one transaction paying several withdrawals): how many payments
	// and how many satoshis in all. Both absent: the zone signs no batches. Both set: the fee caps above must reach max_fee_rate for a batch of that
	// many payments (checked at start-up), and the value must lie between per_tx_cap and daily_cap of the BTC policy. The core cannot raise either.
	MaxBatchOutputs   int    `json:"max_batch_outputs,omitempty"`
	MaxBatchValueSats uint64 `json:"max_batch_value_sats,omitempty"`
	// FeeCapsChange lets the zone's approvers change max_tx_fee_sats and max_fee_rate with signatures, within the bounds written here (see
	// docs/runbooks/btc-fee-caps.md). The caps above are the caps until the first change. Absent: no change is accepted.
	FeeCapsChange *FeeCapsChangeFile `json:"fee_caps_change,omitempty"`
}

// FeeCapsChangeFile is the fee_caps_change section of a btc chain: the static ceiling and floor no signature can lift, and the signature rules.
type FeeCapsChangeFile struct {
	MinFeeRate   uint64 `json:"min_fee_rate"`
	MaxFeeRate   uint64 `json:"max_fee_rate"`
	MinTxFeeSats uint64 `json:"min_tx_fee_sats"`
	MaxTxFeeSats uint64 `json:"max_tx_fee_sats"`
	// MinApprovers: distinct approvers (by identity) a change needs (default 1). MaxChangeAge: how far from now the signing time of a change may be
	// when it is applied (default "10m").
	MinApprovers int    `json:"min_approvers,omitempty"`
	MaxChangeAge string `json:"max_change_age,omitempty"`
}

// HotShardFile is one pinned hot shard.
type HotShardFile struct {
	Address string   `json:"address"`
	Path    []uint32 `json:"path"` // [1, index]
}

// buildBTC reads a btc chain: its verifier config, its one asset policy (BTC, amounts in satoshis) and the rate limits.
func (cf ChainFile) buildBTC(name string, enabledApprovers int) (*ChainConfig, error) {
	b := cf.BTC
	if b == nil {
		return nil, fmt.Errorf("gateway: config: chain %q has no btc section", name)
	}
	if cf.WithdrawalsPerHour <= 0 {
		return nil, fmt.Errorf("gateway: config: chain %q: withdrawals_per_hour is required and must be > 0", name)
	}
	if cf.SweepsPerHour < 0 || cf.CancelsPerHour < 0 || cf.ToColdPerHour < 0 || cf.RebalancePerHour < 0 || cf.ConsolidationsPerHour < 0 {
		return nil, fmt.Errorf("gateway: config: chain %q: rate limits must be >= 0", name)
	}
	sc := btc.SigningConfig{Chain: name, Network: b.Network, AccountXpub: b.AccountXpub, HotShards: map[string]btc.HotShard{},
		ColdAddresses: b.ColdAddresses, MaxTxFeeSats: b.MaxTxFeeSats, MaxFeeRate: b.MaxFeeRate, MaxInputs: b.MaxInputs,
		MaxBatchOutputs: b.MaxBatchOutputs, MaxBatchValue: b.MaxBatchValueSats}
	for p, h := range b.HotShards {
		sc.HotShards[p] = btc.HotShard{Address: h.Address, Path: h.Path}
	}
	if fc := b.FeeCapsChange; fc != nil {
		pol := &btc.FeeCapsPolicy{MinApprovers: fc.MinApprovers, MaxAge: 10 * time.Minute,
			Bounds: btc.FeeCapsBounds{MinFeeRate: fc.MinFeeRate, MaxFeeRate: fc.MaxFeeRate, MinTxFeeSats: fc.MinTxFeeSats, MaxTxFeeSats: fc.MaxTxFeeSats}}
		if pol.MinApprovers == 0 {
			pol.MinApprovers = 1
		}
		if fc.MaxChangeAge != "" {
			d, err := time.ParseDuration(fc.MaxChangeAge)
			if err != nil || d <= 0 {
				return nil, fmt.Errorf("gateway: config: chain %q: fee_caps_change.max_change_age %q is not a positive duration", name, fc.MaxChangeAge)
			}
			pol.MaxAge = d
		}
		if err := pol.Bounds.Validate(); err != nil {
			return nil, fmt.Errorf("gateway: config: chain %q: fee_caps_change: %w", name, err)
		}
		if err := pol.Bounds.Check(btc.FeeCaps{MaxTxFeeSats: b.MaxTxFeeSats, MaxFeeRate: b.MaxFeeRate}); err != nil {
			return nil, fmt.Errorf("gateway: config: chain %q: the configured caps must lie within fee_caps_change: %w", name, err)
		}
		if pol.MinApprovers < 1 || pol.MinApprovers > enabledApprovers {
			return nil, fmt.Errorf("gateway: config: chain %q: fee_caps_change.min_approvers %d: between 1 and the %d enabled approvers", name, pol.MinApprovers, enabledApprovers)
		}
		sc.FeeCaps = pol
	}
	v, err := btc.NewVerifier(sc)
	if err != nil {
		return nil, fmt.Errorf("gateway: config: chain %q: %w", name, err)
	}
	if len(cf.Assets) != 1 {
		return nil, fmt.Errorf("gateway: config: chain %q: a btc chain has exactly one asset, %s", name, btc.Native)
	}
	af, ok := cf.Assets[btc.Native]
	if !ok {
		return nil, fmt.Errorf("gateway: config: chain %q: asset %q has no policy", name, btc.Native)
	}
	pol, err := af.build(name+"/"+btc.Native, enabledApprovers, v.Canonical)
	if err != nil {
		return nil, err
	}
	if v.BatchesEnabled() {
		// A batch is a bounded loss of its own: at least one withdrawal at the per-transaction cap fits, and never more than a day's cap.
		if val := new(big.Int).SetUint64(sc.MaxBatchValue); val.Cmp(pol.PerTxCap) < 0 || val.Cmp(pol.DailyCap) > 0 {
			return nil, fmt.Errorf("gateway: config: chain %q: max_batch_value_sats %d must lie between per_tx_cap %s and daily_cap %s", name, sc.MaxBatchValue, pol.PerTxCap, pol.DailyCap)
		}
	}
	return &ChainConfig{Name: name, Family: FamilyBTC, BTC: sc, Assets: map[string]AssetPolicy{btc.Native: pol},
		SweepsPerHour: cf.SweepsPerHour, WithdrawalsPerHour: cf.WithdrawalsPerHour, CancelsPerHour: cf.CancelsPerHour,
		ToColdPerHour: cf.ToColdPerHour, RebalancePerHour: cf.RebalancePerHour, ConsolidationsPerHour: cf.ConsolidationsPerHour,
		DrainsPerHour: drainsPerHour(cf), MaxDrainsPerSource: cf.MaxDrainsPerSource, MaxCancelsPerSource: cf.MaxCancelsPerSource}, nil
}

// DefaultMaxDrainsPerSource is the drains one source address may have signed in all: a move for each asset, a few repeats for what arrived meanwhile, and
// room for retries after a reverted one (only signed drains count).
const DefaultMaxDrainsPerSource = 40

// DefaultMaxCancelsPerSource is the cancels a compromised generation's address may have signed in all.
const DefaultMaxCancelsPerSource = 16

func (cc *ChainConfig) maxCancelsPerSource() int {
	if cc.MaxCancelsPerSource > 0 {
		return cc.MaxCancelsPerSource
	}
	return DefaultMaxCancelsPerSource
}

func (cc *ChainConfig) maxDrainsPerSource() int {
	if cc.MaxDrainsPerSource > 0 {
		return cc.MaxDrainsPerSource
	}
	if cc.Family == FamilySOL {
		return SolDrainsPerSource(cc.SOL.NoncePool, len(cc.SOL.Tokens))
	}
	return DefaultMaxDrainsPerSource
}

// SolDrainsPerSource is the default bound on Solana drains from one source. A Solana drain is one transaction per account the old key holds: a transfer
// (and close) for each token, a withdrawal for each nonce account of the pool, and the last SOL move. Those steps are what a drain IS, not repeats, so
// they come on top of the room every chain gets for retries and late arrivals (DefaultMaxDrainsPerSource). The gas stays bounded: each step costs the
// base fee of one signature (the drain has no priority fee), so the burn is at most this count times 5000 lamports, and the pool is at most 64.
func SolDrainsPerSource(noncePool, tokens int) int {
	return DefaultMaxDrainsPerSource + noncePool + tokens + 1
}

// drainsPerHour is the chain's limit on drains (default 10; zero: none allowed). A Bitcoin key replacement drains the hot shard of the old generation.
func drainsPerHour(cf ChainFile) int {
	if cf.DrainsPerHour != nil && *cf.DrainsPerHour >= 0 {
		return *cf.DrainsPerHour
	}
	return 10
}

// TokenFile is a configured ERC-20.
type TokenFile struct {
	Address  string `json:"address"`
	Decimals uint8  `json:"decimals"`
}

// Config is the validated form of File.
type Config struct {
	Approvers map[string]Approver
	Chains    map[string]*ChainConfig
	Signers   map[string]SignerFile

	MaxIntentAge time.Duration
	SignTimeout  time.Duration
	// Route is nil when the config has no mpc_route section; RouteFile is that section as written (certificate files to load).
	Route     *RouteConfig
	RouteFile *MPCRouteFile
	// Operators is nil when the config has no operators section: signed approver changes are off and Approvers is the whole set.
	Operators *OperatorConfig
	// GateBootstrap is the bootstrap key set of Gate credentials (config section "gate"); empty without one.
	GateBootstrap []GateKey
	// ChangeOrg: see ConfigFile.ChangeOrg.
	ChangeOrg string
	// WriteoffVerdict: see File.WriteoffVerdictKey (nil: none). The key itself is loaded by LoadVerdictKey.
	WriteoffVerdict *VerdictKeyFile
	// ChainCheck: see File.BTCChainCheck (mode off without the section).
	ChainCheck chaincheck.Config
	// ShardUse maps a partition a shard record added to the record's use ("withdrawals" | "gate"). Nil in the config file's own Config; WithShards fills it on the effective one.
	ShardUse map[string]string
}

// Approver is a configured approver key.
type Approver struct {
	Key      ed25519.PublicKey
	Enabled  bool
	Identity string // the person (see ApproverFile.Identity); never empty
	// WebAuthn is set for a webauthn key (Key is then empty); an ed25519 key has Key and no WebAuthn.
	WebAuthn *webauthn.Key
}

// ChainConfig is one chain's trust root.
type ChainConfig struct {
	Name           string
	Family         string // FamilyEVM, FamilyBTC or FamilySOL
	EVM            evm.Config
	BTC            btc.SigningConfig
	SOL            sol.SigningConfig
	Assets         map[string]AssetPolicy
	SweepsPerHour  int
	CancelsPerHour int
	ToColdPerHour  int
	// DrainsPerHour limits drains first signed per rolling hour (default 10; zero: none allowed).
	DrainsPerHour int
	// MaxDrainsPerSource: drains signed from one source address in all; 0 means DefaultMaxDrainsPerSource.
	MaxDrainsPerSource int
	// MaxCancelsPerSource: cancels a compromised generation's address may have signed in all; 0 means DefaultMaxCancelsPerSource.
	MaxCancelsPerSource int
	// WithdrawalsPerHour limits withdrawals first signed per rolling hour.
	WithdrawalsPerHour int
	// RebalancePerHour limits moves between hot shards (zero: none allowed).
	RebalancePerHour int
	// ConsolidationsPerHour limits consolidations first signed per rolling hour (Bitcoin; zero: none allowed).
	ConsolidationsPerHour int
}

// AssetPolicy is the withdrawal policy of one asset.
type AssetPolicy struct {
	PerTxCap *big.Int
	DailyCap *big.Int
	Tiers    []Tier // ascending MinAmount
	// ToColdDailyCap caps hot-to-cold moves per rolling day (zero: none allowed).
	ToColdDailyCap *big.Int
	// RebalanceDailyCap caps moves between hot shards per rolling day (zero: none allowed).
	RebalanceDailyCap *big.Int
	// Destinations is the set withdrawals may pay, as canonical address strings of the chain's family (ChainCodec.Canonical;
	// on EVM checksum case never matters); AnyDestination means the config said so explicitly.
	Destinations   map[string]bool
	AnyDestination bool
}

// AllowsDestination reports whether a withdrawal of this asset may pay dest, a canonical address string.
func (p AssetPolicy) AllowsDestination(dest string) bool {
	return p.AnyDestination || p.Destinations[dest]
}

// Tier: amounts >= Min need Approvals distinct approvers.
type Tier struct {
	Min       *big.Int
	Approvals int
}

// RequiredApprovals returns how many distinct approvers an amount needs.
func (p AssetPolicy) RequiredApprovals(amount *big.Int) int {
	n := 0
	for _, t := range p.Tiers {
		if amount.Cmp(t.Min) >= 0 {
			n = t.Approvals
		}
	}
	return n
}

// LoadConfig reads and validates the config file at path.
func LoadConfig(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("gateway: read config: %w", err)
	}
	return ParseConfig(b)
}

// ParseConfig validates JSON config bytes. Unknown fields are errors.
func ParseConfig(b []byte) (*Config, error) {
	var f File
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("gateway: config: %w", err)
	}
	if dec.More() {
		return nil, errors.New("gateway: config: trailing data")
	}
	return f.build()
}

func (f File) build() (*Config, error) {
	c := &Config{Approvers: map[string]Approver{}, Chains: map[string]*ChainConfig{}, Signers: f.Signers,
		MaxIntentAge: 24 * time.Hour, SignTimeout: 30 * time.Second}
	for _, d := range []struct {
		name, val string
		dst       *time.Duration
	}{{"max_intent_age", f.MaxIntentAge, &c.MaxIntentAge}, {"sign_timeout", f.SignTimeout, &c.SignTimeout}} {
		if d.val == "" {
			continue
		}
		v, err := time.ParseDuration(d.val)
		if err != nil || v <= 0 {
			return nil, fmt.Errorf("gateway: config: %s %q is not a positive duration", d.name, d.val)
		}
		*d.dst = v
	}
	for p, sf := range f.Signers {
		switch sf.Backend {
		case "", "hsm":
			if sf.Token == "" {
				return nil, fmt.Errorf("gateway: config: signer %q: token is required for the hsm backend", p)
			}
		case "mpc":
			if sf.Scheme != "" {
				if sf.Scheme != "ecdsa-2of3" && sf.Scheme != "ed25519-2of3" {
					return nil, fmt.Errorf("gateway: config: signer %q: unknown scheme %q", p, sf.Scheme)
				}
				if sf.Scheme == "ed25519-2of3" {
					if err := checkDepositSigner(p, sf); err != nil {
						return nil, err
					}
				} else if sf.Deposit != nil {
					return nil, fmt.Errorf("gateway: config: signer %q: deposit is for ed25519-2of3 signers only", p)
				}
				if sf.KeysetID == "" || sf.PublicKey == "" || sf.KeyID != "" || len(sf.HardenedPath) > 0 || sf.MPC != nil || len(sf.Coordinators) == 0 {
					return nil, fmt.Errorf("gateway: config: signer %q: a 2-of-3 signer needs keyset_id, public_key and coordinators (party A, then party B), and no key_id, hardened_path or mpc", p)
				}
				seen := map[string]bool{}
				for i, c := range sf.Coordinators {
					if c.Name != "A" && c.Name != "B" || seen[c.Name] || c.Address == "" || c.CertFile == "" || c.KeyFile == "" || c.ServerPin == "" {
						return nil, fmt.Errorf("gateway: config: signer %q: coordinator %d needs a distinct name (A or B) and address, cert_file, key_file and server_pin", p, i)
					}
					seen[c.Name] = true
				}
				if sf.Coordinators[0].Name != "A" {
					return nil, fmt.Errorf("gateway: config: signer %q: the first coordinator is party A", p)
				}
				continue
			}
			deriving := sf.KeysetID != "" || len(sf.HardenedPath) > 0
			if deriving && (sf.KeysetID == "" || len(sf.HardenedPath) == 0 || sf.KeyID != "" || sf.PublicKey != "") {
				return nil, fmt.Errorf("gateway: config: signer %q: a key tree needs keyset_id and hardened_path, and no key_id or public_key", p)
			}
			if sf.MPC == nil || sf.MPC.Address == "" || sf.MPC.CertFile == "" || sf.MPC.KeyFile == "" || sf.MPC.ServerPin == "" || (sf.KeyID == "" && !deriving) {
				return nil, fmt.Errorf("gateway: config: signer %q: the mpc backend needs key_id (or keyset_id and hardened_path) and mpc.{address,cert_file,key_file,server_pin}", p)
			}
		default:
			return nil, fmt.Errorf("gateway: config: signer %q: unknown backend %q", p, sf.Backend)
		}
	}
	keys := map[string]string{}
	enabled := 0
	for name, a := range f.Approvers {
		ap, _, err := a.build(name)
		if err != nil {
			return nil, err
		}
		for _, id := range approverIDs(ap) {
			if other, dup := keys[id]; dup {
				return nil, fmt.Errorf("gateway: config: approvers %q and %q share one public key or credential", other, name)
			}
			keys[id] = name
		}
		c.Approvers[name] = ap
		if a.Enabled {
			enabled++
		}
	}
	if f.ChangeOrg != "" {
		if err := ValidIdentity(f.ChangeOrg); err != nil {
			return nil, fmt.Errorf("gateway: config: change_org: %w", err)
		}
		c.ChangeOrg = f.ChangeOrg
	}
	if v := f.WriteoffVerdictKey; v != nil {
		if err := change.ValidKid(v.Kid); err != nil {
			return nil, fmt.Errorf("gateway: config: writeoff_verdict_key: %w", err)
		}
		if v.PrivateKeyFile == "" {
			return nil, errors.New("gateway: config: writeoff_verdict_key: private_key_file is required")
		}
		c.WriteoffVerdict = v
	}
	{
		var err error
		if c.ChainCheck, err = f.BTCChainCheck.Build(); err != nil {
			return nil, fmt.Errorf("gateway: config: %w", err)
		}
	}
	if f.Operators != nil {
		var err error
		if c.Operators, err = f.Operators.build(keys); err != nil {
			return nil, err
		}
	}
	if f.Gate != nil {
		var err error
		if c.GateBootstrap, err = f.Gate.build(); err != nil {
			return nil, err
		}
	}
	if len(f.Chains) == 0 {
		return nil, errors.New("gateway: config: no chains")
	}
	var err error
	for name, cf := range f.Chains {
		cc, err := cf.build(name, enabled)
		if err != nil {
			return nil, err
		}
		c.Chains[name] = cc
	}
	if err := bindChainCheck(c); err != nil {
		return nil, err
	}
	if f.MPCRoute != nil {
		if c.Route, err = f.MPCRoute.build(enabled); err != nil {
			return nil, err
		}
		c.RouteFile = f.MPCRoute
	}
	return c, nil
}

// bindChainCheck ties btc_chain_check to the zone (VB4b): the node must report the zone's Bitcoin network (one Bitcoin chain, so one node per party),
// and the check's time budget per job stays below half the sign timeout. A cosigner runs the check inside party A's signing call, which the sign
// timeout bounds, and the gateway's job lease (2m by default) is longer than the sign timeout, so the budget is below both with room for the guard
// transaction and the signing itself.
func bindChainCheck(c *Config) error {
	if c.ChainCheck.Mode == chaincheck.ModeOff {
		return nil
	}
	var btcChains []*ChainConfig
	for _, cc := range c.Chains {
		if cc.Family == FamilyBTC {
			btcChains = append(btcChains, cc)
		}
	}
	if len(btcChains) != 1 {
		return fmt.Errorf("gateway: config: btc_chain_check needs exactly one Bitcoin chain (its node checks that chain's outputs), the zone has %d", len(btcChains))
	}
	network, err := chaincheck.NodeChain(btcChains[0].BTC.Network)
	if err != nil {
		return fmt.Errorf("gateway: config: %w", err)
	}
	c.ChainCheck.Network = network
	if c.ChainCheck.Budget*2 > c.SignTimeout {
		return fmt.Errorf("gateway: config: btc_chain_check budget %s must be at most half of sign_timeout %s (a cosigner checks inside party A's signing call)",
			c.ChainCheck.Budget, c.SignTimeout)
	}
	if c.ChainCheck.LagGrace > c.MaxIntentAge {
		return fmt.Errorf("gateway: config: btc_chain_check lag_grace %s must be at most max_intent_age %s (what a job may wait)", c.ChainCheck.LagGrace, c.MaxIntentAge)
	}
	return nil
}

// CheckChainCheckLease is qv-gateway's start check of the zone chain check against its job lease: the check's budget is at most half the lease, and
// the check plus the signing call (budget + sign_timeout) end before the lease does, so a job is never decided twice at once.
func CheckChainCheckLease(c *Config, lease time.Duration) error {
	if c.ChainCheck.Mode == chaincheck.ModeOff {
		return nil
	}
	if c.ChainCheck.Budget*2 > lease {
		return fmt.Errorf("btc_chain_check budget %s must be at most half of -lease %s", c.ChainCheck.Budget, lease)
	}
	if c.ChainCheck.Budget+c.SignTimeout >= lease {
		return fmt.Errorf("btc_chain_check budget %s plus sign_timeout %s must be less than -lease %s", c.ChainCheck.Budget, c.SignTimeout, lease)
	}
	return nil
}

func amount(what, s string) (*big.Int, error) {
	n, ok := new(big.Int).SetString(s, 10)
	if !ok || n.Sign() < 0 || s != n.String() {
		return nil, fmt.Errorf("gateway: config: %s %q is not a canonical non-negative decimal", what, s)
	}
	return n, nil
}

func addr(what, s string) (common.Address, error) {
	if !common.IsHexAddress(s) {
		return common.Address{}, fmt.Errorf("gateway: config: %s %q is not an address", what, s)
	}
	return common.HexToAddress(s), nil
}

func (cf ChainFile) build(name string, enabledApprovers int) (*ChainConfig, error) {
	family, err := familyOf(cf.Family)
	if err != nil {
		return nil, fmt.Errorf("gateway: config: chain %q: %w", name, err)
	}
	if family == FamilyBTC {
		return cf.buildBTC(name, enabledApprovers)
	}
	if family == FamilySOL {
		return cf.buildSOL(name, enabledApprovers)
	}
	canon := (&EVMCodec{}).Canonical
	if cf.EVM == nil {
		return nil, fmt.Errorf("gateway: config: chain %q has no %s section", name, family)
	}
	if cf.WithdrawalsPerHour <= 0 {
		return nil, fmt.Errorf("gateway: config: chain %q: withdrawals_per_hour is required and must be > 0", name)
	}
	if cf.SweepsPerHour < 0 || cf.CancelsPerHour < 0 || cf.ToColdPerHour < 0 || cf.RebalancePerHour < 0 {
		return nil, fmt.Errorf("gateway: config: chain %q: rate limits must be >= 0", name)
	}
	e := cf.EVM
	ec := evm.Config{Chain: name, ChainID: e.ChainID, NativeAsset: e.NativeAsset,
		HotAddresses: map[string]common.Address{}, Assets: map[string]evm.Token{}, ColdAddresses: map[string]common.Address{}}
	if ec.Factory, err = addr("factory", e.Factory); err != nil {
		return nil, err
	}
	if ec.SweepDestination, err = addr("sweep_destination", e.SweepDestination); err != nil {
		return nil, err
	}
	for p, a := range e.HotAddresses {
		if ec.HotAddresses[p], err = addr("hot address of "+p, a); err != nil {
			return nil, err
		}
	}
	for k, a := range e.ColdAddresses {
		if ec.ColdAddresses[k], err = addr("cold address "+k, a); err != nil {
			return nil, err
		}
	}
	for s, t := range e.Tokens {
		a, err := addr("token "+s, t.Address)
		if err != nil {
			return nil, err
		}
		ec.Assets[s] = evm.Token{Address: a, Decimals: t.Decimals}
	}
	if ec.MaxTxFeeWei, err = amount("max_tx_fee_wei", e.MaxTxFeeWei); err != nil {
		return nil, err
	}
	for s, x := range e.X402 {
		if ec.X402 == nil {
			ec.X402 = map[string]evm.X402Token{}
		}
		lim, err := amount("x402 "+s+" per_payment_limit", x.PerPaymentLimit)
		if err != nil {
			return nil, err
		}
		ec.X402[s] = evm.X402Token{Name: x.Name, Version: x.Version, MaxWindowSeconds: x.MaxWindowSeconds, PerPaymentLimit: lim}
	}
	if len(ec.HotAddresses) == 0 {
		return nil, fmt.Errorf("gateway: config: chain %q has no hot addresses", name)
	}
	if _, err := evm.NewVerifier(ec); err != nil {
		return nil, fmt.Errorf("gateway: config: chain %q: %w", name, err)
	}
	native := ec.NativeAsset
	if native == "" {
		native = evm.DefaultNativeAsset
	}
	want := []string{native}
	for s := range ec.Assets {
		want = append(want, s)
	}
	sort.Strings(want)
	cc := &ChainConfig{Name: name, Family: family, EVM: ec, Assets: map[string]AssetPolicy{},
		SweepsPerHour: cf.SweepsPerHour, WithdrawalsPerHour: cf.WithdrawalsPerHour, CancelsPerHour: cf.CancelsPerHour, ToColdPerHour: cf.ToColdPerHour, RebalancePerHour: cf.RebalancePerHour,
		DrainsPerHour: 10, MaxDrainsPerSource: cf.MaxDrainsPerSource, MaxCancelsPerSource: cf.MaxCancelsPerSource}
	if cf.MaxDrainsPerSource < 0 {
		return nil, fmt.Errorf("gateway: config: chain %q: max_drains_per_source must be >= 0", name)
	}
	if cf.DrainsPerHour != nil {
		if *cf.DrainsPerHour < 0 {
			return nil, fmt.Errorf("gateway: config: chain %q: drains_per_hour must be >= 0", name)
		}
		cc.DrainsPerHour = *cf.DrainsPerHour
	}
	if err := checkShardAddresses(name, ec.HotAddresses); err != nil {
		return nil, err
	}
	for _, s := range want {
		af, ok := cf.Assets[s]
		if !ok {
			return nil, fmt.Errorf("gateway: config: chain %q: asset %q has no policy", name, s)
		}
		if cc.Assets[s], err = af.build(name+"/"+s, enabledApprovers, canon); err != nil {
			return nil, err
		}
	}
	for s := range cf.Assets {
		if _, ok := cc.Assets[s]; !ok {
			return nil, fmt.Errorf("gateway: config: chain %q: policy for unknown asset %q", name, s)
		}
	}
	return cc, nil
}

func (af AssetFile) build(where string, enabledApprovers int, canon func(string) (string, error)) (AssetPolicy, error) {
	var p AssetPolicy
	var err error
	if p.PerTxCap, err = amount(where+" per_tx_cap", af.PerTxCap); err != nil {
		return p, err
	}
	if p.DailyCap, err = amount(where+" daily_cap", af.DailyCap); err != nil {
		return p, err
	}
	if p.PerTxCap.Sign() == 0 || p.DailyCap.Cmp(p.PerTxCap) < 0 {
		return p, fmt.Errorf("gateway: config: %s: need 0 < per_tx_cap <= daily_cap", where)
	}
	p.ToColdDailyCap = new(big.Int)
	if af.ToColdDailyCap != "" {
		if p.ToColdDailyCap, err = amount(where+" to_cold_daily_cap", af.ToColdDailyCap); err != nil {
			return p, err
		}
	}
	p.RebalanceDailyCap = new(big.Int)
	if af.RebalanceDailyCap != "" {
		if p.RebalanceDailyCap, err = amount(where+" rebalance_daily_cap", af.RebalanceDailyCap); err != nil {
			return p, err
		}
	}
	switch {
	case af.AnyDestination && len(af.WithdrawalDestinations) > 0:
		return p, fmt.Errorf("gateway: config: %s: withdrawal_destinations and any_destination are both set; choose one", where)
	case !af.AnyDestination && len(af.WithdrawalDestinations) == 0:
		return p, fmt.Errorf("gateway: config: %s: set withdrawal_destinations (a list) or any_destination: true; withdrawals to no one in particular are not the default", where)
	}
	p.AnyDestination = af.AnyDestination
	p.Destinations = map[string]bool{}
	for _, d := range af.WithdrawalDestinations {
		a, err := canon(d)
		if err != nil {
			return p, fmt.Errorf("gateway: config: %s withdrawal destination: %w", where, err)
		}
		if a == (common.Address{}).Hex() { // the burn address of the evm family
			return p, fmt.Errorf("gateway: config: %s: the zero address is not a withdrawal destination", where)
		}
		p.Destinations[a] = true
	}
	if len(af.Tiers) == 0 {
		return p, fmt.Errorf("gateway: config: %s: no approval tiers", where)
	}
	prevMin, prevAppr := big.NewInt(-1), 0
	for i, t := range af.Tiers {
		min, err := amount(fmt.Sprintf("%s tier %d min_amount", where, i), t.MinAmount)
		if err != nil {
			return p, err
		}
		switch {
		case i == 0 && min.Sign() != 0:
			return p, fmt.Errorf("gateway: config: %s: first tier must start at 0", where)
		case min.Cmp(prevMin) <= 0:
			return p, fmt.Errorf("gateway: config: %s: tiers must ascend", where)
		case t.Approvals < 1:
			return p, fmt.Errorf("gateway: config: %s: every withdrawal needs at least one approval", where)
		case t.Approvals < prevAppr:
			return p, fmt.Errorf("gateway: config: %s: approvals must not decrease with amount", where)
		case t.Approvals > enabledApprovers:
			return p, fmt.Errorf("gateway: config: %s: tier needs %d approvals but only %d approvers are enabled", where, t.Approvals, enabledApprovers)
		}
		p.Tiers = append(p.Tiers, Tier{Min: min, Approvals: t.Approvals})
		prevMin, prevAppr = min, t.Approvals
	}
	return p, nil
}

// SOLFile is the signing-zone config of a Solana chain. Everything the zone trusts about keys and addresses is here.
type SOLFile struct {
	// AccountPublicKey and AccountChainCode (hex): the account node m/44'/501'/0' of the 2-party HD keyset. Deposit keys derive from it.
	AccountPublicKey string `json:"account_public_key"`
	AccountChainCode string `json:"account_chain_code"`
	// HotShards maps a partition ID to the address of its hot shard (the SOL partition and the token partitions of one shard share it).
	HotShards map[string]string       `json:"hot_shards"`
	Tokens    map[string]SOLTokenFile `json:"tokens"`
	// Caps on what a transaction may pay beyond the signature fee.
	MaxComputeUnits         uint32 `json:"max_compute_units"`
	MaxMicroLamportsPerUnit uint64 `json:"max_micro_lamports_per_unit"`
	MaxPriorityFeeLamports  uint64 `json:"max_priority_fee_lamports"`
	// NoncePool is the number of durable-nonce accounts each hot shard owns, and NonceRentLamports the rent-exempt minimum each is created with.
	// Withdrawals sign the nonce of one of these accounts; the zone derives every address from the hot shard.
	NoncePool         int    `json:"nonce_pool"`
	NonceRentLamports uint64 `json:"nonce_rent_lamports"`
	// ColdAddresses maps a pool to its cold address (base58): the only place a move to cold may pay.
	ColdAddresses map[string]string `json:"cold_addresses"`
}

// SOLTokenFile is a configured classic SPL token.
type SOLTokenFile struct {
	Mint     string `json:"mint"`
	Decimals uint8  `json:"decimals"`
}

// buildSOL reads a sol chain: its verifier config, one asset policy per asset (SOL and each token) and the rate limits.
func (cf ChainFile) buildSOL(name string, enabledApprovers int) (*ChainConfig, error) {
	s := cf.SOL
	if s == nil {
		return nil, fmt.Errorf("gateway: config: chain %q has no sol section", name)
	}
	if cf.WithdrawalsPerHour <= 0 {
		return nil, fmt.Errorf("gateway: config: chain %q: withdrawals_per_hour is required and must be > 0", name)
	}
	if cf.SweepsPerHour < 0 || cf.CancelsPerHour < 0 || cf.ToColdPerHour < 0 || cf.RebalancePerHour < 0 || cf.ConsolidationsPerHour < 0 {
		return nil, fmt.Errorf("gateway: config: chain %q: rate limits must be >= 0", name)
	}
	pub, err1 := hex.DecodeString(s.AccountPublicKey)
	cc, err2 := hex.DecodeString(s.AccountChainCode)
	if err1 != nil || err2 != nil || len(pub) != 32 || len(cc) != 32 {
		return nil, fmt.Errorf("gateway: config: chain %q: account_public_key and account_chain_code are 32 bytes of hex", name)
	}
	sc := sol.SigningConfig{Chain: name, HotShards: s.HotShards, Tokens: map[string]sol.Token{}, MaxComputeUnits: s.MaxComputeUnits,
		MaxMicroLamportsPerUnit: s.MaxMicroLamportsPerUnit, MaxPriorityFeeLamports: s.MaxPriorityFeeLamports,
		NoncePool: s.NoncePool, NonceRent: s.NonceRentLamports, ColdAddresses: s.ColdAddresses}
	copy(sc.AccountPublicKey[:], pub)
	copy(sc.AccountChainCode[:], cc)
	for sym, t := range s.Tokens {
		sc.Tokens[sym] = sol.Token{Mint: t.Mint, Decimals: t.Decimals}
	}
	v, err := sol.NewVerifier(sc)
	if err != nil {
		return nil, fmt.Errorf("gateway: config: chain %q: %w", name, err)
	}
	want := map[string]bool{sol.Native: true}
	for sym := range s.Tokens {
		want[sym] = true
	}
	if len(cf.Assets) != len(want) {
		return nil, fmt.Errorf("gateway: config: chain %q: a sol chain has exactly the assets %s and its tokens, each with a policy", name, sol.Native)
	}
	assets := map[string]AssetPolicy{}
	for sym := range want {
		af, ok := cf.Assets[sym]
		if !ok {
			return nil, fmt.Errorf("gateway: config: chain %q: asset %q has no policy", name, sym)
		}
		pol, err := af.build(name+"/"+sym, enabledApprovers, v.Canonical)
		if err != nil {
			return nil, err
		}
		assets[sym] = pol
	}
	return &ChainConfig{Name: name, Family: FamilySOL, SOL: sc, Assets: assets,
		SweepsPerHour: cf.SweepsPerHour, WithdrawalsPerHour: cf.WithdrawalsPerHour, CancelsPerHour: cf.CancelsPerHour,
		ToColdPerHour: cf.ToColdPerHour, RebalancePerHour: cf.RebalancePerHour, ConsolidationsPerHour: cf.ConsolidationsPerHour,
		DrainsPerHour: drainsPerHour(cf)}, nil
}

// checkDepositSigner validates an ed25519-2of3 signer entry: the hot keyset's 32-byte public key and the optional deposit key tree.
func checkDepositSigner(p string, sf SignerFile) error {
	if pk, err := hex.DecodeString(sf.PublicKey); err != nil || len(pk) != 32 {
		return fmt.Errorf("gateway: config: signer %q: an ed25519-2of3 signer's public_key is 32 bytes of hex", p)
	}
	if d := sf.Deposit; d != nil {
		if d.KeysetID == "" || len(d.HardenedPath) == 0 || d.MPC == nil || d.MPC.Address == "" || d.MPC.CertFile == "" || d.MPC.KeyFile == "" || d.MPC.ServerPin == "" ||
			d.KeyID != "" || d.PublicKey != "" || d.Scheme != "" || len(d.Coordinators) > 0 || d.Deposit != nil {
			return fmt.Errorf("gateway: config: signer %q: deposit needs keyset_id, hardened_path and mpc.{address,cert_file,key_file,server_pin}, and nothing else", p)
		}
		if fmt.Sprint(d.HardenedPath) != fmt.Sprint(sol.AccountPath()) {
			return fmt.Errorf("gateway: config: signer %q: deposit hardened_path %v is not the account path %v", p, d.HardenedPath, sol.AccountPath())
		}
	}
	return nil
}

// build turns an approver entry (of the config file or of a signed enrolment) into an Approver. The second result identifies its key or credential,
// for the check that no two approvers share one.
func (a ApproverFile) build(name string) (Approver, string, error) {
	if name == "" {
		return Approver{}, "", errors.New("gateway: config: empty approver name")
	}
	if a.Identity != "" {
		if err := ValidIdentity(a.Identity); err != nil {
			return Approver{}, "", fmt.Errorf("gateway: config: approver %q: %w", name, err)
		}
	}
	ap := Approver{Enabled: a.Enabled, Identity: cmp.Or(a.Identity, name)}
	if strings.TrimSpace(ap.Identity) == "" {
		return Approver{}, "", fmt.Errorf("gateway: config: approver %q has an empty identity", name)
	}
	switch a.Scheme {
	case "", "ed25519":
		raw, err := hex.DecodeString(a.PublicKey)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			return Approver{}, "", fmt.Errorf("gateway: config: approver %q: public_key must be %d hex bytes", name, ed25519.PublicKeySize)
		}
		ap.Key = ed25519.PublicKey(raw)
		return ap, pubKeyID(webauthn.EdDSA, raw), nil
	case "webauthn":
		wk, err := a.webauthnKey()
		if err != nil {
			return Approver{}, "", fmt.Errorf("gateway: config: approver %q: %w", name, err)
		}
		ap.WebAuthn = wk
		return ap, passkeyIDs(wk)[1], nil
	}
	return Approver{}, "", fmt.Errorf("gateway: config: approver %q: scheme %q is neither ed25519 nor webauthn", name, a.Scheme)
}

// webauthnKey reads the key of a webauthn approver: the algorithm, the public key, the credential and where it may be used.
func (a ApproverFile) webauthnKey() (*webauthn.Key, error) {
	raw, err := hex.DecodeString(a.PublicKey)
	if err != nil {
		return nil, errors.New("public_key must be hex")
	}
	cred, err := base64.RawURLEncoding.DecodeString(a.CredentialID)
	if err != nil || len(cred) == 0 {
		return nil, errors.New("credential_id must be non-empty base64url")
	}
	if a.RPID == "" || len(a.Origins) == 0 {
		return nil, errors.New("a webauthn approver needs rp_id and origins")
	}
	for _, o := range a.Origins {
		if err := weborigin.Check(o, auth.EnvironmentFromEnv() != auth.Production); err != nil {
			return nil, err
		}
	}
	k := &webauthn.Key{Alg: a.Alg, CredentialID: cred, RPID: a.RPID, Origins: a.Origins}
	switch a.Alg {
	case webauthn.ES256:
		x, y := elliptic.Unmarshal(elliptic.P256(), raw)
		if x == nil {
			return nil, errors.New("an ES256 public_key is the 65-byte uncompressed P-256 point, hex")
		}
		k.ES256 = &ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}
	case webauthn.EdDSA:
		if len(raw) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("an EdDSA public_key is %d hex bytes", ed25519.PublicKeySize)
		}
		k.Ed25519 = ed25519.PublicKey(raw)
	default:
		return nil, fmt.Errorf("alg %q is neither ES256 nor EdDSA", a.Alg)
	}
	return k, nil
}
