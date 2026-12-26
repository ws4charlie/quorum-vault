// Package custody is the business core of the closed loop: the chart of
// accounts, the ledger flows for deposits, sweeps and withdrawals, balance
// reconciliation against the chain, and the HTTP API. It holds no key.
// Temporal workflows (internal/workflow) only orchestrate calls into it.
package custody

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/ethereum/go-ethereum/common"

	"github.com/ws4charlie/quorum-vault/internal/chain/btc"
	"github.com/ws4charlie/quorum-vault/internal/chain/evm"
	"github.com/ws4charlie/quorum-vault/internal/chain/sol"
	"github.com/ws4charlie/quorum-vault/internal/change"
	"github.com/ws4charlie/quorum-vault/internal/partition"
)

// Chain families.
const (
	FamilyEVM = "evm"
	FamilyBTC = "btc"
	FamilySOL = "sol"
)

// X402File is the x402 section of one token in the business config.
type X402File struct {
	Name             string `json:"name"`
	Version          string `json:"version"`
	MaxWindowSeconds uint64 `json:"max_window_seconds"`
	PerPaymentLimit  string `json:"per_payment_limit"`
	// Shard is the index of the hot shard that holds the x402 balance and signs the authorizations (default 0). Keep it a shard with a small balance:
	// the refill tiers (docs/tiers.md) top it up, and an unused authorization can never take more than the wallet holds.
	Shard int `json:"shard,omitempty"`
}

// File is the JSON form of Config. Amounts are canonical decimal strings,
// durations are Go duration strings.
type File struct {
	Comment    string         `json:"_comment,omitempty"`
	Entity     string         `json:"entity"` // default "qv-us"
	Chain      ChainFile      `json:"chain"`
	Sweep      SweepFile      `json:"sweep"`
	Withdrawal WithdrawalFile `json:"withdrawal"`
	Scan       ScanFile       `json:"scan"`
	Cold       ColdFile       `json:"cold"`
	Reconcile  ReconcileFile  `json:"reconcile"`
	// Gate turns on the signing API for AgentGate (docs/gate-credential.md, gate.go). Absent: the route refuses every request.
	Gate *GateFile `json:"gate,omitempty"`
	// WalletAlerts are the optional thresholds of the console's wallet list: a wallet whose balance of the asset is below the amount shows status
	// low_balance. Informational only (Gate keeps its own threshold for its wallet); nothing in the core decides from it.
	WalletAlerts []WalletAlertFile `json:"wallet_alerts,omitempty"`
	// WriteoffVerdictKeys are the signing zone's verdict public keys (VW1-fix2a, internal/change/verdict.go): the core books a btc_writeoff only on a
	// verdict signed under one of them, and Reconcile checks every applied write-off's verdict against them on every run. More than one: a rotation (add
	// the new key, switch the zone, keep the old one while any kept verdict was signed under it). Absent: the core takes no write-off request.
	WriteoffVerdictKeys []VerdictKeyFile `json:"writeoff_verdict_keys,omitempty"`
	// ParkedResolution turns on POST /v2/parked/{owner_kind}/{id}/{action} and the resolution of parked owners (PC1, parked.go). Off by default. It
	// needs writeoff_verdict_keys (the zone's verdict key signs a parked_release verdict too, under its own prefix). Rollout: the migration, then the
	// zone's verifier, then this flag on the core.
	ParkedResolution bool `json:"parked_resolution,omitempty"`
}

// VerdictKeyFile is one zone verdict public key: its kid and the 32-byte Ed25519 key in hex.
type VerdictKeyFile struct {
	Kid       string `json:"kid"`
	PublicKey string `json:"public_key"`
}

// WalletAlertFile is one threshold: for a hot shard (Shard, e.g. qv-us/evm-kind/omnibus/1) or a configured cold address (Address), the asset (its
// symbol) and Below, in base units (a canonical decimal above 0). A shard's threshold applies to its active generation only (a draining generation is
// leaving, a retired one is empty). A cold address is matched case-insensitively and must not be a retiring one. EVM chains only: the other families'
// balances are not polled.
type WalletAlertFile struct {
	Shard   string `json:"shard,omitempty"`
	Address string `json:"address,omitempty"`
	Asset   string `json:"asset"`
	Below   string `json:"below"`
}

// WalletAlert is a validated WalletAlertFile.
type WalletAlert struct {
	Shard   string // a hot shard id; or
	Address string // a cold address, in the family's form
	Asset   string
	Below   *big.Int
}

// ReconcileFile configures Reconcile.
type ReconcileFile struct {
	// MaxSkip is how long the chain comparisons may be skipped (a block kept arriving during each read) before an ALERT is raised. Default 15m.
	MaxSkip string `json:"max_skip"`
	// MaxScanLagBlocks is how many blocks the deposit scan may be behind the safe head before "scan_caught_up" raises an ALERT. Inside it the lag is a
	// status (the report's scan_lag_blocks, the metric qv_scan_lag_blocks) and the deposits of the blocks the scan has not read are accounted for in the
	// comparison. 0 takes the chain family's default: EVM 32 (about 6 minutes of 12 s blocks), Bitcoin 6 (about an hour), Solana 600 (about 4 minutes of slots).
	MaxScanLagBlocks uint64 `json:"max_scan_lag_blocks"`
	// ScanStuckAfter is how long the scan cursor may stay where it is while the safe head is ahead of it before "scan_caught_up" raises an ALERT.
	// Default 5m: a healthy scan reads every few seconds, so a cursor that has not moved for that long is stuck, whatever the lag in blocks.
	ScanStuckAfter string `json:"scan_stuck_after"`
	// Interval is how often qv-core runs Reconcile on its own (runs never overlap: an advisory lock; a replica that finds one in progress skips its turn), independent of the console. Default 5m, the
	// interval the books-vs-chain alerts and runbook assume (docs/runbooks/btc-books-vs-chain.md). "off" turns the timer off.
	Interval string `json:"interval"`
	// BooksChain configures the Bitcoin books-vs-chain auto-quarantine (docs/runbooks/btc-books-vs-chain.md).
	BooksChain BooksChainFile `json:"books_chain"`
}

// BooksChainFile configures the Bitcoin books-vs-chain auto-quarantine of Reconcile.
type BooksChainFile struct {
	// MinGap is how long after the first sighting the second may quarantine (unless the chain height advanced between them). Default: the Reconcile
	// interval (5m), so two reads made back to back (a timer run and a GET /v2/reconcile) are not "two runs".
	MinGap string `json:"min_gap"`
	// MaxQuarantinePerRun: a run that would quarantine more outputs than this quarantines none and raises an ALERT instead (a node restored from an
	// old snapshot reads every newer output as gone). Default 5.
	MaxQuarantinePerRun int `json:"max_quarantine_per_run"`
	// ReorgMaxDepth caps the deep-reorg rollback (docs/runbooks/btc-deep-reorg.md): it refuses a fork point more than this many blocks below the highest
	// block the scanner read. Default 100.
	ReorgMaxDepth int `json:"reorg_max_depth"`
}

// ColdFile configures hot-to-cold moves. Without addresses and limits nothing is moved. The business config's copy of the
// cold addresses only decides where the move transaction is built to; the signing zone has its own copy and refuses a
// move to any other address.
type ColdFile struct {
	// Addresses: "<pool>/native" or "<pool>/token" -> the cold address (the same keys as the signing zone's cold_addresses).
	Addresses map[string]string `json:"addresses"`
	// Retiring: a cold key being replaced (docs/runbooks/cold-key-replacement.md). Same keys as Addresses, the OLD cold address. It stays in the books and
	// in Reconcile (its balance counts with the new address's) until it is empty and the entry is removed; hot-to-cold moves and refills use Addresses only.
	Retiring map[string]string `json:"retiring"`
	// Limits per asset, applied to every hot shard: Low raises an ALERT (the refill is a later task), High triggers a move, and
	// the move brings the shard down to Target (default: halfway between Low and High). Base units.
	Limits map[string]LimitFile `json:"limits"`
	// ShardLimits overrides Limits for one shard: key "<asset>/<shard index>".
	ShardLimits  map[string]LimitFile `json:"shard_limits"`
	PlanInterval string               `json:"plan_interval"` // default 5s
	Refill       RefillFile           `json:"refill"`
	// Drain tunes the drain of an old key generation (EVM; docs/runbooks/key-replacement.md).
	Drain DrainFile `json:"drain"`
	// Rebalance configures moves between the hot shards of a pool.
	Rebalance RebalanceFile `json:"rebalance"`
}

// DrainFile tunes drains. Window is how long a drain intent lives (its not_after), which bounds how long the signing zone waits for its own view of
// the keysets to catch up before it refuses (default 10m). RetryAfter is how long the planner leaves a generation alone after the zone refused a drain move
// (default 1m).
type DrainFile struct {
	Window     string `json:"window"`
	RetryAfter string `json:"retry_after"`
}

// RebalanceFile configures the rebalance of hot shards. Without targets nothing is moved.
type RebalanceFile struct {
	// Targets: what a shard should hold, per asset ("ETH": applies to every shard) or per shard ("ETH/1": overrides). Base units.
	// A shard below its target receives from the fullest shard, if that holds more than its own target. With cold limits the target
	// must lie between the shard's low-water mark and its cold target (see docs/tiers.md).
	Targets map[string]string `json:"targets"`
}

// RefillFile configures refills (cold to hot, through an offline ceremony).
type RefillFile struct {
	TokenGas   uint64 `json:"token_gas"`   // gas limit written into a token refill request, default 90000
	StuckAfter string `json:"stuck_after"` // ALERT when a broadcast refill has not confirmed after this, default 30m
	Poll       string `json:"poll"`        // how often the refill workflow looks for the imported file, default 15s
	// RequestTTL: a Bitcoin refill request that is not imported within this ends (nothing was reserved), default 24h.
	RequestTTL string `json:"request_ttl"`
}

// LimitFile is the low-water mark, high-water mark and target of one hot partition.
type LimitFile struct {
	Low    string `json:"low"`
	High   string `json:"high"`
	Target string `json:"target"`
}

// HotLimits is a validated LimitFile.
type HotLimits struct{ Low, High, Target *big.Int }

// ChainFile configures the one EVM chain this core serves.
type ChainFile struct {
	// Family names the kind of chain: which adapter and reader a process opens for it (internal/chainfactory). Default
	// "evm". An unknown family refuses to start. The fields below are those of the evm family.
	Family string `json:"family,omitempty"`
	// BTC is the section of the btc family; the evm fields below are not read for it.
	BTC *BTCFile `json:"btc,omitempty"`
	// SOL is the section of the sol family (Solana); the evm fields below are not read for it.
	SOL *SOLFile `json:"sol,omitempty"`
	// X402 lists the tokens whose hot wallet signs x402 (EIP-3009) payment authorizations, by asset symbol: the same values as the signing zone's x402
	// section for the token (the zone refuses an authorization that differs), and Shard, the hot shard that pays them (default 0).
	X402             map[string]X402File  `json:"x402,omitempty"`
	Name             string               `json:"name"`
	ChainID          uint64               `json:"chain_id"`
	RPCURL           string               `json:"rpc_url"`
	Confirmations    uint64               `json:"confirmations"`
	Factory          string               `json:"factory"`
	SweepDestination string               `json:"sweep_destination"` // must be a hot shard address (the factory pays it)
	HotShards        []string             `json:"hot_shards"`        // shard i = HotShards[i]
	NativeAsset      string               `json:"native_asset"`      // default "ETH"
	MaxTxFeeWei      string               `json:"max_tx_fee_wei"`
	StuckAfterBlocks uint64               `json:"stuck_after_blocks"`
	Assets           map[string]AssetFile `json:"assets"`
	// L1Fee is "required" (an OP-stack chain: every receipt must carry l1Fee, which is booked) or "none". Default by chain id: required for Base
	// and OP mainnet and their Sepolias (evm.DefaultL1FeeMode), none otherwise. A local node that keeps such a chain id but does not report the
	// fee (anvil) sets "none".
	L1Fee string `json:"l1_fee,omitempty"`
	// LogChunkBlocks is the block span of one eth_getLogs call, 1 to 10000 (default 2000). Set it to the RPC provider's limit when that is lower: above it
	// every log query fails, so no deposit and no x402 payment is booked until it is lowered (nothing is skipped).
	LogChunkBlocks *uint64 `json:"log_chunk_blocks,omitempty"`
}

// AssetFile is one asset. Address is empty for the native asset.
type AssetFile struct {
	Address    string `json:"address"`
	Decimals   int    `json:"decimals"`
	MinDeposit string `json:"min_deposit"` // base units; below it a deposit goes to suspense
	// PriceWei is the value of one base unit in wei: the fixed price table the
	// sweep rule compares in. The native asset is 1.
	PriceWei string `json:"price_wei"`
}

// SweepFile configures the sweep rule.
type SweepFile struct {
	K            int    `json:"k"`             // fee multiple, PLAN says 20-50
	MinSweepWei  string `json:"min_sweep_wei"` // floor of the rule, in wei value
	PlanInterval string `json:"plan_interval"` // how often the planner runs, default 5s
	// RetryAfter is how long the planner leaves an address alone after a sweep of it failed (a refusal by the gateway, for example its rate limit),
	// doubling for each failure in a row up to an hour. Default 1m. Bitcoin only.
	RetryAfter string `json:"retry_after"`
}

// WithdrawalFile configures withdrawals.
type WithdrawalFile struct {
	ApprovalWindow  string `json:"approval_window"`  // intent validity, default 1h (NotAfter = request time + this)
	ApprovalTimeout string `json:"approval_timeout"` // how long to wait for approvals, default = approval_window minus 5m
	SignTimeout     string `json:"sign_timeout"`     // gateway sign_timeout; wait this long before re-enqueueing a failed job
	StuckAfter      string `json:"stuck_after"`      // replace a broadcast tx that has not mined after this, default 2m
	HotWait         string `json:"hot_wait"`         // give up waiting for hot liquidity after this, default 30m
	MaxReplacements int    `json:"max_replacements"` // default 5
	// CPFPAfter turns on CPFP for Bitcoin: a send that cannot be raised any more (its replacements are used up, or its next fee is over the caps) and has
	// stayed unconfirmed this long after that gets a child that spends its change and pays for both. Empty or "0": off (the default).
	CPFPAfter string `json:"cpfp_after"`
	// ActivityTimeout, when set, shortens how long the workflow engine waits before it notices an activity died with its worker
	// (production: 20 s to run, 30 s for a build). For tests that kill the worker; leave it empty in production.
	ActivityTimeout string `json:"activity_timeout"`
	// Tiers are the business zone's advisory copy of the gateway's approval
	// tiers (the gateway is the authority): how many approvals an amount needs
	// and whether the worker's automated key may supply them.
	Tiers map[string][]TierFile `json:"tiers"` // asset -> ascending tiers
}

// TierFile: amounts >= MinAmount need Approvals distinct approvals. Auto: the
// worker's automated key approves on its own (the lowest tier only).
type TierFile struct {
	MinAmount string `json:"min_amount"`
	Approvals int    `json:"approvals"`
	Auto      bool   `json:"auto"`
}

// ScanFile configures the deposit scanner.
type ScanFile struct {
	Interval    string `json:"interval"`     // default 2s
	StartHeight uint64 `json:"start_height"` // first height ever scanned
}

// Config is the validated form of File.
type Config struct {
	Entity string
	Family string // FamilyEVM or FamilyBTC
	EVM    evm.Config
	BTC    btc.Config // the btc family
	// Batch is the batching settings of each hot partition of the btc family (absent: off).
	Batch  map[string]Batching
	SOL    sol.Config // the sol family
	SOLHot []string   // the sol family: the hot shard addresses in shard order
	// SweepBatch and CloseQuiet: see SOLFile.
	SweepBatch int
	CloseQuiet time.Duration
	Chain      string
	Native     string

	HotShards []common.Address
	SinkShard int
	// X402Shard is the hot shard that pays the x402 authorizations of each token configured in EVM.X402.
	X402Shard map[string]int
	// Gate is the signing API's setting; nil when the API is off.
	Gate *GateConfig
	// gateShards are the hot shards a Gate wallet pays from (GateShard), derived from Gate.Wallets.
	gateShards map[int]bool
	// reg is the registry's shards (shardreg.go): replaced as a whole, so the Config stays safe to share. nil in a Config no Service made.
	reg       *shardReg
	Assets    map[string]Asset
	AssetList []string // sorted

	SweepK           int
	SweepRetryAfter  time.Duration
	ReconcileMaxSkip time.Duration
	// ReconcileMaxScanLag and ReconcileScanStuckAfter: see ReconcileFile.
	ReconcileMaxScanLag     uint64
	ReconcileScanStuckAfter time.Duration
	// ReconcileInterval: the core's own Reconcile timer (0: off). BooksChainMinGap and BooksChainMaxQuarantine: see BooksChainFile.
	ReconcileInterval       time.Duration
	BooksChainMinGap        time.Duration
	BooksChainMaxQuarantine int
	ReorgMaxDepth           int // see BooksChainFile
	MinSweepWei             *big.Int
	PlanInterval            time.Duration

	ApprovalWindow  time.Duration
	ApprovalTimeout time.Duration
	SignTimeout     time.Duration
	StuckAfter      time.Duration
	CPFPAfter       time.Duration // 0: no CPFP
	HotWait         time.Duration
	MaxReplacements int
	Tiers           map[string][]Tier

	ScanInterval time.Duration
	StartHeight  uint64

	// Cold: limits per hot partition ID; empty when hot-to-cold is not configured.
	ActivityTimeout time.Duration // 0 = the workflows' production activity timeouts
	ColdLimits      map[string]HotLimits
	// ColdRetiring is ColdFile.Retiring in the form of the family's addresses (an evm address in hex, a canonical bitcoin address, a base58 Solana address).
	ColdRetiring map[string]string
	WalletAlerts []WalletAlert // the console's low-balance thresholds (File.WalletAlerts)
	// WriteoffVerdictKeys: see File.WriteoffVerdictKeys.
	WriteoffVerdictKeys []change.VerdictKey
	// ParkedResolution: see File.ParkedResolution.
	ParkedResolution bool
	ColdPlanInterval time.Duration
	DrainWindow      time.Duration // the not_after of a drain intent, from now
	DrainRetryAfter  time.Duration // how long a generation is left alone after the zone refused a drain move
	// RebalanceTargets: the target per hot partition ID; empty when rebalance is not configured.
	RebalanceTargets map[string]*big.Int
	RefillTokenGas   uint64
	RefillStuckAfter time.Duration
	RefillPoll       time.Duration
	RefillRequestTTL time.Duration
}

// Asset is a configured asset.
type Asset struct {
	Symbol     string
	Address    common.Address // zero for native (EVM tokens)
	Mint       string         // the mint address of a Solana token; empty otherwise
	Decimals   int
	MinDeposit *big.Int
	PriceWei   *big.Int
}

// Native reports whether the asset is the chain's native one.
func (a Asset) Native() bool { return a.Address == (common.Address{}) && a.Mint == "" }

// Tier is a validated approval tier.
type Tier struct {
	Min       *big.Int
	Approvals int
	Auto      bool
}

// LoadConfig reads and validates a JSON config file. Unknown fields are errors.
func LoadConfig(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("custody: read config: %w", err)
	}
	return ParseConfig(b)
}

// ParseConfig validates JSON config bytes.
func ParseConfig(b []byte) (*Config, error) {
	var f File
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("custody: config: %w", err)
	}
	return f.Build()
}

func dur(what, s string, def time.Duration) (time.Duration, error) {
	if s == "" {
		return def, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("custody: config: %s %q is not a positive duration", what, s)
	}
	return d, nil
}

func amount(what, s string) (*big.Int, error) {
	n, ok := new(big.Int).SetString(s, 10)
	if !ok || n.Sign() < 0 || s != n.String() {
		return nil, fmt.Errorf("custody: config: %s %q is not a canonical non-negative decimal", what, s)
	}
	return n, nil
}

// BTCFile is the btc family's section of the business config. The core holds only the account's public key.
type BTCFile struct {
	Network       string   `json:"network"` // regtest, testnet3, signet or mainnet
	RPCURL        string   `json:"rpc_url"`
	RPCUser       string   `json:"rpc_user"`
	RPCPassword   string   `json:"rpc_password"`
	Confirmations uint64   `json:"confirmations"` // default 6
	AccountXpub   string   `json:"account_xpub"`  // m/84'/coin'/0', from mpc-party Node
	HotAddresses  []string `json:"hot_addresses"`
	BatchBlocks   uint64   `json:"batch_blocks"` // blocks per scan call, default 100
	// HotShards are the hot addresses in shard order with the path of each key below the account (shard i serves the partition of shard i). The
	// core derives each address from the xpub at start and refuses one that does not match.
	HotShards []BTCShardFile `json:"hot_shards"`
	// SpendConfirmations is the depth at which a withdrawal settles (default 2). MaxInputs, FallbackFeeRate, MaxFeeRate (sat/vB) and
	// MaxTxFeeSats bound what the builder makes, and must EQUAL the signing zone's (the zone checks the fee-bump reserve against its own caps).
	SpendConfirmations uint64 `json:"spend_confirmations"`
	// AnchorMode builds withdrawals, hot-to-cold moves, batches, drains, sweeps and consolidations under the zone's anchor rule (VB3,
	// docs/runbooks/btc-anchor-rule.md): input 0 is the deepest reserved input with at least AnchorMinConfirmations (default and minimum
	// spend_confirmations), and an input that a transaction we did not make spent is replaced instead of parking the withdrawal. Off by default: turn
	// it on only once every zone party runs a version that knows the rule (a party of the version before refuses such a transaction).
	AnchorMode             bool   `json:"anchor_mode"`
	AnchorMinConfirmations uint64 `json:"anchor_min_confirmations"`
	MaxInputs              int    `json:"max_inputs"`
	FallbackFeeRate        uint64 `json:"fallback_fee_rate"`
	MaxFeeRate             uint64 `json:"max_fee_rate"`
	MaxTxFeeSats           uint64 `json:"max_tx_fee_sats"`
	// SweepMaxFeeRate (sat/vB) is the most a routine sweep pays (default max_fee_rate); SweepUrgentValue (sats) is the amount from which a sweep
	// goes regardless, up to max_fee_rate. Both are checked at start.
	SweepMaxFeeRate  uint64 `json:"sweep_max_fee_rate"`
	SweepUrgentValue uint64 `json:"sweep_urgent_value"`
	// ConsolidateAbove is how many available outputs a hot shard may hold before its small ones are merged into one; 0 turns consolidation off.
	// When on it must exceed max_inputs. ConsolidateMaxFeeRate (sat/vB) is the most a consolidation pays: above it the merge waits; it must be
	// positive and not above sweep_max_fee_rate.
	ConsolidateAbove      int    `json:"consolidate_above"`
	ConsolidateMaxFeeRate uint64 `json:"consolidate_max_fee_rate"`
	// Batching is the default for every hot shard: several withdrawals in one transaction. Off unless it says enabled. A shard may override it.
	Batching *BatchingFile `json:"batching,omitempty"`
	// FeeCapsChange lets the zone's approvers change max_tx_fee_sats and max_fee_rate with signatures (docs/runbooks/btc-fee-caps.md). The core
	// keeps no approver list: the zone checks the signatures against the approvers in force, and qv-fee-caps checks a change against the zone before it
	// writes to the core. Write the section as {}. max_tx_fee_sats and max_fee_rate above are the caps until the first change. Absent: the core uses those two and nothing else.
	FeeCapsChange *FeeCapsChangeFile `json:"fee_caps_change,omitempty"`
}

// FeeCapsChangeFile is the core's fee_caps_change section.
// The three fields are retired: they are read only to refuse an old config with a clear message.
type FeeCapsChangeFile struct {
	Approvers    map[string]FeeCapsApproverFile `json:"approvers,omitempty"`
	MinApprovers int                            `json:"min_approvers,omitempty"`
	MaxChangeAge string                         `json:"max_change_age,omitempty"`
}

// FeeCapsApproverFile is one approver: the Ed25519 public key (hex, 32 bytes) and the person.
type FeeCapsApproverFile struct {
	Key      string `json:"key"`
	Identity string `json:"identity"`
}

// BatchingFile is the batching settings of a Bitcoin hot shard. Enabled false (the default) keeps one transaction per withdrawal. When it is on,
// a batch seals when the oldest withdrawal in the queue has waited max_wait since its approval, or when max_outputs are queued, whichever comes
// first; max_wait 0 means one withdrawal per transaction, sealed at once (the same as off). max_in_flight is how many batches of the shard may be
// sealed or signed and not yet confirmed or cancelled at one time (at least 1). Defaults when enabled: max_outputs 20, max_wait "10m", max_in_flight 1.
type BatchingFile struct {
	Enabled     bool   `json:"enabled"`
	MaxOutputs  int    `json:"max_outputs"`
	MaxWait     string `json:"max_wait"`
	MaxInFlight int    `json:"max_in_flight"`
}

// BTCShardFile is one hot shard of the btc family.
type BTCShardFile struct {
	Address string   `json:"address"`
	Path    []uint32 `json:"path"` // [1, index]
	// Batching overrides the section's batching for this shard's partition.
	Batching *BatchingFile `json:"batching,omitempty"`
}

// Batching is the validated batching settings of one hot partition.
type Batching struct {
	Enabled     bool
	MaxOutputs  int
	MaxWait     time.Duration
	MaxInFlight int
}

// Active reports whether withdrawals of the partition go through the batch queue: batching is on and max_wait is above zero (max_wait 0 is one
// withdrawal per transaction, as before).
func (b Batching) Active() bool { return b.Enabled && b.MaxWait > 0 }

const (
	defaultBatchOutputs = 20
	defaultBatchWait    = 10 * time.Minute
)

func (f *BatchingFile) build(where string, base Batching) (Batching, error) {
	if f == nil {
		return base, nil
	}
	b := Batching{Enabled: f.Enabled, MaxOutputs: f.MaxOutputs, MaxWait: defaultBatchWait, MaxInFlight: f.MaxInFlight}
	if f.MaxWait != "" {
		d, err := time.ParseDuration(f.MaxWait)
		if err != nil || d < 0 {
			return b, fmt.Errorf("custody: config: %s: max_wait %q is not a duration of zero or more", where, f.MaxWait)
		}
		b.MaxWait = d
	}
	if b.MaxOutputs == 0 {
		b.MaxOutputs = defaultBatchOutputs
	}
	if b.MaxInFlight == 0 {
		b.MaxInFlight = 1
	}
	if b.Enabled && (b.MaxOutputs < 1 || b.MaxInFlight < 1) {
		return b, fmt.Errorf("custody: config: %s: max_outputs and max_in_flight must be at least 1", where)
	}
	return b, nil
}

// SOLFile is the sol family's section of the business config. The core holds only the account node (public key and chain code).
type SOLFile struct {
	Network          string `json:"network"` // localnet, devnet, testnet or mainnet
	RPCURL           string `json:"rpc_url"`
	AccountPublicKey string `json:"account_public_key"` // hex, m/44'/501'/0' from mpc-party Node
	AccountChainCode string `json:"account_chain_code"` // hex
	// HotShards are the hot shard addresses in shard order (a 2-of-3 Ed25519 keyset each; shard i serves the partitions of shard i).
	HotShards []string `json:"hot_shards"`
	// NoncePool is how many durable-nonce accounts each shard owns (one withdrawal in flight per account); NonceRentLamports is what each holds.
	NoncePool         int    `json:"nonce_pool"`
	NonceRentLamports uint64 `json:"nonce_rent_lamports"`
	// ComputeUnitLimit and ComputeUnitPrice (micro-lamports per unit) are what withdrawals are built with; a fee raise adds FeeBumpPercent to the
	// price, up to MaxMicroLamports (which must not exceed the signing zone's cap).
	ComputeUnitLimit uint32 `json:"compute_unit_limit"`
	ComputeUnitPrice uint64 `json:"compute_unit_price"`
	FeeBumpPercent   int    `json:"fee_bump_percent"`
	MaxMicroLamports uint64 `json:"max_micro_lamports"`
	// SweepBatch is how many deposit addresses of one asset a sweep takes at most (default 4; the transaction size bounds it: see the Solana page).
	// CloseQuietAfter: a token sweep also closes the deposit token account, rent to the hot shard, when the address has had no credited deposit of
	// that token for this long ("" or 0: never).
	SweepBatch      int    `json:"sweep_batch"`
	CloseQuietAfter string `json:"close_quiet_after"`
}

// buildSOL reads the sol family's section and its assets: SOL (no address) and classic SPL tokens (address = the mint).
func (c *Config) buildSOL(cf ChainFile) error {
	s := cf.SOL
	if s == nil {
		return errors.New("custody: config: family sol needs a chain.sol section")
	}
	c.SOL = sol.Config{Chain: cf.Name, Network: s.Network, RPCURL: s.RPCURL, AccountPublicKey: s.AccountPublicKey, AccountChainCode: s.AccountChainCode,
		Tokens: map[string]string{}, TokenDecimals: map[string]int{}, NoncePool: s.NoncePool, NonceRent: s.NonceRentLamports,
		ComputeUnitLimit: s.ComputeUnitLimit, ComputeUnitPrice: s.ComputeUnitPrice, FeeBumpPercent: s.FeeBumpPercent, MaxMicroLamports: s.MaxMicroLamports}
	c.SOLHot = append([]string(nil), s.HotShards...)
	c.SweepBatch = s.SweepBatch
	if c.SweepBatch == 0 {
		c.SweepBatch = 4
	}
	if max := sol.MaxBatch(true); c.SweepBatch < 1 || c.SweepBatch > max {
		return fmt.Errorf("custody: config: sweep_batch must be 1 to %d (what a token sweep that opens the hot account and closes every deposit account fits in one transaction)", max)
	}
	if s.CloseQuietAfter != "" {
		d, err := time.ParseDuration(s.CloseQuietAfter)
		if err != nil || d < 0 {
			return fmt.Errorf("custody: config: close_quiet_after %q", s.CloseQuietAfter)
		}
		c.CloseQuiet = d
	}
	if c.Native != sol.Native {
		return fmt.Errorf("custody: config: family sol has the native asset %s", sol.Native)
	}
	af, ok := cf.Assets[sol.Native]
	if !ok || af.Address != "" || af.Decimals != sol.Decimals {
		return fmt.Errorf("custody: config: family sol needs the asset %s with no address and %d decimals", sol.Native, sol.Decimals)
	}
	for sym, a := range cf.Assets {
		min, err := amount(sym+" min_deposit", orZero(a.MinDeposit))
		if err != nil {
			return err
		}
		if sym != sol.Native {
			if a.Address == "" {
				return fmt.Errorf("custody: config: token %s needs its mint address", sym)
			}
			c.SOL.Tokens[sym], c.SOL.TokenDecimals[sym] = a.Address, a.Decimals
		}
		price := big.NewInt(1)
		if a.PriceWei != "" {
			if price, err = amount(sym+" price_wei", a.PriceWei); err != nil {
				return err
			}
		}
		c.Assets[sym] = Asset{Symbol: sym, Mint: a.Address, Decimals: a.Decimals, MinDeposit: min, PriceWei: price}
		c.AssetList = append(c.AssetList, sym)
	}
	sort.Strings(c.AssetList)
	// Every asset's partition of shard i is served by the one hot address of shard i.
	c.SOL.HotShards = map[string]string{}
	for i, h := range s.HotShards {
		for _, sym := range c.AssetList {
			c.SOL.HotShards[c.PartitionKey(sym, i).String()] = h
		}
	}
	if err := c.SOL.Validate(); err != nil {
		return fmt.Errorf("custody: config: %w", err)
	}
	c.SinkShard = 0
	return nil
}

// buildBTC reads the btc family's section and its assets (the native one only: bitcoin has no tokens here). It refuses a key or
// address that belongs to another network than the config names.
func (c *Config) buildBTC(cf ChainFile) error {
	b := cf.BTC
	if b == nil {
		return errors.New("custody: config: family btc needs a chain.btc section")
	}
	c.BTC = btc.Config{Chain: cf.Name, Network: b.Network, RPCURL: b.RPCURL, RPCUser: b.RPCUser, RPCPass: b.RPCPassword,
		Confirmations: b.Confirmations, AccountXpub: b.AccountXpub, HotAddresses: b.HotAddresses, BatchBlocks: b.BatchBlocks,
		SpendConfirmations: b.SpendConfirmations, MaxInputs: b.MaxInputs, FallbackFeeRate: b.FallbackFeeRate, MaxFeeRate: b.MaxFeeRate,
		MaxTxFeeSats: b.MaxTxFeeSats, SweepMaxFeeRate: b.SweepMaxFeeRate, SweepUrgentValue: b.SweepUrgentValue,
		ConsolidateAbove: b.ConsolidateAbove, ConsolidateMaxFeeRate: b.ConsolidateMaxFeeRate, AnchorMode: b.AnchorMode, AnchorMinConfirmations: b.AnchorMinConfirmations}
	if fc := b.FeeCapsChange; fc != nil {
		if len(fc.Approvers) > 0 || fc.MinApprovers != 0 || fc.MaxChangeAge != "" {
			return errors.New("custody: config: fee_caps_change.approvers, min_approvers and max_change_age are retired: the core keeps no approver list (the zone's registry is the rule); write \"fee_caps_change\": {} (docs/runbooks/btc-fee-caps.md)")
		}
		c.BTC.FeeCaps = &btc.FeeCapsConfig{}
	}
	base, err := b.Batching.build("batching", Batching{})
	if err != nil {
		return err
	}
	c.Batch = map[string]Batching{}
	for i, h := range b.HotShards {
		p := c.PartitionKey(btc.Native, i).String()
		c.BTC.HotShards = append(c.BTC.HotShards, btc.HotShardConfig{PartitionID: p, Address: h.Address, Path: h.Path})
		bs, err := h.Batching.build(fmt.Sprintf("hot shard %d batching", i), base)
		if err != nil {
			return err
		}
		c.Batch[p] = bs
		if bs.Enabled {
			c.BTC.MaxBatchOutputs = max(c.BTC.MaxBatchOutputs, bs.MaxOutputs) // the fee caps must reach the rate ceiling for the largest batch (Validate)
		}
	}
	if err := c.BTC.Validate(); err != nil {
		return fmt.Errorf("custody: config: %w", err)
	}
	c.SinkShard = 0 // sweeps pay the first hot shard
	if len(cf.Assets) != 1 {
		return fmt.Errorf("custody: config: family btc has exactly one asset, %s", btc.Native)
	}
	af, ok := cf.Assets[btc.Native]
	if !ok || af.Address != "" || c.Native != btc.Native {
		return fmt.Errorf("custody: config: family btc has exactly one asset, %s, with no address", btc.Native)
	}
	if af.Decimals != btc.Decimals {
		return fmt.Errorf("custody: config: %s has %d decimals", btc.Native, btc.Decimals)
	}
	min, err := amount(btc.Native+" min_deposit", orZero(af.MinDeposit))
	if err != nil {
		return err
	}
	// PriceWei 1: the sweep rule compares in the chain's own smallest unit (satoshis here), so min_sweep_wei is satoshis for this family.
	c.Assets[btc.Native] = Asset{Symbol: btc.Native, Decimals: btc.Decimals, MinDeposit: min, PriceWei: big.NewInt(1)}
	c.AssetList = []string{btc.Native}
	return nil
}

// Build validates f.
func (f File) Build() (*Config, error) {
	c := &Config{Entity: f.Entity, Chain: f.Chain.Name, Native: f.Chain.NativeAsset, Assets: map[string]Asset{}, Tiers: map[string][]Tier{}}
	if c.Entity == "" {
		c.Entity = "qv-us"
	}
	if c.Native == "" {
		c.Native = evm.DefaultNativeAsset
	}
	cf := f.Chain
	switch cf.Family {
	case "", FamilyEVM:
		c.Family = FamilyEVM
	case FamilyBTC:
		c.Family = FamilyBTC
		if f.Chain.NativeAsset == "" {
			c.Native = btc.Native
		}
	case FamilySOL:
		c.Family = FamilySOL
		if f.Chain.NativeAsset == "" {
			c.Native = sol.Native
		}
	default:
		return nil, fmt.Errorf("custody: config: unknown chain family %q (known: %s, %s, %s)", cf.Family, FamilyEVM, FamilyBTC, FamilySOL)
	}
	if cf.Name == "" || strings.ContainsAny(cf.Name, ":/") {
		return nil, errors.New("custody: config: chain name must be non-empty and contain no ':' or '/'")
	}
	var hot map[string]common.Address
	var err error
	switch c.Family {
	case FamilyBTC:
		err = c.buildBTC(cf)
	case FamilySOL:
		err = c.buildSOL(cf)
	default:
		hot, err = c.buildEVM(cf)
	}
	if err != nil {
		return nil, err
	}

	s := f.Sweep
	c.SweepK = s.K
	if c.SweepK <= 0 {
		c.SweepK = 20
	}
	if c.MinSweepWei, err = amount("min_sweep_wei", orZero(s.MinSweepWei)); err != nil {
		return nil, err
	}
	if c.PlanInterval, err = dur("plan_interval", s.PlanInterval, 5*time.Second); err != nil {
		return nil, err
	}
	if c.SweepRetryAfter, err = dur("retry_after", s.RetryAfter, time.Minute); err != nil {
		return nil, err
	}
	if c.ReconcileMaxSkip, err = dur("reconcile max_skip", f.Reconcile.MaxSkip, 15*time.Minute); err != nil {
		return nil, err
	}
	if c.ReconcileScanStuckAfter, err = dur("reconcile scan_stuck_after", f.Reconcile.ScanStuckAfter, 5*time.Minute); err != nil {
		return nil, err
	}
	if f.Reconcile.Interval != "off" {
		if c.ReconcileInterval, err = dur("reconcile interval", f.Reconcile.Interval, 5*time.Minute); err != nil {
			return nil, err
		}
	}
	if c.BooksChainMinGap, err = dur("reconcile books_chain min_gap", f.Reconcile.BooksChain.MinGap, cmp.Or(c.ReconcileInterval, 5*time.Minute)); err != nil {
		return nil, err
	}
	if c.BooksChainMaxQuarantine = f.Reconcile.BooksChain.MaxQuarantinePerRun; c.BooksChainMaxQuarantine <= 0 {
		c.BooksChainMaxQuarantine = 5
	}
	if c.ReorgMaxDepth = f.Reconcile.BooksChain.ReorgMaxDepth; c.ReorgMaxDepth <= 0 {
		c.ReorgMaxDepth = 100
	}
	if c.ReconcileMaxScanLag = f.Reconcile.MaxScanLagBlocks; c.ReconcileMaxScanLag == 0 {
		switch c.Family {
		case FamilyBTC:
			c.ReconcileMaxScanLag = 6
		case FamilySOL:
			c.ReconcileMaxScanLag = 600
		default:
			c.ReconcileMaxScanLag = 32
		}
	}
	if c.Family == FamilyBTC {
		c.BTC.SweepK = uint64(c.SweepK)
		if c.MinSweepWei.IsUint64() {
			c.BTC.MinSweep = c.MinSweepWei.Uint64()
		}
	}

	w := f.Withdrawal
	if c.ApprovalWindow, err = dur("approval_window", w.ApprovalWindow, time.Hour); err != nil {
		return nil, err
	}
	defTimeout := c.ApprovalWindow - 5*time.Minute
	if defTimeout <= 0 {
		defTimeout = c.ApprovalWindow / 2
	}
	if c.ApprovalTimeout, err = dur("approval_timeout", w.ApprovalTimeout, defTimeout); err != nil {
		return nil, err
	}
	if c.ApprovalTimeout >= c.ApprovalWindow {
		return nil, errors.New("custody: config: approval_timeout must be shorter than approval_window")
	}
	if c.SignTimeout, err = dur("sign_timeout", w.SignTimeout, 30*time.Second); err != nil {
		return nil, err
	}
	if c.StuckAfter, err = dur("stuck_after", w.StuckAfter, 2*time.Minute); err != nil {
		return nil, err
	}
	if c.HotWait, err = dur("hot_wait", w.HotWait, 30*time.Minute); err != nil {
		return nil, err
	}
	if w.ActivityTimeout != "" {
		if c.ActivityTimeout, err = dur("activity_timeout", w.ActivityTimeout, 0); err != nil {
			return nil, err
		}
	}
	if w.CPFPAfter != "" && w.CPFPAfter != "0" {
		if c.CPFPAfter, err = dur("cpfp_after", w.CPFPAfter, 0); err != nil {
			return nil, err
		}
	}
	c.MaxReplacements = w.MaxReplacements
	if c.MaxReplacements <= 0 {
		c.MaxReplacements = 5
	}
	for _, sym := range c.AssetList {
		tf := w.Tiers[sym]
		if len(tf) == 0 {
			tf = []TierFile{{MinAmount: "0", Approvals: 1, Auto: true}}
		}
		prev := big.NewInt(-1)
		for i, t := range tf {
			m, err := amount(fmt.Sprintf("%s tier %d min_amount", sym, i), t.MinAmount)
			if err != nil {
				return nil, err
			}
			if (i == 0 && m.Sign() != 0) || m.Cmp(prev) <= 0 || t.Approvals < 1 {
				return nil, fmt.Errorf("custody: config: bad tiers for %s", sym)
			}
			if t.Auto && i != 0 {
				return nil, fmt.Errorf("custody: config: %s: only the lowest tier may be auto-approved", sym)
			}
			prev = m
			c.Tiers[sym] = append(c.Tiers[sym], Tier{Min: m, Approvals: t.Approvals, Auto: t.Auto})
		}
	}
	if c.ScanInterval, err = dur("scan interval", f.Scan.Interval, 2*time.Second); err != nil {
		return nil, err
	}
	c.StartHeight = f.Scan.StartHeight
	// The gate section comes first: the cold limits and the rebalance targets below leave its shards out.
	if err := c.buildGate(f.Gate); err != nil {
		return nil, err
	}
	if err := c.checkGateShards(); err != nil {
		return nil, err
	}
	if err := c.buildCold(f.Cold, hot); err != nil {
		return nil, err
	}
	if err := c.buildRebalance(f.Cold.Rebalance); err != nil {
		return nil, err
	}
	if err := c.buildWalletAlerts(f.WalletAlerts); err != nil {
		return nil, err
	}
	for i, k := range f.WriteoffVerdictKeys {
		if err := change.ValidKid(k.Kid); err != nil {
			return nil, fmt.Errorf("custody: config: writeoff_verdict_keys[%d]: %w", i, err)
		}
		pub, err := change.ParseVerdictPublicKey(k.PublicKey)
		if err != nil {
			return nil, fmt.Errorf("custody: config: writeoff_verdict_keys[%d]: %w", i, err)
		}
		for _, o := range c.WriteoffVerdictKeys {
			if o.Kid == k.Kid || o.Key.Equal(pub) {
				return nil, fmt.Errorf("custody: config: writeoff_verdict_keys[%d]: kid %q or its key is listed twice", i, k.Kid)
			}
		}
		c.WriteoffVerdictKeys = append(c.WriteoffVerdictKeys, change.VerdictKey{Kid: k.Kid, Key: pub})
	}
	if f.ParkedResolution && len(c.WriteoffVerdictKeys) == 0 {
		return nil, errors.New("custody: config: parked_resolution needs writeoff_verdict_keys (a parked release is applied only on the zone's signed verdict)")
	}
	c.ParkedResolution = f.ParkedResolution
	return c, nil
}

// buildEVM reads the evm family's fields: hot shards, factory, sweep destination, assets (with their tokens). It returns the hot
// address of every (asset, shard) partition.
func (c *Config) buildEVM(cf ChainFile) (map[string]common.Address, error) {
	if len(cf.HotShards) == 0 {
		return nil, errors.New("custody: config: at least one hot shard")
	}
	for i, a := range cf.HotShards {
		if !common.IsHexAddress(a) {
			return nil, fmt.Errorf("custody: config: hot shard %d %q is not an address", i, a)
		}
		c.HotShards = append(c.HotShards, common.HexToAddress(a))
	}
	if !common.IsHexAddress(cf.Factory) || !common.IsHexAddress(cf.SweepDestination) {
		return nil, errors.New("custody: config: factory and sweep_destination must be addresses")
	}
	dest := common.HexToAddress(cf.SweepDestination)
	c.SinkShard = -1
	for i, a := range c.HotShards {
		if a == dest {
			c.SinkShard = i
			break
		}
	}
	if c.SinkShard < 0 {
		return nil, errors.New("custody: config: sweep_destination must be one of hot_shards (swept funds land on a hot wallet)")
	}
	var err error
	fee, err := amount("max_tx_fee_wei", cf.MaxTxFeeWei)
	if err != nil {
		return nil, err
	}
	if len(cf.Assets) == 0 {
		return nil, errors.New("custody: config: no assets")
	}
	evmAssets := map[string]evm.Token{}
	for sym, af := range cf.Assets {
		if sym == "" || strings.ContainsAny(sym, ":/") {
			return nil, fmt.Errorf("custody: config: bad asset symbol %q", sym)
		}
		a := Asset{Symbol: sym, Decimals: af.Decimals}
		if af.Address != "" {
			if !common.IsHexAddress(af.Address) {
				return nil, fmt.Errorf("custody: config: asset %s address %q", sym, af.Address)
			}
			a.Address = common.HexToAddress(af.Address)
			evmAssets[sym] = evm.Token{Address: a.Address, Decimals: uint8(af.Decimals)}
		} else if sym != c.Native {
			return nil, fmt.Errorf("custody: config: asset %s has no address and is not the native asset %s", sym, c.Native)
		}
		if a.MinDeposit, err = amount(sym+" min_deposit", orZero(af.MinDeposit)); err != nil {
			return nil, err
		}
		if a.PriceWei, err = amount(sym+" price_wei", orZero(af.PriceWei)); err != nil {
			return nil, err
		}
		if a.PriceWei.Sign() == 0 {
			return nil, fmt.Errorf("custody: config: asset %s needs price_wei > 0", sym)
		}
		c.Assets[sym] = a
		c.AssetList = append(c.AssetList, sym)
	}
	sort.Strings(c.AssetList)
	if _, ok := c.Assets[c.Native]; !ok {
		return nil, fmt.Errorf("custody: config: native asset %s is not configured", c.Native)
	}
	// Each (asset, shard) is a partition; the hot address is the shard's.
	hot := map[string]common.Address{}
	for _, sym := range c.AssetList {
		for i, a := range c.HotShards {
			hot[c.PartitionKey(sym, i).String()] = a
		}
	}
	l1Fee, err := evm.ParseL1FeeMode(cf.L1Fee)
	if err != nil {
		return nil, fmt.Errorf("custody: config: %w", err)
	}
	span := uint64(evm.DefaultLogChunkBlocks)
	if cf.LogChunkBlocks != nil {
		if span = *cf.LogChunkBlocks; span < 1 || span > evm.MaxLogChunkBlocks {
			return nil, fmt.Errorf("custody: config: chain log_chunk_blocks is %d: want 1 to %d", span, evm.MaxLogChunkBlocks)
		}
	}
	c.EVM = evm.Config{
		Chain: cf.Name, ChainID: cf.ChainID, RPCURL: cf.RPCURL, Confirmations: cf.Confirmations,
		Factory: common.HexToAddress(cf.Factory), SweepDestination: dest, HotAddresses: hot,
		Assets: evmAssets, NativeAsset: c.Native, MaxTxFeeWei: fee, StuckAfterBlocks: cf.StuckAfterBlocks, L1Fee: l1Fee,
		LogChunkBlocks: span,
	}
	for sym, x := range cf.X402 {
		lim, err := amount("x402 "+sym+" per_payment_limit", x.PerPaymentLimit)
		if err != nil {
			return nil, err
		}
		if x.Shard < 0 || x.Shard >= len(c.HotShards) {
			return nil, fmt.Errorf("custody: config: x402 %s: shard %d is not one of the %d hot shards", sym, x.Shard, len(c.HotShards))
		}
		if c.EVM.X402 == nil {
			c.EVM.X402, c.X402Shard = map[string]evm.X402Token{}, map[string]int{}
		}
		c.EVM.X402[sym] = evm.X402Token{Name: x.Name, Version: x.Version, MaxWindowSeconds: x.MaxWindowSeconds, PerPaymentLimit: lim}
		c.X402Shard[sym] = x.Shard
	}
	if len(c.EVM.X402) > 0 {
		if _, err := evm.NewVerifier(c.EVM); err != nil {
			return nil, fmt.Errorf("custody: config: %w", err)
		}
	}
	return hot, nil
}

func orZero(s string) string {
	if s == "" {
		return "0"
	}
	return s
}

// PartitionKey is the partition of (asset, shard): hot, omnibus.
func (c *Config) PartitionKey(asset string, shard int) partition.Key {
	return partition.Key{Entity: c.Entity, Chain: c.Chain, Asset: asset, Tier: partition.TierHot, Pool: partition.PoolOmnibus, Shard: shard}
}

// ColdAddressOf is the cold address of a partition's pool and asset, for any family, in the form the family's chain cell takes (an evm address in
// hex, a canonical bitcoin address).
func (c *Config) ColdAddressOf(partitionID, asset string) (string, error) {
	if c.Family == FamilySOL {
		k, err := partition.Parse(partitionID)
		if err != nil {
			return "", err
		}
		a, ok := c.SOL.ColdAddresses[string(k.Pool)]
		if !ok {
			return "", fmt.Errorf("custody: no cold address for pool %q", k.Pool)
		}
		return a, nil
	}
	if c.Family == FamilyBTC {
		k, err := partition.Parse(partitionID)
		if err != nil {
			return "", err
		}
		a, ok := c.BTC.ColdAddresses[string(k.Pool)+"/native"]
		if !ok {
			return "", fmt.Errorf("custody: no cold address for pool %q", k.Pool)
		}
		return btc.CanonicalAddress(c.BTC.Network, a)
	}
	a, err := c.EVM.ColdAddress(partitionID, asset)
	return a.Hex(), err
}

// BTCShardAddress is the canonical address of the hot shard that serves a partition of the btc family.
func (c *Config) BTCShardAddress(partitionID string) (string, error) {
	for _, h := range c.BTC.HotShards {
		if h.PartitionID == partitionID {
			return btc.CanonicalAddress(c.BTC.Network, h.Address)
		}
	}
	return "", fmt.Errorf("custody: partition %q has no hot shard", partitionID)
}

// SinkPartition is where swept funds of asset land.
func (c *Config) SinkPartition(asset string) string {
	return c.PartitionKey(asset, c.SinkShard).String()
}

// ShardAddress returns the hot address of a partition ID.
func (c *Config) ShardAddress(partitionID string) (common.Address, int, error) {
	k, err := partition.Parse(partitionID)
	if err != nil {
		return common.Address{}, 0, err
	}
	if k.Chain != c.Chain {
		return common.Address{}, 0, fmt.Errorf("custody: unknown partition %q", partitionID)
	}
	if k.Shard >= len(c.HotShards) { // a shard of the registry (shardreg.go) continues the numbering
		if r, ok := c.regShardAt(k.Shard); ok {
			return r.Address, k.Shard, nil
		}
		return common.Address{}, 0, fmt.Errorf("custody: unknown partition %q", partitionID)
	}
	return c.HotShards[k.Shard], k.Shard, nil
}

// ShardAddressOf is the hot address of a partition's shard in the form the family's chain cell takes, and the shard's index.
func (c *Config) ShardAddressOf(partitionID string) (string, int, error) {
	switch c.Family {
	case FamilySOL:
		i, err := c.ShardIndex(partitionID)
		if err != nil {
			return "", 0, err
		}
		return c.SOLHot[i], i, nil
	case FamilyBTC:
		i, err := c.ShardIndex(partitionID)
		if err != nil {
			return "", 0, err
		}
		a, err := c.BTCShardAddress(partitionID)
		return a, i, err
	}
	a, i, err := c.ShardAddress(partitionID)
	return a.Hex(), i, err
}

// NativeReserve is the native balance a hot shard needs to pay the fee of a token transaction, and what a rebalance or refill of a token checks.
func (c *Config) NativeReserve() *big.Int {
	if c.Family == FamilySOL {
		// the worst-case priority fee and the base fee of two signatures, plus the rent of a token account the transaction may open
		fee := new(big.Int).Mul(new(big.Int).SetUint64(uint64(c.SOL.ComputeUnitLimit)), new(big.Int).SetUint64(c.SOL.MaxMicroLamports))
		fee.Div(fee, big.NewInt(1_000_000))
		return fee.Add(fee, big.NewInt(10_000+2_039_280))
	}
	return c.EVM.MaxTxFeeWei
}

// Required returns the approvals an amount of asset needs and whether the
// automated key may supply them.
func (c *Config) Required(asset string, amount *big.Int) (n int, auto bool) {
	for _, t := range c.Tiers[asset] {
		if amount.Cmp(t.Min) >= 0 {
			n, auto = t.Approvals, t.Auto
		}
	}
	return n, auto
}

func (c *Config) buildCold(cf ColdFile, hot map[string]common.Address) error {
	var err error
	if c.ColdPlanInterval, err = dur("cold plan_interval", cf.PlanInterval, 5*time.Second); err != nil {
		return err
	}
	if c.DrainWindow, err = dur("cold drain window", cf.Drain.Window, 10*time.Minute); err != nil {
		return err
	}
	if c.DrainRetryAfter, err = dur("cold drain retry_after", cf.Drain.RetryAfter, time.Minute); err != nil {
		return err
	}
	c.RefillTokenGas = cf.Refill.TokenGas
	if c.RefillTokenGas == 0 {
		c.RefillTokenGas = 90000
	}
	if c.RefillStuckAfter, err = dur("cold refill stuck_after", cf.Refill.StuckAfter, 30*time.Minute); err != nil {
		return err
	}
	if c.RefillRequestTTL, err = dur("cold refill request_ttl", cf.Refill.RequestTTL, 24*time.Hour); err != nil {
		return err
	}
	if c.RefillPoll, err = dur("cold refill poll", cf.Refill.Poll, 15*time.Second); err != nil {
		return err
	}
	if len(cf.Addresses) == 0 && len(cf.Limits) == 0 && len(cf.ShardLimits) == 0 {
		return nil
	}
	if c.Family == FamilySOL {
		// One cold key per pool: its address owns the pool's SOL and its token accounts. The signing zone pins the same addresses.
		c.SOL.ColdAddresses = map[string]string{}
		for pool, a := range cf.Addresses {
			raw, err := sol.ParseAddress(a)
			if err != nil {
				return fmt.Errorf("custody: config: cold address of pool %q: %w", pool, err)
			}
			for _, h := range c.SOLHot {
				if h == a {
					return fmt.Errorf("custody: config: the cold address of pool %q is a hot shard", pool)
				}
			}
			c.SOL.ColdAddresses[pool] = sol.Address(raw)
		}
	} else if c.Family == FamilyBTC {
		c.BTC.ColdAddresses = map[string]string{}
		for k, a := range cf.Addresses {
			c.BTC.ColdAddresses[k] = a
		}
		if err := c.BTC.Validate(); err != nil { // the cold addresses belong to the network and are not hot shards
			return fmt.Errorf("custody: config: %w", err)
		}
	} else {
		c.EVM.ColdAddresses = map[string]common.Address{}
		for k, a := range cf.Addresses {
			if !common.IsHexAddress(a) {
				return fmt.Errorf("custody: config: cold address %q is not an address", k)
			}
			c.EVM.ColdAddresses[k] = common.HexToAddress(a)
		}
	}
	if err := c.buildRetiring(cf); err != nil {
		return err
	}
	parse := func(where string, lf LimitFile) (HotLimits, error) {
		var l HotLimits
		var err error
		if l.Low, err = amount(where+" low", orZero(lf.Low)); err != nil {
			return l, err
		}
		if l.High, err = amount(where+" high", lf.High); err != nil {
			return l, err
		}
		if l.High.Sign() == 0 || l.High.Cmp(l.Low) <= 0 {
			return l, fmt.Errorf("custody: config: %s: need 0 <= low < high", where)
		}
		if lf.Target == "" {
			l.Target = new(big.Int).Rsh(new(big.Int).Add(l.Low, l.High), 1)
		} else if l.Target, err = amount(where+" target", lf.Target); err != nil {
			return l, err
		}
		if l.Target.Cmp(l.Low) < 0 || l.Target.Cmp(l.High) >= 0 {
			return l, fmt.Errorf("custody: config: %s: need low <= target < high", where)
		}
		return l, nil
	}
	c.ColdLimits = map[string]HotLimits{}
	for _, sym := range c.AssetList {
		for i := 0; i < c.shardCount(); i++ {
			if c.GateShard(i) {
				// A move to cold spends from the hot shard, and only a Gate credential spends from a Gate shard: no limits there.
				if _, ok := cf.ShardLimits[fmt.Sprintf("%s/%d", sym, i)]; ok {
					return fmt.Errorf("custody: config: cold shard_limits %s/%d: shard %d is Gate's (only Gate spends from it)", sym, i, i)
				}
				continue
			}
			lf, ok := cf.ShardLimits[fmt.Sprintf("%s/%d", sym, i)]
			if !ok {
				if lf, ok = cf.Limits[sym]; !ok {
					continue
				}
			}
			p := c.PartitionKey(sym, i).String()
			if c.ColdLimits[p], err = parse("cold limits of "+p, lf); err != nil {
				return err
			}
			if _, err := c.ColdAddressOf(p, sym); err != nil {
				return fmt.Errorf("custody: config: %s has limits but no cold address: %w", p, err)
			}
		}
	}
	for k := range cf.Limits {
		if _, ok := c.Assets[k]; !ok {
			return fmt.Errorf("custody: config: cold limits for unknown asset %q", k)
		}
	}
	_ = hot
	return nil
}

// GateShard reports whether hot shard i is Gate-governed: a wallet of the gate section pays from it. The signing zone governs the whole shard, every
// asset, so only a request with a Gate credential spends from it: Vault's own flows (withdrawals, sweeps, rebalances, moves to cold) never use it.
func (c *Config) GateShard(i int) bool {
	if c.gateShards[i] {
		return true
	}
	if r, ok := c.regShardAt(i); ok { // a registry shard of use gate is Gate's (the zone governs it: V14a shardUseRule)
		return r.Use == "gate"
	}
	return false
}

// checkGateShards refuses a configuration whose own flows would need a Gate shard: the sweep destination, or no shard left for Vault.
func (c *Config) checkGateShards() error {
	if len(c.gateShards) == 0 {
		return nil
	}
	if len(c.gateShards) >= c.shardCount() {
		return errors.New("custody: config: every hot shard is Gate's: Vault needs at least one hot shard of its own to pay from")
	}
	if c.GateShard(c.SinkShard) {
		return fmt.Errorf("custody: config: sweep_destination is hot shard %d, which is Gate's (only Gate spends from it)", c.SinkShard)
	}
	return nil
}

// checkShardFitsGate is the rules of a Gate wallet on hot shard i that the config enforces for its own gate section, for a wallet that arrives later (the registry):
// the shard must not be one Vault itself uses. `have` are the partitions of the wallets the registry already holds. It refuses the sweep sink, a shard with cold limits or
// rebalance targets, and a registration that would leave Vault fewer shards than its config needs (one to pay from; two when rebalance is configured).
func (c *Config) checkShardFitsGate(i int, have []string) error {
	if i == c.SinkShard {
		return fmt.Errorf("shard %d is the sweep destination: only Gate would spend from a Gate shard", i)
	}
	for p := range c.ColdLimits {
		if k, err := partition.Parse(p); err == nil && k.Shard == i {
			return fmt.Errorf("shard %d has cold limits in the config (%s): Vault moves funds from it", i, p)
		}
	}
	for p := range c.RebalanceTargets {
		if k, err := partition.Parse(p); err == nil && k.Shard == i {
			return fmt.Errorf("shard %d has a rebalance target in the config (%s): Vault moves funds into and out of it", i, p)
		}
	}
	gate := map[int]bool{i: true}
	for sh := range c.gateShards {
		gate[sh] = true
	}
	for _, p := range have {
		if k, err := partition.Parse(p); err == nil {
			gate[k.Shard] = true
		}
	}
	own := c.shardCount() - len(gate)
	if own < 1 {
		return errors.New("every hot shard would be Gate's: Vault needs at least one hot shard of its own to pay from")
	}
	if len(c.RebalanceTargets) > 0 && own < 2 {
		return errors.New("rebalance is configured and needs at least two hot shards that are not Gate's")
	}
	return nil
}

func (c *Config) shardCount() int {
	if c.Family == FamilyBTC {
		return len(c.BTC.HotShards)
	}
	if c.Family == FamilySOL {
		return len(c.SOLHot)
	}
	return len(c.HotShards) + len(c.regShards())
}

// ShardIndex is the shard of a partition ID of this chain, for any family.
func (c *Config) ShardIndex(partitionID string) (int, error) {
	k, err := partition.Parse(partitionID)
	if err != nil {
		return 0, err
	}
	if k.Chain != c.Chain || k.Shard >= c.shardCount() {
		return 0, fmt.Errorf("custody: unknown partition %q", partitionID)
	}
	return k.Shard, nil
}

// buildRebalance validates the targets. Every shard of an asset needs one (a partial list would starve the shards left out), there
// must be a second shard to move to, and with cold limits the target must lie in low <= target <= cold target, which is what keeps
// a rebalance and a move to cold from undoing each other.
func (c *Config) buildRebalance(rf RebalanceFile) error {
	if len(rf.Targets) == 0 {
		return nil
	}
	if c.shardCount() < 2 {
		return errors.New("custody: config: rebalance targets need at least two hot shards")
	}
	if c.shardCount()-len(c.gateShards) < 2 {
		return errors.New("custody: config: rebalance targets need at least two hot shards that are not Gate's")
	}
	c.RebalanceTargets = map[string]*big.Int{}
	for k, v := range rf.Targets {
		sym, shard, hasShard := strings.Cut(k, "/")
		if _, ok := c.Assets[sym]; !ok {
			return fmt.Errorf("custody: config: rebalance target for unknown asset %q", k)
		}
		if hasShard {
			i, err := strconv.Atoi(shard)
			if err != nil || i < 0 || i >= c.shardCount() {
				return fmt.Errorf("custody: config: rebalance target %q: shard must be 0..%d", k, c.shardCount()-1)
			}
			if c.GateShard(i) {
				return fmt.Errorf("custody: config: rebalance target %q: shard %d is Gate's (only Gate spends from it)", k, i)
			}
		}
		if _, err := amount("rebalance target "+k, v); err != nil {
			return err
		}
	}
	for _, sym := range c.AssetList {
		_, all := rf.Targets[sym]
		anyShard := false
		for i := 0; i < c.shardCount(); i++ {
			if _, ok := rf.Targets[fmt.Sprintf("%s/%d", sym, i)]; ok {
				anyShard = true
			}
		}
		for i := 0; i < c.shardCount(); i++ {
			if c.GateShard(i) {
				continue // never a source or a destination of a rebalance
			}
			v, ok := rf.Targets[fmt.Sprintf("%s/%d", sym, i)]
			if !ok {
				v, ok = rf.Targets[sym]
			}
			if !ok {
				if all || anyShard {
					return fmt.Errorf("custody: config: rebalance: %s has no target for shard %d", sym, i)
				}
				continue
			}
			t, _ := amount("rebalance target", v)
			p := c.PartitionKey(sym, i).String()
			if lim, ok := c.ColdLimits[p]; ok && (t.Cmp(lim.Low) < 0 || t.Cmp(lim.Target) > 0) {
				return fmt.Errorf("custody: config: rebalance target %s of %s must lie between its cold low-water mark %s and its cold target %s",
					t, p, lim.Low, lim.Target)
			}
			c.RebalanceTargets[p] = t
		}
	}
	return nil
}

// BatchingOf returns the batching settings of a hot partition (the zero value, off, when it has none).
func (c *Config) BatchingOf(partitionID string) Batching { return c.Batch[partitionID] }

// buildRetiring reads cold.retiring: each key must be a configured cold address key, and its old address a valid address of the family that is neither
// the new cold address nor a hot shard.
func (c *Config) buildRetiring(cf ColdFile) error {
	c.ColdRetiring = map[string]string{}
	for k, old := range cf.Retiring {
		cur, ok := cf.Addresses[k]
		if !ok {
			return fmt.Errorf("custody: config: cold.retiring has key %q, which is not in cold.addresses", k)
		}
		var canon, curCanon string
		switch c.Family {
		case FamilySOL:
			raw, err := sol.ParseAddress(old)
			if err != nil {
				return fmt.Errorf("custody: config: retiring cold address of %q: %w", k, err)
			}
			canon, curCanon = sol.Address(raw), cur
			for _, h := range c.SOLHot {
				if h == canon {
					return fmt.Errorf("custody: config: the retiring cold address of %q is a hot shard", k)
				}
			}
		case FamilyBTC:
			var err error
			if canon, err = btc.CanonicalAddress(c.BTC.Network, old); err != nil {
				return fmt.Errorf("custody: config: retiring cold address of %q: %w", k, err)
			}
			if curCanon, err = btc.CanonicalAddress(c.BTC.Network, cur); err != nil {
				return err
			}
		default:
			if !common.IsHexAddress(old) {
				return fmt.Errorf("custody: config: retiring cold address of %q is not an address", k)
			}
			canon, curCanon = common.HexToAddress(old).Hex(), common.HexToAddress(cur).Hex()
		}
		if strings.EqualFold(canon, curCanon) {
			return fmt.Errorf("custody: config: the retiring cold address of %q is the new one", k)
		}
		c.ColdRetiring[k] = canon
	}
	if c.Family == FamilyBTC && len(c.ColdRetiring) > 0 {
		c.BTC.ColdRetiring = c.ColdRetiring
		if err := c.BTC.Validate(); err != nil {
			return fmt.Errorf("custody: config: %w", err)
		}
	}
	return nil
}
