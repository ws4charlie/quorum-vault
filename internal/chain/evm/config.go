// Package evm is the EVM chain cell behind chain.Adapter and chain.TxVerifier:
// key-less CREATE2 deposit addresses (forwarders), deposit scanning, sweeps
// through the factory, a persisted nonce manager, and offline verification.
// It never holds a key; signatures come back through the sign-job path.
package evm

import (
	"errors"
	"fmt"
	"math/big"
	"strings"

	"github.com/ethereum/go-ethereum/common"

	"github.com/ws4charlie/quorum-vault/internal/partition"
)

// Defaults.
const (
	DefaultNativeAsset    = "ETH"
	DefaultFeeBumpPercent = 15
	DefaultStuckAfter     = 50
)

// Token is a configured ERC-20.
type Token struct {
	Address  common.Address
	Decimals uint8
}

// Config configures one EVM chain cell. The same code serves several chains;
// Chain is a config value, not a constant.
type Config struct {
	Chain            string // e.g. "eth-sepolia"; stored in deposit_addresses.chain
	ChainID          uint64
	RPCURL           string // not needed by the Verifier
	Confirmations    uint64 // blocks on top of a block before it counts as final
	Factory          common.Address
	SweepDestination common.Address
	HotAddresses     map[string]common.Address // partition ID -> hot address
	// HotSenders, when it has an entry for a partition, lists every address that may send transactions for it (every generation of its shard's key:
	// the signing zone sets it per decision from its keyset view, docs/runbooks/key-replacement.md). Without an entry the partition's HotAddresses
	// entry is the only sender. Which of these senders may do WHAT is the zone's state rule (internal/gateway/keysets.go), not the verifier's.
	HotSenders map[string][]common.Address
	// ColdAddresses is where hot-to-cold moves go, per pool and asset class: key "<pool>/native" or "<pool>/token". The
	// verifier accepts a "to-cold" intent only when its destination is exactly this address. It lives in signing-zone
	// config, so the business side cannot change it.
	ColdAddresses map[string]common.Address
	Assets        map[string]Token // symbol -> token (the native asset is implicit)
	// X402 lists the tokens the hot wallet may sign EIP-3009 authorizations for (kind "eip3009", eip3009.go), by asset symbol; each must be in Assets.
	X402             map[string]X402Token
	NativeAsset      string // default "ETH"
	FeeBumpPercent   uint64 // replacement bump, default 15
	StuckAfterBlocks uint64 // default 50
	// MaxTxFeeWei caps gas x max_fee_per_gas of every transaction. Required: the
	// hot wallet pays it and it is not part of the intent.
	MaxTxFeeWei *big.Int
	// L1Fee says whether the chain's receipts carry an OP-stack L1 data fee (receiptfee.go). Empty: DefaultL1FeeMode(ChainID).
	L1Fee L1FeeMode
	// LogChunkBlocks is the block span of one eth_getLogs call, 1 to MaxLogChunkBlocks; 0 means DefaultLogChunkBlocks. RPC providers limit it (some free
	// plans to 10 blocks); a smaller span costs more calls and finds the same events.
	LogChunkBlocks uint64
}

// The bounds of Config.LogChunkBlocks.
const (
	DefaultLogChunkBlocks = 2000
	MaxLogChunkBlocks     = 10000
)

// LogChunk is the block span of one eth_getLogs call.
func (c Config) LogChunk() uint64 {
	if c.LogChunkBlocks == 0 {
		return DefaultLogChunkBlocks
	}
	return c.LogChunkBlocks
}

// ErrUnknownAsset is returned for an asset that is neither native nor configured.
var ErrUnknownAsset = errors.New("evm: unknown asset")

// withDefaults returns a copy with zero values replaced by defaults.
func (c Config) withDefaults() Config {
	if c.NativeAsset == "" {
		c.NativeAsset = DefaultNativeAsset
	}
	if c.FeeBumpPercent == 0 {
		c.FeeBumpPercent = DefaultFeeBumpPercent
	}
	if c.StuckAfterBlocks == 0 {
		c.StuckAfterBlocks = DefaultStuckAfter
	}
	return c
}

// validate checks everything the Verifier needs (no RPC URL).
func (c Config) validate() error {
	switch {
	case strings.TrimSpace(c.Chain) == "" || strings.Contains(c.Chain, ":"):
		return errors.New("evm: config: chain name must be non-empty and contain no ':'")
	case c.MaxTxFeeWei == nil || c.MaxTxFeeWei.Sign() <= 0:
		return errors.New("evm: config: MaxTxFeeWei is required and must be > 0")
	case c.ChainID == 0:
		return errors.New("evm: config: chain id must be > 0")
	case c.L1Fee != "" && c.L1Fee != L1FeeRequired && c.L1Fee != L1FeeNone:
		return fmt.Errorf("evm: config: l1 fee mode %q is not %q or %q", c.L1Fee, L1FeeRequired, L1FeeNone)
	case c.LogChunkBlocks > MaxLogChunkBlocks:
		return fmt.Errorf("evm: config: log chunk of %d blocks: want 1 to %d", c.LogChunkBlocks, MaxLogChunkBlocks)
	case c.Factory == (common.Address{}):
		return errors.New("evm: config: factory address is required")
	case c.SweepDestination == (common.Address{}):
		return errors.New("evm: config: sweep destination is required")
	}
	for p, a := range c.HotAddresses {
		if p == "" || a == (common.Address{}) {
			return fmt.Errorf("evm: config: bad hot address entry %q", p)
		}
	}
	for s, t := range c.Assets {
		if s == "" || s == c.NativeAsset || t.Address == (common.Address{}) {
			return fmt.Errorf("evm: config: bad asset entry %q", s)
		}
	}
	if err := c.validateX402(); err != nil {
		return err
	}
	hot := map[common.Address]bool{}
	for _, a := range c.HotAddresses {
		hot[a] = true
	}
	for k, a := range c.ColdAddresses {
		i := strings.LastIndex(k, "/")
		if i <= 0 || (k[i+1:] != ClassNative && k[i+1:] != ClassToken) {
			return fmt.Errorf("evm: config: cold address key %q: want <pool>/native or <pool>/token", k)
		}
		if a == (common.Address{}) || hot[a] || a == c.Factory {
			return fmt.Errorf("evm: config: cold address %s for %q is zero, a hot address or the factory", a, k)
		}
	}
	return nil
}

// isSiblingHot reports whether addr is the configured hot address of a shard of src's pool and asset other than src's own.
func (c Config) isSiblingHot(src partition.Key, addr common.Address) bool {
	for id, a := range c.HotAddresses {
		k, err := partition.Parse(id)
		if err != nil || a != addr {
			continue
		}
		if k.Entity == src.Entity && k.Chain == src.Chain && k.Asset == src.Asset && k.Tier == src.Tier && k.Pool == src.Pool && k.Shard != src.Shard {
			return true
		}
	}
	return false
}

// Asset classes of a cold address key.
const (
	ClassNative = "native"
	ClassToken  = "token"
)

// ColdKey is the ColdAddresses key for a partition's pool and an asset.
func (c Config) ColdKey(partitionID, asset string) (string, error) {
	k, err := partition.Parse(partitionID)
	if err != nil {
		return "", err
	}
	_, native, err := c.asset(asset)
	if err != nil {
		return "", err
	}
	class := ClassToken
	if native {
		class = ClassNative
	}
	return k.Pool + "/" + class, nil
}

// ColdAddress is the configured cold address for the partition's pool and the asset.
func (c Config) ColdAddress(partitionID, asset string) (common.Address, error) {
	key, err := c.ColdKey(partitionID, asset)
	if err != nil {
		return common.Address{}, err
	}
	a, ok := c.ColdAddresses[key]
	if !ok {
		return common.Address{}, fmt.Errorf("evm: no cold address configured for %q", key)
	}
	return a, nil
}

// asset resolves a symbol: (zero Token, true) for native, else the token.
func (c Config) asset(sym string) (tok Token, native bool, err error) {
	if sym == c.NativeAsset {
		return Token{}, true, nil
	}
	t, ok := c.Assets[sym]
	if !ok {
		return Token{}, false, fmt.Errorf("%w: %q", ErrUnknownAsset, sym)
	}
	return t, false, nil
}

func (c Config) hot(partitionID string) (common.Address, error) {
	a, ok := c.HotAddresses[partitionID]
	if !ok {
		return common.Address{}, fmt.Errorf("evm: no hot address configured for partition %q", partitionID)
	}
	return a, nil
}

// senderOK reports whether from may send for the partition: one of its HotSenders, or else its HotAddresses entry.
func (c Config) senderOK(partitionID string, from common.Address) (bool, common.Address, error) {
	if list, ok := c.HotSenders[partitionID]; ok {
		for _, a := range list {
			if a == from {
				return true, from, nil
			}
		}
		if len(list) > 0 {
			return false, list[0], nil
		}
	}
	hot, err := c.hot(partitionID)
	return err == nil && from == hot, hot, err
}

// WithHot returns a Verifier that judges by another view of the hot addresses: active replaces HotAddresses (the destinations a rebalance may pay: the
// active address of each shard; a shard with none is absent) and senders replaces HotSenders. The receiver is not changed.
func (v *Verifier) WithHot(active map[string]common.Address, senders map[string][]common.Address) *Verifier {
	cfg := v.cfg
	cfg.HotAddresses, cfg.HotSenders = active, senders
	return &Verifier{cfg: cfg}
}

func (c Config) symbolOf(token common.Address) (string, bool) {
	for s, t := range c.Assets {
		if t.Address == token {
			return s, true
		}
	}
	return "", false
}

func (c Config) partitionOf(hot common.Address) string {
	best := ""
	for p, a := range c.HotAddresses {
		if a == hot && (best == "" || p < best) {
			best = p
		}
	}
	return best
}

// parseAmount accepts only canonical non-negative decimal strings: digits, no
// leading zeros (except "0" itself), no sign, no whitespace, no exponent.
func parseAmount(s string) (*big.Int, error) {
	if s == "" || len(s) > 78 {
		return nil, fmt.Errorf("evm: amount %q is not a canonical decimal", s)
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return nil, fmt.Errorf("evm: amount %q is not a canonical decimal", s)
		}
	}
	if len(s) > 1 && s[0] == '0' {
		return nil, fmt.Errorf("evm: amount %q has leading zeros", s)
	}
	n, _ := new(big.Int).SetString(s, 10)
	if n.BitLen() > 256 {
		return nil, fmt.Errorf("evm: amount %q exceeds 256 bits", s)
	}
	return n, nil
}
