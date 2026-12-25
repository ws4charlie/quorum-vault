// Package chaincheck is the zone chain check (design VB §2, VB4): before a signing party claims a Bitcoin outpoint it asks its OWN wallet-free
// bitcoind whether the output exists unspent in a block, with the pinned value and script and enough confirmations. Each party (gateway, cosigner-b,
// cosigner-c) has its own node; no node is shared, the same trust split as the parties themselves.
//
// VB4a shipped the check, the per-party node client, the config and the observe plumbing; VB4b hooks it into the decider before the first claim of
// an outpoint (gateway.Decider, chaincheck_hook.go) and adds mode enforce. In mode observe the check only logs and counts (qv_zone_chain_check_*);
// in mode enforce a mismatch refuses the digest and a node that cannot answer is a retryable refusal.
// Runbook: docs/runbooks/btc-zone-chain-check.md.
package chaincheck

import (
	"errors"
	"fmt"
	"net/url"
	"time"
)

// Mode is how a party uses the check.
type Mode string

const (
	// ModeOff: no check, no node (the default).
	ModeOff Mode = "off"
	// ModeObserve: the check runs and is logged and counted, and never refuses.
	ModeObserve Mode = "observe"
	// ModeEnforce: a mismatch refuses the digest (not retryable); a node that cannot answer refuses it as retryable, with an ALERT.
	ModeEnforce Mode = "enforce"
)

// Modes is every mode, in the order the mode metric lists them.
var Modes = []Mode{ModeOff, ModeObserve, ModeEnforce}

// DefaultTimeout bounds one call to the party's node when the config names none.
const DefaultTimeout = 5 * time.Second

// DefaultBudget bounds the whole check of one job (every call to the node it makes) when the config names none. MaxBudget is the most a config may
// set. The gateway's config check also keeps the budget below half the sign timeout (gateway.ParseConfig): a cosigner runs the check inside party A's
// signing call, which the sign timeout bounds.
const (
	DefaultBudget = 10 * time.Second
	MaxBudget     = time.Minute
)

// DefaultLagGrace is how long missing and too_few_confirmations stay retryable for one outpoint when the config names no lag_grace: about two block
// intervals, the time a party's node one block behind needs to catch up. MaxLagGrace is the most a config may set; the gateway's config check also keeps it
// at most max_intent_age, what a job may wait (gateway.ParseConfig).
const (
	DefaultLagGrace = 20 * time.Minute
	MaxLagGrace     = 24 * time.Hour
)

// File is the config section btc_chain_check of one signing party's zone config (gateway.json, cosigner.json).
type File struct {
	// Mode is "off" (default), "observe" or "enforce".
	Mode string `json:"mode,omitempty"`
	// RPCURL is this party's own bitcoind (http or https), wallet-free.
	RPCURL string `json:"rpc_url,omitempty"`
	// RPCAuthFile holds "user:password" on one line (the format of bitcoind's .cookie, or an rpcauth user). Read at start and again whenever the node
	// answers 401 (bitcoind writes a new .cookie at every start).
	RPCAuthFile string `json:"rpc_auth_file,omitempty"`
	// AnchorMinConf (N) is the confirmations the anchor input needs; required (at least 1) when the mode is not off.
	AnchorMinConf int64 `json:"anchor_min_conf,omitempty"`
	// InputMinConf (M) is the confirmations every other input needs; default 1.
	InputMinConf int64 `json:"input_min_conf,omitempty"`
	// Timeout bounds one call to the node (Go duration, default 5s).
	Timeout string `json:"timeout,omitempty"`
	// Budget bounds the whole check of one job, every call it makes (Go duration, default 10s, at least the timeout, at most 1m). A check that
	// runs out of it is chain_unavailable for the inputs not yet answered.
	Budget string `json:"budget,omitempty"`
	// LagGrace is how long, from the first time this party's node answered missing or too_few_confirmations for an outpoint, those answers are a
	// retry and not a refusal (Go duration, default 20m, "0s" final at once, at most 24h and at most max_intent_age). A node one block behind gives
	// exactly these two for a good coin. value_mismatch and script_mismatch are final at once.
	LagGrace string `json:"lag_grace,omitempty"`
}

// Config is the validated section.
type Config struct {
	Mode          Mode
	RPCURL        string
	RPCAuthFile   string
	AnchorMinConf int64
	InputMinConf  int64
	Timeout       time.Duration
	Budget        time.Duration
	LagGrace      time.Duration
	// Network is the node's chain as getblockchaininfo names it (main, test, testnet4, signet, regtest), set from the zone's Bitcoin chain
	// (gateway.ParseConfig, NodeChain). "" asks for no comparison (tests).
	Network string
}

// NodeChain maps the zone's Bitcoin network name (gateway BTCFile.network) to the chain bitcoind reports in getblockchaininfo.
func NodeChain(network string) (string, error) {
	switch network {
	case "mainnet":
		return "main", nil
	case "testnet3":
		return "test", nil
	case "testnet4", "signet", "regtest":
		return network, nil
	}
	return "", fmt.Errorf("btc_chain_check: zone network %q has no bitcoind chain name", network)
}

// Build validates the section; nil (no section) is mode off.
func (f *File) Build() (Config, error) {
	if f == nil {
		return Config{Mode: ModeOff}, nil
	}
	c := Config{Mode: Mode(f.Mode), RPCURL: f.RPCURL, RPCAuthFile: f.RPCAuthFile, AnchorMinConf: f.AnchorMinConf, InputMinConf: f.InputMinConf, Timeout: DefaultTimeout, Budget: DefaultBudget, LagGrace: DefaultLagGrace}
	switch c.Mode {
	case "", ModeOff:
		c.Mode = ModeOff
		return c, nil
	case ModeObserve, ModeEnforce:
	default:
		return Config{}, fmt.Errorf("btc_chain_check: mode %q: want \"off\", \"observe\" or \"enforce\"", f.Mode)
	}
	u, err := url.Parse(f.RPCURL)
	if f.RPCURL == "" || err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return Config{}, fmt.Errorf("btc_chain_check: rpc_url %q: want this party's own bitcoind as an http(s) URL", f.RPCURL)
	}
	if u.User != nil {
		return Config{}, errors.New("btc_chain_check: rpc_url must not carry credentials: put them in rpc_auth_file")
	}
	if f.RPCAuthFile == "" {
		return Config{}, errors.New("btc_chain_check: rpc_auth_file is required")
	}
	if f.AnchorMinConf < 1 {
		return Config{}, fmt.Errorf("btc_chain_check: anchor_min_conf %d: required, at least 1", f.AnchorMinConf)
	}
	switch {
	case f.InputMinConf == 0:
		c.InputMinConf = 1
	case f.InputMinConf < 0:
		return Config{}, fmt.Errorf("btc_chain_check: input_min_conf %d: at least 1", f.InputMinConf)
	}
	if f.Timeout != "" {
		d, err := time.ParseDuration(f.Timeout)
		if err != nil || d <= 0 || d > time.Minute {
			return Config{}, fmt.Errorf("btc_chain_check: timeout %q: want a Go duration above 0 and at most 1m", f.Timeout)
		}
		c.Timeout = d
	}
	if f.Budget != "" {
		d, err := time.ParseDuration(f.Budget)
		if err != nil || d <= 0 || d > MaxBudget {
			return Config{}, fmt.Errorf("btc_chain_check: budget %q: want a Go duration above 0 and at most %s", f.Budget, MaxBudget)
		}
		c.Budget = d
	}
	if f.LagGrace != "" {
		d, err := time.ParseDuration(f.LagGrace)
		if err != nil || d < 0 || d > MaxLagGrace {
			return Config{}, fmt.Errorf("btc_chain_check: lag_grace %q: want a Go duration from 0 to %s", f.LagGrace, MaxLagGrace)
		}
		c.LagGrace = d
	}
	if c.Budget < c.Timeout {
		return Config{}, fmt.Errorf("btc_chain_check: budget %s is below the timeout %s of one call", c.Budget, c.Timeout)
	}
	return c, nil
}

// String is the config for the start-up log line: never the credentials (the auth file's path only).
func (c Config) String() string {
	if c.Mode == ModeOff {
		return "mode=off"
	}
	return fmt.Sprintf("mode=%s rpc_url=%s network=%s anchor_min_conf=%d input_min_conf=%d timeout=%s budget=%s lag_grace=%s", c.Mode, c.RPCURL, c.Network,
		c.AnchorMinConf, c.InputMinConf, c.Timeout, c.Budget, c.LagGrace)
}
