// Package chaincheck is the zone chain check (design VB §2, VB4): before a signing party claims a Bitcoin outpoint it asks its OWN wallet-free
// bitcoind whether the output exists unspent in a block, with the pinned value and script and enough confirmations. Each party (gateway, cosigner-b,
// cosigner-c) has its own node; no node is shared, the same trust split as the parties themselves.
//
// VB4a ships the check, the per-party node client, the config and the observe plumbing: in mode observe the check only logs and counts
// (qv_zone_chain_check_*), it never refuses. VB4b hooks it into the decider before the first claim of an outpoint and adds mode enforce.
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
)

// DefaultTimeout bounds one call to the party's node when the config names none.
const DefaultTimeout = 5 * time.Second

// File is the config section btc_chain_check of one signing party's zone config (gateway.json, cosigner.json).
type File struct {
	// Mode is "off" (default) or "observe". "enforce" is refused until VB4b.
	Mode string `json:"mode,omitempty"`
	// RPCURL is this party's own bitcoind (http or https), wallet-free.
	RPCURL string `json:"rpc_url,omitempty"`
	// RPCAuthFile holds "user:password" on one line (the format of bitcoind's .cookie, or an rpcauth user). Read at start.
	RPCAuthFile string `json:"rpc_auth_file,omitempty"`
	// AnchorMinConf (N) is the confirmations the anchor input needs; required (at least 1) when the mode is not off.
	AnchorMinConf int64 `json:"anchor_min_conf,omitempty"`
	// InputMinConf (M) is the confirmations every other input needs; default 1.
	InputMinConf int64 `json:"input_min_conf,omitempty"`
	// Timeout bounds one call to the node (Go duration, default 5s).
	Timeout string `json:"timeout,omitempty"`
}

// Config is the validated section.
type Config struct {
	Mode          Mode
	RPCURL        string
	RPCAuthFile   string
	AnchorMinConf int64
	InputMinConf  int64
	Timeout       time.Duration
}

// Build validates the section; nil (no section) is mode off.
func (f *File) Build() (Config, error) {
	if f == nil {
		return Config{Mode: ModeOff}, nil
	}
	c := Config{Mode: Mode(f.Mode), RPCURL: f.RPCURL, RPCAuthFile: f.RPCAuthFile, AnchorMinConf: f.AnchorMinConf, InputMinConf: f.InputMinConf, Timeout: DefaultTimeout}
	switch c.Mode {
	case "", ModeOff:
		c.Mode = ModeOff
		return c, nil
	case ModeObserve:
	case "enforce":
		return Config{}, errors.New(`btc_chain_check: mode "enforce" is not accepted yet (it comes with the decider hook, VB4b); use "observe" or "off"`)
	default:
		return Config{}, fmt.Errorf("btc_chain_check: mode %q: want \"off\" or \"observe\"", f.Mode)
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
	return c, nil
}

// String is the config for the start-up log line: never the credentials (the auth file's path only).
func (c Config) String() string {
	if c.Mode == ModeOff {
		return "mode=off"
	}
	return fmt.Sprintf("mode=%s rpc_url=%s anchor_min_conf=%d input_min_conf=%d timeout=%s", c.Mode, c.RPCURL, c.AnchorMinConf, c.InputMinConf, c.Timeout)
}
