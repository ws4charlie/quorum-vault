package chaincheck

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/ws4charlie/quorum-vault/internal/chain/btc"
)

// Node is what the check asks a party's bitcoind. *Client is the real one; tests use fakes.
type Node interface {
	// TxOut is gettxout(txid, vout, include_mempool=false): nil with a nil error when the node has no unspent output there in a block.
	TxOut(ctx context.Context, txid string, vout uint32) (*TxOut, error)
	// ChainInfo is getblockchaininfo.
	ChainInfo(ctx context.Context) (ChainInfo, error)
}

// TxOut is an unspent output as the node reports it.
type TxOut struct {
	Confirmations int64
	ValueSats     uint64
	Script        []byte
}

// ChainInfo is the part of getblockchaininfo the check reads.
type ChainInfo struct {
	Chain                string `json:"chain"`
	Blocks               int64  `json:"blocks"`
	Headers              int64  `json:"headers"`
	InitialBlockDownload bool   `json:"initialblockdownload"`
}

// Client is a small JSON-RPC client of one party's own wallet-free bitcoind: gettxout and getblockchaininfo only.
type Client struct {
	url, user, pass string
	hc              *http.Client
	id              atomic.Int64
}

// NewClient reads the auth file of c and returns the client of c's node. The file must not be writable by group or readable by others (0600 or
// 0440/0640 for a chart's fsGroup mount, as the zone's other secret files).
func NewClient(c Config) (*Client, error) {
	fi, err := os.Stat(c.RPCAuthFile)
	if err != nil {
		return nil, fmt.Errorf("btc_chain_check: rpc_auth_file: %w", err)
	}
	if m := fi.Mode().Perm(); m&0o027 != 0 {
		return nil, fmt.Errorf("btc_chain_check: rpc_auth_file %s has mode %04o: refused (a group write bit or any world bit); use 0600 or 0440", c.RPCAuthFile, m)
	}
	b, err := os.ReadFile(c.RPCAuthFile)
	if err != nil {
		return nil, fmt.Errorf("btc_chain_check: rpc_auth_file: %w", err)
	}
	user, pass, ok := strings.Cut(strings.TrimSpace(string(b)), ":")
	if !ok || user == "" || pass == "" || strings.ContainsAny(pass, "\r\n") {
		return nil, fmt.Errorf("btc_chain_check: rpc_auth_file %s: want one line user:password", c.RPCAuthFile)
	}
	t := c.Timeout
	if t <= 0 {
		t = DefaultTimeout
	}
	return &Client{url: c.RPCURL, user: user, pass: pass, hc: &http.Client{Timeout: t}}, nil
}

// rpcError is an error answer of the node.
type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (c *Client) call(ctx context.Context, out any, method string, params ...any) error {
	if params == nil {
		params = []any{}
	}
	body, err := json.Marshal(map[string]any{"jsonrpc": "1.0", "id": c.id.Add(1), "method": method, "params": params})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.SetBasicAuth(c.user, c.pass)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.hc.Do(req)
	if err != nil {
		return fmt.Errorf("%s: %w", method, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("%s: %w", method, err)
	}
	var env struct {
		Result json.RawMessage `json:"result"`
		Error  *rpcError       `json:"error"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return fmt.Errorf("%s: HTTP %d: %.120s", method, resp.StatusCode, raw)
	}
	if env.Error != nil {
		return fmt.Errorf("%s: %s (%d)", method, env.Error.Message, env.Error.Code)
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(env.Result, out)
}

// TxOut implements Node.
func (c *Client) TxOut(ctx context.Context, txid string, vout uint32) (*TxOut, error) {
	var raw json.RawMessage
	if err := c.call(ctx, &raw, "gettxout", txid, vout, false); err != nil {
		return nil, err
	}
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil
	}
	var r struct {
		Confirmations int64       `json:"confirmations"`
		Value         json.Number `json:"value"`
		ScriptPubKey  struct {
			Hex string `json:"hex"`
		} `json:"scriptPubKey"`
	}
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, fmt.Errorf("gettxout: %w", err)
	}
	v, err := btc.Sats(r.Value.String())
	if err != nil || !v.IsUint64() {
		return nil, fmt.Errorf("gettxout: value %q", r.Value)
	}
	script, err := hex.DecodeString(r.ScriptPubKey.Hex)
	if err != nil {
		return nil, fmt.Errorf("gettxout: script: %w", err)
	}
	return &TxOut{Confirmations: r.Confirmations, ValueSats: v.Uint64(), Script: script}, nil
}

// ChainInfo implements Node.
func (c *Client) ChainInfo(ctx context.Context) (ChainInfo, error) {
	var ci ChainInfo
	err := c.call(ctx, &ci, "getblockchaininfo")
	return ci, err
}

// withTimeout bounds ctx by d (no bound when d is not positive).
func withTimeout(ctx context.Context, d time.Duration) (context.Context, context.CancelFunc) {
	if d <= 0 {
		return context.WithCancel(ctx)
	}
	return context.WithTimeout(ctx, d)
}
