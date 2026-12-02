package custody

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"time"

	"github.com/ws4charlie/quorum-vault/internal/chain"
)

// The console's wallet list (GET /console/v1/wallets) shows the balance of every hot, Gate and cold address. The chain is read here, in the worker, on a
// timer, and written to wallet_balances; the core only reads that table, so a page never waits for the node.

// ColdWallet is one configured cold address.
type ColdWallet struct {
	Pool     string
	Address  string
	Retiring bool // the old address of a cold key that is being replaced (it stays until it is empty)
}

// ColdWallets lists the configured cold addresses (and the retiring ones) of any family, once each, by address.
func (c *Config) ColdWallets() []ColdWallet {
	byAddr := map[string]ColdWallet{}
	add := func(key, addr string, retiring bool) {
		if addr == "" {
			return
		}
		pool, _, _ := strings.Cut(key, "/")
		if old, ok := byAddr[addr]; ok && !old.Retiring {
			return
		}
		byAddr[addr] = ColdWallet{Pool: pool, Address: addr, Retiring: retiring}
	}
	for k, a := range c.EVM.ColdAddresses {
		add(k, a.Hex(), false)
	}
	for k, a := range c.SOL.ColdAddresses {
		add(k, a, false)
	}
	for k, a := range c.BTC.ColdAddresses {
		add(k, a, false)
	}
	for k, a := range c.ColdRetiring {
		add(k, a, true)
	}
	out := make([]ColdWallet, 0, len(byAddr))
	for _, w := range byAddr {
		out = append(out, w)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Address < out[j].Address })
	return out
}

func (c *Config) buildWalletAlerts(fs []WalletAlertFile) error {
	cold := map[string]bool{}
	for _, w := range c.ColdWallets() {
		cold[w.Address] = true
	}
	hot := map[string]bool{}
	for i := 0; i < c.shardCount(); i++ {
		hot[string(c.shardIDOf(i))] = true
	}
	seen := map[string]bool{}
	for _, f := range fs {
		if (f.Shard == "") == (f.Address == "") {
			return errors.New("custody: config: wallet_alerts: name a shard or an address, not both and not neither")
		}
		if _, ok := c.Assets[f.Asset]; !ok {
			return fmt.Errorf("custody: config: wallet_alerts: %q is not a configured asset", f.Asset)
		}
		below, err := amount("wallet_alerts below", f.Below)
		if err != nil {
			return err
		}
		a := WalletAlert{Shard: f.Shard, Address: f.Address, Asset: f.Asset, Below: below}
		switch {
		case f.Shard != "" && !hot[f.Shard]:
			return fmt.Errorf("custody: config: wallet_alerts: %q is not a hot shard of this chain", f.Shard)
		case f.Address != "" && !cold[f.Address]:
			return fmt.Errorf("custody: config: wallet_alerts: %q is not a configured cold address", f.Address)
		}
		if k := f.Shard + "|" + f.Address + "|" + f.Asset; seen[k] {
			return fmt.Errorf("custody: config: wallet_alerts: two thresholds for %s %s", f.Shard+f.Address, f.Asset)
		} else {
			seen[k] = true
		}
		c.WalletAlerts = append(c.WalletAlerts, a)
	}
	return nil
}

// walletAddresses is every address the wallet list shows: all generations of every shard except candidates (they hold nothing yet), and the cold addresses.
func (s *Service) walletAddresses(ctx context.Context) ([]string, error) {
	rows, err := s.Pool.Query(ctx, `SELECT DISTINCT address FROM keysets WHERE state <> 'candidate'`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	set := map[string]bool{}
	for rows.Next() {
		var a string
		if err := rows.Scan(&a); err != nil {
			return nil, err
		}
		set[a] = true
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for _, w := range s.Cfg.ColdWallets() {
		set[w.Address] = true
	}
	out := make([]string, 0, len(set))
	for a := range set {
		out = append(out, a)
	}
	sort.Strings(out)
	return out, nil
}

// PollWalletBalances reads the balance of every configured asset at every wallet address at the safe head and stores it. An address that cannot be
// read keeps its old row (its as_of_block shows how old it is); the first error is returned after the rest were tried.
func (s *Service) PollWalletBalances(ctx context.Context) error {
	if s.Reader == nil {
		return errors.New("no chain reader")
	}
	addrs, err := s.walletAddresses(ctx)
	if err != nil {
		return err
	}
	h, err := s.Reader.SafeHead(ctx)
	if err != nil {
		return err
	}
	var first error
	for _, a := range addrs {
		for _, sym := range s.Cfg.AssetList {
			b, err := s.Reader.Balance(ctx, a, sym, h)
			if err != nil {
				if errors.Is(err, chain.ErrNotSupported) {
					return errors.New("this chain cell cannot read balances")
				}
				if first == nil {
					first = fmt.Errorf("balance of %s at %s: %w", sym, a, err)
				}
				continue
			}
			if _, err := s.Pool.Exec(ctx, `INSERT INTO wallet_balances (address, asset, amount, as_of_block, polled_at) VALUES ($1, $2, $3::numeric, $4, now())
				ON CONFLICT (address, asset) DO UPDATE SET amount = EXCLUDED.amount, as_of_block = EXCLUDED.as_of_block, polled_at = EXCLUDED.polled_at`,
				a, sym, b.String(), int64(h)); err != nil {
				return err
			}
		}
	}
	return first
}

// RunWalletBalances polls every interval until ctx ends. A failure is logged and the next round tries again; the cache keeps its old rows meanwhile.
func (s *Service) RunWalletBalances(ctx context.Context, every time.Duration, log *slog.Logger) {
	if every <= 0 {
		return
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		if err := s.PollWalletBalances(ctx); err != nil && ctx.Err() == nil {
			log.Warn("wallet balance poll failed; the cache keeps its last values", "error", err.Error())
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
