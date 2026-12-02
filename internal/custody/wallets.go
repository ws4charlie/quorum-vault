package custody

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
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
	if len(fs) == 0 {
		return nil
	}
	if !c.walletsPolled() {
		return errors.New("custody: config: wallet_alerts: balances are polled on EVM chains only")
	}
	cold := map[string]ColdWallet{} // by lower-case address (EVM addresses compare case-insensitively)
	for _, w := range c.ColdWallets() {
		cold[strings.ToLower(w.Address)] = w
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
		if below.Sign() == 0 {
			return errors.New("custody: config: wallet_alerts: below must be above 0 (nothing is below 0)")
		}
		a := WalletAlert{Shard: f.Shard, Asset: f.Asset, Below: below}
		switch {
		case f.Shard != "":
			if !hot[f.Shard] {
				return fmt.Errorf("custody: config: wallet_alerts: %q is not a hot shard of this chain", f.Shard)
			}
		default:
			w, ok := cold[strings.ToLower(f.Address)]
			if !ok {
				return fmt.Errorf("custody: config: wallet_alerts: %q is not a configured cold address", f.Address)
			}
			if w.Retiring {
				return fmt.Errorf("custody: config: wallet_alerts: %s is a retiring cold address (it is being emptied, not watched)", f.Address)
			}
			a.Address = w.Address // the configured form
		}
		k := strings.ToLower(a.Shard + "|" + a.Address + "|" + a.Asset)
		if seen[k] {
			return fmt.Errorf("custody: config: wallet_alerts: two thresholds for %s %s", f.Shard+f.Address, f.Asset)
		}
		seen[k] = true
		c.WalletAlerts = append(c.WalletAlerts, a)
	}
	return nil
}

// walletLockKey is the Postgres advisory lock of a poll round: one worker replica polls, the others skip that round.
const walletLockKey int64 = 0x5157_414c_4c45_54 // "QWALLET"

// DefaultWalletReadTimeout bounds each chain read of the poll.
const DefaultWalletReadTimeout = 10 * time.Second

// walletsPolled says whether this chain family is polled: only the EVM family's as_of_block is a block of the chain the balance was read at; the others are
// listed with no balances.
func (c *Config) walletsPolled() bool { return c.Family == "" || c.Family == FamilyEVM }

// walletAddresses is every address the wallet list shows: all generations of every shard except candidates (they hold nothing yet) and retired ones (they
// were emptied), and the cold addresses.
func (s *Service) walletAddresses(ctx context.Context, q interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}) ([]string, error) {
	rows, err := q.Query(ctx, `SELECT DISTINCT address FROM keysets WHERE state NOT IN ('candidate', 'retired')`)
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

// WalletPollStats tells when the last successful round ended (qv_wallet_balances_poll_age_seconds).
type WalletPollStats struct {
	start  time.Time
	lastOK atomic.Int64 // unix nanoseconds; 0: none yet
}

// NewWalletPollStats starts the clock: until the first success the age is counted from now.
func NewWalletPollStats() *WalletPollStats { return &WalletPollStats{start: time.Now()} }

// Write writes qv_wallet_balances_poll_age_seconds: the seconds since the last successful round (since the process started, before the first one). A
// process that skips its rounds because another replica holds the lock does not count them: read the metric as min by the replicas.
func (w *WalletPollStats) Write(out io.Writer) {
	if w == nil {
		return
	}
	at := w.start
	if n := w.lastOK.Load(); n != 0 {
		at = time.Unix(0, n)
	}
	fmt.Fprintf(out, "# HELP qv_wallet_balances_poll_age_seconds Seconds since this worker's last successful wallet balance round (since start before the first); the console shows wallets stale after three intervals.\n# TYPE qv_wallet_balances_poll_age_seconds gauge\nqv_wallet_balances_poll_age_seconds %.0f\n", time.Since(at).Seconds())
}

// PollWalletBalances runs one round: it takes the advisory lock (another replica that holds it makes this one skip: ran is false), reads the balance of every
// configured asset at every wallet address at the safe head (each read bounded by readTimeout) and stores it. A stored row is replaced only by a read at the same or
// a later block. An address that cannot be read keeps its old row (its as_of_block and polled_at show how old it is) and the first error is returned after the rest
// were tried. After a round without a single failure the rows of (address, asset) pairs that are no longer polled are deleted. Families other than EVM are not polled.
func (s *Service) PollWalletBalances(ctx context.Context, readTimeout time.Duration) (ran bool, err error) {
	if !s.Cfg.walletsPolled() {
		return false, nil
	}
	if s.Reader == nil {
		return false, errors.New("no chain reader")
	}
	if readTimeout <= 0 {
		readTimeout = DefaultWalletReadTimeout
	}
	conn, err := s.Pool.Acquire(ctx)
	if err != nil {
		return false, err
	}
	defer conn.Release()
	var got bool
	if err := conn.QueryRow(ctx, `SELECT pg_try_advisory_lock($1)`, walletLockKey).Scan(&got); err != nil {
		return false, err
	}
	if !got {
		return false, nil
	}
	defer func() {
		// the lock belongs to this connection: release it on a context that survives a cancelled round, or the connection is dropped by the pool
		uctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if _, uerr := conn.Exec(uctx, `SELECT pg_advisory_unlock($1)`, walletLockKey); uerr != nil {
			_ = conn.Conn().Close(uctx)
		}
	}()
	addrs, err := s.walletAddresses(ctx, conn)
	if err != nil {
		return true, err
	}
	rctx, cancel := context.WithTimeout(ctx, readTimeout)
	h, err := s.Reader.SafeHead(rctx)
	cancel()
	if err != nil {
		return true, err
	}
	var first error
	var keepA, keepS []string
	for _, a := range addrs {
		for _, sym := range s.Cfg.AssetList {
			keepA, keepS = append(keepA, a), append(keepS, sym)
			rctx, cancel := context.WithTimeout(ctx, readTimeout)
			b, err := s.Reader.Balance(rctx, a, sym, h)
			cancel()
			if err != nil {
				if errors.Is(err, chain.ErrNotSupported) {
					return true, errors.New("this chain cell cannot read balances")
				}
				if ctx.Err() != nil {
					return true, ctx.Err()
				}
				if first == nil {
					first = fmt.Errorf("balance of %s at %s: %w", sym, a, err)
				}
				continue
			}
			if _, err := conn.Exec(ctx, `INSERT INTO wallet_balances (address, asset, amount, as_of_block, polled_at) VALUES ($1, $2, $3::numeric, $4, now())
				ON CONFLICT (address, asset) DO UPDATE SET amount = EXCLUDED.amount, as_of_block = EXCLUDED.as_of_block, polled_at = EXCLUDED.polled_at
				WHERE EXCLUDED.as_of_block >= wallet_balances.as_of_block`,
				a, sym, b.String(), int64(h)); err != nil {
				return true, err
			}
		}
	}
	if first == nil {
		if _, err := conn.Exec(ctx, `DELETE FROM wallet_balances w WHERE NOT EXISTS (SELECT 1 FROM unnest($1::text[], $2::text[]) u(a, s) WHERE u.a = w.address AND u.s = w.asset)`, keepA, keepS); err != nil {
			return true, err
		}
	}
	return true, first
}

// RunWalletBalances polls every interval until ctx ends. A failure is logged and the next round tries again; the cache keeps its old rows meanwhile. stats may be nil.
func (s *Service) RunWalletBalances(ctx context.Context, every, readTimeout time.Duration, stats *WalletPollStats, log *slog.Logger) {
	if every <= 0 {
		return
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		ran, err := s.PollWalletBalances(ctx, readTimeout)
		switch {
		case err != nil && ctx.Err() == nil:
			log.Warn("wallet balance poll failed; the cache keeps its last values", "error", err.Error())
		case err == nil && ran && stats != nil:
			stats.lastOK.Store(time.Now().UnixNano())
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
