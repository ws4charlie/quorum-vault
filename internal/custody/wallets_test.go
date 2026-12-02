package custody

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"math/big"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ws4charlie/quorum-vault/internal/chain"
	"github.com/ws4charlie/quorum-vault/internal/db/dbtest"
)

// countReader serves a balance per (address, asset) and counts the calls; an address in fail errors.
type countReader struct {
	mu    sync.Mutex
	block uint64
	fail  map[string]bool
	calls int
	slow  func(ctx context.Context) error // runs inside every Balance read
}

func (r *countReader) SafeHead(context.Context) (uint64, error)        { return r.block, nil }
func (r *countReader) TxBlock(context.Context, string) (uint64, error) { return r.block, nil }
func (r *countReader) Balance(ctx context.Context, addr, asset string, _ uint64) (*big.Int, error) {
	r.mu.Lock()
	r.calls++
	slow, fail := r.slow, r.fail[strings.ToLower(addr)]
	r.mu.Unlock()
	if slow != nil {
		if err := slow(ctx); err != nil {
			return nil, err
		}
	}
	if fail {
		return nil, errors.New("node unreachable")
	}
	return big.NewInt(int64(len(addr)*100) + int64(len(asset))), nil
}

func TestPollWalletBalances(t *testing.T) {
	pool := dbtest.New(t)
	rd := &countReader{block: 50}
	s := New(pool, testConfig(t), &fakeChain{fee: big.NewInt(7), statuses: map[string]chain.TxStatus{}}, rd)
	ctx := context.Background()
	if err := s.Bootstrap(ctx); err != nil {
		t.Fatal(err)
	}
	if ran, err := s.PollWalletBalances(ctx, 0); err != nil || !ran {
		t.Fatal(ran, err)
	}
	count := func(where string) (n int) {
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM wallet_balances WHERE `+where).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return
	}
	// two hot shards, two assets each, at the safe head
	if n := count(`as_of_block = 50`); n != 4 || rd.calls != 4 {
		t.Fatalf("%d rows, %d reads", n, rd.calls)
	}
	// a node that fails for one address leaves its row as it was; the other address is refreshed; the error comes back
	rd.block, rd.fail = 60, map[string]bool{"0x00000000000000000000000000000000000000a1": true}
	if _, err := s.PollWalletBalances(ctx, 0); err == nil || !strings.Contains(err.Error(), "node unreachable") {
		t.Fatalf("err = %v", err)
	}
	if n := count(`lower(address) = '0x00000000000000000000000000000000000000a1' AND as_of_block = 50`); n != 2 {
		t.Errorf("the failed address changed: %d rows at block 50", n)
	}
	if n := count(`lower(address) = '0x00000000000000000000000000000000000000a2' AND as_of_block = 60`); n != 2 {
		t.Errorf("the other address was not refreshed: %d rows at block 60", n)
	}
	// the loop polls at once and then on its timer, and stops with its context
	rd.calls, rd.fail = 0, nil
	cctx, cancel := context.WithCancel(ctx)
	stats := NewWalletPollStats()
	done := make(chan struct{})
	go func() {
		s.RunWalletBalances(cctx, 10*time.Millisecond, time.Second, stats, slog.New(slog.DiscardHandler))
		close(done)
	}()
	time.Sleep(100 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("the loop did not stop")
	}
	var m bytes.Buffer
	stats.Write(&m)
	if !strings.Contains(m.String(), "qv_wallet_balances_poll_age_seconds 0") {
		t.Errorf("poll age right after a round: %s", m.String())
	}
	if rd.calls < 8 {
		t.Errorf("%d reads in 100 ms, want at least two rounds", rd.calls)
	}
	// off
	rd.calls = 0
	s.RunWalletBalances(ctx, 0, 0, nil, slog.New(slog.DiscardHandler))
	if rd.calls != 0 {
		t.Error("an interval of 0 polled")
	}
}

func TestWalletAlertsAreChecked(t *testing.T) {
	hot := "qv-us/evm-t/omnibus/0"
	base := func(a ...WalletAlertFile) error {
		cf := File{
			Chain: ChainFile{Name: testChain, ChainID: 1, Factory: "0x00000000000000000000000000000000000000f1", SweepDestination: "0x00000000000000000000000000000000000000a1",
				HotShards: []string{"0x00000000000000000000000000000000000000a1"}, MaxTxFeeWei: "1",
				Assets: map[string]AssetFile{"ETH": {Decimals: 18, PriceWei: "1"}}},
			WalletAlerts: a,
		}
		c, err := cf.Build()
		if err == nil && len(a) == 1 && (len(c.WalletAlerts) != 1 || c.WalletAlerts[0].Below.Int64() != 5) {
			t.Errorf("alert not kept: %+v", c.WalletAlerts)
		}
		return err
	}
	if err := base(WalletAlertFile{Shard: hot, Asset: "ETH", Below: "5"}); err != nil {
		t.Fatalf("a good alert: %v", err)
	}
	for name, a := range map[string]WalletAlertFile{
		"neither":       {Asset: "ETH", Below: "5"},
		"both":          {Shard: hot, Address: "0x1", Asset: "ETH", Below: "5"},
		"unknown shard": {Shard: "qv-us/evm-t/omnibus/9", Asset: "ETH", Below: "5"},
		"unknown cold":  {Address: "0x00000000000000000000000000000000000000c9", Asset: "ETH", Below: "5"},
		"unknown asset": {Shard: hot, Asset: "XYZ", Below: "5"},
		"bad amount":    {Shard: hot, Asset: "ETH", Below: "-5"},
		"not canonical": {Shard: hot, Asset: "ETH", Below: "05"},
	} {
		if err := base(a); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := base(WalletAlertFile{Shard: hot, Asset: "ETH", Below: "5"}, WalletAlertFile{Shard: hot, Asset: "ETH", Below: "6"}); err == nil {
		t.Error("two thresholds for one wallet and asset: accepted")
	}
}

func walletSvc(t *testing.T, rd *countReader) (*Service, context.Context) {
	t.Helper()
	s := New(dbtest.New(t), testConfig(t), &fakeChain{fee: big.NewInt(7), statuses: map[string]chain.TxStatus{}}, rd)
	if err := s.Bootstrap(context.Background()); err != nil {
		t.Fatal(err)
	}
	return s, context.Background()
}

// Guard: a read at an older block never overwrites a newer balance, and a read at the same block refreshes the row.
func TestOlderPollNeverOverwritesANewerBalance(t *testing.T) {
	rd := &countReader{block: 100}
	s, ctx := walletSvc(t, rd)
	if _, err := s.PollWalletBalances(ctx, 0); err != nil {
		t.Fatal(err)
	}
	snap := func() map[string]string {
		rows, err := s.Pool.Query(ctx, `SELECT address || '/' || asset, amount::text || '@' || as_of_block FROM wallet_balances`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		m := map[string]string{}
		for rows.Next() {
			var k, v string
			_ = rows.Scan(&k, &v)
			m[k] = v
		}
		return m
	}
	fresh := snap()
	if len(fresh) == 0 {
		t.Fatal("no rows")
	}
	// the rows now hold a value the reader would not return again (+1), so an overwrite is visible
	if _, err := s.Pool.Exec(ctx, `UPDATE wallet_balances SET amount = amount + 1`); err != nil {
		t.Fatal(err)
	}
	planted := snap()
	rd.mu.Lock()
	rd.block = 90 // a slow round that started earlier writes last
	rd.mu.Unlock()
	if _, err := s.PollWalletBalances(ctx, 0); err != nil {
		t.Fatal(err)
	}
	for k, v := range snap() {
		if v != planted[k] {
			t.Errorf("%s: an older block changed %s to %s", k, planted[k], v)
		}
	}
	rd.mu.Lock()
	rd.block = 100 // the same block refreshes
	rd.mu.Unlock()
	if _, err := s.PollWalletBalances(ctx, 0); err != nil {
		t.Fatal(err)
	}
	for k, v := range snap() {
		if v != fresh[k] {
			t.Errorf("%s: a read at the same block left %s, want %s", k, v, fresh[k])
		}
	}
}

// Guard: only one of two concurrent pollers runs; the other skips its round and reads nothing.
func TestOnlyOnePollerRuns(t *testing.T) {
	enter, release := make(chan struct{}, 1), make(chan struct{})
	rd := &countReader{block: 5, slow: func(ctx context.Context) error {
		select {
		case enter <- struct{}{}:
		default:
		}
		select {
		case <-release:
		case <-ctx.Done():
		}
		return nil
	}}
	s, ctx := walletSvc(t, rd)
	first := make(chan bool, 1)
	go func() { ran, _ := s.PollWalletBalances(ctx, time.Minute); first <- ran }()
	<-enter
	rd.mu.Lock()
	callsBefore := rd.calls
	rd.mu.Unlock()
	ran, err := s.PollWalletBalances(ctx, time.Minute)
	if ran || err != nil {
		t.Fatalf("the second poller ran=%v err=%v while the first holds the lock", ran, err)
	}
	rd.mu.Lock()
	if rd.calls != callsBefore {
		t.Errorf("the skipped round read the chain")
	}
	rd.mu.Unlock()
	close(release)
	if !<-first {
		t.Fatal("the first poller did not run")
	}
	// the lock is free again
	rd.mu.Lock()
	rd.slow = nil
	rd.mu.Unlock()
	if ran, err := s.PollWalletBalances(ctx, time.Minute); !ran || err != nil {
		t.Fatalf("after the first finished: ran=%v err=%v", ran, err)
	}
}

// Guard: after a round without a failure, rows that are no longer polled are deleted; a round with a failure deletes nothing. Retired generations and
// candidates are not polled.
func TestPollDeletesOldRowsAndSkipsRetired(t *testing.T) {
	rd := &countReader{block: 7}
	s, ctx := walletSvc(t, rd)
	if _, err := s.Pool.Exec(ctx, `INSERT INTO wallet_balances (address, asset, amount, as_of_block) VALUES ('0xgone', 'ETH', 1, 1), ('0xa1', 'OLDASSET', 1, 1)`); err != nil {
		t.Fatal(err)
	}
	// a failing round keeps them
	rd.mu.Lock()
	rd.fail = map[string]bool{"0x00000000000000000000000000000000000000a1": true}
	rd.mu.Unlock()
	if _, err := s.PollWalletBalances(ctx, 0); err == nil {
		t.Fatal("no error")
	}
	var n int
	_ = s.Pool.QueryRow(ctx, `SELECT count(*) FROM wallet_balances WHERE address = '0xgone' OR asset = 'OLDASSET'`).Scan(&n)
	if n != 2 {
		t.Fatalf("a failed round deleted rows: %d left", n)
	}
	rd.mu.Lock()
	rd.fail = nil
	rd.mu.Unlock()
	// generation 2 of shard 1 (a successor), generation 1 retired: its address is not read any more, its rows go
	shard := string(s.Cfg.shardIDOf(0))
	if _, err := s.Pool.Exec(ctx, `UPDATE keysets SET state = 'draining' WHERE shard_id = $1`, shard); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Pool.Exec(ctx, `INSERT INTO keysets (shard_id, generation, address, state) VALUES ($1, 2, '0x00000000000000000000000000000000000000d2', 'active'), ($1, 3, '0x00000000000000000000000000000000000000d3', 'candidate')`, shard); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Pool.Exec(ctx, `UPDATE keysets SET state = 'retired' WHERE shard_id = $1 AND generation = 1`, shard); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PollWalletBalances(ctx, 0); err != nil {
		t.Fatal(err)
	}
	rows, err := s.Pool.Query(ctx, `SELECT DISTINCT lower(address) FROM wallet_balances ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for rows.Next() {
		var a string
		_ = rows.Scan(&a)
		got = append(got, a)
	}
	rows.Close()
	want := "0x00000000000000000000000000000000000000a2,0x00000000000000000000000000000000000000d2"
	if strings.Join(got, ",") != want {
		t.Errorf("addresses with rows: %v, want %s (the retired and the candidate generation are not polled, the old rows are gone)", got, want)
	}
}

// Guard: a read that hangs is given up after the read timeout and the round reports it.
func TestPollReadTimeout(t *testing.T) {
	rd := &countReader{block: 7, slow: func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() }}
	s, ctx := walletSvc(t, rd)
	start := time.Now()
	_, err := s.PollWalletBalances(ctx, 50*time.Millisecond)
	if err == nil || time.Since(start) > 5*time.Second {
		t.Fatalf("err %v after %s", err, time.Since(start))
	}
}

// Only EVM chains are polled and may carry alerts.
func TestNonEVMIsNotPolledAndTakesNoAlerts(t *testing.T) {
	rd := &countReader{block: 7}
	s, ctx := walletSvc(t, rd)
	s.Cfg.Family = FamilyBTC
	if ran, err := s.PollWalletBalances(ctx, 0); ran || err != nil || rd.calls != 0 {
		t.Errorf("a btc chain was polled: ran=%v err=%v calls=%d", ran, err, rd.calls)
	}
	c := &Config{Family: FamilyBTC}
	if err := c.buildWalletAlerts([]WalletAlertFile{{Shard: "x", Asset: "BTC", Below: "5"}}); err == nil || !strings.Contains(err.Error(), "EVM") {
		t.Errorf("alert on a btc chain: %v", err)
	}
}

// wallet_alerts on cold addresses: matched case-insensitively and kept in the configured form; a retiring address, a zero, negative or zero-padded
// threshold are refused.
func TestWalletAlertsOnColdAddresses(t *testing.T) {
	const cold = "0x00000000000000000000000000000000000000c1"
	const old = "0x00000000000000000000000000000000000000c2"
	build := func(a ...WalletAlertFile) (*Config, error) {
		cf := File{
			Chain: ChainFile{Name: testChain, ChainID: 1, Factory: "0x00000000000000000000000000000000000000f1", SweepDestination: "0x00000000000000000000000000000000000000a1",
				HotShards: []string{"0x00000000000000000000000000000000000000a1"}, MaxTxFeeWei: "1",
				Assets: map[string]AssetFile{"ETH": {Decimals: 18, PriceWei: "1"}}},
			Cold:         ColdFile{Addresses: map[string]string{"omnibus/native": cold}, Retiring: map[string]string{"omnibus/native": old}},
			WalletAlerts: a,
		}
		return cf.Build()
	}
	c, err := build(WalletAlertFile{Address: strings.ToUpper(cold[:2]) + strings.ToUpper(cold[2:]), Asset: "ETH", Below: "5"})
	if err != nil {
		t.Fatalf("a cold alert in another case: %v", err)
	}
	if len(c.WalletAlerts) != 1 || !strings.EqualFold(c.WalletAlerts[0].Address, cold) || c.WalletAlerts[0].Address == strings.ToUpper(cold) {
		t.Errorf("kept as %+v, want the configured form", c.WalletAlerts)
	}
	for name, a := range map[string]WalletAlertFile{
		"retiring":     {Address: old, Asset: "ETH", Below: "5"},
		"zero":         {Address: cold, Asset: "ETH", Below: "0"},
		"negative":     {Address: cold, Asset: "ETH", Below: "-1"},
		"leading zero": {Address: cold, Asset: "ETH", Below: "007"},
	} {
		if _, err := build(a); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
