package custody

import (
	"context"
	"errors"
	"log/slog"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/ws4charlie/quorum-vault/internal/chain"
	"github.com/ws4charlie/quorum-vault/internal/db/dbtest"
)

// countReader serves a balance per (address, asset) and counts the calls; an address in fail errors.
type countReader struct {
	block uint64
	fail  map[string]bool
	calls int
}

func (r *countReader) SafeHead(context.Context) (uint64, error)        { return r.block, nil }
func (r *countReader) TxBlock(context.Context, string) (uint64, error) { return r.block, nil }
func (r *countReader) Balance(_ context.Context, addr, asset string, _ uint64) (*big.Int, error) {
	r.calls++
	if r.fail[strings.ToLower(addr)] {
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
	if err := s.PollWalletBalances(ctx); err != nil {
		t.Fatal(err)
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
	if err := s.PollWalletBalances(ctx); err == nil || !strings.Contains(err.Error(), "node unreachable") {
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
	done := make(chan struct{})
	go func() { s.RunWalletBalances(cctx, 10*time.Millisecond, slog.New(slog.DiscardHandler)); close(done) }()
	time.Sleep(100 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("the loop did not stop")
	}
	if rd.calls < 8 {
		t.Errorf("%d reads in 100 ms, want at least two rounds", rd.calls)
	}
	// off
	rd.calls = 0
	s.RunWalletBalances(ctx, 0, slog.New(slog.DiscardHandler))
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
