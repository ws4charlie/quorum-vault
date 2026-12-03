package console

import (
	"context"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ws4charlie/quorum-vault/internal/auth"
	"github.com/ws4charlie/quorum-vault/internal/auth/authtest"
	"github.com/ws4charlie/quorum-vault/internal/custody"
	"github.com/ws4charlie/quorum-vault/internal/db/dbtest"
)

const (
	gateWalletID = "33333333-3333-4333-8333-333333333333"
	shardP       = "qv-us/" + "evm-kind/omnibus/"
	coldAddr     = "0xc01d000000000000000000000000000000000001"
	coldOld      = "0xc01d000000000000000000000000000000000002"
)

func walletRig(t *testing.T) (*rig, *pgxpool.Pool) {
	t.Helper()
	pool := dbtest.New(t)
	is := authtest.New(tIss, tAud)
	cauth, err := NewAuthenticator(is.Config(), auth.Test)
	if err != nil {
		t.Fatal(err)
	}
	wc := WalletsConfig{
		Gate: map[string]string{gateWalletID: "qv-us/evm-kind/USDC/hot/omnibus/2"},
		Cold: []custody.ColdWallet{{Pool: "omnibus", Address: coldAddr}, {Pool: "omnibus", Address: coldOld, Retiring: true}},
		Assets: map[string]WalletAsset{
			"ETH":  {Asset: chain + "/slip44:60", Decimals: 18},
			"USDC": {Asset: chain + "/erc20:" + token1, Decimals: 6},
		},
		Alerts: []WalletAlert{
			{Shard: shardP + "5", Asset: "USDC", Below: big.NewInt(1000)},
			{Shard: shardP + "6", Asset: "USDC", Below: big.NewInt(1000)},
			{Shard: shardP + "7", Asset: "USDC", Below: big.NewInt(1000)},
			{Address: coldAddr, Asset: "USDC", Below: big.NewInt(50)},
		},
	}
	a, err := New(Config{Org: tOrg, ApprovalOrigin: tApproval, Limits: Limits{ReadsPerMin: 100000, WritesPerMin: 10}}, Deps{Authn: cauth, Pool: pool, ChainID: chain, Wallets: wc})
	if err != nil {
		t.Fatal(err)
	}
	return &rig{is: is, api: a, h: a.Handler()}, pool
}

func addKeyset(t *testing.T, pool *pgxpool.Pool, shard string, gen int, addr, state string) {
	t.Helper()
	if _, err := pool.Exec(context.Background(), `INSERT INTO keysets (shard_id, generation, address, state) VALUES ($1, $2, $3, $4)`, shard, gen, addr, state); err != nil {
		t.Fatal(err)
	}
}

func addBalance(t *testing.T, pool *pgxpool.Pool, addr, asset, amount string, block int) {
	t.Helper()
	if _, err := pool.Exec(context.Background(), `INSERT INTO wallet_balances (address, asset, amount, as_of_block) VALUES ($1, $2, $3::numeric, $4)`, addr, asset, amount, block); err != nil {
		t.Fatal(err)
	}
}

type walletPage struct {
	Wallets []Wallet `json:"wallets"`
	Next    *string  `json:"next_cursor"`
}

func (g *rig) wallets(t *testing.T, query string) (walletPage, int, string) {
	t.Helper()
	w := g.get(g.h, "/console/v1/wallets"+query, g.consoleToken("v", viewer, nil))
	var p walletPage
	if w.Code == 200 {
		if err := json.Unmarshal(w.Body.Bytes(), &p); err != nil {
			t.Fatal(err)
		}
	}
	return p, w.Code, w.Body.String()
}

func byAddr(p walletPage) map[string]Wallet {
	m := map[string]Wallet{}
	for _, w := range p.Wallets {
		m[w.Address] = w
	}
	return m
}

// seedWallets: one wallet of every kind of state and use.
func seedWallets(t *testing.T, pool *pgxpool.Pool) {
	addKeyset(t, pool, shardP+"1", 1, "0xa1", "active")   // withdrawals, active
	addKeyset(t, pool, shardP+"2", 1, "0xa2", "active")   // the Gate wallet's shard
	addKeyset(t, pool, shardP+"3", 1, "0xa3", "draining") // draining
	addKeyset(t, pool, shardP+"3", 2, "0xa3b", "active")  // its successor
	addKeyset(t, pool, shardP+"4", 1, "0xa4", "retired")  // retired
	addKeyset(t, pool, shardP+"4", 2, "0xa4b", "active")
	addKeyset(t, pool, shardP+"5", 1, "0xa5", "active")      // below its threshold
	addKeyset(t, pool, shardP+"6", 1, "0xa6", "active")      // exactly at the threshold: not low
	addKeyset(t, pool, shardP+"7", 1, "0xa7", "draining")    // below the threshold but draining: stays draining
	addKeyset(t, pool, shardP+"8", 1, "0xa8", "compromised") // leaving
	addKeyset(t, pool, shardP+"9", 1, "0xa9", "candidate")   // not a wallet yet
	if _, err := pool.Exec(context.Background(), `INSERT INTO keyset_drains (shard_id, generation, state, reason) VALUES ($1, 1, 'waiting', 'successor has no gas')`, shardP+"3"); err != nil {
		t.Fatal(err)
	}
	addBalance(t, pool, "0xa5", "USDC", "999", 100)
	addBalance(t, pool, "0xa6", "USDC", "1000", 100)
	addBalance(t, pool, "0xa7", "USDC", "1", 100)
	addBalance(t, pool, coldAddr, "USDC", "49", 100)
}

// Guard: the use and the status mapping.
func TestWalletUseAndStatusMapping(t *testing.T) {
	g, pool := walletRig(t)
	seedWallets(t, pool)
	p, code, body := g.wallets(t, "")
	if code != 200 || p.Next != nil {
		t.Fatalf("%d %s", code, body)
	}
	m := byAddr(p)
	for addr, want := range map[string][3]string{ // use, status, keyset state
		"0xa1":   {"withdrawals", "active", "active"},
		"0xa2":   {"gate", "active", "active"},
		"0xa3":   {"withdrawals", "draining", "draining"},
		"0xa3b":  {"withdrawals", "active", "active"},
		"0xa4":   {"withdrawals", "retired", "retired"},
		"0xa5":   {"withdrawals", "low_balance", "active"},
		"0xa6":   {"withdrawals", "active", "active"},
		"0xa7":   {"withdrawals", "draining", "draining"},
		"0xa8":   {"withdrawals", "draining", "compromised"},
		coldAddr: {"cold", "low_balance", ""},
		coldOld:  {"cold", "draining", ""},
	} {
		w, ok := m[addr]
		if !ok {
			t.Errorf("%s: not listed", addr)
			continue
		}
		ks := ""
		if w.KeysetState != nil {
			ks = *w.KeysetState
		}
		if w.Use != want[0] || w.Status != want[1] || ks != want[2] || w.Org != tOrg || w.Chain != chain {
			t.Errorf("%s: use %s status %s keyset %q org %s chain %s, want %v", addr, w.Use, w.Status, ks, w.Org, w.Chain, want)
		}
	}
	for addr, stale := range map[string]bool{"0xa1": true, "0xa5": false, "0xa6": false, "0xa7": false, coldAddr: false, coldOld: true} {
		if m[addr].Stale != stale {
			t.Errorf("%s: stale %v, want %v", addr, m[addr].Stale, stale)
		}
	}
	if _, ok := m["0xa9"]; ok {
		t.Error("a candidate is listed")
	}
	if len(p.Wallets) != 12 {
		t.Errorf("%d wallets, want 12", len(p.Wallets))
	}
	if gw := m["0xa2"]; gw.GateWalletID == nil || *gw.GateWalletID != gateWalletID || gw.PartitionID == nil || *gw.PartitionID != "qv-us/evm-kind/USDC/hot/omnibus/2" {
		t.Errorf("gate wallet: %+v", gw)
	}
	if c := m[coldAddr]; c.ShardID != nil || c.Generation != nil || c.KeysetState != nil || c.GateWalletID != nil {
		t.Errorf("a cold wallet has keyset fields: %+v", c)
	}
	// filters
	for q, n := range map[string]int{"?use=gate": 1, "?use=cold": 2, "?use=withdrawals": 9, "?status=low_balance": 2, "?status=draining": 4, "?status=retired": 1,
		"?use=cold&status=draining": 1, "?chain=" + url.QueryEscape(chain): 12, "?chain=eip155:1": 0} {
		p, code, body := g.wallets(t, q)
		if code != 200 || len(p.Wallets) != n {
			t.Errorf("%s: %d wallets (%d %s), want %d", q, len(p.Wallets), code, body, n)
		}
	}
}

// The balances are what the cache holds: with their block, the asset as CAIP-19 and its decimals; an asset the config does not know is left out.
func TestWalletBalancesAreTheCache(t *testing.T) {
	g, pool := walletRig(t)
	addKeyset(t, pool, shardP+"1", 1, "0xa1", "active")
	addKeyset(t, pool, shardP+"2", 1, "0xa2", "active")
	addBalance(t, pool, "0xa1", "USDC", "123456", 77)
	addBalance(t, pool, "0xa1", "ETH", "5", 77)
	addBalance(t, pool, "0xa1", "GONE", "9", 77)
	p, _, _ := g.wallets(t, "")
	w := byAddr(p)["0xa1"]
	if len(w.Balances) != 2 || w.Balances[0].Asset != chain+"/slip44:60" || w.Balances[0].Amount != "5" || w.Balances[0].AsOfBlock != 77 || *w.Balances[0].Decimals != 18 ||
		w.Balances[1].Asset != chain+"/erc20:"+token1 || w.Balances[1].Amount != "123456" || *w.Balances[1].Decimals != 6 {
		t.Errorf("balances: %+v", w.Balances)
	}
	if w.Balances[0].PolledAt.IsZero() || time.Since(w.Balances[0].PolledAt) > time.Minute || w.Stale {
		t.Errorf("polled_at %v stale %v", w.Balances[0].PolledAt, w.Stale)
	}
	if e := byAddr(p)["0xa2"]; e.Balances == nil || len(e.Balances) != 0 {
		t.Errorf("no balance rows: %+v", e.Balances)
	}
	// a later poll changes what the next request shows, with no node in reach of the handler
	if _, err := pool.Exec(context.Background(), `UPDATE wallet_balances SET amount = 1, as_of_block = 90 WHERE address = '0xa1' AND asset = 'USDC'`); err != nil {
		t.Fatal(err)
	}
	p, _, _ = g.wallets(t, "")
	if b := byAddr(p)["0xa1"].Balances[1]; b.Amount != "1" || b.AsOfBlock != 90 {
		t.Errorf("after the poll: %+v", b)
	}
}

// Guard: a request never reads the chain. The console package holds no reader, and calls none: no balance, head or reader call in its non-test code.
func TestConsoleNeverReadsTheChain(t *testing.T) {
	files, _ := filepath.Glob("*.go")
	fset := token.NewFileSet()
	n := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		af, err := parser.ParseFile(fset, f, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		n++
		for _, im := range af.Imports {
			path := strings.Trim(im.Path.Value, `"`)
			if strings.Contains(path, "/internal/chain") || strings.Contains(path, "go-ethereum") || strings.Contains(path, "rpc") || strings.Contains(path, "ethclient") {
				t.Errorf("%s imports %s: the console reads the balance cache, never a chain client", f, path)
			}
		}
		ast.Inspect(af, func(x ast.Node) bool {
			if se, ok := x.(*ast.SelectorExpr); ok {
				switch se.Sel.Name {
				case "Reader", "Balance", "SafeHead", "TxBlock", "balancesAt", "PollWalletBalances":
					t.Errorf("%s: %s is a chain read; the console reads the balance cache only", fset.Position(se.Pos()), se.Sel.Name)
				}
			}
			return true
		})
	}
	if n == 0 {
		t.Fatal("no source files found")
	}
}

func TestWalletPagingAndErrors(t *testing.T) {
	g, pool := walletRig(t)
	seedWallets(t, pool)
	seen := map[string]int{}
	next := ""
	pages := 0
	for {
		q := "?limit=5"
		if next != "" {
			q += "&cursor=" + url.QueryEscape(next)
		}
		p, code, body := g.wallets(t, q)
		if code != 200 {
			t.Fatalf("%d %s", code, body)
		}
		for _, w := range p.Wallets {
			seen[w.ID]++
		}
		pages++
		if p.Next == nil {
			break
		}
		next = *p.Next
	}
	if len(seen) != 12 || pages != 3 {
		t.Errorf("%d wallets over %d pages", len(seen), pages)
	}
	for id, n := range seen {
		if n != 1 {
			t.Errorf("%s shown %d times", id, n)
		}
	}
	p, _, _ := g.wallets(t, "?limit=1&use=withdrawals")
	if p.Next == nil {
		t.Fatal("no cursor")
	}
	for _, q := range []string{"?limit=1&use=cold", "?limit=1"} {
		_, code, body := g.wallets(t, q+"&cursor="+url.QueryEscape(*p.Next))
		if code != 400 || !strings.Contains(body, `"field":"cursor"`) {
			t.Errorf("%s: %d %s", q, code, body)
		}
	}
	for q, field := range map[string]string{"?use=hot": "use", "?status=sealed": "status", "?chain=ethereum": "chain", "?limit=0": "limit", "?x=1": "x", "?cursor=zzz": "cursor"} {
		_, code, body := g.wallets(t, q)
		if code != 400 || !strings.Contains(body, `"field":"`+field+`"`) {
			t.Errorf("%s: %d %s", q, code, body)
		}
	}
	// by id: the detail has the generations and the drain state
	all, _, _ := g.wallets(t, "")
	m := byAddr(all)
	w := g.get(g.h, "/console/v1/wallets/"+m["0xa3"].ID, g.consoleToken("v", viewer, nil))
	var d WalletDetail
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &d) != nil || d.Address != "0xa3" || len(d.Generations) != 2 || d.Drain == nil || d.Drain.State != "waiting" ||
		d.Drain.Reason != "successor has no gas" || d.Generations[0].Drain == nil || d.Generations[1].Drain != nil {
		t.Errorf("detail: %d %s", w.Code, w.Body)
	}
	wantError(t, g.get(g.h, "/console/v1/wallets/w_00000000000000000000", g.consoleToken("v", viewer, nil)), 404, CodeNotFound)
	wantError(t, g.get(g.h, "/console/v1/wallets/nope", g.consoleToken("v", viewer, nil)), 400, CodeInvalidRequest)
	for _, r := range []string{"console-viewer", "console-operator", "console-approver", "console-admin"} {
		if w := g.get(g.h, "/console/v1/wallets", g.consoleToken("u", []string{r}, nil)); w.Code != 200 {
			t.Errorf("%s: %d", r, w.Code)
		}
	}
	wantError(t, g.get(g.h, "/console/v1/wallets", g.consoleToken("u", []string{"operator"}, nil)), 403, CodeForbidden)
	wantError(t, g.get(g.h, "/console/v1/wallets", ""), 401, CodeUnauthorized)
}

// Guard: a dead poller is visible. A wallet whose newest balance is older than three poll intervals, or that has none, is stale and never shows low_balance
// (it shows active with stale: true); a fresh row shows low_balance.
func TestWalletStaleness(t *testing.T) {
	g, pool := walletRig(t)
	addKeyset(t, pool, shardP+"5", 1, "0xa5", "active") // an alert, a fresh row below it
	addKeyset(t, pool, shardP+"6", 1, "0xa6", "active") // an alert, a row below it that is old
	addKeyset(t, pool, shardP+"7", 1, "0xa7", "active") // an alert and no row
	addKeyset(t, pool, shardP+"1", 1, "0xa1", "active") // no alert, no row
	addBalance(t, pool, "0xa5", "USDC", "1", 10)
	addBalance(t, pool, "0xa6", "USDC", "1", 10)
	// the interval is 45 s: 3 x 45 s = 135 s
	if _, err := pool.Exec(context.Background(), `UPDATE wallet_balances SET polled_at = now() - interval '140 seconds' WHERE address = '0xa6'`); err != nil {
		t.Fatal(err)
	}
	p, _, _ := g.wallets(t, "")
	m := byAddr(p)
	for addr, want := range map[string][2]any{"0xa5": {"low_balance", false}, "0xa6": {"active", true}, "0xa7": {"active", true}, "0xa1": {"active", true}} {
		if m[addr].Status != want[0] || m[addr].Stale != want[1] {
			t.Errorf("%s: status %s stale %v, want %v", addr, m[addr].Status, m[addr].Stale, want)
		}
	}
	if _, err := pool.Exec(context.Background(), `UPDATE wallet_balances SET polled_at = now() - interval '130 seconds' WHERE address = '0xa6'`); err != nil {
		t.Fatal(err)
	}
	p, _, _ = g.wallets(t, "")
	if w := byAddr(p)["0xa6"]; w.Stale || w.Status != "low_balance" {
		t.Errorf("inside three intervals: %+v", w)
	}
}
