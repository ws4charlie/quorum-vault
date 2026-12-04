package console

import (
	"crypto/sha256"
	"encoding/hex"
	"math/big"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/ws4charlie/quorum-vault/internal/custody"
	"github.com/ws4charlie/quorum-vault/internal/partition"
)

// Wallets are the addresses of this Vault: the hot shards' generations (the ones that pay withdrawals, and the ones of the Gate-governed wallets) and the
// configured cold addresses. What is listed is the keyset registry (keysets, keyset_drains) and the configuration; the balances come from wallet_balances,
// which the worker fills from the chain on a timer. A request never reads the chain: this package holds no chain reader (a test checks that).

// DefaultWalletPollEvery is the worker's default wallet balance poll interval (qv-worker -wallet-balances-interval).
const DefaultWalletPollEvery = 45 * time.Second

// staleAfter is how many poll intervals old the newest balance of a wallet may be.
const staleAfter = 3

// WalletAsset is one configured asset as the wallet list names it.
type WalletAsset struct {
	Asset    string // CAIP-19
	Decimals int
}

// WalletAlert is a low-balance threshold: the wallet (a hot shard id, or a cold address), the asset symbol and the amount below which it shows low_balance.
type WalletAlert struct {
	Shard, Address, Asset string
	Below                 *big.Int
}

// WalletsConfig is what the wallet list needs from the core's configuration.
type WalletsConfig struct {
	Gate   map[string]string      // Gate wallet id -> the partition id that pays
	Cold   []custody.ColdWallet   // the configured cold addresses
	Assets map[string]WalletAsset // symbol -> CAIP-19 and decimals (EVM only; other families show no balances)
	Alerts []WalletAlert
}

// WalletsFromConfig reads the wallet list's settings from the core's configuration.
func WalletsFromConfig(cfg *custody.Config, chainID string) WalletsConfig {
	w := WalletsConfig{Gate: map[string]string{}, Cold: cfg.ColdWallets(), Assets: map[string]WalletAsset{}}
	if cfg.Gate != nil {
		for id, g := range cfg.Gate.Wallets {
			w.Gate[id] = g.Partition
		}
	}
	if cfg.Family == "" || cfg.Family == custody.FamilyEVM {
		for sym, a := range cfg.Assets {
			if a.Native() {
				w.Assets[sym] = WalletAsset{Asset: chainID + "/slip44:60", Decimals: a.Decimals}
			} else {
				w.Assets[sym] = WalletAsset{Asset: chainID + "/erc20:" + strings.ToLower(a.Address.Hex()), Decimals: a.Decimals}
			}
		}
	}
	for _, a := range cfg.WalletAlerts {
		w.Alerts = append(w.Alerts, WalletAlert{Shard: a.Shard, Address: a.Address, Asset: a.Asset, Below: a.Below})
	}
	return w
}

// WalletBalance is one asset's cached balance.
type WalletBalance struct {
	Asset     string    `json:"asset"`
	Amount    string    `json:"amount"`
	Decimals  *int      `json:"decimals"`
	AsOfBlock int64     `json:"as_of_block"`
	PolledAt  time.Time `json:"polled_at"` // when the worker read it
}

// Wallet is one item of GET /console/v1/wallets.
type Wallet struct {
	ID           string          `json:"id"`
	Use          string          `json:"use"` // gate | withdrawals | cold
	Chain        string          `json:"chain"`
	Address      string          `json:"address"`
	ShardID      *string         `json:"shard_id"`   // the keyset shard; null for a cold address
	Generation   *int            `json:"generation"` // null for a cold address
	Balances     []WalletBalance `json:"balances"`
	Stale        bool            `json:"stale"`  // the newest balance is older than three poll intervals, or there is none: the balances (and low_balance) cannot be trusted
	Status       string          `json:"status"` // active | draining | retired | low_balance
	KeysetState  *string         `json:"keyset_state"`
	GateWalletID *string         `json:"gate_wallet_id"`
	PartitionID  *string         `json:"partition_id"` // the Gate wallet's partition (the `shard_id` of a signature)
	Org          string          `json:"org"`
}

// WalletGeneration is one generation of the shard of a wallet.
type WalletGeneration struct {
	Generation int          `json:"generation"`
	Address    string       `json:"address"`
	State      string       `json:"state"`
	Successor  *int         `json:"successor"`
	Drain      *WalletDrain `json:"drain"`
}

// WalletDrain is what the drain planner last found for a generation that is leaving.
type WalletDrain struct {
	State  string `json:"state"` // moving | waiting | drained
	Reason string `json:"reason"`
}

// WalletDetail is GET /console/v1/wallets/{id}.
type WalletDetail struct {
	Wallet
	Generations []WalletGeneration `json:"generations"`
	Drain       *WalletDrain       `json:"drain"`
}

var (
	reWalletChain = regexp.MustCompile(`^[a-z0-9-]{3,8}:[A-Za-z0-9-]{1,32}$`)
	reWalletID    = regexp.MustCompile(`^w_[0-9a-f]{20}$`)
)

func walletID(key string) string {
	h := sha256.Sum256([]byte(key))
	return "w_" + hex.EncodeToString(h[:])[:20]
}

// keysetStatus maps a keyset state to the wallet status: a compromised generation is leaving, like a draining one (keyset_state keeps the exact word).
func keysetStatus(state string) string {
	switch state {
	case "draining", "compromised":
		return "draining"
	case "retired":
		return "retired"
	}
	return "active"
}

type keysetRow struct {
	shard, address, state string
	gen, successor        int
	drain                 *WalletDrain
}

// loadWallets builds every wallet from the registry, the configuration and the balance cache.
func (a *API) loadWallets(r *http.Request) ([]WalletDetail, *Error) {
	ctx := r.Context()
	var ks []keysetRow
	rows, err := a.d.Pool.Query(ctx, `SELECT k.shard_id, k.generation, k.address, k.state, COALESCE(k.successor, 0), d.state, d.reason
		FROM keysets k LEFT JOIN keyset_drains d ON d.shard_id = k.shard_id AND d.generation = k.generation WHERE k.state <> 'candidate' ORDER BY k.shard_id, k.generation`)
	if err != nil {
		return nil, a.internalErr("wallets keysets", err)
	}
	for rows.Next() {
		var k keysetRow
		var ds, dr *string
		if err := rows.Scan(&k.shard, &k.gen, &k.address, &k.state, &k.successor, &ds, &dr); err != nil {
			rows.Close()
			return nil, a.internalErr("wallets keysets scan", err)
		}
		if ds != nil {
			k.drain = &WalletDrain{State: *ds}
			if dr != nil {
				k.drain.Reason = *dr
			}
		}
		ks = append(ks, k)
	}
	rows.Close()
	if rows.Err() != nil {
		return nil, a.internalErr("wallets keysets rows", rows.Err())
	}
	type bal struct {
		amount string
		block  int64
		at     time.Time
	}
	bals := map[string]map[string]bal{}
	brows, err := a.d.Pool.Query(ctx, `SELECT address, asset, amount::text, as_of_block, polled_at FROM wallet_balances`)
	if err != nil {
		return nil, a.internalErr("wallets balances", err)
	}
	for brows.Next() {
		var addr, sym, amt string
		var blk int64
		var at time.Time
		if err := brows.Scan(&addr, &sym, &amt, &blk, &at); err != nil {
			brows.Close()
			return nil, a.internalErr("wallets balances scan", err)
		}
		if bals[addr] == nil {
			bals[addr] = map[string]bal{}
		}
		bals[addr][sym] = bal{amt, blk, at}
	}
	brows.Close()
	if brows.Err() != nil {
		return nil, a.internalErr("wallets balances rows", brows.Err())
	}

	gateOfShard := map[string][2]string{} // shard id -> {gate wallet id, partition id}
	gates := map[string]string{}          // the Gate wallets: the registry (the database), and the config's entries it does not have yet
	for id, p := range a.d.Wallets.Gate {
		gates[id] = p
	}
	grows, gerr := a.d.Pool.Query(r.Context(), `SELECT wallet_id, partition FROM gate_wallets WHERE org = $1`, a.cfg.Org)
	if gerr != nil {
		return nil, a.internalErr("wallets gate registry", gerr)
	}
	for grows.Next() {
		var id, p string
		if err := grows.Scan(&id, &p); err != nil {
			grows.Close()
			return nil, a.internalErr("wallets gate registry", err)
		}
		gates[id] = p
	}
	grows.Close()
	if grows.Err() != nil {
		return nil, a.internalErr("wallets gate registry", grows.Err())
	}
	for id, p := range gates {
		if k, err := partition.Parse(p); err == nil {
			gateOfShard[string(k.ShardID())] = [2]string{id, p}
		}
	}
	balancesOf := func(addr string) []WalletBalance {
		out := []WalletBalance{}
		var syms []string
		for sym := range bals[addr] {
			if _, ok := a.d.Wallets.Assets[sym]; ok {
				syms = append(syms, sym)
			}
		}
		sort.Strings(syms)
		for _, sym := range syms {
			as, b := a.d.Wallets.Assets[sym], bals[addr][sym]
			d := as.Decimals
			out = append(out, WalletBalance{Asset: as.Asset, Amount: b.amount, Decimals: &d, AsOfBlock: b.block, PolledAt: b.at.UTC()})
		}
		return out
	}
	// stale: balances are polled (an EVM chain) and the newest row of the address is older than three intervals, or there is none
	now := a.d.Now()
	stale := func(addr string) bool {
		if len(a.d.Wallets.Assets) == 0 {
			return false
		}
		var newest time.Time
		for sym, b := range bals[addr] {
			if _, ok := a.d.Wallets.Assets[sym]; ok && b.at.After(newest) {
				newest = b.at
			}
		}
		return newest.IsZero() || now.Sub(newest) > staleAfter*a.cfg.WalletPollEvery
	}
	low := func(addr, shard string) bool {
		for _, al := range a.d.Wallets.Alerts {
			if (al.Shard != "" && al.Shard != shard) || (al.Address != "" && !strings.EqualFold(al.Address, addr)) {
				continue
			}
			if b, ok := bals[addr][al.Asset]; ok {
				if n, ok := new(big.Int).SetString(b.amount, 10); ok && n.Cmp(al.Below) < 0 {
					return true
				}
			}
		}
		return false
	}
	byShard := map[string][]WalletGeneration{}
	for _, k := range ks {
		g := WalletGeneration{Generation: k.gen, Address: k.address, State: k.state, Drain: k.drain}
		if k.successor > 0 {
			s := k.successor
			g.Successor = &s
		}
		byShard[k.shard] = append(byShard[k.shard], g)
	}
	var out []WalletDetail
	for _, k := range ks {
		shard, gen, state := k.shard, k.gen, k.state
		w := Wallet{ID: walletID("hot|" + k.shard + "|" + itoa(k.gen)), Use: "withdrawals", Chain: a.d.ChainID, Address: k.address, ShardID: &shard, Generation: &gen,
			Balances: balancesOf(k.address), Status: keysetStatus(k.state), KeysetState: &state, Org: a.cfg.Org}
		if g, ok := gateOfShard[k.shard]; ok {
			w.Use = "gate"
			id, p := g[0], g[1]
			w.GateWalletID, w.PartitionID = &id, &p
		}
		w.Stale = stale(k.address)
		if w.Status == "active" && !w.Stale && low(k.address, k.shard) {
			w.Status = "low_balance"
		}
		out = append(out, WalletDetail{Wallet: w, Generations: byShard[k.shard], Drain: k.drain})
	}
	for _, c := range a.d.Wallets.Cold {
		w := Wallet{ID: walletID("cold|" + c.Address), Use: "cold", Chain: a.d.ChainID, Address: c.Address, Balances: balancesOf(c.Address), Status: "active", Org: a.cfg.Org}
		if c.Retiring {
			w.Status = "draining"
		}
		w.Stale = stale(c.Address)
		if w.Status == "active" && !w.Stale && low(c.Address, "") {
			w.Status = "low_balance"
		}
		out = append(out, WalletDetail{Wallet: w, Generations: []WalletGeneration{}})
	}
	for i := range out {
		if out[i].Generations == nil {
			out[i].Generations = []WalletGeneration{}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func itoa(n int) string { return big.NewInt(int64(n)).String() }

type walletCursor struct {
	After string `json:"a"`
	F     string `json:"f"`
}

func (a *API) listWallets(w http.ResponseWriter, r *http.Request) {
	q, e := Query(r, true, "use", "chain", "status")
	if e != nil {
		WriteError(w, e)
		return
	}
	page, e := ParsePage(q)
	if e != nil {
		WriteError(w, e)
		return
	}
	if v, ok := q["use"]; ok && v != "gate" && v != "withdrawals" && v != "cold" {
		WriteError(w, BadRequest("use", "use must be gate, withdrawals or cold"))
		return
	}
	if v, ok := q["status"]; ok && v != "active" && v != "draining" && v != "retired" && v != "low_balance" {
		WriteError(w, BadRequest("status", "status must be active, draining, retired or low_balance"))
		return
	}
	if v, ok := q["chain"]; ok && !reWalletChain.MatchString(v) {
		WriteError(w, BadRequest("chain", "chain must be a CAIP-2 chain id, such as eip155:8453"))
		return
	}
	fh := filterHash(q)
	var cur walletCursor
	if page.Cursor != "" {
		if e := DecodeCursor(page.Cursor, &cur); e != nil {
			WriteError(w, e)
			return
		}
		if cur.F != fh || (cur.After != "" && !reWalletID.MatchString(cur.After)) {
			WriteError(w, BadRequest("cursor", "cursor is not one this API gave for these filters"))
			return
		}
	}
	all, e := a.loadWallets(r)
	if e != nil {
		WriteError(w, e)
		return
	}
	out := []Wallet{}
	more := false
	for _, x := range all {
		if x.ID <= cur.After || (q["use"] != "" && x.Use != q["use"]) || (q["status"] != "" && x.Status != q["status"]) || (q["chain"] != "" && x.Chain != q["chain"]) {
			continue
		}
		if len(out) == page.Limit {
			more = true
			break
		}
		out = append(out, x.Wallet)
	}
	var next *string
	if more {
		c, err := EncodeCursor(walletCursor{After: out[len(out)-1].ID, F: fh})
		if err != nil {
			a.internal(w, "wallets cursor", err)
			return
		}
		next = &c
	}
	WriteJSON(w, http.StatusOK, map[string]any{"wallets": out, "next_cursor": next})
}

func (a *API) getWallet(w http.ResponseWriter, r *http.Request) {
	if _, e := Query(r, false); e != nil {
		WriteError(w, e)
		return
	}
	id := r.PathValue("id")
	if !reWalletID.MatchString(id) {
		WriteError(w, BadRequest("id", "id is not a wallet id of this API"))
		return
	}
	all, e := a.loadWallets(r)
	if e != nil {
		WriteError(w, e)
		return
	}
	for _, x := range all {
		if x.ID == id {
			WriteJSON(w, http.StatusOK, x)
			return
		}
	}
	WriteError(w, &Error{Status: http.StatusNotFound, Code: CodeNotFound, Message: "no wallet with this id"})
}
