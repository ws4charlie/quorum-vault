package custody

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/ws4charlie/quorum-vault/internal/ceremony"
	"github.com/ws4charlie/quorum-vault/internal/chain"
	"github.com/ws4charlie/quorum-vault/internal/change"
	"github.com/ws4charlie/quorum-vault/internal/db/dbtest"
	"github.com/ws4charlie/quorum-vault/internal/gateway"
	"github.com/ws4charlie/quorum-vault/internal/shardrec"
)

// V14b: the core's registry of shards the zone added by a signed record.

type regKey struct {
	pub, addr string
}

func newRegKey(t *testing.T) regKey {
	t.Helper()
	k, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return regKey{pub: hex.EncodeToString(crypto.FromECDSAPub(&k.PublicKey)), addr: crypto.PubkeyToAddress(k.PublicKey).Hex()}
}

func newRegSvc(t *testing.T) (*Service, *Config) {
	t.Helper()
	gateway.RegisterChangeKinds()
	cfg, err := rebalFile(nil).Build()
	if err != nil {
		t.Fatal(err)
	}
	s := New(dbtest.New(t), cfg, refillChain{&fakeChain{fee: big.NewInt(0), statuses: map[string]chain.TxStatus{}}}, fakeReader{block: 50})
	s.ChangeCfg = ChangeSettings{Org: "org-1", TTL: time.Hour}
	if err := s.Bootstrap(context.Background()); err != nil {
		t.Fatal(err)
	}
	return s, cfg
}

// dkgResult makes an applied dkg_authorization change whose zone_result is the keyset (the key, its address, party A's report), the way the ceremony runner and the flow leave it, and returns its id.
func (s *Service) dkgResult(t *testing.T, keyset, pubHex string) string {
	t.Helper()
	ceremony.RegisterChangeKinds()
	ctx := context.Background()
	raw, _ := hex.DecodeString(pubHex)
	k, err := crypto.UnmarshalPubkey(raw)
	if err != nil {
		t.Fatal(err)
	}
	comp := hex.EncodeToString(crypto.CompressPubkey(k))
	p, err := ceremony.NewPayload(keyset, "ecdsa-2of3", "", "prod", time.Now(), time.Hour, func(b []byte) error { _, e := rand.Read(b); return e })
	if err != nil {
		t.Fatal(err)
	}
	pj, _ := json.Marshal(p)
	c, _, err := s.CreateChange(ctx, ChangeRequest{Kind: ceremony.ChangeKind, Payload: pj, RequestedBy: "req", IdempotencyKey: "dkg-" + keyset})
	if err != nil {
		t.Fatal(err)
	}
	res, _ := json.Marshal(ceremony.Result{KeysetID: keyset, PublicKey: comp, Generation: 1, Scheme: "ecdsa-2of3", Addresses: ceremony.AddressesOf("ecdsa-2of3", comp),
		Health: &ceremony.KeysetHealth{PublicKey: comp, Generation: 1, Resolved: true, Scheme: "ecdsa-2of3"}})
	if _, err := s.Pool.Exec(ctx, `UPDATE change_requests SET status = 'approved' WHERE id = $1`, c.ID); err != nil {
		t.Fatal(err)
	}
	var ok bool
	if err := s.Pool.QueryRow(ctx, `SELECT zone_dkg_change_mark($1::uuid, true, $2::jsonb, NULL)`, c.ID, string(res)).Scan(&ok); err != nil || !ok {
		t.Fatalf("marker: %v %v", ok, err)
	}
	if err := s.MarkDKGChangeApplied(ctx, c.ID); err != nil {
		t.Fatal(err)
	}
	return c.ID
}

// pendingDKG is a dkg_authorization change the runner has not marked (not applied).
func (s *Service) pendingDKG(t *testing.T, keyset string) string {
	t.Helper()
	ceremony.RegisterChangeKinds()
	p, err := ceremony.NewPayload(keyset, "ecdsa-2of3", "", "prod", time.Now(), time.Hour, func(b []byte) error { _, e := rand.Read(b); return e })
	if err != nil {
		t.Fatal(err)
	}
	pj, _ := json.Marshal(p)
	c, _, err := s.CreateChange(context.Background(), ChangeRequest{Kind: ceremony.ChangeKind, Payload: pj, RequestedBy: "req", IdempotencyKey: "dkgp-" + keyset})
	if err != nil {
		t.Fatal(err)
	}
	return c.ID
}

// shardDef is a record for the next shard of the core (index 2 here): the partitions of both assets.
func (s *Service) shardDef(t *testing.T, k regKey, idx int, use string) shardrec.ShardDef {
	t.Helper()
	d := shardrec.ShardDef{Chain: s.Cfg.Chain, Use: use, Index: idx, KeysetID: "ks-" + k.addr[2:8], Scheme: "ecdsa-2of3", PublicKey: k.pub, Address: k.addr}
	d.DKGChangeID = s.dkgResult(t, d.KeysetID, k.pub)
	for _, sym := range s.Cfg.AssetList {
		d.Partitions = append(d.Partitions, s.Cfg.PartitionKey(sym, idx).String())
	}
	return d
}

// storeShardChange stores a shard_activation change WITHOUT the propose-time check of V14c (CreateChange makes it): what a change looks like that was stored before the check existed, or by a core
// that did not make it. The registration must still refuse such a change on its own (verifyShardChange).
func (s *Service) storeShardChange(t *testing.T, version int64, d shardrec.ShardDef) string {
	t.Helper()
	ctx := context.Background()
	pj, err := json.Marshal(shardrec.ShardPayload{Version: version, Shard: d})
	if err != nil {
		t.Fatal(err)
	}
	cj, err := change.CanonicalJSON(pj)
	if err != nil {
		t.Fatal(err)
	}
	rh := sha256.Sum256(append([]byte(shardrec.ChangeKind+"\x00"), cj...))
	now := s.Now().UTC().Truncate(time.Second)
	h := change.Header{ID: uuid.NewString(), Org: s.ChangeCfg.Org, Kind: shardrec.ChangeKind, RequestedBy: "req", CreatedAt: now, ExpiresAt: now.Add(time.Hour)}
	canon, err := change.Canonical(h, cj)
	if err != nil {
		t.Fatal(err)
	}
	hash := change.Hash(canon)
	if _, err := s.Pool.Exec(ctx, `SELECT change_propose($1::uuid, $2, $3, $4::jsonb, $5, $6, $7, $8, $9, $10, $11)`,
		h.ID, h.Org, h.Kind, string(cj), canon, hash[:], h.RequestedBy, h.CreatedAt, h.ExpiresAt, "k-"+d.KeysetID, rh[:]); err != nil {
		t.Fatal(err)
	}
	return h.ID
}

// proposeShard stores a shard_activation change (storeShardChange), approved and handed to the zone (zone_applied_at), the way the zone's marker leaves it.
func (s *Service) proposeShard(t *testing.T, version int64, d shardrec.ShardDef) (id string, hash []byte) {
	t.Helper()
	ctx := context.Background()
	id = s.storeShardChange(t, version, d)
	for _, q := range []string{`UPDATE change_requests SET status = 'approved' WHERE id = $1`, `UPDATE change_requests SET zone_applied_at = now() WHERE id = $1`} {
		if _, err := s.Pool.Exec(ctx, q, id); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Pool.QueryRow(ctx, `SELECT hash FROM change_requests WHERE id = $1`, id).Scan(&hash); err != nil {
		t.Fatal(err)
	}
	return id, hash
}

// chainHashOf is the zone's chain hash over records with these change hashes: sha256(previous || hash), from the empty string.
func chainHashOf(hashes ...[]byte) string {
	var prev []byte
	for _, h := range hashes {
		sum := sha256.Sum256(append(append([]byte{}, prev...), h...))
		prev = sum[:]
	}
	return hex.EncodeToString(prev)
}

func (s *Service) report(t *testing.T, name string, version int, hash string) {
	t.Helper()
	if _, err := s.Pool.Exec(context.Background(), `INSERT INTO zone_status (name, heartbeat, shard_version, shard_hash) VALUES ($1, now(), $2, $3)
		ON CONFLICT (name) DO UPDATE SET heartbeat = now(), shard_version = $2, shard_hash = $3`, name, version, hash); err != nil {
		t.Fatal(err)
	}
}

func (s *Service) registered(t *testing.T) int {
	t.Helper()
	var n int
	if err := s.Pool.QueryRow(context.Background(), `SELECT count(*) FROM shards`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// Guard (V14b): no registry row before the zone has the record at the gateway AND both cosigners, and a forged "in force" does not give one: the cosigners' rows are what the worker can write, so
// with them alone (no gateway row), or with a cosigner on another chain, or the gateway behind, nothing is registered. When all three report the core's chain hash, the shard is registered, with
// its partitions, its ledger accounts and its keyset generation 1, and the core's Config knows it.
func TestRegisterShardsOnlyWhenTheZoneHoldsTheRecord(t *testing.T) {
	ctx := context.Background()
	s, cfg := newRegSvc(t)
	k := newRegKey(t)
	id, h := s.proposeShard(t, 1, s.shardDef(t, k, 2, shardrec.UseWithdrawals))
	good := chainHashOf(h)

	rep, err := s.RegisterShards(ctx, quietLog())
	if err != nil || len(rep.Registered) != 0 || rep.Waiting == "" || s.registered(t) != 0 {
		t.Fatalf("no zone report: %+v %v", rep, err)
	}
	// the cosigners' rows alone (what a compromised worker can write): the gateway never reported
	s.report(t, "cosigner-b", 1, good)
	s.report(t, "cosigner-c", 1, good)
	if rep, err = s.RegisterShards(ctx, quietLog()); err != nil || len(rep.Registered) != 0 || s.registered(t) != 0 {
		t.Fatalf("cosigner rows alone gave a registry row: %+v %v", rep, err)
	}
	// a gateway on another chain at the version, then behind
	s.report(t, "gateway", 1, strings.Repeat("0", 64))
	if rep, _ = s.RegisterShards(ctx, quietLog()); len(rep.Registered) != 0 || s.registered(t) != 0 {
		t.Fatal("a gateway holding another record gave a registry row")
	}
	s.report(t, "gateway", 0, "")
	if rep, _ = s.RegisterShards(ctx, quietLog()); len(rep.Registered) != 0 || s.registered(t) != 0 {
		t.Fatal("a gateway that has not applied the record gave a registry row")
	}
	// a live gateway replica that has not applied it holds the registration back
	if _, err := s.Pool.Exec(ctx, `INSERT INTO zone_status (name, heartbeat, shard_version, shard_hash) VALUES ('gateway/gw-1', now(), 0, '')`); err != nil {
		t.Fatal(err)
	}
	s.report(t, "gateway", 1, good)
	if rep, _ = s.RegisterShards(ctx, quietLog()); len(rep.Registered) != 0 || s.registered(t) != 0 {
		t.Fatal("a live gateway replica that is behind did not hold the registration back")
	}
	s.report(t, "gateway/gw-1", 1, good)
	// the row a replaced pod left (no heartbeat for over 60 s, behind): it holds nothing back
	if _, err := s.Pool.Exec(ctx, `INSERT INTO zone_status (name, heartbeat, shard_version, shard_hash) VALUES ('gateway/gw-replaced', now() - interval '2 minutes', 0, '')`); err != nil {
		t.Fatal(err)
	}
	rep, err = s.RegisterShards(ctx, quietLog())
	if err != nil || len(rep.Registered) != 1 || s.registered(t) != 1 {
		t.Fatalf("all checkers in force: %+v %v", rep, err)
	}
	// the Config knows the shard and its address; the ledger and the keyset registry too
	if cfg.shardCount() != 3 {
		t.Fatalf("shard count %d, want 3", cfg.shardCount())
	}
	p := cfg.PartitionKey("ETH", 2).String()
	if a, i, err := s.ShardAddressOf(p); err != nil || i != 2 || !strings.EqualFold(a, k.addr) {
		t.Fatalf("ShardAddressOf: %s %d %v", a, i, err)
	}
	var n int
	if err := s.Pool.QueryRow(ctx, `SELECT count(*) FROM ledger_accounts WHERE partition_id = ANY($1)`, []string{p, cfg.PartitionKey("USDT", 2).String()}).Scan(&n); err != nil || n != 4 { // hot and cold of two assets
		t.Fatalf("ledger accounts of the new shard: %d %v", n, err)
	}
	if err := s.Pool.QueryRow(ctx, `SELECT count(*) FROM keysets WHERE shard_id = $1 AND generation = 1 AND lower(address) = lower($2)`, string(cfg.shardIDOf(2)), k.addr).Scan(&n); err != nil || n != 1 {
		t.Fatalf("keyset generation 1 of the new shard: %d %v", n, err)
	}
	if err := s.Pool.QueryRow(ctx, `SELECT count(*) FROM shards WHERE change_id = $1::uuid AND idx = 2 AND status = 'active'`, id).Scan(&n); err != nil || n != 1 {
		t.Fatalf("the row: %d %v", n, err)
	}
	// again: nothing new; and a worker's service (a fresh Config, the table read) sees the shard
	if rep, err = s.RegisterShards(ctx, quietLog()); err != nil || len(rep.Registered) != 0 {
		t.Fatalf("a second pass: %+v %v", rep, err)
	}
	cfg2, err := rebalFile(nil).Build()
	if err != nil {
		t.Fatal(err)
	}
	w := New(s.Pool, cfg2, s.Chain, s.Reader)
	w.ChangeCfg = s.ChangeCfg
	if err := w.SyncShards(ctx, quietLog()); err != nil || cfg2.shardCount() != 3 {
		t.Fatalf("the worker's view: %d %v", cfg2.shardCount(), err)
	}
}

// Guard (V14b): the core's own checks of a change the zone applied: each tampered input is refused by verifyShardChange, and the registration then waits (it does not skip a record and register a later
// one).
func TestVerifyShardChangeRefusals(t *testing.T) {
	s, cfg := newRegSvc(t)
	k := newRegKey(t)
	good := s.shardDef(t, k, 2, shardrec.UseWithdrawals)
	mk := func(version int64, d shardrec.ShardDef, org string) (id string, canonical, hash []byte, payload string) {
		pj, _ := json.Marshal(shardrec.ShardPayload{Version: version, Shard: d})
		cj, err := change.CanonicalJSON(pj)
		if err != nil {
			t.Fatal(err)
		}
		id = "00000000-0000-4000-8000-000000000001"
		now := time.Now().UTC().Truncate(time.Second)
		canonical, err = change.Canonical(change.Header{ID: id, Org: org, Kind: shardrec.ChangeKind, RequestedBy: "req", CreatedAt: now, ExpiresAt: now.Add(time.Hour)}, cj)
		if err != nil {
			t.Fatal(err)
		}
		h := change.Hash(canonical)
		return id, canonical, h[:], string(cj)
	}
	if id, c, h, p := mk(1, good, "org-1"); true {
		if _, _, err := s.verifyShardChange(context.Background(), id, "org-1", c, h, p); err != nil {
			t.Fatalf("a good change: %v", err)
		}
		bad := append([]byte{}, h...)
		bad[0] ^= 1
		if _, _, err := s.verifyShardChange(context.Background(), id, "org-1", c, bad, p); err == nil {
			t.Error("bytes that do not hash to the row's hash")
		}
		if _, _, err := s.verifyShardChange(context.Background(), id, "org-2", c, h, p); err == nil {
			t.Error("another org")
		}
		if _, _, err := s.verifyShardChange(context.Background(), "00000000-0000-4000-8000-000000000002", "org-1", c, h, p); err == nil {
			t.Error("the row is another change than the bytes")
		}
		if _, _, err := s.verifyShardChange(context.Background(), id, "org-1", c, h, strings.Replace(p, "\"use\":\"withdrawals\"", "\"use\":\"gate\"", 1)); err == nil {
			t.Error("a row payload that is not the signed payload")
		}
	}
	mut := func(name string, f func(d *shardrec.ShardDef)) {
		d := good
		d.Partitions = append([]string{}, good.Partitions...)
		f(&d)
		id, c, h, p := mk(1, d, "org-1")
		if _, _, err := s.verifyShardChange(context.Background(), id, "org-1", c, h, p); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	mut("another chain", func(d *shardrec.ShardDef) { d.Chain = "other" })
	mut("an index with a gap", func(d *shardrec.ShardDef) {
		d.Index = 5
		d.Partitions = []string{cfg.PartitionKey("ETH", 5).String()}
	})
	mut("an index the core already has", func(d *shardrec.ShardDef) {
		d.Index = 1
		d.Partitions = []string{cfg.PartitionKey("ETH", 1).String()}
	})
	mut("an address that is not the key's", func(d *shardrec.ShardDef) { d.Address = newRegKey(t).addr })
	mut("a partition of an asset this core does not have", func(d *shardrec.ShardDef) {
		d.Partitions = []string{"qv-us/" + cfg.Chain + "/DAI/hot/omnibus/2"}
	})
	for name, addr := range map[string]common.Address{"a config hot address": cfg.HotShards[0], "the cold address": cfg.EVM.ColdAddresses["omnibus/native"], "the factory": cfg.EVM.Factory} {
		// a key whose address is the one in use cannot be made: the core's address check is on the address of the payload, tested through addressIsNew
		if err := s.addressIsNew(context.Background(), addr); err == nil {
			t.Errorf("%s: the core accepts it as new", name)
		}
	}
}

// Guard (V14b): the database holds the registry's rules, as the real roles: the worker has no INSERT and no UPDATE; the core cannot insert a row for a change that is not in force, a row that says
// something else than its change's payload, or a row for another kind of change; a row is never updated or deleted.
func TestShardRegistryTableRules(t *testing.T) {
	ctx := context.Background()
	s, _ := newRegSvc(t)
	k := newRegKey(t)
	id, h := s.proposeShard(t, 1, s.shardDef(t, k, 2, shardrec.UseWithdrawals))
	insertSQL := `INSERT INTO shards (org, chain, idx, use, keyset_id, public_key, address, partitions, version, change_id) VALUES ('org-1', $1, 2, 'withdrawals', $2, $3, $4, $5, 1, $6::uuid)`
	args := []any{s.Cfg.Chain, "ks-" + k.addr[2:8], k.pub, k.addr, []string{s.Cfg.PartitionKey("ETH", 2).String(), s.Cfg.PartitionKey("USDT", 2).String()}, id}
	asRole := func(role string, f func(tx pgx.Tx)) {
		t.Helper()
		tx, err := s.Pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		if _, err := tx.Exec(ctx, `SET LOCAL ROLE `+role); err != nil {
			t.Fatalf("cannot act as %s: %v", role, err)
		}
		f(tx)
	}
	asRole("qv_worker", func(tx pgx.Tx) {
		if _, err := tx.Exec(ctx, insertSQL, args...); err == nil {
			t.Error("the worker inserted a registry row")
		}
	})
	asRole("qv_core", func(tx pgx.Tx) { // the core, but the zone does not report the change in force
		if _, err := tx.Exec(ctx, insertSQL, args...); err == nil || !strings.Contains(err.Error(), "in force") {
			t.Errorf("a row for a change that is not in force: %v", err)
		}
	})
	good := chainHashOf(h)
	for _, n := range []string{"gateway", "cosigner-b", "cosigner-c"} {
		s.report(t, n, 1, good)
	}
	asRole("qv_core", func(tx pgx.Tx) {
		bad := append([]any{}, args...)
		bad[3] = newRegKey(t).addr // another address than the payload's
		if _, err := tx.Exec(ctx, insertSQL, bad...); err == nil || !strings.Contains(err.Error(), "payload") {
			t.Errorf("a row that does not say what the change says: %v", err)
		}
	})
	asRole("qv_core", func(tx pgx.Tx) {
		if _, err := tx.Exec(ctx, insertSQL, args...); err != nil {
			t.Errorf("the core's row for a change in force: %v", err)
		}
		if _, err := tx.Exec(ctx, `UPDATE shards SET use = 'gate'`); err == nil {
			t.Error("a registered shard was updated")
		}
		if _, err := tx.Exec(ctx, `DELETE FROM shards`); err == nil {
			t.Error("a registered shard was deleted")
		}
	})
	asRole("qv_worker", func(tx pgx.Tx) {
		if _, err := tx.Exec(ctx, `SELECT count(*) FROM shards`); err != nil {
			t.Errorf("the worker cannot read the registry: %v", err)
		}
	})
}

// Guard (V14b, segregation): a registered `gate` shard is Gate's: a withdrawal never picks it however rich it is, the rebalance planner never touches it, and a `withdrawals` shard of the registry is
// picked like a config shard when it has the most free liquidity. When the Gate registry cannot be read every shard counts as Gate's (V10's fail-closed rule), the registry's too.
func TestRegistryShardsFollowTheSegregationRules(t *testing.T) {
	ctx := context.Background()
	s, cfg := newRegSvc(t)
	reg := func(version int64, idx int, use string, hashes ...[]byte) []byte {
		k := newRegKey(t)
		_, h := s.proposeShard(t, version, s.shardDef(t, k, idx, use))
		hashes = append(hashes, h)
		c := chainHashOf(hashes...)
		for _, n := range []string{"gateway", "cosigner-b", "cosigner-c"} {
			s.report(t, n, int(version), c)
		}
		if rep, err := s.RegisterShards(ctx, quietLog()); err != nil || len(rep.Registered) != 1 {
			t.Fatalf("registering shard %d: %+v %v", idx, rep, err)
		}
		return h
	}
	h1 := reg(1, 2, shardrec.UseGate)
	if !cfg.GateShard(2) || !s.GateShard(2) || s.GateShard(0) {
		t.Fatalf("gate shard: config %v service %v, shard 0 %v", cfg.GateShard(2), s.GateShard(2), s.GateShard(0))
	}
	for i, amt := range []int64{100, 50, 1_000_000} { // shard 2 (the registry's, Gate's) is by far the richest
		if err := s.FundHotAsset(ctx, "seed-"+itoa(i), i, "USDT", big.NewInt(amt)); err != nil {
			t.Fatal(err)
		}
	}
	pick := func(asset string) string {
		var part string
		if err := InTx(ctx, s.Pool, func(tx pgx.Tx) error {
			gate, err := s.GateShards(ctx)
			if err != nil {
				return err
			}
			part, err = s.pickShard(ctx, tx, gate, asset, big.NewInt(10))
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return part
	}
	if got, want := pick("USDT"), cfg.PartitionKey("USDT", 0).String(); got != want {
		t.Fatalf("picked %s, want %s: the richest shard that is not Gate's", got, want)
	}
	// rebalance: shard 2 is the fullest, but Gate's: a dry shard 1 is fed from shard 0
	for i, amt := range []int64{450, 0, 900} {
		if amt > 0 {
			if err := s.FundHot(ctx, "rb-"+itoa(i), i, big.NewInt(amt)); err != nil {
				t.Fatal(err)
			}
		}
	}
	moves, err := s.PlanRebalances(ctx, quietLog())
	if err != nil || len(moves) == 0 {
		t.Fatalf("rebalance: %v %v", moves, err)
	}
	for _, m := range moves {
		for _, p := range []string{m.PartitionID, m.ToPartitionID} {
			if mustShard(t, cfg, p) == 2 {
				t.Errorf("move %s touches the registry's Gate shard", m.ID)
			}
		}
	}
	// a withdrawals shard of the registry (index 3): the richest, so a withdrawal takes it; the rebalance planner leaves it alone (the configuration gives it no target)
	reg(2, 3, shardrec.UseWithdrawals, h1)
	if err := s.FundHotAsset(ctx, "seed-3", 3, "USDT", big.NewInt(2_000_000)); err != nil {
		t.Fatal(err)
	}
	if got, want := pick("USDT"), cfg.PartitionKey("USDT", 3).String(); got != want {
		t.Fatalf("picked %s, want the registry's withdrawals shard %s", got, want)
	}
	if moves, err = s.PlanRebalances(ctx, quietLog()); err != nil {
		t.Fatalf("a registry withdrawals shard broke the rebalance planner: %v", err)
	}
	for _, m := range moves {
		for _, p := range []string{m.PartitionID, m.ToPartitionID} {
			if i := mustShard(t, cfg, p); i >= 2 {
				t.Errorf("move %s touches the registry's shard %d", m.ID, i)
			}
		}
	}
	// fail closed: with the registry unreadable every shard, the registry's too, counts as Gate's
	good := s.Pool
	closed := dbtest.New(t)
	closed.Close()
	s.Pool = closed
	s.gateReg.drop()
	if !s.GateShard(2) || !s.GateShard(3) || !s.GateShard(0) {
		t.Error("an unreadable registry must make every shard Gate's")
	}
	s.Pool = good
}

// Guard (V14b): Reconcile is clean with a registry shard, and it really looks at it: the shard's hot account is compared with the chain at the shard's address (the books and the chain agree: clean;
// the chain holds a wei more: a difference on the registry shard's check).
func TestReconcileIsCleanWithARegistryShard(t *testing.T) {
	ctx := context.Background()
	s, _ := newRegSvc(t)
	m := newModel()
	s.Reader = m
	if _, err := s.Pool.Exec(ctx, `INSERT INTO chain_cursors (chain, next_height) VALUES ($1, 200)`, testChain); err != nil {
		t.Fatal(err)
	}
	k := newRegKey(t)
	_, h := s.proposeShard(t, 1, s.shardDef(t, k, 2, shardrec.UseWithdrawals))
	for _, n := range []string{"gateway", "cosigner-b", "cosigner-c"} {
		s.report(t, n, 1, chainHashOf(h))
	}
	if rep, err := s.RegisterShards(ctx, quietLog()); err != nil || len(rep.Registered) != 1 {
		t.Fatalf("%+v %v", rep, err)
	}
	if err := s.FundHot(ctx, "seed-reg", 2, tenETH); err != nil {
		t.Fatal(err)
	}
	m.mu.Lock()
	m.bal[key(k.addr, "ETH")] = new(big.Int).Set(tenETH)
	m.mu.Unlock()
	rep := mustReconcile(t, s)
	requireClean(t, "a registry shard the books and the chain agree on", rep)
	seen := false
	for _, c := range rep.Checks {
		if c.Name == "hot" && strings.EqualFold(c.Subject, k.addr) {
			seen = true
		}
	}
	if !seen {
		t.Fatalf("the registry shard's address is not in the report: %+v", rep.Checks)
	}
	m.add(k.addr, "ETH", 1) // the chain holds a wei the books do not
	if rep = mustReconcile(t, s); rep.Clean {
		t.Fatal("a difference on the registry shard's address was not reported")
	}
}
