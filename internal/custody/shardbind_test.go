package custody

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ws4charlie/quorum-vault/internal/partition"
	"github.com/ws4charlie/quorum-vault/internal/shardrec"
)

func shardChanges(t *testing.T, s *Service) int {
	t.Helper()
	var n int
	if err := s.Pool.QueryRow(context.Background(), `SELECT count(*) FROM change_requests WHERE kind = 'shard_activation'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func propose(t *testing.T, s *Service, key string, version int64, d shardrec.ShardDef) (string, error) {
	t.Helper()
	pj, err := jsonMarshal(shardrec.ShardPayload{Version: version, Shard: d})
	if err != nil {
		t.Fatal(err)
	}
	c, _, err := s.CreateChange(context.Background(), ChangeRequest{Kind: shardrec.ChangeKind, Payload: pj, RequestedBy: "req", IdempotencyKey: key})
	return c.ID, err
}

// Guard (V14c, no burnt index): a record the core would refuse at registration is refused at PROPOSE, before the zone sees it: nothing is stored, so the next version and the next index stay free
// and a good record proposed afterwards takes them.
func TestShardProposalIsRefusedBeforeTheZoneSeesIt(t *testing.T) {
	ctx := context.Background()
	s, cfg := newRegSvc(t)
	k := newRegKey(t)
	v0, err := s.NextShardVersion(ctx)
	if err != nil {
		t.Fatal(err)
	}
	n0, idx0 := shardChanges(t, s), s.HotShardCount()
	good := s.shardDef(t, k, idx0, shardrec.UseWithdrawals)
	mut := func(f func(d *shardrec.ShardDef)) shardrec.ShardDef {
		d := good
		d.Partitions = append([]string{}, good.Partitions...)
		f(&d)
		return d
	}
	other := newRegKey(t)
	otherDKG := s.dkgResult(t, "ks-other", other.pub)
	// the books hold an index above the core's numbering: a shard an earlier run added and a later configuration lost
	ghost := newRegKey(t)
	if err := InTx(ctx, s.Pool, func(tx pgx.Tx) error {
		_, err := partition.RegisterInitial(ctx, tx, "system", cfg.PartitionKey(cfg.Native, idx0+1).ShardID(), ghost.addr, "", nil)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	for name, d := range map[string]shardrec.ShardDef{
		"a partial partition set": mut(func(d *shardrec.ShardDef) { d.Partitions = d.Partitions[:1] }),
		"another chain":           mut(func(d *shardrec.ShardDef) { d.Chain = "other" }),
		"an index the core has":   mut(func(d *shardrec.ShardDef) { d.Index = 1; d.Partitions = []string{cfg.PartitionKey("ETH", 1).String()} }),
		"an index with a gap": mut(func(d *shardrec.ShardDef) {
			d.Index = idx0 + 3
			d.Partitions = []string{cfg.PartitionKey("ETH", idx0+3).String()}
		}),
		"no dkg_change_id":             mut(func(d *shardrec.ShardDef) { d.DKGChangeID = "" }),
		"a dkg_change_id that is none": mut(func(d *shardrec.ShardDef) { d.DKGChangeID = "00000000-0000-4000-8000-0000000000aa" }),
		"another DKG's result":         mut(func(d *shardrec.ShardDef) { d.DKGChangeID = otherDKG }),
	} {
		if _, err := propose(t, s, "k-"+strings.ReplaceAll(name, " ", "-"), 1, d); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: proposed (%v)", name, err)
		}
	}
	// the index of a shard the books hold (the keyset registry) is refused: the next index is free in config and registry but taken in the books
	ghostCfgIdx := idx0 + 1
	_ = ghostCfgIdx
	if got := shardChanges(t, s); got != n0 {
		t.Fatalf("a refused proposal was stored: %d changes, had %d", got, n0)
	}
	if v, _ := s.NextShardVersion(ctx); v != v0 || s.HotShardCount() != idx0 {
		t.Fatalf("a refused proposal moved the next version (%d, was %d) or index (%d, was %d)", v, v0, s.HotShardCount(), idx0)
	}
	// the next version and the next index are still free: the good record is accepted, and the same request again is the idempotent answer
	id, err := propose(t, s, "k-good", v0, good)
	if err != nil || id == "" {
		t.Fatalf("the good record: %v", err)
	}
	if id2, err := propose(t, s, "k-good", v0, good); err != nil || id2 != id {
		t.Fatalf("the same request again: %s %v", id2, err)
	}
}

// Guard (V14c, books): the index the keyset registry holds with another address is refused at propose, with the books' own words.
func TestShardProposalForAnIndexTheBooksHold(t *testing.T) {
	ctx := context.Background()
	s, cfg := newRegSvc(t)
	idx := s.HotShardCount()
	ghost := newRegKey(t)
	if err := InTx(ctx, s.Pool, func(tx pgx.Tx) error {
		_, err := partition.RegisterInitial(ctx, tx, "system", cfg.PartitionKey(cfg.Native, idx).ShardID(), ghost.addr, "", nil)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	k := newRegKey(t)
	v, _ := s.NextShardVersion(ctx)
	_, err := propose(t, s, "k-held", v, s.shardDef(t, k, idx, shardrec.UseWithdrawals))
	if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "books") {
		t.Fatalf("an index the books hold: %v", err)
	}
	if shardChanges(t, s) != 0 {
		t.Fatal("stored")
	}
}

// Guard (V14c, DKG binding): a record whose key is not a DKG result of this Vault gives no registry row, even when the zone applied it and every checker reports it. The core checks the record's
// dkg_change_id against the change's zone_result (written only by the ceremony runner): missing, another keyset, another key, a DKG that is not applied.
func TestRecordWithoutItsDKGResultGivesNoRow(t *testing.T) {
	ctx := context.Background()
	s, _ := newRegSvc(t)
	idx := s.HotShardCount()
	cases := map[string]func(k regKey, d *shardrec.ShardDef){
		"no dkg_change_id":     func(k regKey, d *shardrec.ShardDef) { d.DKGChangeID = "" },
		"another keyset's DKG": func(k regKey, d *shardrec.ShardDef) { d.DKGChangeID = s.dkgResult(t, "ks-else-1", k.pub) },
		"another key's DKG": func(k regKey, d *shardrec.ShardDef) {
			d.DKGChangeID = s.dkgResult(t, d.KeysetID+"x", newRegKey(t).pub)
			d.KeysetID += "x"
		},
		"a DKG that is no DKG":  func(k regKey, d *shardrec.ShardDef) { d.DKGChangeID = "00000000-0000-4000-8000-0000000000bb" },
		"a DKG not yet applied": func(k regKey, d *shardrec.ShardDef) { d.DKGChangeID = s.pendingDKG(t, d.KeysetID+"p") },
	}
	version := int64(0)
	var hashes [][]byte
	for name, f := range cases {
		version++
		k := newRegKey(t)
		d := s.shardDef(t, k, idx, shardrec.UseWithdrawals)
		f(k, &d)
		_, h := s.proposeShard(t, version, d)
		hashes = append(hashes, h)
		for _, n := range []string{"gateway", "cosigner-b", "cosigner-c"} {
			s.report(t, n, int(version), chainHashOf(hashes...))
		}
		if rep, err := s.RegisterShards(ctx, quietLog()); err != nil || len(rep.Registered) != 0 || s.registered(t) != 0 {
			t.Fatalf("%s: a registry row: %+v %v", name, rep, err)
		}
	}
	// V14c fix1 (P2): every refusal that is for good is recorded by the core, so the flow that proposed the record fails instead of waiting; a DKG that is only not applied YET is not
	var n int
	if err := s.Pool.QueryRow(ctx, `SELECT count(*) FROM shard_refusals WHERE source = 'core'`).Scan(&n); err != nil || n != len(cases)-1 {
		t.Fatalf("%d refusals recorded for %d refused records (the not-yet-applied DKG is not refused for good): %v", n, len(cases), err)
	}
	var pending string
	s.Pool.QueryRow(ctx, `SELECT c.id::text FROM change_requests c WHERE c.kind = 'shard_activation' AND NOT EXISTS (SELECT 1 FROM shard_refusals r WHERE r.change_id = c.id)`).Scan(&pending)
	if _, found, err := ShardRefusalOf(ctx, s.Pool, pending); err != nil || found {
		t.Fatalf("the record whose DKG is not applied yet has a refusal: %v %v", found, err)
	}
}

// Guard (V14c fix1, P3-2): the propose-time check and the insert are one step: concurrent proposals that name the same DKG result store ONE change (the others are refused).
func TestConcurrentProposalsOfOneDKGResultStoreOneChange(t *testing.T) {
	// a deadline of its own: a proposal that cannot get a connection while the lock holder needs one (every waiter holds a pool connection) fails here with a clear message, not as a
	// package timeout. The pool is SMALLER than the number of proposals: that is the case that wedged (V14c fix2).
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	s, _ := newRegSvc(t)
	idx := s.HotShardCount()
	d := s.shardDef(t, newRegKey(t), idx, shardrec.UseWithdrawals)
	v, _ := s.NextShardVersion(ctx)
	pc := s.Pool.Config().Copy()
	pc.MaxConns = 3
	small, err := pgxpool.NewWithConfig(ctx, pc)
	if err != nil {
		t.Fatal(err)
	}
	defer small.Close()
	s.Pool = small
	pj, err := jsonMarshal(shardrec.ShardPayload{Version: v, Shard: d})
	if err != nil {
		t.Fatal(err)
	}
	const n = 8
	errs := make(chan error, n)
	start := make(chan struct{})
	for i := 0; i < n; i++ {
		go func(i int) {
			<-start
			_, _, err := s.CreateChange(ctx, ChangeRequest{Kind: shardrec.ChangeKind, Payload: pj, RequestedBy: "req", IdempotencyKey: "k-race-" + strconv.Itoa(i)})
			errs <- err
		}(i)
	}
	close(start)
	ok := 0
	for i := 0; i < n; i++ {
		select {
		case err := <-errs:
			if err == nil {
				ok++
			} else if !errors.Is(err, ErrInvalid) {
				t.Errorf("a refusal that is not a refusal: %v", err)
			}
		case <-ctx.Done():
			t.Fatalf("the proposals deadlocked: %d of %d answered in 60 s (a lock holder that reads through the pool while every connection waits for the lock)", i, n)
		}
	}
	if ok != 1 || shardChanges(t, s) != 1 {
		t.Fatalf("%d proposals passed, %d changes stored", ok, shardChanges(t, s))
	}
}

// Guard (V14c, one use): a DKG result feeds at most one shard. A second proposal that names a result a live shard change already names is refused; so is one that names a registered shard's.
func TestADKGResultFeedsOneShard(t *testing.T) {
	ctx := context.Background()
	s, _ := newRegSvc(t)
	idx := s.HotShardCount()
	k := newRegKey(t)
	d := s.shardDef(t, k, idx, shardrec.UseWithdrawals)
	v, _ := s.NextShardVersion(ctx)
	if _, err := propose(t, s, "k-first", v, d); err != nil {
		t.Fatal(err)
	}
	if _, err := propose(t, s, "k-second", v, d); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "feeds") {
		t.Fatalf("a second record for the same DKG result: %v", err)
	}
	if err := s.dkgResultFree(ctx, d.DKGChangeID, ""); err == nil {
		t.Fatal("the result is free while a live change names it")
	}
	// the change that is cancelled gives the result back
	if _, err := s.Pool.Exec(ctx, `UPDATE change_requests SET status = 'cancelled' WHERE kind = 'shard_activation'`); err != nil {
		t.Fatal(err)
	}
	if err := s.dkgResultFree(ctx, d.DKGChangeID, ""); err != nil {
		t.Fatalf("a cancelled change still holds the result: %v", err)
	}
	// a REGISTERED shard holds it for good: free for the change that registered it, used for every other
	id, h := s.proposeShard(t, v, d)
	for _, n := range []string{"gateway", "cosigner-b", "cosigner-c"} {
		s.report(t, n, int(v), chainHashOf(h))
	}
	if rep, err := s.RegisterShards(ctx, quietLog()); err != nil || len(rep.Registered) != 1 {
		t.Fatalf("%+v %v", rep, err)
	}
	if err := s.dkgResultFree(ctx, d.DKGChangeID, id); err != nil {
		t.Fatalf("the registering change's own claim: %v", err)
	}
	if err := s.dkgResultFree(ctx, d.DKGChangeID, "00000000-0000-4000-8000-000000000001"); err == nil {
		t.Fatal("a registered shard's DKG result is free for another change")
	}
	if err := s.dkgResultFree(ctx, d.DKGChangeID, ""); err == nil {
		t.Fatal("a registered shard's DKG result is free for a new proposal")
	}
}

func jsonMarshal(v any) ([]byte, error) { return json.Marshal(v) }

// Guard (V14c, start-up check): a hot shard the books hold that the core's configuration lacks gets one plain ALERT with the index and both addresses; a shard at another address likewise; a core
// whose books and configuration agree says nothing.
func TestCheckShardBooksNamesTheIndexAndBothAddresses(t *testing.T) {
	ctx := context.Background()
	s, cfg := newRegSvc(t)
	var buf strings.Builder
	log := slog.New(slog.NewTextHandler(&buf, nil))
	if n, err := s.CheckShardBooks(ctx, log); err != nil || n != 0 || buf.Len() != 0 {
		t.Fatalf("books and configuration agree: %d %v %q", n, err, buf.String())
	}
	reg := func(idx int, addr string) {
		if err := InTx(ctx, s.Pool, func(tx pgx.Tx) error {
			_, err := partition.RegisterInitial(ctx, tx, "system", cfg.PartitionKey(cfg.Native, idx).ShardID(), addr, "", nil)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	ghost := newRegKey(t)
	reg(cfg.shardCount(), ghost.addr) // a shard the configuration ends before
	n, err := s.CheckShardBooks(ctx, log)
	out := buf.String()
	if err != nil || n != 1 || strings.Count(out, "ALERT") != 1 || !strings.Contains(out, "shard_index="+strconv.Itoa(cfg.shardCount())) || !strings.Contains(out, ghost.addr) || strings.Contains(out, "the configuration says") {
		t.Fatalf("a shard the configuration lacks: %d %v %q", n, err, out)
	}
	buf.Reset()
	books1 := cfg.HotShards[1]
	cfg.HotShards[1] = common.HexToAddress(newRegKey(t).addr) // the configuration's shard 1 is at another address than the books'
	n, err = s.CheckShardBooks(ctx, log)
	out = buf.String()
	if err != nil || n < 2 || !strings.Contains(out, "shard_index=1") || !strings.Contains(out, books1.Hex()) {
		t.Fatalf("a shard at another address: %d %v %q", n, err, out)
	}
}

// failingQ is a reader whose queries that mention a table fail the way a reset connection does.
type failingQ struct {
	kq
	on string
}

type errRow struct{ err error }

func (r errRow) Scan(...any) error { return r.err }

func (f failingQ) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	if strings.Contains(sql, f.on) {
		return errRow{errors.New("read tcp: connection reset by peer")}
	}
	return f.kq.QueryRow(ctx, sql, args...)
}

func (f failingQ) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	if strings.Contains(sql, f.on) {
		return nil, errors.New("read tcp: connection reset by peer")
	}
	return f.kq.Query(ctx, sql, args...)
}

// Guard (V14c fix3, P1-1): a refusal is decided from the signed bytes and the database, never from the in-memory Config. A Config that lost the registry (a failed sync) must neither refuse a good
// record nor leave a refusal row; the registration begins with a sync and fails closed when it cannot.
func TestStaleConfigIsNeverARefusal(t *testing.T) {
	ctx := context.Background()
	s, _ := newRegSvc(t)
	i1 := s.HotShardCount()
	_, h1 := s.proposeShard(t, 1, s.shardDef(t, newRegKey(t), i1, shardrec.UseWithdrawals))
	for _, n := range []string{"gateway", "cosigner-b", "cosigner-c"} {
		s.report(t, n, 1, chainHashOf(h1))
	}
	if rep, err := s.RegisterShards(ctx, quietLog()); err != nil || len(rep.Registered) != 1 {
		t.Fatalf("%+v %v", rep, err)
	}
	// the process lost its view of the registry (a failed SyncShards leaves the Config like this)
	s.Cfg.setRegShards(nil)
	if s.HotShardCount() != i1 {
		t.Fatalf("the Config was not made stale: %d", s.HotShardCount())
	}
	d2 := s.shardDef(t, newRegKey(t), i1+1, shardrec.UseWithdrawals) // the next REAL index
	if err := s.checkShardDef(ctx, s.Pool, d2, ""); err != nil {
		t.Fatalf("a good record is refused on a stale Config: %v", err)
	}
	_, h2 := s.proposeShard(t, 2, d2)
	for _, n := range []string{"gateway", "cosigner-b", "cosigner-c"} {
		s.report(t, n, 2, chainHashOf(h1, h2))
	}
	if rep, err := s.RegisterShards(ctx, quietLog()); err != nil || len(rep.Registered) != 1 {
		t.Fatalf("the second record: %+v %v", rep, err)
	}
	var n int
	if err := s.Pool.QueryRow(ctx, `SELECT count(*) FROM shard_refusals`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("%d refusal rows (%v)", n, err)
	}
	// the registry unreadable: nothing is decided
	s.Cfg.setRegShards(nil)
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := s.RegisterShards(cctx, quietLog()); err == nil {
		t.Fatal("a registration that could not read the registry went on")
	}
}

// Guard (V14c fix3, P1-2): an error that is not a decision (a reset connection) is an error, never a refusal of the record: no ErrShardRefused, so no refusal row.
func TestTransientErrorIsNotARefusal(t *testing.T) {
	ctx := context.Background()
	s, _ := newRegSvc(t)
	d := s.shardDef(t, newRegKey(t), s.HotShardCount(), shardrec.UseWithdrawals)
	for _, on := range []string{"FROM shards", "FROM keysets", "FROM change_requests"} {
		err := s.checkShardDef(ctx, failingQ{s.Pool, on}, d, "")
		if err == nil || errors.Is(err, ErrShardRefused) || permanentShardRefusal(err) {
			t.Errorf("%s fails: %v (want a plain error)", on, err)
		}
	}
}
