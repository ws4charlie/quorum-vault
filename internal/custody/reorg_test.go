package custody

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ws4charlie/quorum-vault/internal/auth/authtest"
	"github.com/ws4charlie/quorum-vault/internal/chain"
	"github.com/ws4charlie/quorum-vault/internal/db/dbtest"
	"github.com/ws4charlie/quorum-vault/internal/ledger"
	"github.com/ws4charlie/quorum-vault/internal/pki"
	"github.com/ws4charlie/quorum-vault/internal/pki/pkitest"
)

// rollbackChain is a chain cell with a reorg rollback (chain.ReorgRoller) and its own books (chain.Settler), scripted by the test: the fork point,
// the orphaned settles, what each output drop finds (by txid; removed when not named), the fundings above the fork.
type rollbackChain struct {
	*fakeChain
	fork      chain.ForkPoint
	forkErr   error
	settles   []chain.ReorgSettle
	drops     map[string]string // txid -> chain.Drop* (default DropRemoved)
	fundings  []chain.FundingRef
	dropped   []string // txids DropOutput removed, in calls that committed or not
	reconfirm map[string]chain.Reconfirmation
	failing   map[string]error     // txid -> what Reconfirm fails with
	ages      map[string]time.Time // txid -> when the rollback marked it
	alerted   map[string]bool
	skip      map[string]string // txid -> why RollbackSettles skips it
	settled   []string          // txids Settle booked
	double    []string
	replaced  []string // "txid>replacement"
	obsolete  []string
	slow      map[string]bool  // txid -> Reconfirm waits until its context ends
	alertErr  map[string]error // txid -> what MarkReconfirmAlerted fails with
}

func (r *rollbackChain) ForkPoint(context.Context, int) (chain.ForkPoint, error) {
	return r.fork, r.forkErr
}
func (r *rollbackChain) ReorgSettles(context.Context, chain.ForkPoint, int) ([]chain.ReorgSettle, error) {
	return r.settles, nil
}
func (r *rollbackChain) RollbackSettles(_ context.Context, tx pgx.Tx, id string, settles []chain.ReorgSettle) ([]chain.SettleRollback, error) {
	var out []chain.SettleRollback
	for _, s := range settles {
		if _, err := tx.Exec(context.Background(), `SELECT 1`); err != nil {
			return nil, err
		}
		if why := r.skip[s.TxID]; why != "" {
			out = append(out, chain.SettleRollback{ReorgSettle: s, Action: "skipped", Detail: why})
			continue
		}
		out = append(out, chain.SettleRollback{ReorgSettle: s, Action: "rolled_back", InputsReserved: []string{"in:0"}})
	}
	return out, nil
}
func (r *rollbackChain) DropOutput(_ context.Context, _ pgx.Tx, txid string, _ uint32, _ string, reDriven map[string]bool) (string, string, error) {
	switch r.drops[txid] {
	case chain.DropFlagged:
		return chain.DropFlagged, "reserved sweep/s1", nil
	case chain.DropKept:
		if reDriven["withdrawal/w1"] {
			return chain.DropKept, "reserved withdrawal/w1", nil
		}
		return chain.DropFlagged, "reserved withdrawal/w1", nil
	}
	r.dropped = append(r.dropped, txid)
	return chain.DropRemoved, "available", nil
}
func (r *rollbackChain) FundingsAbove(context.Context, pgx.Tx, uint64) ([]chain.FundingRef, error) {
	return r.fundings, nil
}
func (r *rollbackChain) Reconfirming(context.Context) ([]chain.ReorgAttempt, error) {
	var ids []string
	for txid := range r.reconfirm {
		ids = append(ids, txid)
	}
	sort.Strings(ids)
	var out []chain.ReorgAttempt
	for _, txid := range ids {
		out = append(out, chain.ReorgAttempt{OwnerKind: "withdrawal", OwnerID: "w1", TxID: txid, ReorgedAt: r.ages[txid], Alerted: r.alerted[txid]})
	}
	return out, nil
}
func (r *rollbackChain) Reconfirm(ctx context.Context, a chain.ReorgAttempt) (chain.Reconfirmation, error) {
	if r.slow[a.TxID] {
		<-ctx.Done()
		return chain.Reconfirmation{}, ctx.Err()
	}
	if err := r.failing[a.TxID]; err != nil {
		return chain.Reconfirmation{}, err
	}
	rc := r.reconfirm[a.TxID]
	rc.Detail = "scripted"
	return rc, nil
}
func (r *rollbackChain) MarkReplaced(_ context.Context, _ pgx.Tx, a chain.ReorgAttempt, replacement, kind string) ([]string, error) {
	r.replaced = append(r.replaced, a.TxID+">"+replacement)
	delete(r.reconfirm, a.TxID)
	if kind == "cancel" {
		return []string{replacement + ":0"}, nil
	}
	return nil, nil
}
func (r *rollbackChain) MarkObsolete(_ context.Context, _ pgx.Tx, a chain.ReorgAttempt) ([]string, error) {
	r.obsolete = append(r.obsolete, a.TxID)
	delete(r.reconfirm, a.TxID)
	return nil, nil
}
func (r *rollbackChain) MarkReconfirmAlerted(_ context.Context, a chain.ReorgAttempt) (bool, error) {
	if err := r.alertErr[a.TxID]; err != nil {
		return false, err
	}
	if r.alerted == nil {
		r.alerted = map[string]bool{}
	}
	first := !r.alerted[a.TxID]
	r.alerted[a.TxID] = true
	return first, nil
}
func (r *rollbackChain) MarkDoubleSpent(_ context.Context, _ pgx.Tx, a chain.ReorgAttempt) ([]string, error) {
	r.double = append(r.double, a.TxID)
	delete(r.reconfirm, a.TxID)
	return nil, nil
}

var (
	_ chain.Settler     = (*rollbackChain)(nil)
	_ chain.ReorgRoller = (*rollbackChain)(nil)
)

func (r *rollbackChain) PrepareSettle(_ context.Context, _, _, txid string) (chain.SettleFacts, error) {
	return chain.SettleFacts{Blocks: map[string]chain.BlockRef{txid: {Height: 9, Hash: "n9"}}}, nil
}
func (r *rollbackChain) Settle(_ context.Context, _ pgx.Tx, _, _, txid string, f chain.SettleFacts) error {
	if _, ok := f.Blocks[txid]; !ok {
		return errors.New("no facts")
	}
	r.settled = append(r.settled, txid)
	delete(r.reconfirm, txid)
	return nil
}

// reorgRig is a service whose books hold credits from blocks 1..8 (the scan read them; the chain then forked at 5) and a confirmed withdrawal w1
// settled in an orphaned block; scanning is halted.
type reorgRig struct {
	t  *testing.T
	s  *Service
	rc *rollbackChain
}

func newReorgRig(t *testing.T) *reorgRig {
	t.Helper()
	ctx := context.Background()
	s, fc := newSvc(t)
	for i, c := range []string{"c1", "c2"} {
		if _, _, err := s.CreateCustomer(ctx, "ops", c, ""); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Pool.Exec(ctx, `INSERT INTO deposit_addresses (customer_id, chain, address, derivation_index, kind) VALUES ($1,$2,$3,$4,'forwarder')`, c, testChain, "0xA"+c, i); err != nil {
			t.Fatal(err)
		}
	}
	dep := func(c, tx string, h uint64, amt int64) chain.ObservedDeposit {
		return chain.ObservedDeposit{Chain: testChain, Asset: "ETH", Address: "0xA" + c, Amount: big.NewInt(amt), BlockHeight: h, TxHash: tx, DedupKey: testChain + ":" + tx + ":0"}
	}
	var blocks []chain.ScannedBlock
	for h := uint64(1); h <= 8; h++ {
		blocks = append(blocks, chain.ScannedBlock{Height: h, Hash: fmt.Sprintf("h%d", h)})
	}
	res := chain.ScanResult{SafeHeadHeight: 8, Blocks: blocks, Deposits: []chain.ObservedDeposit{
		dep("c1", "t3", 3, 700), // below the fork: stays
		dep("c1", "t6", 6, 300), // orphaned: reversed
		dep("c1", "t7", 7, 200), // orphaned, its output in use by a sweep: flagged
		dep("c2", "t8", 8, 500), // orphaned, c2 then spent it: flagged (the balance does not cover the reversal)
		dep("c1", "tk", 8, 100), // orphaned, its output spent by w1, which the rollback re-drives: kept
	}, Deferred: []chain.DeferredDeposit{{Deposit: dep("c1", "cb", 7, 50), ReleaseAt: 107}}}
	if _, err := s.ApplyScan(ctx, 0, res); err != nil {
		t.Fatal(err)
	}
	if err := InTx(ctx, s.Pool, func(tx pgx.Tx) error {
		return s.transfer(ctx, tx, "c2-spent", custAcct("c2", testChain, "ETH"), depAcct(testChain, "ETH"), big.NewInt(450), nil)
	}); err != nil {
		t.Fatal(err)
	}
	var part string
	if err := s.Pool.QueryRow(ctx, `SELECT id FROM partitions ORDER BY id LIMIT 1`).Scan(&part); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Pool.Exec(ctx, `INSERT INTO withdrawals (id, customer_id, chain, asset, to_address, amount, partition_id, status, tx_hash) VALUES ('w1','c1',$1,'ETH','0xT',10,$2,'confirmed','tw')`,
		testChain, part); err != nil {
		t.Fatal(err)
	}
	if err := s.haltScan(ctx, "chain: reorganization deeper than the safe depth: block 8 was h8"); err != nil {
		t.Fatal(err)
	}
	rc := &rollbackChain{fakeChain: fc, fork: chain.ForkPoint{Fork: 5, Top: 8, Hash: "h5", NodeTip: 12, Scanned: true},
		settles: []chain.ReorgSettle{{OwnerKind: "withdrawal", OwnerID: "w1", TxID: "tw", Height: 7, Hash: "h7"}},
		drops:   map[string]string{"t7": chain.DropFlagged, "tk": chain.DropKept}}
	s.Chain = rc
	return &reorgRig{t: t, s: s, rc: rc}
}

// state is what a rollback may change, as one string.
func (g *reorgRig) state() string {
	g.t.Helper()
	var st string
	err := g.s.Pool.QueryRow(context.Background(), `SELECT concat_ws(' | ',
		(SELECT next_height::text FROM chain_cursors WHERE chain=$1),
		(SELECT count(*)::text FROM scan_halts WHERE chain=$1),
		(SELECT string_agg(height::text, ',' ORDER BY height) FROM scanned_blocks WHERE chain=$1),
		(SELECT count(*)::text FROM deferred_deposits WHERE chain=$1),
		(SELECT string_agg(id || '=' || status || '@' || dedup_key, ',' ORDER BY id) FROM deposits WHERE chain=$1),
		(SELECT count(*)::text FROM ledger_txns),
		(SELECT COALESCE(string_agg(id, ','), '-') FROM withdrawals WHERE reorged_at IS NOT NULL),
		(SELECT count(*)::text FROM reorg_reversals),
		(SELECT count(*)::text FROM btc_reorg_rollbacks))`, testChain).Scan(&st)
	if err != nil {
		g.t.Fatal(err)
	}
	return st
}

// corePool is the test database as qv-core (the rollback runs in the core).
func corePool(t *testing.T, s *Service) *pgxpool.Pool {
	t.Helper()
	p, err := pgxpool.New(context.Background(), pkitest.WithCert(dbtest.ServiceDSN(t, dbtest.DSN(s.Pool), dbtest.RoleCore), pki.ZoneBusiness, "core", pki.ZoneBusiness))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	return p
}

func workerPool(t *testing.T, s *Service) *pgxpool.Pool {
	t.Helper()
	p, err := pgxpool.New(context.Background(), pkitest.WithCert(dbtest.ServiceDSN(t, dbtest.DSN(s.Pool), dbtest.RoleWorker), pki.ZoneBusiness, "worker", pki.ZoneBusiness))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	return p
}

// A dry run returns the plan and changes nothing. Apply (as qv-core) with the dry run's fork height carries out exactly that plan: deposits from
// orphaned blocks reversed in the ledger (a reversal transaction; the deposit kept as reorged with its dedup key freed), one whose output is in use
// and one whose customer no longer covers it flagged and left, one a re-driven settle spends kept; the withdrawal flagged reorged; the orphaned blocks
// and deferred deposits forgotten, the cursor back at the fork, the halt cleared; one row and one audit event. A second apply finds nothing and changes
// nothing. The scanner (qv-worker) books the same output again in the new chain under the next generation of its id.
func TestReorgRollbackDryRunApplyAndRescan(t *testing.T) {
	ctx := context.Background()
	g := newReorgRig(t)
	s := g.s
	before := g.state()
	plan, err := s.RollbackReorg(ctx, false, nil, "alice", "")
	if err != nil {
		t.Fatal(err)
	}
	if after := g.state(); after != before {
		t.Fatalf("the dry run changed\n%s\nto\n%s", before, after)
	}
	acts := map[string]string{}
	for _, d := range plan.Deposits {
		acts[d.ID] = d.Action
	}
	want := map[string]string{"dep:" + testChain + ":t6:0": "reversed", "dep:" + testChain + ":t7:0": "flagged", "dep:" + testChain + ":t8:0": "flagged", "dep:" + testChain + ":tk:0": "kept"}
	if fmt.Sprint(acts) != fmt.Sprint(want) || plan.Applied || !plan.Changed || plan.Fork != 5 || plan.Depth != 3 || plan.CursorFrom != 9 || plan.CursorTo != 6 ||
		plan.Halt == "" || plan.Deferred != 1 || len(plan.Settles) != 1 || fmt.Sprint(plan.Withdrawals) != "[w1]" || len(plan.Flags) != 3 {
		t.Fatalf("plan %+v", plan)
	}

	s.Pool = corePool(t, s)
	five, four := uint64(5), uint64(4)
	if _, err := s.RollbackReorg(ctx, true, &five, "alice", ""); !errors.Is(err, ErrInvalid) {
		t.Fatalf("apply without a reason: %v", err)
	}
	if _, err := s.RollbackReorg(ctx, true, nil, "alice", "r"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("apply without the fork height: %v", err)
	}
	if _, err := s.RollbackReorg(ctx, true, &four, "alice", "r"); !errors.Is(err, ErrReorgRefused) {
		t.Fatalf("apply of another plan: %v", err)
	}
	applied, err := s.RollbackReorg(ctx, true, &five, "alice", "reorg of 3 at block 6")
	if err != nil {
		t.Fatal(err)
	}
	if !applied.Applied || applied.ID == "" || len(applied.Deposits) != len(plan.Deposits) || len(applied.Flags) != 3 {
		t.Fatalf("applied %+v", applied)
	}
	got := g.state()
	for _, w := range []string{"6 | 0 | 1,2,3,4,5 | 0 |", "dep:" + testChain + ":t6:0=reorged@" + testChain + ":t6:0~reorged1", "dep:" + testChain + ":t7:0=credited@",
		"dep:" + testChain + ":t8:0=credited@", "| w1 | 1 | 1"} {
		if !strings.Contains(got, w) {
			t.Fatalf("after apply %q lacks %q", got, w)
		}
	}
	expectPosted(t, s, custAcct("c1", testChain, "ETH"), 700+200+100) // t6 reversed; t7 (flagged) and tk (kept) stand
	expectPosted(t, s, custAcct("c2", testChain, "ETH"), 50)          // t8 flagged: c2 spent 450 of its 500
	var audits int
	if err := g.s.Pool.QueryRow(ctx, `SELECT count(*) FROM btc_reorg_rollbacks WHERE id=$1 AND by='alice'`, applied.ID).Scan(&audits); err != nil || audits != 1 {
		t.Fatalf("rollback rows %d %v", audits, err)
	}

	// Again: the fork is the top now and nothing is orphaned.
	g.rc.fork = chain.ForkPoint{Fork: 5, Top: 5, Hash: "h5", NodeTip: 12, Scanned: true}
	g.rc.settles = nil
	again, err := s.RollbackReorg(ctx, true, &five, "alice", "again")
	if err != nil || again.Changed || again.ID != "" {
		t.Fatalf("a second apply: %+v %v", again, err)
	}
	if g.state() != got {
		t.Fatal("a second apply changed the books")
	}

	// The rescan (the worker) finds t6 again in the new chain, at block 6: a new deposit row under the next generation, credited once.
	s.Pool = workerPool(t, s)
	d := chain.ObservedDeposit{Chain: testChain, Asset: "ETH", Address: "0xAc1", Amount: big.NewInt(300), BlockHeight: 6, TxHash: "t6", DedupKey: testChain + ":t6:0"}
	for range 2 {
		if _, err := s.ApplyScan(ctx, 6, chain.ScanResult{SafeHeadHeight: 6, Blocks: []chain.ScannedBlock{{Height: 6, Hash: "n6"}}, Deposits: []chain.ObservedDeposit{d}}); err != nil &&
			!errors.Is(err, ErrCursorMoved) {
			t.Fatal(err)
		}
	}
	expectPosted(t, s, custAcct("c1", testChain, "ETH"), 1300)
	var st string
	if err := s.Pool.QueryRow(ctx, `SELECT status FROM deposits WHERE id=$1`, "dep:"+testChain+":t6:0~r1").Scan(&st); err != nil || st != "credited" {
		t.Fatalf("the rescanned deposit: %q %v", st, err)
	}
	if err := ledger.CheckInvariants(ctx, s.Pool); err != nil {
		t.Fatal(err)
	}
}

// Fundings above the fork are reversed (operator account back to the hot mirror) and booked again under the next generation by the rescan.
func TestReorgRollbackReversesAFunding(t *testing.T) {
	ctx := context.Background()
	g := newReorgRig(t)
	s := g.s
	g.rc.settles = nil
	f := chain.FundingOutput{Chain: testChain, Asset: "ETH", PartitionID: "", Address: "0xHOT", TxHash: "tf", Vout: 1, Amount: big.NewInt(900), BlockHeight: 7}
	var part string
	if err := s.Pool.QueryRow(ctx, `SELECT id FROM partitions ORDER BY id LIMIT 1`).Scan(&part); err != nil {
		t.Fatal(err)
	}
	f.PartitionID = part
	key := fmt.Sprintf("%s:tf:1", testChain)
	if err := InTx(ctx, s.Pool, func(tx pgx.Tx) error {
		return s.transfer(ctx, tx, "hot-fund:"+key, hotAcct(part), opFundAcct(testChain, "ETH"), f.Amount, nil)
	}); err != nil {
		t.Fatal(err)
	}
	g.rc.fundings = []chain.FundingRef{{TxID: "tf", Vout: 1, Value: 900, Height: 7}}
	five := uint64(5)
	s.Pool = corePool(t, s)
	plan, err := s.RollbackReorg(ctx, true, &five, "alice", "funding reorged")
	if err != nil || len(plan.Fundings) != 1 || plan.Fundings[0].Action != "reversed" || plan.Fundings[0].ID != "hot-fund:"+key {
		t.Fatalf("%+v %v", plan.Fundings, err)
	}
	expectPosted(t, s, opFundAcct(testChain, "ETH"), 0)
	var gen int
	if err := s.Pool.QueryRow(ctx, `SELECT gen FROM reorg_reversals WHERE base_id=$1`, "hot-fund:"+key).Scan(&gen); err != nil || gen != 1 {
		t.Fatalf("reversal gen %d %v", gen, err)
	}
	if id := genID("hot-fund:"+key, gen); id != "hot-fund:"+key+"~r1" {
		t.Fatalf("next id %s", id)
	}
}

// A fork deeper than the cap is refused (409 at the route); nothing changes.
func TestReorgRollbackRefusesPastTheCap(t *testing.T) {
	g := newReorgRig(t)
	g.rc.forkErr = fmt.Errorf("%w: no match", chain.ErrForkTooDeep)
	before := g.state()
	if _, err := g.s.RollbackReorg(context.Background(), false, nil, "alice", ""); !errors.Is(err, ErrReorgRefused) {
		t.Fatalf("%v", err)
	}
	if g.state() != before {
		t.Fatal("changed")
	}
}

// POST /v2/btc/reorg/rollback: admins only, a person with a fresh passkey login; the dry run answers the plan; apply needs the fork height and a reason
// and writes one audit event (btc_reorg.rolled_back) with the verified identity.
func TestReorgRollbackRouteRolesAndAudit(t *testing.T) {
	g := newReorgRig(t)
	is, h := apiWith(t, g.s, false)
	path := "/v2/btc/reorg/rollback"
	admin := tok(is, authtest.Spec{Sub: "alice", Roles: []string{"admin"}})
	for name, hdr := range map[string]map[string]string{
		"operator":        tok(is, authtest.Spec{Sub: "op", Roles: []string{"operator", "approver", "requester"}}),
		"a service admin": tok(is, authtest.Spec{Sub: "svc", Client: "qv-svc", Service: true, Roles: []string{"admin"}}),
		"a stale passkey": tok(is, authtest.Spec{Sub: "alice", Roles: []string{"admin"}, AuthAge: 2 * time.Hour}),
		"no token at all": nil,
	} {
		if w := do(h, "POST", path, hdr, map[string]any{}); w.Code != 401 && w.Code != 403 {
			t.Fatalf("%s: %d %s", name, w.Code, w.Body)
		}
	}
	w := do(h, "POST", path, admin, map[string]any{})
	var plan ReorgPlan
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &plan) != nil || plan.Applied || plan.Fork != 5 {
		t.Fatalf("dry run: %d %s", w.Code, w.Body)
	}
	if w := do(h, "POST", path, admin, map[string]any{"apply": true, "reason": "x"}); w.Code != 400 {
		t.Fatalf("apply without fork_height: %d %s", w.Code, w.Body)
	}
	if w := do(h, "POST", path, admin, map[string]any{"apply": true, "fork_height": 4, "reason": "x"}); w.Code != 409 {
		t.Fatalf("apply of another fork: %d %s", w.Code, w.Body)
	}
	if w := do(h, "POST", path, admin, map[string]any{"apply": true, "fork_height": 5, "reason": "reorg at 6"}); w.Code != 200 || !strings.Contains(w.Body.String(), `"applied":true`) {
		t.Fatalf("apply: %d %s", w.Code, w.Body)
	}
	var n int
	var by, sub string
	if err := g.s.Pool.QueryRow(context.Background(), `SELECT count(*), max(payload->>'by'), max(payload->'identity'->>'sub') FROM outbox WHERE topic='qv.audit' AND payload->>'type'='btc_reorg.rolled_back'`).
		Scan(&n, &by, &sub); err != nil || n != 1 || by != "alice" || sub != "alice" {
		t.Fatalf("audit %d %q %q %v", n, by, sub, err)
	}
}

// The worker drives re-confirming settles: one in a block again is settled (facts read first) and the withdrawal's flag cleared; a double spent one
// is marked, audited and left. Under qv-worker.
func TestReconfirmReorgedSettlesAgainOrRaisesALoss(t *testing.T) {
	ctx := context.Background()
	g := newReorgRig(t)
	s := g.s
	five := uint64(5)
	if _, err := s.RollbackReorg(ctx, true, &five, "alice", "r"); err != nil {
		t.Fatal(err)
	}
	s.Pool = workerPool(t, s)
	g.rc.reconfirm = map[string]chain.Reconfirmation{"tw": {State: chain.ReconfirmPending}}
	if n, err := s.ReconfirmReorged(ctx); err != nil || n != 0 {
		t.Fatalf("pending: %d %v", n, err)
	}
	g.rc.reconfirm["tw"] = chain.Reconfirmation{State: chain.ReconfirmConfirmed}
	if n, err := s.ReconfirmReorged(ctx); err != nil || n != 1 || fmt.Sprint(g.rc.settled) != "[tw]" {
		t.Fatalf("confirmed: %d %v %v", n, err, g.rc.settled)
	}
	w, err := s.GetWithdrawal(ctx, "w1")
	if err != nil || w.Reorged || w.Status != WdConfirmed {
		t.Fatalf("w1 %+v %v", w, err)
	}
	g.rc.reconfirm = map[string]chain.Reconfirmation{"tx2": {State: chain.ReconfirmDoubleSpent}}
	if _, err := s.ReconfirmReorged(ctx); err != nil || fmt.Sprint(g.rc.double) != "[tx2]" {
		t.Fatalf("double spent: %v %v", err, g.rc.double)
	}
}

// A node behind the books or still syncing is refused (409), like a fork past the cap; nothing changes.
func TestReorgRollbackRefusesANodeNotReady(t *testing.T) {
	g := newReorgRig(t)
	g.rc.forkErr = fmt.Errorf("%w: its tip 7 is below block 8", chain.ErrNodeNotReady)
	before := g.state()
	if _, err := g.s.RollbackReorg(context.Background(), false, nil, "alice", ""); !errors.Is(err, ErrReorgRefused) {
		t.Fatalf("%v", err)
	}
	if g.state() != before {
		t.Fatal("changed")
	}
}

// A settle that changed between the plan and the transaction is skipped and flagged: its withdrawal is not flagged reorged, and a deposit it would
// have kept is not re-driven by it (flagged instead).
func TestReorgRollbackReportsASkippedSettle(t *testing.T) {
	g := newReorgRig(t)
	g.rc.skip = map[string]string{"tw": "settled in block 9 n9 now"}
	plan, err := g.s.RollbackReorg(context.Background(), false, nil, "alice", "")
	if err != nil {
		t.Fatal(err)
	}
	if plan.Settles[0].Action != "skipped" || len(plan.Withdrawals) != 0 || !strings.Contains(strings.Join(plan.Flags, "\n"), "settle tw of withdrawal/w1 was skipped") {
		t.Fatalf("%+v", plan)
	}
	for _, d := range plan.Deposits {
		if strings.HasSuffix(d.ID, ":tk:0") && d.Action != "flagged" {
			t.Fatalf("tk %s", d.Action)
		}
	}
}

// One attempt failing does not stop the pass: the next is settled, and the pass reports the failure. A replacement of ours in the new chain is settled
// in place of the attempt and clears the withdrawal's flag; a cancel does not (a person decides). One still pending after an hour gets one ALERT.
func TestReconfirmReorgedContinuesReplacesAndAlerts(t *testing.T) {
	ctx := context.Background()
	g := newReorgRig(t)
	s := g.s
	five := uint64(5)
	if _, err := s.RollbackReorg(ctx, true, &five, "alice", "r"); err != nil {
		t.Fatal(err)
	}
	owner := s.Pool
	s.Pool = workerPool(t, s)
	g.rc.reconfirm = map[string]chain.Reconfirmation{"ta": {State: chain.ReconfirmPending}, "tb": {State: chain.ReconfirmConfirmed}}
	g.rc.failing = map[string]error{"ta": errors.New("node gone")}
	if n, err := s.ReconfirmReorged(ctx); err == nil || n != 1 || fmt.Sprint(g.rc.settled) != "[tb]" {
		t.Fatalf("a failing attempt: %d %v %v", n, err, g.rc.settled)
	}

	g.rc.failing, g.rc.settled = nil, nil
	if _, err := owner.Exec(ctx, `UPDATE withdrawals SET reorged_at=now() WHERE id='w1'`); err != nil { // tb above cleared it
		t.Fatal(err)
	}
	g.rc.reconfirm = map[string]chain.Reconfirmation{"tw": {State: chain.ReconfirmReplaced, Replacement: "tc", ReplacementKind: "cancel"}}
	if n, err := s.ReconfirmReorged(ctx); err != nil || n != 1 || fmt.Sprint(g.rc.settled) != "[tc]" || fmt.Sprint(g.rc.replaced) != "[tw>tc]" {
		t.Fatalf("cancel: %d %v %v %v", n, err, g.rc.settled, g.rc.replaced)
	}
	if w, err := s.GetWithdrawal(ctx, "w1"); err != nil || !w.Reorged {
		t.Fatalf("a cancel in the new chain cleared the flag: %+v %v", w, err)
	}
	g.rc.reconfirm = map[string]chain.Reconfirmation{"tw": {State: chain.ReconfirmReplaced, Replacement: "tw2", ReplacementKind: "send"}}
	if n, err := s.ReconfirmReorged(ctx); err != nil || n != 1 {
		t.Fatalf("bump: %d %v", n, err)
	}
	if w, err := s.GetWithdrawal(ctx, "w1"); err != nil || w.Reorged {
		t.Fatalf("a bump in the new chain kept the flag: %+v %v", w, err)
	}
	var audits int
	if err := owner.QueryRow(ctx, `SELECT count(*) FROM outbox WHERE topic='qv.audit' AND payload->>'type'='btc_reorg.replaced'`).Scan(&audits); err != nil || audits != 2 {
		t.Fatalf("audits %d %v", audits, err)
	}

	g.rc.reconfirm = map[string]chain.Reconfirmation{"tp": {State: chain.ReconfirmPending}, "tq": {State: chain.ReconfirmPending}}
	g.rc.ages = map[string]time.Time{"tp": time.Now().Add(-2 * time.Hour), "tq": time.Now().Add(-time.Minute)}
	for range 2 {
		if _, err := s.ReconfirmReorged(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if fmt.Sprint(g.rc.alerted) != "map[tp:true]" {
		t.Fatalf("alerted %v", g.rc.alerted)
	}
}

// A withdrawal in a batch keeps its flag while any attempt that pays it is still re-confirming: its own, or its batch's.
func TestClearReorgedWaitsForEveryAttemptThatPaysTheWithdrawal(t *testing.T) {
	ctx := context.Background()
	g := newReorgRig(t)
	s := g.s
	var part string
	if err := s.Pool.QueryRow(ctx, `SELECT partition_id FROM withdrawals WHERE id='w1'`).Scan(&part); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`UPDATE withdrawals SET reorged_at=now() WHERE id='w1'`,
		`INSERT INTO btc_batches (id, chain, partition_id, status) VALUES ('b1', '` + testChain + `', '` + part + `', 'confirmed')`,
		`INSERT INTO btc_batch_items (batch_id, withdrawal_id, position, vout, amount) VALUES ('b1', 'w1', 0, 0, 10)`,
		`INSERT INTO btc_attempts (chain, txid, owner_kind, owner_id, payload, fee, reorg_state) VALUES ('` + testChain + `', 'tbatch', 'batch', 'b1', '{}', 1, 'reconfirming')`,
	} {
		if _, err := s.Pool.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	clear := func(kind, id string) bool {
		t.Helper()
		if err := InTx(ctx, s.Pool, func(tx pgx.Tx) error {
			return s.clearReorged(ctx, tx, chain.ReorgAttempt{OwnerKind: kind, OwnerID: id, TxID: "tx"}, "tx")
		}); err != nil {
			t.Fatal(err)
		}
		w, err := s.GetWithdrawal(ctx, "w1")
		if err != nil {
			t.Fatal(err)
		}
		return !w.Reorged
	}
	if clear("withdrawal", "w1") {
		t.Fatal("cleared while the batch's attempt is re-confirming")
	}
	if _, err := s.Pool.Exec(ctx, `UPDATE btc_attempts SET reorg_state='reconfirmed' WHERE txid='tbatch'`); err != nil {
		t.Fatal(err)
	}
	if !clear("batch", "b1") {
		t.Fatal("not cleared once nothing that pays it is re-confirming")
	}
}

// The age ALERT is given before the pass's cap and on an attempt whose look fails; an obsolete attempt (its parent was replaced) is marked and audited,
// with no loss ALERT; a send replacement becomes the withdrawal's tx_hash.
func TestReconfirmReorgedAlertsFirstMarksObsoleteAndPointsAtTheReplacement(t *testing.T) {
	ctx := context.Background()
	g := newReorgRig(t)
	s := g.s
	five := uint64(5)
	if _, err := s.RollbackReorg(ctx, true, &five, "alice", "r"); err != nil {
		t.Fatal(err)
	}
	owner := s.Pool
	s.Pool = workerPool(t, s)
	g.rc.reconfirm = map[string]chain.Reconfirmation{"told": {State: chain.ReconfirmPending}}
	g.rc.failing = map[string]error{"told": errors.New("node gone")}
	g.rc.ages = map[string]time.Time{"told": time.Now().Add(-3 * time.Hour)}
	if _, err := s.ReconfirmReorged(ctx); err == nil || !g.rc.alerted["told"] {
		t.Fatalf("an old attempt whose look fails is not ALERTed: %v %v", err, g.rc.alerted)
	}
	// Past the cap: every old attempt is ALERTed though only the first reconfirmMaxPerPass are looked at.
	g.rc.failing, g.rc.alerted = nil, nil
	g.rc.reconfirm, g.rc.ages = map[string]chain.Reconfirmation{}, map[string]time.Time{}
	for i := range reconfirmMaxPerPass + 5 {
		id := fmt.Sprintf("t%03d", i)
		g.rc.reconfirm[id] = chain.Reconfirmation{State: chain.ReconfirmPending}
		g.rc.ages[id] = time.Now().Add(-2 * time.Hour)
	}
	if _, err := s.ReconfirmReorged(ctx); err != nil || len(g.rc.alerted) != reconfirmMaxPerPass+5 {
		t.Fatalf("alerted %d of %d: %v", len(g.rc.alerted), reconfirmMaxPerPass+5, err)
	}

	g.rc.reconfirm, g.rc.ages = map[string]chain.Reconfirmation{"tchild": {State: chain.ReconfirmObsolete}}, nil
	if _, err := s.ReconfirmReorged(ctx); err != nil || fmt.Sprint(g.rc.obsolete) != "[tchild]" || len(g.rc.double) != 0 {
		t.Fatalf("obsolete %v double %v %v", g.rc.obsolete, g.rc.double, err)
	}
	g.rc.reconfirm = map[string]chain.Reconfirmation{"tw": {State: chain.ReconfirmReplaced, Replacement: "tw2", ReplacementKind: "send"}}
	if _, err := s.ReconfirmReorged(ctx); err != nil {
		t.Fatal(err)
	}
	if w, err := s.GetWithdrawal(ctx, "w1"); err != nil || w.TxHash != "tw2" {
		t.Fatalf("tx_hash after the replacement: %+v %v", w, err)
	}
	var n int
	if err := owner.QueryRow(ctx, `SELECT count(*) FROM outbox WHERE topic='qv.audit' AND payload->>'type'='btc_reorg.obsolete'`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("obsolete audits %d %v", n, err)
	}
}

// A batch replaced by its own bump points the batch and its members at the bump; a batch replaced by its cancel records the cancel and leaves the
// members' tx_hash on the payment that was not made.
func TestPointAtReplacementForABatch(t *testing.T) {
	ctx := context.Background()
	g := newReorgRig(t)
	s := g.s
	var part string
	if err := s.Pool.QueryRow(ctx, `SELECT partition_id FROM withdrawals WHERE id='w1'`).Scan(&part); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`INSERT INTO btc_batches (id, chain, partition_id, status, tx_hash) VALUES ('b1', '` + testChain + `', '` + part + `', 'confirmed', 'tw')`,
		`INSERT INTO btc_batch_items (batch_id, withdrawal_id, position, vout, amount) VALUES ('b1', 'w1', 0, 0, 10)`,
	} {
		if _, err := s.Pool.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	get := func() (batchTx, cancelTx, wdTx string) {
		t.Helper()
		if err := s.Pool.QueryRow(ctx, `SELECT b.tx_hash, COALESCE(b.cancel_tx,''), w.tx_hash FROM btc_batches b, withdrawals w WHERE b.id='b1' AND w.id='w1'`).Scan(&batchTx, &cancelTx, &wdTx); err != nil {
			t.Fatal(err)
		}
		return
	}
	point := func(repl, kind string) {
		t.Helper()
		if err := InTx(ctx, s.Pool, func(tx pgx.Tx) error {
			return s.pointAtReplacement(ctx, tx, chain.ReorgAttempt{OwnerKind: OwnerKindBatch, OwnerID: "b1", TxID: "tw"}, repl, kind)
		}); err != nil {
			t.Fatal(err)
		}
	}
	point("tbump", "send")
	if b, c, w := get(); b != "tbump" || c != "" || w != "tbump" {
		t.Fatalf("bump: %s %s %s", b, c, w)
	}
	point("tcancel", "cancel")
	if b, c, w := get(); b != "tbump" || c != "tcancel" || w != "tbump" {
		t.Fatalf("cancel: %s %s %s", b, c, w)
	}
}

// A pass cut off by its budget during an attempt is not a failure; one age ALERT that cannot be recorded does not stop the pass.
func TestReconfirmReorgedBudgetCutoffAndAlertErrorsDoNotFailThePass(t *testing.T) {
	g := newReorgRig(t)
	s := g.s
	s.Pool = workerPool(t, s)
	g.rc.reconfirm = map[string]chain.Reconfirmation{"ta": {State: chain.ReconfirmPending}, "tb": {State: chain.ReconfirmPending}}
	g.rc.ages = map[string]time.Time{"ta": time.Now().Add(-2 * time.Hour), "tb": time.Now().Add(-2 * time.Hour)}
	g.rc.alertErr = map[string]error{"ta": errors.New("db gone")}
	if _, err := s.ReconfirmReorged(context.Background()); err != nil || !g.rc.alerted["tb"] {
		t.Fatalf("an age-ALERT error stopped the pass: %v, alerted %v", err, g.rc.alerted)
	}
	g.rc.alertErr = nil
	g.rc.slow = map[string]bool{"ta": true}
	ctx, cancel := context.WithTimeout(context.Background(), 900*time.Millisecond) // a budget of 300ms
	defer cancel()
	start := time.Now()
	if _, err := s.ReconfirmReorged(ctx); err != nil {
		t.Fatalf("a budget cutoff counted as a failure: %v", err)
	}
	if d := time.Since(start); d > 800*time.Millisecond {
		t.Fatalf("the pass overran its budget: %s", d)
	}
}

// A send replacement becomes the tx_hash of a sweep, consolidation, move to cold, drain or refill too.
func TestPointAtReplacementForOtherOwners(t *testing.T) {
	ctx := context.Background()
	g := newReorgRig(t)
	s := g.s
	var part string
	if err := s.Pool.QueryRow(ctx, `SELECT partition_id FROM withdrawals WHERE id='w1'`).Scan(&part); err != nil {
		t.Fatal(err)
	}
	ins := map[string]string{
		"sweeps":         `INSERT INTO sweeps (id, chain, asset, from_address, to_partition_id, amount, status, tx_hash) VALUES ('x1', $1, 'BTC', 'a', $2, 1, 'confirmed', 'told')`,
		"consolidations": `INSERT INTO consolidations (id, chain, asset, partition_id, amount, status, tx_hash) VALUES ('x1', $1, 'BTC', $2, 1, 'confirmed', 'told')`,
		"cold_moves":     `INSERT INTO cold_moves (id, chain, asset, partition_id, to_address, amount, status, tx_hash) VALUES ('x1', $1, 'BTC', $2, 'a', 1, 'confirmed', 'told')`,
		"drain_moves": `INSERT INTO drain_moves (id, chain, shard_id, from_generation, to_generation, from_address, to_address, asset, partition_id, amount, status, tx_hash)
			SELECT 'x1', $1, shard_id, generation, generation + 100, 'a', 'b', 'BTC', $2, 1, 'confirmed', 'told' FROM keysets WHERE generation = 1 LIMIT 1`,
		"refills": `INSERT INTO refills (id, chain, asset, partition_id, cold_address, to_address, amount, status, tx_hash) VALUES ('x1', $1, 'BTC', $2, 'a', 'b', 1, 'confirmed', 'told')`,
	}
	if _, err := s.Pool.Exec(ctx, `INSERT INTO keysets (shard_id, generation, address, state) SELECT shard_id, 101, 'xdrain', 'candidate' FROM keysets WHERE generation = 1 LIMIT 1`); err != nil {
		t.Fatal(err)
	}
	for kind, table := range replacementTables {
		if _, err := s.Pool.Exec(ctx, ins[table], testChain, part); err != nil {
			t.Fatalf("%s: %v", table, err)
		}
		if err := InTx(ctx, s.Pool, func(tx pgx.Tx) error {
			return s.pointAtReplacement(ctx, tx, chain.ReorgAttempt{OwnerKind: kind, OwnerID: "x1", TxID: "told"}, "tnew", "send")
		}); err != nil {
			t.Fatalf("%s: %v", table, err)
		}
		var h string
		if err := s.Pool.QueryRow(ctx, `SELECT tx_hash FROM `+table+` WHERE id='x1'`).Scan(&h); err != nil || h != "tnew" {
			t.Fatalf("%s tx_hash %q %v", table, h, err)
		}
	}
}
