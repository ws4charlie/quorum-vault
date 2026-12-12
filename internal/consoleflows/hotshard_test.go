package consoleflows

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ws4charlie/quorum-vault/internal/custody"
	"github.com/ws4charlie/quorum-vault/internal/flow"
	"github.com/ws4charlie/quorum-vault/internal/partition"
	"github.com/ws4charlie/quorum-vault/internal/shardrec"
)

func (r *onbRig) hotParams(mutate func(m map[string]any)) json.RawMessage {
	m := map[string]any{"chain": "evm-kind", "use": "withdrawals", "scheme": "ecdsa-2of3", "label": "hot 1"}
	if mutate != nil {
		mutate(m)
	}
	b, _ := json.Marshal(m)
	return b
}

func (r *onbRig) startHot(t *testing.T, by, key string, params json.RawMessage) (*flow.Flow, error) {
	t.Helper()
	k, _ := r.reg.Get("hot_shard")
	p, err := k.Validate(params)
	if err != nil {
		return nil, err
	}
	f, _, err := flow.Create(context.Background(), r.core, flow.CreateIn{Org: onbOrg, RequestedBy: by, Key: key, Kind: k, Params: p})
	return f, err
}

// runHotToFinish drives a whole hot_shard flow: the admins sign the DKG, the runner marks it, the operators and approvers approve the record, the zone takes it, the core registers it.
func (r *onbRig) runHotToFinish(t *testing.T, params json.RawMessage, at ...func(f *flow.Flow)) *flow.Flow {
	t.Helper()
	f, err := r.startHot(t, "carol", "hot-1", params)
	if err != nil {
		t.Fatal(err)
	}
	f, cid, keyset := r.toCeremony(t, f)
	r.mark(t, cid, r.ceremonyResult(keyset, nil))
	f = r.until(t, f.ID, waitingAt("shard_await_approval"))
	for _, h := range at {
		h(f)
	}
	r.shardToZone(t, f)
	f = r.until(t, f.ID, status(flow.FlowSucceeded))
	for _, h := range at {
		h(f)
	}
	return f
}

// The whole flow end to end: no config patch, no restart, no assisted step; the record carries the DKG change; the CORE registers the shard (the worker has no path to the registry); the result has the
// index, address, use and keyset.
func TestHotShardEndToEnd(t *testing.T) {
	r := newOnbRig(t)
	ctx := context.Background()
	f := r.runHotToFinish(t, r.hotParams(nil))
	want := []string{"validate", "dkg_propose", "dkg_await_approval", "dkg_ceremony", "verify_key", "shard_propose", "shard_await_approval", "shard_await_apply", "registry", "await_funding", "finish"}
	if len(f.Steps) != len(want) {
		t.Fatalf("steps: %s", stepsOf(f))
	}
	irr := map[string]bool{"dkg_ceremony": true, "shard_await_apply": true}
	for i, n := range want {
		if f.Steps[i].Name != n || f.Steps[i].Status != flow.StepDone {
			t.Errorf("step %d: %s %s (want %s done)", i, f.Steps[i].Name, f.Steps[i].Status, n)
		}
		if f.Steps[i].Assisted || f.Steps[i].Irreversible != irr[n] {
			t.Errorf("step %s: irreversible %v assisted %v", n, f.Steps[i].Irreversible, f.Steps[i].Assisted)
		}
	}
	var m map[string]any
	json.Unmarshal(stepOf(f, "finish").Result, &m)
	if m["address"] != r.address() || m["use"] != "withdrawals" || m["index"] != float64(1) || m["change_id"] != r.changeID(t, f, "shard_propose") {
		t.Errorf("finish: %s", stepOf(f, "finish").Result)
	}
	var addr, use, dkg string
	var idx int
	if err := r.pool.QueryRow(ctx, `SELECT s.idx, lower(s.address), s.use, c.payload -> 'shard' ->> 'dkg_change_id' FROM shards s JOIN change_requests c ON c.id = s.change_id`).Scan(&idx, &addr, &use, &dkg); err != nil {
		t.Fatal(err)
	}
	if idx != 1 || addr != r.address() || use != "withdrawals" || dkg != r.changeID(t, f, "dkg_propose") {
		t.Errorf("registry row: %d %s %s dkg %s", idx, addr, use, dkg)
	}
	var n int
	r.pool.QueryRow(ctx, `SELECT count(*) FROM gate_wallets`).Scan(&n)
	if n != 0 {
		t.Errorf("a hot shard flow registered %d Gate wallets", n)
	}
	if c, _ := r.svc.GetChange(ctx, r.changeID(t, f, "shard_propose")); c.Status != custody.ChangeApplied {
		t.Errorf("the record is %s, want applied", c.Status)
	}
	if got := r.svc.HotShardCount(); got != 2 {
		t.Errorf("the core's shard count is %d, want 2", got)
	}
	r.assertNoSecret(t)
}

// Params: another chain and a family that is not EVM are chain_not_supported; the use, scheme and label are checked.
func TestHotShardParams(t *testing.T) {
	r := newOnbRig(t)
	for name, mutate := range map[string]func(m map[string]any){
		"another chain":   func(m map[string]any) { m["chain"] = "mainnet" },
		"another use":     func(m map[string]any) { m["use"] = "cold" },
		"another scheme":  func(m map[string]any) { m["scheme"] = "ed25519-2of3" },
		"no label":        func(m map[string]any) { m["label"] = "" },
		"a bad window":    func(m map[string]any) { m["window_seconds"] = 5 },
		"an unknown key":  func(m map[string]any) { m["surprise"] = 1 },
		"funding no min":  func(m map[string]any) { m["await_funding"] = map[string]any{"asset": "USDC", "min": "x"} },
		"funding no unit": func(m map[string]any) { m["await_funding"] = map[string]any{"asset": "", "min": "1"} },
	} {
		if _, err := r.startHot(t, "carol", "k-"+strings.ReplaceAll(name, " ", "-"), r.hotParams(mutate)); err == nil {
			t.Errorf("%s: accepted", name)
		} else if _, ok := err.(*flow.ParamError); !ok {
			t.Errorf("%s: %v is not a ParamError", name, err)
		}
	}
	if _, err := r.startHot(t, "carol", "k-chain", r.hotParams(func(m map[string]any) { m["chain"] = "mainnet" })); err == nil || !strings.Contains(err.Error(), "chain_not_supported") {
		t.Errorf("another chain: %v", err)
	}
	// a core of another family refuses every chain
	k := HotShard(&OnboardingDeps{Svc: &custody.Service{Cfg: &custody.Config{Family: custody.FamilyBTC, Chain: "btc-main"}}})
	if _, err := k.Validate(r.hotParams(func(m map[string]any) { m["chain"] = "btc-main" })); err == nil || !strings.Contains(err.Error(), "chain_not_supported") {
		t.Errorf("a BTC core: %v", err)
	}
	if _, err := r.startHot(t, "carol", "k-ok", r.hotParams(func(m map[string]any) { m["use"] = "gate"; m["window_seconds"] = 600 })); err != nil {
		t.Errorf("a good gate shard: %v", err)
	}
}

// Guard (no burnt index, flow level): a record the core would refuse (the books hold the index) is refused by shard_propose at propose time with invalid_shard: nothing is stored, the next version
// and the next index are still free, and the flow fails there; the DKG result stays unused.
func TestHotShardProposalRefusedBeforeTheZone(t *testing.T) {
	r := newOnbRig(t)
	ctx := context.Background()
	v0, _ := r.svc.NextShardVersion(ctx)
	idx0 := r.svc.HotShardCount()
	// the books already hold the next index (an earlier shard a later configuration lost)
	tx, _ := r.pool.Begin(ctx)
	if _, err := partition.RegisterInitial(ctx, tx, "system", r.svc.Cfg.PartitionKey("ETH", idx0).ShardID(), "0x00000000000000000000000000000000000000dd", "", nil); err != nil {
		tx.Rollback(ctx)
		t.Fatal(err)
	}
	tx.Commit(ctx)
	f, _ := r.startHot(t, "carol", "hot-burnt", r.hotParams(nil))
	f, cid, keyset := r.toCeremony(t, f)
	r.mark(t, cid, r.ceremonyResult(keyset, nil))
	f = r.until(t, f.ID, status(flow.FlowFailed))
	if s := stepOf(f, "shard_propose"); s.ErrorCode == nil || *s.ErrorCode != "invalid_shard" || !strings.Contains(*s.ErrorMsg, "books") {
		t.Fatalf("shard_propose: %s", stepsOf(f))
	}
	var n int
	r.pool.QueryRow(ctx, `SELECT count(*) FROM change_requests WHERE kind = 'shard_activation'`).Scan(&n)
	if v, _ := r.svc.NextShardVersion(ctx); n != 0 || v != v0 || r.svc.HotShardCount() != idx0 {
		t.Errorf("the refused record left traces: %d changes, next version %d (was %d), shards %d (was %d)", n, v, v0, r.svc.HotShardCount(), idx0)
	}
}

// Guard (cancel at each phase): before the DKG is approved cancel withdraws the pending change; once the admins approved it, and from the ceremony on, cancel is refused.
func TestHotShardCancelAtEachPhase(t *testing.T) {
	ctx := context.Background()
	t.Run("before the DKG is approved", func(t *testing.T) {
		r := newOnbRig(t)
		f, _ := r.startHot(t, "carol", "hc1", r.hotParams(nil))
		f = r.until(t, f.ID, waitingAt("dkg_await_approval"))
		cid := r.changeID(t, f, "dkg_propose")
		if g, err := flow.CancelBy(ctx, r.core, r.reg, onbOrg, f.ID, "carol", false); err != nil || g.Status != flow.FlowCancelled {
			t.Fatalf("cancel: %v %v", g, err)
		}
		if c, _ := r.svc.GetChange(ctx, cid); c.Status != custody.ChangeCancelled {
			t.Errorf("the DKG change is %s", c.Status)
		}
	})
	t.Run("the DKG approved, the ceremony not started", func(t *testing.T) {
		r := newOnbRig(t)
		f, _ := r.startHot(t, "carol", "hc2", r.hotParams(nil))
		f = r.until(t, f.ID, waitingAt("dkg_await_approval"))
		cid := r.changeID(t, f, "dkg_propose")
		r.sign(t, cid, r.admins[0])
		r.sign(t, cid, r.admins[1])
		if _, err := flow.CancelBy(ctx, r.core, r.reg, onbOrg, f.ID, "carol", false); !errors.Is(err, flow.ErrIrreversible) {
			t.Errorf("cancel with an approved DKG change: %v", err)
		}
	})
	t.Run("from the ceremony on, whatever the record's phase", func(t *testing.T) {
		r := newOnbRig(t)
		f, _ := r.startHot(t, "carol", "hc3", r.hotParams(nil))
		f, cid, keyset := r.toCeremony(t, f)
		r.mark(t, cid, r.ceremonyResult(keyset, nil))
		f = r.until(t, f.ID, waitingAt("shard_await_approval"))
		if _, err := flow.CancelBy(ctx, r.core, r.reg, onbOrg, f.ID, "carol", false); !errors.Is(err, flow.ErrIrreversible) {
			t.Errorf("cancel with the record pending: %v", err)
		}
		sid := r.changeID(t, f, "shard_propose")
		r.approveShard(t, sid)
		if _, err := flow.CancelBy(ctx, r.core, r.reg, onbOrg, f.ID, "carol", false); !errors.Is(err, flow.ErrIrreversible) {
			t.Errorf("cancel with the record approved: %v", err)
		}
		if c, _ := r.svc.GetChange(ctx, sid); c.Status != custody.ChangeApproved {
			t.Errorf("the record is %s", c.Status)
		}
	})
}

// Guard (resume at each step): every step is idempotent by the flow's id. After the flow is done each step is run AGAIN with the stored results (a worker that lost its lease): none makes a second
// change or a second row, and the result is the same.
func TestHotShardEveryStepIsIdempotent(t *testing.T) {
	r := newOnbRig(t)
	ctx := context.Background()
	k, _ := r.reg.Get("hot_shard")
	count := func(q string) (n int) { r.pool.QueryRow(ctx, q).Scan(&n); return }
	rows := func() [3]int {
		return [3]int{count(`SELECT count(*) FROM change_requests`), count(`SELECT count(*) FROM shards`), count(`SELECT count(*) FROM gate_wallets`)}
	}
	again := func(f *flow.Flow) {
		if f.Status != flow.FlowSucceeded {
			return
		}
		results := map[string]json.RawMessage{}
		for _, s := range f.Steps {
			if s.Status == flow.StepDone {
				results[s.Name] = s.Result
			}
		}
		before := rows()
		ran := 0
		for _, s := range k.Steps {
			if _, done := results[s.Name]; !done || s.Name == "finish" || s.Name == "await_funding" {
				continue
			}
			in := &flow.In{FlowID: f.ID, Org: onbOrg, Kind: "hot_shard", RequestedBy: "carol", Params: f.Params, Step: s.Name, Attempt: 2, StartedAt: time.Now(), Now: time.Now(), Results: results, Q: r.worker}
			got, err := s.Run(ctx, in)
			ran++
			if err != nil {
				t.Errorf("step %s run again: %v", s.Name, err)
				continue
			}
			if !sameJSON(got, results[s.Name]) {
				t.Errorf("step %s run again gave another result:\n  %s\n  %s", s.Name, got, results[s.Name])
			}
		}
		if after := rows(); before != after {
			t.Errorf("rows (changes, shards, wallets) went from %v to %v by running the done steps again", before, after)
		}
		if ran < 6 {
			t.Errorf("only %d steps were run again", ran)
		}
	}
	r.runHotToFinish(t, r.hotParams(nil), again)
}

// One flow at a time takes a shard index: a second hot_shard flow, or a Gate onboarding, started while one is unfinished fails at validate; the older goes on.
func TestHotShardOneAtATime(t *testing.T) {
	r := newOnbRig(t)
	f1, _ := r.startHot(t, "carol", "o1", r.hotParams(nil))
	f2, _ := r.startHot(t, "carol", "o2", r.hotParams(nil))
	f2 = r.until(t, f2.ID, status(flow.FlowFailed))
	if s := stepOf(f2, "validate"); s.ErrorCode == nil || *s.ErrorCode != "shard_flow_in_progress" {
		t.Errorf("a second hot shard flow: %s", stepsOf(f2))
	}
	f3, _ := r.start(t, "carol", "o3", r.params(t, nil))
	f3 = r.until(t, f3.ID, status(flow.FlowFailed))
	if s := stepOf(f3, "validate"); s.ErrorCode == nil || *s.ErrorCode != "onboarding_in_progress" {
		t.Errorf("an onboarding while a hot shard flow runs: %s", stepsOf(f3))
	}
	if g := mustGet(t, r, f1.ID); stepOf(g, "validate").Status != flow.StepDone {
		t.Errorf("the older flow was stopped: %s", stepsOf(g))
	}
}

// Guard: the worker role cannot write the shard registry or move a shard record's markers (the zone's report is the core's to read, and the registration is the core's to write).
func TestHotShardWorkerHasNoPathIntoTheRegistry(t *testing.T) {
	r := newOnbRig(t)
	ctx := context.Background()
	f := r.runHotToFinish(t, r.hotParams(nil))
	id := r.changeID(t, f, "shard_propose")
	for name, q := range map[string]string{
		"insert":         `INSERT INTO shards (org, chain, idx, use, keyset_id, public_key, address, partitions, version, change_id) SELECT org, chain, 9, use, 'k9', public_key, '0x00000000000000000000000000000000000000e9', partitions, 9, change_id FROM shards`,
		"update":         `UPDATE shards SET use = 'gate'`,
		"delete":         `DELETE FROM shards`,
		"a changed hash": `UPDATE change_requests SET hash = hash WHERE id = '` + id + `'`,
	} {
		if _, err := r.worker.Exec(ctx, q); err == nil {
			t.Errorf("the worker could %s", name)
		}
	}
	var n int
	r.pool.QueryRow(ctx, `SELECT count(*) FROM shards`).Scan(&n)
	if n != 1 {
		t.Errorf("%d shard rows", n)
	}
}

// ghostKeyset puts a keyset row into the books at the index the next shard will take, at an address that is not any shard's: the books then refuse a record for that index.
func (r *onbRig) ghostKeyset(t *testing.T, idx int) {
	t.Helper()
	ctx := context.Background()
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := partition.RegisterInitial(ctx, tx, "system", r.svc.Cfg.PartitionKey(r.svc.Cfg.Native, idx).ShardID(), "0x00000000000000000000000000000000000000dd", "", nil); err != nil {
		tx.Rollback(ctx)
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}

// Guard (V14c fix1, P2): a record the core refuses at registration (after the zone applied it) fails the flow with registration_refused and the reason, instead of waiting for ever; the failed flow no
// longer holds "one shard flow at a time", so a new flow starts. Only the core writes the refusal: the worker role cannot.
func TestHotShardRefusedRegistrationFailsTheFlowAndFreesTheNext(t *testing.T) {
	r := newOnbRig(t)
	ctx := context.Background()
	f, err := r.startHot(t, "carol", "hot-rr", r.hotParams(nil))
	if err != nil {
		t.Fatal(err)
	}
	f, cid, keyset := r.toCeremony(t, f)
	r.mark(t, cid, r.ceremonyResult(keyset, nil))
	f = r.until(t, f.ID, waitingAt("shard_await_approval"))
	// after the proposal passed, the books come to hold the index at another address: the core's registration refuses the record for good
	r.ghostKeyset(t, r.svc.HotShardCount())
	r.shardToZone(t, f)
	f = r.until(t, f.ID, status(flow.FlowFailed))
	s := stepOf(f, "registry")
	if s.Status != flow.StepFailed || s.ErrorCode == nil || *s.ErrorCode != "registration_refused" || s.ErrorMsg == nil || !strings.Contains(*s.ErrorMsg, "books") {
		t.Fatalf("the registry step: %s", stepsOf(f))
	}
	var src string
	if err := r.pool.QueryRow(ctx, `SELECT source FROM shard_refusals WHERE change_id = $1`, r.changeID(t, f, "shard_propose")).Scan(&src); err != nil || src != "core" {
		t.Fatalf("the core's refusal row: %v %q", err, src)
	}
	if n := r.registryShardRows(t); n != 0 {
		t.Errorf("%d shard rows", n)
	}
	// the worker cannot write a refusal (it could fail another flow), nor change one
	for name, q := range map[string]string{
		"insert": `INSERT INTO shard_refusals (change_id, org, source, reason) SELECT id, org, 'core', 'x' FROM change_requests WHERE kind = 'shard_activation' LIMIT 1 ON CONFLICT DO NOTHING`,
		"update": `UPDATE shard_refusals SET reason = 'x'`,
		"delete": `DELETE FROM shard_refusals`,
	} {
		if _, err := r.worker.Exec(ctx, q); err == nil {
			t.Errorf("the worker could %s a refusal", name)
		}
	}
	if _, err := r.pool.Exec(ctx, `DELETE FROM shard_refusals`); err == nil {
		t.Error("a refusal was deleted (even by the owner)")
	}
	// the next flow is not held by the failed one
	f2, err := r.startHot(t, "carol", "hot-rr-2", r.hotParams(nil))
	if err != nil {
		t.Fatal(err)
	}
	f2 = r.until(t, f2.ID, func(g *flow.Flow) bool { return stepOf(g, "validate").Status == flow.StepDone || g.Status == flow.FlowFailed })
	if f2.Status == flow.FlowFailed {
		t.Fatalf("the next flow failed at validate: %s", stepsOf(f2))
	}
}

// Guard (V14c fix1, P3-1): a failed flow that is retried later does not skip "one shard flow at a time": the propose step checks again, and a newer flow that is unfinished holds the index.
func TestHotShardRetriedFlowIsRefusedWhileANewerOneRuns(t *testing.T) {
	r := newOnbRig(t)
	ctx := context.Background()
	a, err := r.startHot(t, "carol", "hot-a", r.hotParams(nil))
	if err != nil {
		t.Fatal(err)
	}
	r.ghostKeyset(t, r.svc.HotShardCount()) // A's proposal is refused by the books: A fails past its DKG steps
	a, cid, keyset := r.toCeremony(t, a)
	r.mark(t, cid, r.ceremonyResult(keyset, nil))
	a = r.until(t, a.ID, status(flow.FlowFailed))
	if s := stepOf(a, "shard_propose"); s.ErrorCode == nil || *s.ErrorCode != "invalid_shard" {
		t.Fatalf("flow A: %s", stepsOf(a))
	}
	// B is started while A is failed (validate does not count a failed flow) and is unfinished
	b, err := r.startHot(t, "carol", "hot-b", r.hotParams(nil))
	if err != nil {
		t.Fatal(err)
	}
	b = r.until(t, b.ID, waitingAt("dkg_await_approval"))
	// A is retried: its propose step sees B
	if _, err := flow.Retry(ctx, r.pool, onbOrg, a.ID, "shard_propose", "carol"); err != nil {
		t.Fatal(err)
	}
	a = r.until(t, a.ID, status(flow.FlowFailed))
	if s := stepOf(a, "shard_propose"); s.ErrorCode == nil || *s.ErrorCode != "shard_flow_in_progress" {
		t.Fatalf("the retried flow A: %s", stepsOf(a))
	}
	if g := mustGet(t, r, b.ID); g.Status == flow.FlowFailed {
		t.Errorf("the newer flow was stopped: %s", stepsOf(g))
	}
	var n int
	r.pool.QueryRow(ctx, `SELECT count(*) FROM change_requests WHERE kind = 'shard_activation'`).Scan(&n)
	if n != 0 {
		t.Errorf("%d shard changes stored", n)
	}
}

func (r *onbRig) registryShardRows(t *testing.T) (n int) {
	t.Helper()
	r.pool.QueryRow(context.Background(), `SELECT count(*) FROM shards`).Scan(&n)
	return
}

var _ = pgx.ErrNoRows
var _ = shardrec.UseGate
