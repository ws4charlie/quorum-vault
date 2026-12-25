package custody

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ws4charlie/quorum-vault/internal/auth/authtest"
	"github.com/ws4charlie/quorum-vault/internal/chain"
	"github.com/ws4charlie/quorum-vault/internal/chain/btc"
	"github.com/ws4charlie/quorum-vault/internal/change"
)

// prEnv: the write-off environment with parked_resolution on, and parked owners of this chain.
type prEnv struct{ *woEnv }

func newPrEnv(t *testing.T) *prEnv {
	t.Helper()
	e := &prEnv{newWoEnv(t)}
	e.s.Cfg.ParkedResolution = true
	return e
}

const (
	reasonRow1 = "parked: " + ParkedReasonReplacementRefused + "keyset_state: generation 1 is compromised"
	reasonRow2 = "parked: " + ParkedReasonCannotBuildCancel + "cannot bump: the inputs cannot pay the fee"
)

func (e *prEnv) batch(id, status, reason string) {
	e.t.Helper()
	if _, err := e.s.Pool.Exec(e.ctx, `INSERT INTO btc_batches (id, chain, partition_id, status, reason) VALUES ($1, $2, $3, $4, NULLIF($5,''))`, id, e.s.Cfg.Chain, e.part, status, reason); err != nil {
		e.t.Fatal(err)
	}
}

func (e *prEnv) withdrawal(id, status, reason string, queued bool) {
	e.t.Helper()
	q := "NULL"
	if queued {
		q = "now()"
	}
	if _, err := e.s.Pool.Exec(e.ctx, `INSERT INTO withdrawals (id, customer_id, chain, asset, to_address, amount, partition_id, status, failure_reason, queued_at)
		VALUES ($1, 'c1', $2, $3, 'bcrt1qdest', 1000, $4, $5, NULLIF($6,''), `+q+`)`, id, e.s.Cfg.Chain, btc.Native, e.part, status, reason); err != nil {
		e.t.Fatal(err)
	}
}

func (e *prEnv) post(kind, id, action, key string, body any) (int, map[string]any) {
	e.t.Helper()
	hdr := tok(e.is, woAdmin)
	hdr["Idempotency-Key"] = key
	w := e.do(hdr, "POST", "/v2/parked/"+kind+"/"+id+"/"+action, body)
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

func (e *prEnv) reasonOf(table, col, id string) string {
	e.t.Helper()
	var r *string
	if err := e.s.Pool.QueryRow(e.ctx, `SELECT `+col+` FROM `+table+` WHERE id = $1`, id).Scan(&r); err != nil {
		e.t.Fatal(err)
	}
	if r == nil {
		return ""
	}
	return *r
}

// propose creates the parked_release through the route, approves it as bob and carol, and records the zone's good verdict.
func (e *prEnv) proposeApproved(kind, id, key string) string {
	e.t.Helper()
	code, out := e.post(kind, id, "cancel", key, map[string]any{"note": "INC-9: fee caps raised"})
	if code != 201 {
		e.t.Fatalf("propose: %d %v", code, out)
	}
	cid := out["change"].(string)
	pk := &pkEnv{woEnv: e.woEnv, change: cid}
	pk.approve("bob", "carol")
	pk.mark(true, []string{"bob", "carol"}, time.Now().UTC().Truncate(time.Second), e.vkey, pk.goodVerdict([]string{"bob", "carol"}))
	return cid
}

// PC1 item 4: POST /v2/parked/{owner_kind}/{id}/{action} only proposes, behind the flag; it refuses what a cancel does not resolve here.
func TestParkedRouteRefusals(t *testing.T) {
	e := newPrEnv(t)
	e.batch("B1", "broadcast", reasonRow1)
	e.batch("B2", "broadcast", "parked: refused, the chain has no cancel and is not clean: an attempt was broadcast")
	e.batch("B3", "broadcast", "")
	e.batch("B4", "confirmed", reasonRow1)
	e.withdrawal("w1", "approved", "parked: "+ParkedReasonCannotBuildCancel+"x", true)
	note := map[string]any{"note": "INC-9"}
	for _, c := range []struct {
		name, kind, id, action string
		body                   any
		code                   int
		has                    string
	}{
		{"abandon on a chain that cannot prove one", "batch", "B1", "abandon", note, 409, "cannot prove an abandon"}, // PC2: the proof is the chain's (parked_abandon_test.go)
		{"abandon of a batch member", "withdrawal", "w1", "abandon", note, 409, "not resolvable here: use reject"},
		{"other reason", "batch", "B2", "cancel", note, 409, "not resolvable: refused, the chain has no cancel"},
		{"not parked", "batch", "B3", "cancel", note, 409, "is not parked"},
		{"not open", "batch", "B4", "cancel", note, 409, "is confirmed"},
		{"batch member", "withdrawal", "w1", "cancel", note, 409, "not resolvable here: use reject (POST /v2/withdrawals/w1/rejections)"},
		{"unknown kind", "to_cold", "B1", "cancel", note, 400, "owner_kind"},
		{"unknown action", "batch", "B1", "release", note, 400, "action"},
		{"no note", "batch", "B1", "cancel", map[string]any{}, 400, "note"},
		{"no owner", "batch", "B9", "cancel", note, 404, ""},
	} {
		code, out := e.post(c.kind, c.id, c.action, "k-"+c.name, c.body)
		raw, _ := json.Marshal(out)
		if code != c.code || !strings.Contains(string(raw), c.has) {
			t.Errorf("%s: %d %s, want %d with %q", c.name, code, raw, c.code, c.has)
		}
	}
	for name, hdr := range map[string]map[string]string{
		"an approver":     tok(e.is, authtest.Spec{Sub: "bob", Roles: []string{"approver", "operator", "requester"}}),
		"a service admin": tok(e.is, authtest.Spec{Sub: "svc", Client: "qv-svc", Service: true, Roles: []string{"admin"}}),
		"a stale passkey": tok(e.is, authtest.Spec{Sub: "ops", Roles: []string{"admin"}, AuthAge: 2 * time.Hour}),
	} {
		hdr["Idempotency-Key"] = "k"
		if w := e.do(hdr, "POST", "/v2/parked/batch/B1/cancel", note); w.Code != 401 && w.Code != 403 {
			t.Errorf("%s: %d", name, w.Code)
		}
	}
	if n := e.count(`SELECT count(*) FROM change_requests WHERE kind = $1`, change.KindParkedRelease); n != 0 {
		t.Fatalf("a refused request stored %d changes", n)
	}
	e.s.Cfg.ParkedResolution = false
	if code, out := e.post("batch", "B1", "cancel", "k-off", note); code != 503 || out["error"] != "parked_resolution_off" {
		t.Fatalf("flag off: %d %v", code, out)
	}
}

// The route proposes once per owner: the change carries the core's own snapshot; the same key returns it; a second live proposal is refused; the owner is
// not touched until apply. Row 1 (the keyset replacement refusal) and row 2 (cannot build a cancel) are both cancel-resolvable.
func TestParkedRouteProposes(t *testing.T) {
	e := newPrEnv(t)
	e.batch("B1", "broadcast", reasonRow1)
	e.withdrawal("w2", "broadcast", reasonRow2, false)
	code, out := e.post("batch", "B1", "cancel", "k1", map[string]any{"note": "INC-9"})
	if code != 201 {
		t.Fatalf("%d %v", code, out)
	}
	var p change.ParkedRelease
	raw, _ := json.Marshal(out["payload"])
	_ = json.Unmarshal(raw, &p)
	if p.OwnerKind != "batch" || p.OwnerID != "B1" || p.Reason != reasonRow1 || p.Chain != e.s.Cfg.Chain || p.RequestedBy != "ops" ||
		strings.Join(p.Tracks, ",") != "batch:B1,cancel:batch:B1" {
		t.Fatalf("payload %+v", p)
	}
	if code, again := e.post("batch", "B1", "cancel", "k1", map[string]any{"note": "INC-9"}); code != 200 || again["change"] != out["change"] {
		t.Fatalf("same key: %d %v", code, again)
	}
	if code, dup := e.post("batch", "B1", "cancel", "k2", map[string]any{"note": "INC-9"}); code != 409 || !strings.Contains(fmt.Sprint(dup), "already awaiting") {
		t.Fatalf("second proposal: %d %v", code, dup)
	}
	if r := e.reasonOf("btc_batches", "reason", "B1"); r != reasonRow1 {
		t.Fatalf("the route touched the owner: %q", r)
	}
	if code, out := e.post("withdrawal", "w2", "cancel", "k3", map[string]any{"note": "INC-9"}); code != 201 {
		t.Fatalf("row 2: %d %v", code, out)
	}
}

// PC1 item 5: apply sets the owner resolving under the snapshot check; a changed owner cancels the change; Park then refuses to overwrite the owner and
// records the reason on the resolution; Open* keeps excluding it (the reason stays "parked:"); EndResolution refused puts the snapshot back with the refusal.
func TestParkedApplyAndPark(t *testing.T) {
	e := newPrEnv(t)
	e.batch("B1", "broadcast", reasonRow1)
	cid := e.proposeApproved("batch", "B1", "k1")
	if out, err := e.s.ApplyParkedRelease(e.ctx, cid); err != nil || out != ParkedApplied {
		t.Fatalf("apply: %s %v", out, err)
	}
	if r := e.reasonOf("btc_batches", "reason", "B1"); r != ParkedResolvingPrefix+cid {
		t.Fatalf("reason %q", r)
	}
	if e.count(`SELECT count(*) FROM outbox WHERE topic='qv.audit' AND payload->>'type'='parked.resolution_started' AND payload->>'owner_id'='B1'`) != 1 {
		t.Fatal("no parked.resolution_started")
	}
	if out, _ := e.s.ApplyParkedRelease(e.ctx, cid); out != ParkedAlready {
		t.Fatalf("again: %s", out)
	}
	// a park while resolving (the cancel's drive stopped) lands on the resolution, not on the owner
	if err := e.s.ParkBatch(e.ctx, "B1", "the gateway refused to cancel the nonce: x"); err != nil {
		t.Fatal(err)
	}
	if r := e.reasonOf("btc_batches", "reason", "B1"); r != ParkedResolvingPrefix+cid {
		t.Fatalf("park overwrote a resolving owner: %q", r)
	}
	st, err := e.s.GetResolution(e.ctx, cid)
	if err != nil || !st.Open || !st.Resolving || st.LastParkWhy != "the gateway refused to cancel the nonce: x" {
		t.Fatalf("%+v %v", st, err)
	}
	if code, out := e.post("batch", "B1", "cancel", "k2", map[string]any{"note": "again"}); code != 409 || !strings.Contains(fmt.Sprint(out), "being resolved") {
		t.Fatalf("propose while resolving: %d %v", code, out)
	}
	if err := e.s.EndResolution(e.ctx, cid, ResolutionRefused, "the gateway refused the cancel: y"); err != nil {
		t.Fatal(err)
	}
	want := reasonRow1 + " [resolution " + cid + " refused: the gateway refused the cancel: y]"
	if r := e.reasonOf("btc_batches", "reason", "B1"); r != want {
		t.Fatalf("after refusal %q, want %q", r, want)
	}
	if err := e.s.EndResolution(e.ctx, cid, ResolutionSettled, "x"); err != nil || e.reasonOf("btc_batches", "reason", "B1") != want {
		t.Fatalf("a second end changed it: %v", err)
	}
	// still parked for the same cause: it can be proposed again (row 1 with the refusal appended)
	if code, out := e.post("batch", "B1", "cancel", "k3", map[string]any{"note": "again"}); code != 201 {
		t.Fatalf("propose after refusal: %d %v", code, out)
	}
	// a park of an owner not resolving writes the reason as before
	e.batch("B2", "broadcast", "")
	if err := e.s.ParkBatch(e.ctx, "B2", "z"); err != nil || e.reasonOf("btc_batches", "reason", "B2") != "parked: z" {
		t.Fatalf("plain park: %v %q", err, e.reasonOf("btc_batches", "reason", "B2"))
	}
}

// A changed owner between approval and apply cancels the change (parked_snapshot_changed), and nothing is written to the owner.
func TestParkedApplySnapshotChanged(t *testing.T) {
	e := newPrEnv(t)
	e.batch("B1", "broadcast", reasonRow1)
	cid := e.proposeApproved("batch", "B1", "k1")
	if _, err := e.s.Pool.Exec(e.ctx, `UPDATE btc_batches SET reason = $1 WHERE id = 'B1'`, reasonRow2); err != nil {
		t.Fatal(err)
	}
	if out, err := e.s.ApplyParkedRelease(e.ctx, cid); err != nil || out != ParkedCancelled {
		t.Fatalf("%s %v", out, err)
	}
	if e.reasonOf("btc_batches", "reason", "B1") != reasonRow2 || e.count(`SELECT count(*) FROM parked_resolutions`) != 0 ||
		e.count(`SELECT count(*) FROM outbox WHERE topic='qv.audit' AND payload->>'type'='change.cancelled' AND payload->>'reason'='parked_snapshot_changed'`) != 1 {
		t.Fatal("a changed owner was resolved")
	}
}

// Settled ends leave the owner as the release left it, or a plain note when the reason was still resolving.
func TestParkedEndSettled(t *testing.T) {
	e := newPrEnv(t)
	e.withdrawal("w1", "broadcast", reasonRow2, false)
	cid := e.proposeApproved("withdrawal", "w1", "k1")
	if out, _ := e.s.ApplyParkedRelease(e.ctx, cid); out != ParkedApplied {
		t.Fatal(out)
	}
	if err := e.s.EndResolution(e.ctx, cid, ResolutionSettledAsPaid, ""); err != nil {
		t.Fatal(err)
	}
	if r := e.reasonOf("withdrawals", "failure_reason", "w1"); r != "resolved by change "+cid+": settled_as_paid" {
		t.Fatalf("%q", r)
	}
	if err := e.s.EndResolution(e.ctx, cid, "bogus", ""); err == nil {
		t.Fatal("an unknown status was taken")
	}
}

// Restart (Gate addition 2): the sweep applies approved changes and (re)starts the workflow for every open resolution, each tick, until it ends; a starter
// that fails is retried at the next tick. A worker that died after apply but before the workflow, or in the middle of the cancel, is picked up so.
func TestParkedSweepStartsEveryOpenResolution(t *testing.T) {
	e := newPrEnv(t)
	e.batch("B1", "broadcast", reasonRow1)
	cid := e.proposeApproved("batch", "B1", "k1")
	var started []string
	fail := true
	start := func(_ context.Context, id string) error {
		started = append(started, id)
		if fail {
			return errors.New("temporal down")
		}
		return nil
	}
	if err := e.s.parkedTick(e.ctx, start); err == nil || !strings.Contains(err.Error(), "temporal down") {
		t.Fatalf("tick: %v", err)
	}
	if e.reasonOf("btc_batches", "reason", "B1") != ParkedResolvingPrefix+cid {
		t.Fatal("the tick did not apply")
	}
	fail = false
	if err := e.s.parkedTick(e.ctx, start); err != nil {
		t.Fatal(err)
	}
	if len(started) != 2 || started[0] != cid || started[1] != cid {
		t.Fatalf("started %v", started)
	}
	if err := e.s.EndResolution(e.ctx, cid, ResolutionSettled, ""); err != nil {
		t.Fatal(err)
	}
	if err := e.s.parkedTick(e.ctx, start); err != nil || len(started) != 2 {
		t.Fatalf("an ended resolution was started: %v %v", started, err)
	}
}

// PC1 item 7: the parked metrics count each owner by kind and reason class, the oldest age, the outputs reserved to parked owners and stalled owners.
func TestParkedMetrics(t *testing.T) {
	e := newPrEnv(t)
	e.batch("B1", "broadcast", reasonRow1)
	e.withdrawal("w1", "approved", "parked: x", true)
	e.withdrawal("w2", "broadcast", reasonRow2, false)
	e.withdrawal("w3", "broadcast", "", false)
	if _, err := e.s.Pool.Exec(e.ctx, `UPDATE btc_batches SET updated_at = now() - interval '2 hours' WHERE id = 'B1'`); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.Pool.Exec(e.ctx, `UPDATE withdrawals SET updated_at = now() - interval '7 hours' WHERE id = 'w3'`); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.Pool.Exec(e.ctx, `INSERT INTO btc_utxos (chain, txid, vout, value, partition_id, path, status, owner_kind, owner_id, address) VALUES
		($1, repeat('a',64), 0, 5000, $2, '1/0', 'reserved', 'batch', 'B1', 'bcrt1qx'), ($1, repeat('b',64), 0, 5000, $2, '1/0', 'reserved', 'withdrawal', 'w3', 'bcrt1qx')`,
		e.s.Cfg.Chain, e.part); err != nil {
		t.Fatal(err)
	}
	if err := e.s.parkedMetrics(e.ctx); err != nil {
		t.Fatal(err)
	}
	var w strings.Builder
	writeParkedMetrics(&w)
	m := w.String()
	ch := e.s.Cfg.Chain
	for _, want := range []string{
		`qv_parked_owners{chain="` + ch + `",kind="batch",reason_class="replacement_refused"} 1`,
		`qv_parked_owners{chain="` + ch + `",kind="withdrawal",reason_class="batch_member"} 1`,
		`qv_parked_owners{chain="` + ch + `",kind="withdrawal",reason_class="cannot_build_cancel"} 1`,
		`qv_parked_owners{chain="` + ch + `",kind="sweep",reason_class="other"} 0`,
		`qv_btc_reserved_outputs_of_parked{chain="` + ch + `",kind="batch"} 1`,
		`qv_btc_reserved_outputs_of_parked{chain="` + ch + `",kind="withdrawal"} 0`,
		`qv_owner_stalled{chain="` + ch + `",kind="withdrawal"} 1`,
	} {
		if !strings.Contains(m, want+"\n") {
			t.Errorf("missing %s", want)
		}
	}
	var age float64
	for _, l := range strings.Split(m, "\n") {
		if strings.HasPrefix(l, `qv_parked_oldest_seconds{chain="`+ch+`"}`) {
			age, _ = strconv.ParseFloat(l[strings.LastIndex(l, " ")+1:], 64)
		}
	}
	if age < 7000 || age > 8000 {
		t.Errorf("oldest %v, want about 2 h", age)
	}
}

// batchCancelChain: a Bitcoin cell whose cancel paid fee, recording the resend holds (what SettleBatchCancel needs of the chain).
type batchCancelChain struct {
	btcViewChain
	chain.BatchBuilder
	held []string
}

func (c *batchCancelChain) TxFee(context.Context, string) (*big.Int, error) {
	return big.NewInt(300), nil
}
func (c *batchCancelChain) HoldForResend(_ context.Context, _ pgx.Tx, cancelTx, old string) error {
	c.held = append(c.held, old+"<-"+cancelTx)
	return nil
}

// Task tests: a batch with members of different customers whose cancel settled (the release ParkedResolve calls for a batch): every open member goes back
// to approved exactly once with resend_of the batch, a member already ended is left as it is, and a second settle changes nothing.
func TestParkedBatchCancelReturnsEachMemberOnce(t *testing.T) {
	e := newPrEnv(t)
	bc := &batchCancelChain{}
	e.s.Chain = bc
	if _, _, err := e.s.CreateCustomer(e.ctx, "ops", "c2", ""); err != nil {
		t.Fatal(err)
	}
	e.batch("B1", "broadcast", ParkedResolvingPrefix+"x")
	e.withdrawal("w1", "broadcast", "", false)
	e.withdrawal("w2", "broadcast", "", false)
	e.withdrawal("w3", "failed", "", false)
	if _, err := e.s.Pool.Exec(e.ctx, `UPDATE withdrawals SET batch_id = 'B1', job_id = 'batch:B1:a1', tx_hash = 'v1' WHERE id IN ('w1','w2','w3')`); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.Pool.Exec(e.ctx, `UPDATE withdrawals SET customer_id = 'c2' WHERE id = 'w2'`); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if err := e.s.SettleBatchCancel(e.ctx, "B1", "k1"); err != nil {
			t.Fatal(err)
		}
	}
	if n := e.count(`SELECT count(*) FROM withdrawals WHERE id IN ('w1','w2') AND status = 'approved' AND batch_id IS NULL AND job_id IS NULL AND tx_hash IS NULL AND resend_of = 'B1'`); n != 2 {
		t.Fatalf("%d members back with resend_of, want 2", n)
	}
	if e.count(`SELECT count(*) FROM withdrawals WHERE id = 'w3' AND status = 'failed' AND resend_of IS NULL`) != 1 {
		t.Fatal("an ended member was touched")
	}
	if len(bc.held) != 1 || bc.held[0] != "B1<-k1" || e.count(`SELECT count(*) FROM btc_batches WHERE id = 'B1' AND status = 'cancelled' AND cancel_tx = 'k1' AND resend_held`) != 1 {
		t.Fatalf("held %v", bc.held)
	}
}

// owner inserts an open owner of kind with reason (every kind's required columns).
func (e *prEnv) owner(kind, id, status, reason string) {
	e.t.Helper()
	ch, p := e.s.Cfg.Chain, e.part
	var err error
	switch kind {
	case "withdrawal":
		e.withdrawal(id, status, reason, false)
		return
	case OwnerKindBatch:
		e.batch(id, status, reason)
		return
	case "sweep":
		_, err = e.s.Pool.Exec(e.ctx, `INSERT INTO sweeps (id, chain, asset, from_address, to_partition_id, amount, status, failure_reason) VALUES ($1,$2,'BTC','bcrt1qfrom',$3,1000,$4,$5)`, id, ch, p, status, reason)
	case OwnerKindToCold:
		_, err = e.s.Pool.Exec(e.ctx, `INSERT INTO cold_moves (id, chain, asset, partition_id, to_address, amount, status, failure_reason) VALUES ($1,$2,'BTC',$3,'bcrt1qcold',1000,$4,$5)`, id, ch, p, status, reason)
	case OwnerKindConsolidate:
		_, err = e.s.Pool.Exec(e.ctx, `INSERT INTO consolidations (id, chain, asset, partition_id, amount, status, failure_reason) VALUES ($1,$2,'BTC',$3,1000,$4,$5)`, id, ch, p, status, reason)
	case OwnerKindDrain:
		// the drain goes from the bootstrap keyset's generation 1 to a successor generation 101
		if _, err := e.s.Pool.Exec(e.ctx, `INSERT INTO keysets (shard_id, generation, address, state) SELECT shard_id, 101, 'xdrain', 'candidate' FROM keysets WHERE generation = 1 LIMIT 1
			ON CONFLICT DO NOTHING`); err != nil {
			e.t.Fatal(err)
		}
		_, err = e.s.Pool.Exec(e.ctx, `INSERT INTO drain_moves (id, chain, shard_id, from_generation, to_generation, from_address, to_address, asset, partition_id, amount, status, failure_reason)
			SELECT $1,$2,shard_id,1,101,'bcrt1qa','bcrt1qb','BTC',$3,1000,$4,$5 FROM keysets WHERE generation = 1 LIMIT 1`, id, ch, p, status, reason)
	case OwnerKindRebalance:
		// to another hot partition of the same pool (shard 9)
		if _, err := e.s.Pool.Exec(e.ctx, `INSERT INTO partitions (id, entity, chain, asset, tier, pool, shard) SELECT id || '-9', entity, chain, asset, tier, pool, 9 FROM partitions WHERE id = $1
			ON CONFLICT DO NOTHING`, p); err != nil {
			e.t.Fatal(err)
		}
		_, err = e.s.Pool.Exec(e.ctx, `INSERT INTO rebalance_moves (id, chain, asset, partition_id, to_partition_id, to_address, amount, status, failure_reason) VALUES ($1,$2,'BTC',$3,$3 || '-9','bcrt1qto',1000,$4,$5)`, id, ch, p, status, reason)
	default:
		e.t.Fatalf("kind %s", kind)
	}
	if err != nil {
		e.t.Fatal(err)
	}
}

// PC1-fix0 (2): an owner that has ended is never resolved, for every kind. The route refuses it; an owner that ends between approval and apply cancels the
// change at apply (under the owner's row lock); recordResolution and the migration's insert guard refuse it even when called past the apply.
func TestParkedTerminalOwnerEveryKind(t *testing.T) {
	ended := map[string]string{"withdrawal": "failed", OwnerKindBatch: "discarded", "sweep": "confirmed", OwnerKindToCold: "failed", OwnerKindConsolidate: "confirmed",
		OwnerKindDrain: "failed", OwnerKindRebalance: "confirmed"}
	for _, kind := range change.ParkedOwnerKinds {
		t.Run(kind, func(t *testing.T) {
			e := newPrEnv(t)
			table, col, _, _ := ownerTable(kind)
			// the route: a terminal owner still carrying a parked reason
			e.owner(kind, "x1", ended[kind], reasonRow1)
			if code, out := e.post(kind, "x1", "cancel", "k0", map[string]any{"note": "n"}); code != 409 || !strings.Contains(fmt.Sprint(out), "has ended") {
				t.Fatalf("route on an ended owner: %d %v", code, out)
			}
			// apply: the owner ends after the approval
			status := "broadcast"
			if kind == OwnerKindBatch {
				status = "signing"
			}
			e.owner(kind, "o1", status, reasonRow1)
			cid := e.proposeApproved(kind, "o1", "k1")
			if _, err := e.s.Pool.Exec(e.ctx, `UPDATE `+table+` SET status = $2 WHERE id = $1`, "o1", ended[kind]); err != nil {
				t.Fatal(err)
			}
			if err := e.s.inTxRecord(cid); err == nil || !strings.Contains(err.Error(), "nothing to resolve") {
				t.Fatalf("recordResolution on an ended owner: %v", err)
			}
			if _, err := e.s.Pool.Exec(e.ctx, `INSERT INTO parked_resolutions (change_id, owner_kind, owner_id, chain, action, reason, tracks)
				SELECT id, payload->>'owner_kind', payload->>'owner_id', payload->>'chain', payload->>'action', payload->>'reason', ARRAY(SELECT jsonb_array_elements_text(payload->'tracks'))
				FROM change_requests WHERE id = $1`, cid); err == nil || !strings.Contains(err.Error(), "is not open on chain") {
				t.Fatalf("the insert guard took an ended owner: %v", err)
			}
			if out, err := e.s.ApplyParkedRelease(e.ctx, cid); err != nil || out != ParkedCancelled {
				t.Fatalf("apply: %s %v", out, err)
			}
			if e.reasonOf(table, col, "o1") != reasonRow1 || e.count(`SELECT count(*) FROM parked_resolutions`) != 0 {
				t.Fatal("an ended owner was resolved")
			}
		})
	}
}

// PC1-fix0 (1): a parked_release for another chain is left alone by this core: the sweep does not pick it, the apply answers other_chain and changes
// nothing, recordResolution refuses it, and the insert guard refuses a row whose chain is not the owner's.
func TestParkedOtherChainLeftAlone(t *testing.T) {
	e := newPrEnv(t)
	e.batch("B1", "broadcast", reasonRow1)
	p, _ := json.Marshal(change.ParkedRelease{OwnerKind: "batch", OwnerID: "B1", Chain: "btc-other", Action: change.ParkedActionCancel, Reason: reasonRow1,
		Tracks: []string{"batch:B1", "cancel:batch:B1"}, Note: "n", RequestedBy: "alice"})
	c, _, err := e.s.CreateChange(e.ctx, ChangeRequest{Kind: change.KindParkedRelease, Payload: p, RequestedBy: "alice", IdempotencyKey: "oc-1", parked: true})
	if err != nil {
		t.Fatal(err)
	}
	pk := &pkEnv{woEnv: e.woEnv, change: c.ID}
	pk.approve("bob", "carol")
	pk.mark(true, []string{"bob", "carol"}, time.Now().UTC().Truncate(time.Second), e.vkey, pk.goodVerdict([]string{"bob", "carol"}))
	if n, err := e.s.ApplyApprovedParked(e.ctx); err != nil || n != 0 {
		t.Fatalf("the sweep took another chain's change: %d %v", n, err)
	}
	if out, err := e.s.ApplyParkedRelease(e.ctx, c.ID); err != nil || out != ParkedOtherChain {
		t.Fatalf("apply: %s %v", out, err)
	}
	if err := e.s.inTxRecord(c.ID); err == nil || !strings.Contains(err.Error(), "is for chain btc-other") {
		t.Fatalf("recordResolution: %v", err)
	}
	if _, err := e.s.Pool.Exec(e.ctx, `INSERT INTO parked_resolutions (change_id, owner_kind, owner_id, chain, action, reason, tracks) VALUES ($1,'batch','B1','btc-other','cancel',$2,ARRAY['batch:B1','cancel:batch:B1'])`,
		c.ID, reasonRow1); err == nil || !strings.Contains(err.Error(), "is not open on chain") {
		t.Fatalf("the insert guard: %v", err)
	}
	var st string
	if err := e.s.Pool.QueryRow(e.ctx, `SELECT status FROM change_requests WHERE id = $1`, c.ID).Scan(&st); err != nil || st != "approved" {
		t.Fatalf("status %q %v", st, err)
	}
	if e.reasonOf("btc_batches", "reason", "B1") != reasonRow1 || e.count(`SELECT count(*) FROM parked_resolutions`) != 0 {
		t.Fatal("the owner was touched")
	}
}

// inTxRecord runs recordResolution in its own transaction (rolled back on error).
func (s *Service) inTxRecord(id string) error {
	return InTx(context.Background(), s.Pool, func(tx pgx.Tx) error { _, err := s.recordResolution(context.Background(), tx, id); return err })
}

// PC1-fix1 item 4: with the flag off the sweep applies nothing new but still starts the open resolutions.
func TestParkedFlagOffStillDrivesOpenResolutions(t *testing.T) {
	e := newPrEnv(t)
	e.batch("B1", "broadcast", reasonRow1)
	e.batch("B2", "broadcast", reasonRow2)
	open := e.proposeApproved("batch", "B1", "k1")
	if out, err := e.s.ApplyParkedRelease(e.ctx, open); err != nil || out != ParkedApplied {
		t.Fatalf("%s %v", out, err)
	}
	waiting := e.proposeApproved("batch", "B2", "k2")
	e.s.Cfg.ParkedResolution = false
	var started []string
	if err := e.s.parkedTick(e.ctx, func(_ context.Context, id string) error { started = append(started, id); return nil }); err != nil {
		t.Fatal(err)
	}
	if len(started) != 1 || started[0] != open {
		t.Fatalf("started %v, want only %s", started, open)
	}
	var st string
	if err := e.s.Pool.QueryRow(e.ctx, `SELECT status FROM change_requests WHERE id = $1`, waiting).Scan(&st); err != nil || st != "approved" || e.reasonOf("btc_batches", "reason", "B2") != reasonRow2 {
		t.Fatalf("an approved change was applied with the flag off: %q %v", st, err)
	}
	if code, out := e.post("batch", "B2", "cancel", "k3", map[string]any{"note": "n"}); code != 503 {
		t.Fatalf("propose with the flag off: %d %v", code, out)
	}
}
