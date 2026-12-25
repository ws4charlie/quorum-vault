package custody

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/btcsuite/btcd/chaincfg"
	"github.com/jackc/pgx/v5"

	"github.com/ws4charlie/quorum-vault/internal/auth/authtest"
	"github.com/ws4charlie/quorum-vault/internal/chain/btc"
	"github.com/ws4charlie/quorum-vault/internal/change"
	"github.com/ws4charlie/quorum-vault/internal/db/dbtest"
	"github.com/ws4charlie/quorum-vault/internal/ledger"
	"github.com/ws4charlie/quorum-vault/internal/signjob"
)

// woEnv is a Bitcoin core with change requests on, its API, one hot partition with a cold address, and a customer with a balance.
type woEnv struct {
	t    *testing.T
	ctx  context.Context
	s    *Service
	is   *authtest.Issuer
	h    http.Handler
	part string
	cold string // the partition's cold address
	n    int
	vkey ed25519.PrivateKey // the zone's verdict key (kid "zone-1"), whose public key is in the core's writeoff_verdict_keys
}

func newWoEnv(t *testing.T) *woEnv {
	t.Helper()
	ctx := context.Background()
	xpub := xpubFor(t, &chaincfg.RegressionNetParams)
	hot, err := btc.DeriveHotAddress("regtest", xpub, 0)
	if err != nil {
		t.Fatal(err)
	}
	cold, err := btc.DeriveHotAddress("regtest", xpub, 7)
	if err != nil {
		t.Fatal(err)
	}
	f := btcFile("regtest", xpub)
	f.Chain.BTC.HotShards = []BTCShardFile{{Address: hot, Path: []uint32{1, 0}}}
	cfg, err := f.Build()
	if err != nil {
		t.Fatal(err)
	}
	part := cfg.PartitionKey(btc.Native, 0)
	cfg.BTC.ColdAddresses = map[string]string{string(part.Pool) + "/native": cold}
	vpub, vkey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cfg.WriteoffVerdictKeys = []change.VerdictKey{{Kid: "zone-1", Key: vpub}}
	s := New(dbtest.New(t), cfg, &btcViewChain{}, &movingReader{constant: true})
	if err := s.Bootstrap(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Pool.Exec(ctx, `INSERT INTO chain_cursors (chain, next_height) VALUES ($1, 5000)`, cfg.Chain); err != nil {
		t.Fatal(err)
	}
	s.ChangeCfg = ChangeSettings{Org: "org-1", TTL: time.Hour}
	is, h := apiWith(t, s, false)
	e := &woEnv{t: t, ctx: ctx, s: s, is: is, h: h, part: part.String(), cold: cold, vkey: vkey}
	// a customer with a balance: the write-offs must leave it as it is
	if _, _, err := s.CreateCustomer(ctx, "ops", "c1", ""); err != nil {
		t.Fatal(err)
	}
	if err := InTx(ctx, s.Pool, func(tx pgx.Tx) error {
		if err := s.ensureCustomerAccount(ctx, tx, "c1", btc.Native); err != nil {
			return err
		}
		return s.Led.Transfer(ctx, tx, ledger.TransferReq{ID: "seed-c1", From: opFundAcct(s.Cfg.Chain, btc.Native), To: custAcct("c1", s.Cfg.Chain, btc.Native), Amount: big.NewInt(5_000)})
	}); err != nil {
		t.Fatal(err)
	}
	return e
}

func (e *woEnv) posted(acct string) int64 {
	e.t.Helper()
	p, err := e.s.posted(e.ctx, acct)
	if err != nil {
		e.t.Fatal(err)
	}
	return p.Int64()
}

// lost books an output of the holding in the ledger (as a deposit, a funding or a move would have) and records it as spent outside the system and
// resolved spent by an admin (VB2). It returns the record id and the outpoint.
func (e *woEnv) lost(holding string, value int64) (string, string) {
	e.t.Helper()
	e.n++
	op := fmt.Sprintf("%064x:%d", e.n, e.n%3)
	txid, vout, _ := strings.Cut(op, ":")
	rec := fmt.Sprintf("bcd-test-%d", e.n)
	acct := change.HoldingAccount(holding, e.s.Cfg.Chain, btc.Native, e.part)
	var addr any
	switch holding {
	case change.HoldingCold:
		addr = e.cold
	case change.HoldingDeposit:
		addr = "bcrt1qdeposit" + fmt.Sprint(e.n)
	}
	if err := InTx(e.ctx, e.s.Pool, func(tx pgx.Tx) error {
		// the deposit's customer credit is already booked (newWoEnv); the other holdings mirror operator money
		to := opFundAcct(e.s.Cfg.Chain, btc.Native)
		if holding == change.HoldingDeposit {
			to = custAcct("c1", e.s.Cfg.Chain, btc.Native)
		}
		if err := e.s.Led.Transfer(e.ctx, tx, ledger.TransferReq{ID: "seed-" + op, From: acct, To: to, Amount: big.NewInt(value)}); err != nil {
			return err
		}
		if holding == change.HoldingDeposit { // the customer's credit is not part of the loss: take it back out of what the test compares
			if err := e.s.Led.Transfer(e.ctx, tx, ledger.TransferReq{ID: "seed-back-" + op, From: custAcct("c1", e.s.Cfg.Chain, btc.Native), To: opFundAcct(e.s.Cfg.Chain, btc.Native), Amount: big.NewInt(value)}); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(e.ctx, `INSERT INTO btc_books_chain_diffs (id, chain, outpoint, kind, source, status, resolution, resolved_by, reason, resolved_at, quarantined_at)
			VALUES ($1, $2, $3, 'row_gone_no_attempt', 'reconcile', 'resolved', 'spent', 'alice', 'spent outside', now(), now())`, rec, e.s.Cfg.Chain, op); err != nil {
			return err
		}
		_, err := tx.Exec(e.ctx, `INSERT INTO btc_utxos (chain, txid, vout, value, partition_id, path, status, owner_kind, owner_id, deposit, cold, address)
			VALUES ($1, $2, $3, $4, $5, '1/0', 'spent', 'quarantine', $6, $7, $8, $9)`,
			e.s.Cfg.Chain, txid, vout, value, e.part, rec, holding == change.HoldingDeposit, holding == change.HoldingCold, addr)
		return err
	}); err != nil {
		e.t.Fatal(err)
	}
	return rec, op
}

var woAdmin = authtest.Spec{Sub: "ops", Roles: []string{"admin"}}

func (e *woEnv) request(rec string, key string) (int, map[string]any) {
	e.t.Helper()
	hdr := tok(e.is, woAdmin)
	hdr["Idempotency-Key"] = key
	w := e.do(hdr, "POST", "/v2/btc/writeoffs", map[string]any{"record": rec, "reason": "spent by " + rec + " outside the system", "incident": "INC-7"})
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

func (e *woEnv) do(hdr map[string]string, method, path string, body any) *bytesRecorder {
	r := do(e.h, method, path, hdr, body)
	return &bytesRecorder{Code: r.Code, Body: r.Body}
}

type bytesRecorder struct {
	Code int
	Body *bytes.Buffer
}

// approve approves through the route, as the person with a WebAuthn assertion of the credential (its shape only: the core cannot verify it).
func (e *woEnv) approve(id, who, cred string) (int, map[string]any) {
	e.t.Helper()
	b64 := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	body := map[string]any{"actor": who, "webauthn": map[string]string{"credential_id": b64(cred), "authenticator_data": b64(strings.Repeat("a", 37)),
		"client_data_json": b64(`{"type":"webauthn.get"}`), "signature": b64("sig")}}
	w := e.do(tok(e.is, authtest.Spec{Sub: who, Roles: []string{"approver"}}), "POST", "/v2/changes/"+id+"/approvals", body)
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

// zone records the zone's verdict on the change as the gateway does (zone_writeoff_mark; the test pool owns the function): signed with the verdict key, the
// change's approvers counted as the operators of a verified one.
func (e *woEnv) zone(id string, ok bool, reason string) {
	e.t.Helper()
	e.zoneMark(id, ok, reason, nil)
}

// zoneMark is zone with a hook that may change the stored verdict or what is signed (the kid, the signature) before the mark: a forger's mark.
func (e *woEnv) zoneMark(id string, ok bool, reason string, tamper func(signed *change.Verdict, stored *change.Verdict, kid *string, sig *[]byte)) {
	e.t.Helper()
	c, err := e.s.GetChange(e.ctx, id)
	if err != nil {
		e.t.Fatal(err)
	}
	var ops []string
	if ok {
		for _, a := range c.Approvals {
			ops = append(ops, a.Actor)
		}
		sort.Strings(ops)
	}
	stored := change.Verdict{Org: c.Org, ChangeID: c.ID, ChangeHash: c.Hash[:], OK: ok, Operators: ops, VerifiedAt: time.Now().UTC().Truncate(time.Second)}
	signed := stored
	signed.Operators = slices.Clone(ops)
	kid := "zone-1"
	var sig []byte
	if tamper != nil {
		tamper(&signed, &stored, &kid, &sig)
	}
	if sig == nil {
		sig = signed.Sign(e.vkey)
	}
	var r *string
	if !ok {
		r = &reason
	}
	if stored.Operators == nil {
		stored.Operators = []string{}
	}
	var marked bool
	if err := e.s.Pool.QueryRow(e.ctx, `SELECT zone_writeoff_mark($1::uuid, $2, $3, $4, $5, $6, $7)`, id, stored.OK, r, stored.VerifiedAt, stored.Operators, kid, sig).
		Scan(&marked); err != nil || !marked {
		e.t.Fatalf("zone mark of %s: %v %v", id, marked, err)
	}
}

// tick is the Reconcile timer's apply step; status is the change's status after it.
func (e *woEnv) tick(id string) string {
	e.t.Helper()
	if _, err := e.s.ApplyApprovedWriteoffs(e.ctx); err != nil {
		e.t.Fatal(err)
	}
	c, err := e.s.GetChange(e.ctx, id)
	if err != nil {
		e.t.Fatal(err)
	}
	return c.Status
}

func (e *woEnv) reconcile() Report {
	e.t.Helper()
	rep, err := e.s.Reconcile(e.ctx)
	if err != nil {
		e.t.Fatal(err)
	}
	return rep
}

func (e *woEnv) count(q string, args ...any) int {
	e.t.Helper()
	var n int
	if err := e.s.Pool.QueryRow(e.ctx, q, args...).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n
}

// POST /v2/btc/writeoffs: an admin, a person, with a fresh passkey login; a resolved spent record with a spent row, no write-off and none awaiting
// approval; reason, incident and an Idempotency-Key required; the client gives no amount.
func TestWriteoffRequestRefusals(t *testing.T) {
	e := newWoEnv(t)
	rec, _ := e.lost(change.HoldingHot, 40_000)
	body := map[string]any{"record": rec, "reason": "r", "incident": "INC-1"}
	withKey := func(h map[string]string) map[string]string {
		if h != nil {
			h["Idempotency-Key"] = "k"
		}
		return h
	}
	for name, hdr := range map[string]map[string]string{
		"an approver":     tok(e.is, authtest.Spec{Sub: "bob", Roles: []string{"approver", "operator", "requester"}}),
		"a service admin": tok(e.is, authtest.Spec{Sub: "svc", Client: "qv-svc", Service: true, Roles: []string{"admin"}}),
		"a stale passkey": tok(e.is, authtest.Spec{Sub: "ops", Roles: []string{"admin"}, AuthAge: 2 * time.Hour}),
		"no token at all": nil,
	} {
		if w := e.do(withKey(hdr), "POST", "/v2/btc/writeoffs", body); w.Code != 401 && w.Code != 403 {
			t.Fatalf("%s: %d %s", name, w.Code, w.Body)
		}
	}
	admin := func() map[string]string { return withKey(tok(e.is, woAdmin)) }
	for name, c := range map[string]struct {
		body any
		want int
	}{
		"no incident":       {map[string]any{"record": rec, "reason": "r"}, 400},
		"no reason":         {map[string]any{"record": rec, "incident": "INC-1"}, 400},
		"an amount given":   {map[string]any{"record": rec, "reason": "r", "incident": "INC-1", "value_sats": "1"}, 400},
		"an account given":  {map[string]any{"record": rec, "reason": "r", "incident": "INC-1", "account": "cust:c1:btc-reg:BTC"}, 400},
		"no such record":    {map[string]any{"record": "bcd-none", "reason": "r", "incident": "INC-1"}, 404},
		"a reason too long": {map[string]any{"record": rec, "reason": strings.Repeat("x", change.MaxWriteoffReason+1), "incident": "INC-1"}, 400},
	} {
		if w := e.do(admin(), "POST", "/v2/btc/writeoffs", c.body); w.Code != c.want {
			t.Errorf("%s: %d %s, want %d", name, w.Code, w.Body, c.want)
		}
	}
	if w := e.do(tok(e.is, woAdmin), "POST", "/v2/btc/writeoffs", body); w.Code != 400 || !strings.Contains(w.Body.String(), "Idempotency-Key") {
		t.Errorf("no Idempotency-Key: %d %s", w.Code, w.Body)
	}
	// a record still quarantined (not resolved), and one resolved restored, are refused
	for _, q := range []string{
		`UPDATE btc_books_chain_diffs SET status='quarantined', resolution=NULL, resolved_by=NULL, reason=NULL, resolved_at=NULL WHERE id=$1`,
		`UPDATE btc_books_chain_diffs SET status='resolved', resolution='restored', resolved_by='a', reason='r', resolved_at=now() WHERE id=$1`,
	} {
		if _, err := e.s.Pool.Exec(e.ctx, q, rec); err != nil {
			t.Fatal(err)
		}
		if code, out := e.request(rec, "k-"+q[40:60]); code != 409 || !strings.Contains(fmt.Sprint(out), "not resolved spent") {
			t.Errorf("%s: %d %v", q, code, out)
		}
	}
	if _, err := e.s.Pool.Exec(e.ctx, `UPDATE btc_books_chain_diffs SET resolution='spent' WHERE id=$1`, rec); err != nil {
		t.Fatal(err)
	}
	// a row that is not spent
	if _, err := e.s.Pool.Exec(e.ctx, `UPDATE btc_utxos SET status='reserved' WHERE owner_id=$1`, rec); err != nil {
		t.Fatal(err)
	}
	if code, out := e.request(rec, "k-row"); code != 409 || !strings.Contains(fmt.Sprint(out), "not spent") {
		t.Errorf("a reserved row: %d %v", code, out)
	}
	if _, err := e.s.Pool.Exec(e.ctx, `UPDATE btc_utxos SET status='spent' WHERE owner_id=$1`, rec); err != nil {
		t.Fatal(err)
	}
	// accepted once; a second request while it awaits approval is refused; the same request again is the stored change
	code, out := e.request(rec, "k1")
	if code != 201 {
		t.Fatalf("request: %d %v", code, out)
	}
	if code, again := e.request(rec, "k1"); code != 200 || again["change"] != out["change"] {
		t.Fatalf("repeat: %d %v", code, again)
	}
	if code, dup := e.request(rec, "k2"); code != 409 || !strings.Contains(fmt.Sprint(dup), "awaiting approval") {
		t.Fatalf("a second request: %d %v", code, dup)
	}
	if n := e.count(`SELECT count(*) FROM change_requests WHERE kind='btc_writeoff'`); n != 1 {
		t.Fatalf("%d changes", n)
	}
	// written off: refused for good
	id := out["change"].(string)
	e.approve(id, "alice", "cred-alice")
	e.approve(id, "bob", "cred-bob")
	// approved, awaiting the zone: still a live change
	if code, dup := e.request(rec, "k4"); code != 409 || !strings.Contains(fmt.Sprint(dup), "awaiting approval") {
		t.Fatalf("while awaiting the zone: %d %v", code, dup)
	}
	e.zone(id, true, "")
	if st := e.tick(id); st != ChangeApplied {
		t.Fatalf("tick: %s", st)
	}
	if code, again := e.request(rec, "k3"); code != 409 || !strings.Contains(fmt.Sprint(again), "already written off") {
		t.Fatalf("after the write-off: %d %v", code, again)
	}
	// a core of another family takes none
	evm, _ := newSvc(t)
	evm.ChangeCfg = e.s.ChangeCfg
	if _, _, err := evm.RequestBTCWriteoff(e.ctx, WriteoffRequest{Record: rec, Reason: "r", Incident: "i", RequestedBy: "ops", IdempotencyKey: "k"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("an EVM core: %v", err)
	}
	// a core without change requests says so (503)
	e.s.ChangeCfg.Org = ""
	if w := e.do(admin(), "POST", "/v2/btc/writeoffs", body); w.Code != 503 {
		t.Fatalf("no org: %d %s", w.Code, w.Body)
	}
}

// The payload is the core's: chain, outpoint, value, partition and account come from its tables, the requester from the token.
func TestWriteoffPayloadIsBuiltServerSide(t *testing.T) {
	e := newWoEnv(t)
	rec, op := e.lost(change.HoldingCold, 123_456)
	code, out := e.request(rec, "k1")
	if code != 201 {
		t.Fatalf("%d %v", code, out)
	}
	c, err := e.s.GetChange(e.ctx, out["change"].(string))
	if err != nil {
		t.Fatal(err)
	}
	w, err := change.ParseBTCWriteoff(c.Payload)
	if err != nil {
		t.Fatal(err)
	}
	want := change.BTCWriteoff{Chain: "btc-reg", Record: rec, Outpoint: op, ValueSats: "123456", Asset: "BTC", Partition: e.part, Holding: "cold", Account: "cold:" + e.part,
		Address: e.cold, Reason: "spent by " + rec + " outside the system", Incident: "INC-7", RequestedBy: "ops"}
	if w != want {
		t.Fatalf("payload %+v\nwant    %+v", w, want)
	}
	if c.Kind != change.KindBTCWriteoff || c.RequestedBy != "ops" || out["approvals_required"] != float64(2) {
		t.Fatalf("change %+v, answer %v", c, out)
	}
	sum := change.Summarize(c.Kind, c.Payload)
	for k, v := range map[string]string{"outpoint": op, "value": "0.00123456 BTC (123456 sats)", "account": "cold:" + e.part, "incident": "INC-7", "reason": want.Reason} {
		if sum.Fields[k] != v {
			t.Errorf("the approval view's %s is %q, want %q", k, sum.Fields[k], v)
		}
	}
	if n := e.count(`SELECT count(*) FROM outbox WHERE topic='qv.audit' AND payload->>'type'='change.requested' AND payload->>'change'=$1 AND payload->>'kind'='btc_writeoff'`, c.ID); n != 1 {
		t.Fatalf("change.requested rows %d", n)
	}
}

// The quorum: two distinct people, never the requester; one person counts once whatever passkey they use. At the quorum the change is approved and
// nothing is booked until the zone verified it (VW2; one passkey for two people is the zone's check now). After the zone's mark, the timer's tick applies
// it: the Transfer, the row, applied, audited; the ledger invariants hold and the customer is untouched. A repeat apply changes nothing.
func TestWriteoffQuorumApplyAndRepeat(t *testing.T) {
	e := newWoEnv(t)
	rec, op := e.lost(change.HoldingHot, 10_000_000)
	cust := e.posted(custAcct("c1", "btc-reg", "BTC"))
	_, out := e.request(rec, "k1")
	id := out["change"].(string)
	if code, r := e.approve(id, "ops", "cred-ops"); code != 403 || r["error"] != "self_approval" {
		t.Fatalf("the requester: %d %v", code, r)
	}
	if code, r := e.approve(id, "alice", "cred-alice-1"); code != 200 || r["status"] != "pending" || r["approvals_required"] != float64(2) {
		t.Fatalf("alice: %d %v", code, r)
	}
	// alice again with her second passkey: still one approval
	if code, r := e.approve(id, "alice", "cred-alice-2"); code != 200 || r["status"] != "pending" {
		t.Fatalf("alice's second passkey: %d %v", code, r)
	}
	c, _ := e.s.GetChange(e.ctx, id)
	if len(c.Approvals) != 1 || c.Status != ChangePending {
		t.Fatalf("after alice: %+v", c)
	}
	if e.posted(HotAccount(e.part)) != -10_000_000 || e.count(`SELECT count(*) FROM btc_writeoffs`) != 0 {
		t.Fatal("one approval of two booked something")
	}
	code, r := e.approve(id, "bob", "cred-bob")
	if code != 200 || r["status"] != "approved" {
		t.Fatalf("bob: %d %v", code, r)
	}
	// approved, not verified by the zone: the tick books nothing
	if st := e.tick(id); st != ChangeApproved || e.posted(HotAccount(e.part)) != -10_000_000 || e.count(`SELECT count(*) FROM btc_writeoffs`) != 0 {
		t.Fatalf("applied without the zone's mark: %s", st)
	}
	if o, err := e.s.ApplyBTCWriteoff(e.ctx, id); err != nil || o != WriteoffAwaitingZone {
		t.Fatalf("apply before the mark: %s %v", o, err)
	}
	e.zone(id, true, "")
	if st := e.tick(id); st != ChangeApplied {
		t.Fatalf("after the zone's mark: %s", st)
	}
	if got := e.posted(HotAccount(e.part)); got != 0 {
		t.Fatalf("hot posted %d after the write-off, want 0", got)
	}
	if got := e.posted(LossAccount("btc-reg", "BTC")); got != -10_000_000 {
		t.Fatalf("loss posted %d, want -10000000", got)
	}
	if got := e.posted(custAcct("c1", "btc-reg", "BTC")); got != cust {
		t.Fatalf("the customer's balance moved: %d -> %d", cust, got)
	}
	if err := ledger.CheckInvariants(e.ctx, e.s.Pool); err != nil {
		t.Fatal(err)
	}
	var txn, acct string
	var value int64
	if err := e.s.Pool.QueryRow(e.ctx, `SELECT ledger_txn, account, value FROM btc_writeoffs WHERE record_id=$1 AND change_id=$2 AND outpoint=$3`, rec, id, op).Scan(&txn, &acct, &value); err != nil {
		t.Fatal(err)
	}
	if txn != "writeoff:"+rec || acct != HotAccount(e.part) || value != 10_000_000 {
		t.Fatalf("row %s %s %d", txn, acct, value)
	}
	if n := e.count(`SELECT count(*) FROM outbox WHERE topic='qv.audit' AND payload->>'type'='btc_output.written_off' AND payload->>'id'=$1 AND payload->>'change'=$2
		AND payload->>'value'='10000000' AND payload->>'incident'='INC-7' AND payload->'approvers' = '["alice","bob"]'::jsonb`, op, id); n != 1 {
		t.Fatalf("btc_output.written_off rows %d", n)
	}
	// a repeat changes nothing
	for i := 0; i < 2; i++ {
		if o, err := e.s.ApplyBTCWriteoff(e.ctx, id); err != nil || o != WriteoffAlready {
			t.Fatalf("repeat apply: %s %v", o, err)
		}
	}
	if code, r := e.approve(id, "carol", "cred-carol"); code != 409 {
		t.Fatalf("an approval after apply: %d %v", code, r)
	}
	if e.count(`SELECT count(*) FROM ledger_entries WHERE txn_id=$1`, "writeoff:"+rec) != 2 || e.count(`SELECT count(*) FROM btc_writeoffs`) != 1 ||
		e.count(`SELECT count(*) FROM outbox WHERE topic='qv.audit' AND payload->>'type'='btc_output.written_off'`) != 1 {
		t.Fatal("a repeat apply wrote again")
	}
	// writeoff:<record> is a namespace of its own: no other booking uses the prefix
	if n := e.count(`SELECT count(*) FROM ledger_txns WHERE id LIKE 'writeoff:%' AND id <> $1`, "writeoff:"+rec); n != 0 {
		t.Fatalf("%d other writeoff: transactions", n)
	}
}

// Reconcile, for an output of each holding: red while the record awaits its write-off (awaiting_writeoff names it, the holding's own pair is green
// because its value is taken out of the ledger side, the report is not Clean, the metric counts it), Clean after the write-off.
func TestWriteoffReconcileRedThenClean(t *testing.T) {
	for _, holding := range []string{change.HoldingHot, change.HoldingCold, change.HoldingDeposit} {
		t.Run(holding, func(t *testing.T) {
			e := newWoEnv(t)
			if rep := e.reconcile(); !rep.Clean {
				t.Fatalf("not Clean before: %+v", rep.Failures())
			}
			rec, _ := e.lost(holding, 777_000)
			rep := e.reconcile()
			aw := checkOf(rep, "awaiting_writeoff")
			if rep.Clean || aw.Name == "" || aw.OK || aw.Ledger != "777000" || !strings.Contains(aw.Detail, rec) {
				t.Fatalf("while awaiting: clean %v, %+v", rep.Clean, aw)
			}
			if f := rep.Failures(); len(f) != 1 || f[0].Name != "awaiting_writeoff" {
				t.Fatalf("failures %+v, want only awaiting_writeoff", f)
			}
			var m bytes.Buffer
			WriteBooksChainMetrics(&m)
			if !strings.Contains(m.String(), `qv_btc_writeoff_pending{chain="btc-reg"} 1`) || !strings.Contains(m.String(), `qv_btc_writeoff_pending_sats{chain="btc-reg"} 777000`) {
				t.Fatalf("metrics:\n%s", m.String())
			}
			_, out := e.request(rec, "k1")
			id := out["change"].(string)
			e.approve(id, "alice", "cred-a")
			if code, r := e.approve(id, "bob", "cred-b"); code != 200 || r["status"] != "approved" {
				t.Fatalf("bob: %d %v", code, r)
			}
			// approved, awaiting the zone: still red, and the detail says so
			if aw := checkOf(e.reconcile(), "awaiting_writeoff"); aw.OK || !strings.Contains(aw.Detail, "awaiting zone verification") {
				t.Fatalf("awaiting the zone: %+v", aw)
			}
			e.zone(id, true, "")
			if st := e.tick(id); st != ChangeApplied {
				t.Fatalf("tick: %s", st)
			}
			rep = e.reconcile()
			if !rep.Clean {
				t.Fatalf("not Clean after the write-off: %+v", rep.Failures())
			}
			m.Reset()
			WriteBooksChainMetrics(&m)
			if !strings.Contains(m.String(), `qv_btc_writeoff_pending{chain="btc-reg"} 0`) {
				t.Fatalf("metrics after:\n%s", m.String())
			}
		})
	}
}

// Without the subtraction the pair would be red: an unresolved difference elsewhere stays visible. A resolved spent hot output does not hide a cold one
// that the ledger holds and the chain lacks.
func TestWriteoffSubtractionIsPerAccountPair(t *testing.T) {
	e := newWoEnv(t)
	e.lost(change.HoldingHot, 5_000)
	// a cold booking with no output and no record: cold stays red
	if err := InTx(e.ctx, e.s.Pool, func(tx pgx.Tx) error {
		return e.s.Led.Transfer(e.ctx, tx, ledger.TransferReq{ID: "seed-cold-extra", From: ColdAccount(e.part), To: opFundAcct("btc-reg", "BTC"), Amount: big.NewInt(9_000)})
	}); err != nil {
		t.Fatal(err)
	}
	rep := e.reconcile()
	names := map[string]bool{}
	for _, f := range rep.Failures() {
		names[f.Name] = true
	}
	if !names["awaiting_writeoff"] || !names["cold"] || !names["cold_outputs"] || names["hot"] || names["hot_outputs"] {
		t.Fatalf("failures %+v", rep.Failures())
	}
}

// A failed re-check at apply ends the change cancelled, the reason audited, nothing booked: the record's row is no longer spent, or another change wrote
// the output off first.
func TestWriteoffRecheckFailureEndsCancelled(t *testing.T) {
	e := newWoEnv(t)
	rec, _ := e.lost(change.HoldingHot, 50_000)
	_, out := e.request(rec, "k1")
	id := out["change"].(string)
	e.approve(id, "alice", "cred-a")
	if _, err := e.s.Pool.Exec(e.ctx, `UPDATE btc_utxos SET status='reserved' WHERE owner_id=$1`, rec); err != nil {
		t.Fatal(err)
	}
	e.approve(id, "bob", "cred-b")
	e.zone(id, true, "")
	if st := e.tick(id); st != ChangeCancelled {
		t.Fatalf("tick: %s", st)
	}
	if e.count(`SELECT count(*) FROM outbox WHERE topic='qv.audit' AND payload->>'type'='change.cancelled' AND payload->>'change'=$1 AND payload->>'reason'='writeoff_recheck_failed'
		AND payload->>'detail' LIKE '%reserved, not spent%'`, id) != 1 {
		t.Fatal("no change.cancelled with the reason")
	}
	if e.count(`SELECT count(*) FROM btc_writeoffs`) != 0 || e.count(`SELECT count(*) FROM ledger_txns WHERE id LIKE 'writeoff:%'`) != 0 || e.posted(HotAccount(e.part)) != -50_000 {
		t.Fatal("a cancelled write-off booked something")
	}
	if o, err := e.s.ApplyBTCWriteoff(e.ctx, id); err != nil || o != WriteoffNotApproved {
		t.Fatalf("apply of a cancelled change: %s %v", o, err)
	}

	// Two changes for one record (the request refuses the second; here it is stored directly): the first applies, the second is cancelled at apply.
	rec2, _ := e.lost(change.HoldingHot, 60_000)
	_, out = e.request(rec2, "k2")
	first := out["change"].(string)
	c1, _ := e.s.GetChange(e.ctx, first)
	second, _, err := e.s.CreateChange(e.ctx, ChangeRequest{Kind: change.KindBTCWriteoff, Payload: c1.Payload, RequestedBy: "ops", IdempotencyKey: "k3", writeoff: true})
	if err != nil {
		t.Fatal(err)
	}
	e.approve(first, "alice", "cred-a")
	e.approve(first, "bob", "cred-b")
	e.approve(second.ID, "alice", "cred-a")
	e.approve(second.ID, "bob", "cred-b")
	e.zone(first, true, "")
	if st := e.tick(first); st != ChangeApplied {
		t.Fatalf("the first change: %s", st)
	}
	e.zone(second.ID, true, "")
	if st := e.tick(second.ID); st != ChangeCancelled {
		t.Fatalf("the second change: %s", st)
	}
	if e.count(`SELECT count(*) FROM outbox WHERE topic='qv.audit' AND payload->>'type'='change.cancelled' AND payload->>'change'=$1 AND payload->>'detail' LIKE '%already written off by change '||$2::text`, second.ID, first) != 1 {
		t.Fatal("the second change's reason is not audited")
	}
	if e.count(`SELECT count(*) FROM ledger_entries WHERE txn_id=$1`, "writeoff:"+rec2) != 2 {
		t.Fatal("the record was booked twice or not at all")
	}
}

// A core that stops between the zone's mark and the apply leaves the change approved and verified: the Reconcile timer applies it at its next tick (and only once).
func TestWriteoffApprovedButNotAppliedIsAppliedByTheTimer(t *testing.T) {
	e := newWoEnv(t)
	rec, _ := e.lost(change.HoldingDeposit, 31_000)
	_, out := e.request(rec, "k1")
	id := out["change"].(string)
	// the two approvals committed, the apply never ran (as if the core stopped right after the commit)
	ap, _ := json.Marshal([]ChangeApproval{{Actor: "alice", At: time.Now().UTC().Truncate(time.Second), Scheme: "webauthn", WebAuthn: &signjob.WebAuthnAssertion{CredentialID: []byte("a")}},
		{Actor: "bob", At: time.Now().UTC().Truncate(time.Second), Scheme: "webauthn", WebAuthn: &signjob.WebAuthnAssertion{CredentialID: []byte("b")}}})
	if _, err := e.s.Pool.Exec(e.ctx, `UPDATE change_requests SET approvals=$2::jsonb, status='approved' WHERE id=$1`, id, string(ap)); err != nil {
		t.Fatal(err)
	}
	if rep := e.reconcile(); rep.Clean { // Reconcile itself only reads
		t.Fatal("Clean before the apply")
	}
	e.zone(id, true, "")
	if ran, err := e.s.reconcileOnce(e.ctx); err != nil || !ran {
		t.Fatalf("timer tick: %v %v", ran, err)
	}
	c, _ := e.s.GetChange(e.ctx, id)
	if c.Status != ChangeApplied || e.count(`SELECT count(*) FROM btc_writeoffs WHERE change_id=$1`, id) != 1 {
		t.Fatalf("after the tick: %s", c.Status)
	}
	if rep := e.reconcile(); !rep.Clean {
		t.Fatalf("not Clean after the tick: %+v", rep.Failures())
	}
	if n, err := e.s.ApplyApprovedWriteoffs(e.ctx); err != nil || n != 0 {
		t.Fatalf("a second sweep: %d %v", n, err)
	}
}

// The quorum of a btc_writeoff is never below two, whatever the tiers say.
func TestWriteoffQuorumIsAtLeastTwo(t *testing.T) {
	s := &Service{Cfg: &Config{}}
	if got := s.ChangeApprovalsRequiredFor(change.KindBTCWriteoff); got != 2 {
		t.Fatalf("no tiers: %d", got)
	}
	s.Cfg.Tiers = map[string][]Tier{"BTC": {{Approvals: 1}}}
	if got := s.ChangeApprovalsRequiredFor(change.KindBTCWriteoff); got != 2 {
		t.Fatalf("a one-approval tier: %d", got)
	}
	s.Cfg.Tiers = map[string][]Tier{"BTC": {{Approvals: 3}}}
	if got := s.ChangeApprovalsRequiredFor(change.KindBTCWriteoff); got != 3 {
		t.Fatalf("a three-approval tier: %d", got)
	}
}

// VW1-fix1 P1: CreateChange refuses the kind from anyone but RequestBTCWriteoff (the generic console route calls CreateChange like this).
func TestWriteoffCreateChangeRefusesTheKindOutsideTheRequest(t *testing.T) {
	e := newWoEnv(t)
	rec, _ := e.lost(change.HoldingHot, 50_000)
	_, out := e.request(rec, "k1")
	c, _ := e.s.GetChange(e.ctx, out["change"].(string))
	_, _, err := e.s.CreateChange(e.ctx, ChangeRequest{Kind: change.KindBTCWriteoff, Payload: c.Payload, RequestedBy: "ops", IdempotencyKey: "k2"})
	var ic *InvalidChange
	if !errors.As(err, &ic) || ic.Field != "kind" {
		t.Fatalf("CreateChange of a btc_writeoff outside the request: %v", err)
	}
	if e.count(`SELECT count(*) FROM change_requests WHERE kind=$1`, change.KindBTCWriteoff) != 1 {
		t.Fatal("a second change was stored")
	}
}

// VW1-fix1 P1: the apply re-check compares every field the approvers saw with what the core would build now. A change whose asset, account, address or
// requested_by differs (stored here directly: the request never builds one) is cancelled at apply, audited, and books nothing.
func TestWriteoffRecheckCoversEveryField(t *testing.T) {
	for name, tc := range map[string]struct {
		holding string
		mutate  func(w *change.BTCWriteoff)
		detail  string
	}{
		"asset": {change.HoldingHot, func(w *change.BTCWriteoff) { w.Asset = "JUNK" }, `names asset "JUNK"`},
		"holding+acct": {change.HoldingCold, func(w *change.BTCWriteoff) {
			w.Holding = change.HoldingHot
			w.Account = change.HoldingAccount(w.Holding, w.Chain, w.Asset, w.Partition)
		}, "the output changed"},
		"address":      {change.HoldingCold, func(w *change.BTCWriteoff) { w.Address = "bcrt1qelsewhere" }, `names address "bcrt1qelsewhere"`},
		"requested_by": {change.HoldingHot, func(w *change.BTCWriteoff) { w.RequestedBy = "the-cfo" }, `requested_by "the-cfo"`},
	} {
		t.Run(name, func(t *testing.T) {
			e := newWoEnv(t)
			rec, _ := e.lost(tc.holding, 50_000)
			_, out := e.request(rec, "k1")
			good, _ := e.s.GetChange(e.ctx, out["change"].(string))
			w, err := change.ParseBTCWriteoff(good.Payload)
			if err != nil {
				t.Fatal(err)
			}
			// the honest change is cancelled out of the way (the request refuses a second live one; the forged one is stored directly)
			if _, err := e.s.Pool.Exec(e.ctx, `UPDATE change_requests SET status='cancelled' WHERE id=$1`, good.ID); err != nil {
				t.Fatal(err)
			}
			tc.mutate(&w)
			pj, _ := json.Marshal(w)
			if _, err := change.ParseBTCWriteoff(pj); err != nil {
				t.Fatalf("the forged payload must parse, so the re-check is what stops it: %v", err)
			}
			forged, _, err := e.s.CreateChange(e.ctx, ChangeRequest{Kind: change.KindBTCWriteoff, Payload: pj, RequestedBy: "ops", IdempotencyKey: "k-forged", writeoff: true})
			if err != nil {
				t.Fatal(err)
			}
			before := e.posted(change.HoldingAccount(tc.holding, e.s.Cfg.Chain, btc.Native, e.part))
			e.approve(forged.ID, "alice", "cred-a")
			e.approve(forged.ID, "bob", "cred-b")
			e.zone(forged.ID, true, "") // the zone verified the signatures; the core's re-check is what stops the payload
			if st := e.tick(forged.ID); st != ChangeCancelled {
				t.Fatalf("tick: %s", st)
			}
			if e.count(`SELECT count(*) FROM outbox WHERE topic='qv.audit' AND payload->>'type'='change.cancelled' AND payload->>'change'=$1
				AND payload->>'reason'='writeoff_recheck_failed' AND strpos(payload->>'detail', $2) > 0`, forged.ID, tc.detail) != 1 {
				t.Fatalf("no change.cancelled whose detail has %q", tc.detail)
			}
			if e.count(`SELECT count(*) FROM btc_writeoffs`) != 0 || e.count(`SELECT count(*) FROM ledger_txns WHERE id LIKE 'writeoff:%'`) != 0 ||
				e.posted(change.HoldingAccount(tc.holding, e.s.Cfg.Chain, btc.Native, e.part)) != before {
				t.Fatal("a cancelled write-off booked something")
			}
			if n, err := e.s.ApplyApprovedWriteoffs(e.ctx); err != nil || n != 0 {
				t.Fatalf("the timer after the cancel: %d %v", n, err)
			}
		})
	}
}

// VW1-fix1 P3-3: with the Reconcile timer off nothing retries a write-off left approved, so requests are refused (503 reconcile_timer_off), nothing stored.
func TestWriteoffRefusedWhileTheReconcileTimerIsOff(t *testing.T) {
	e := newWoEnv(t)
	rec, _ := e.lost(change.HoldingHot, 50_000)
	e.s.Cfg.ReconcileInterval = 0
	if code, out := e.request(rec, "k1"); code != 503 || out["error"] != "reconcile_timer_off" {
		t.Fatalf("timer off: %d %v", code, out)
	}
	if e.count(`SELECT count(*) FROM change_requests`) != 0 {
		t.Fatal("a change was stored")
	}
	e.s.Cfg.ReconcileInterval = 5 * time.Minute
	if code, out := e.request(rec, "k1"); code != 201 {
		t.Fatalf("timer on: %d %v", code, out)
	}
}

// VW2: the zone refuses the approvals (apply_error set by zone_writeoff_mark): the next tick cancels the change with writeoff_zone_refused and the zone's
// reason, nothing is booked, and the record awaits a new request.
func TestWriteoffZoneRefusalEndsCancelled(t *testing.T) {
	e := newWoEnv(t)
	rec, _ := e.lost(change.HoldingHot, 40_000)
	_, out := e.request(rec, "k1")
	id := out["change"].(string)
	e.approve(id, "alice", "cred-a")
	e.approve(id, "bob", "cred-b")
	e.zone(id, false, "approver bob not a zone operator")
	if aw := checkOf(e.reconcile(), "awaiting_writeoff"); !strings.Contains(aw.Detail, "refused by the zone") {
		t.Fatalf("detail: %s", aw.Detail)
	}
	if st := e.tick(id); st != ChangeCancelled {
		t.Fatalf("tick: %s", st)
	}
	if e.count(`SELECT count(*) FROM outbox WHERE topic='qv.audit' AND payload->>'type'='change.cancelled' AND payload->>'change'=$1 AND payload->>'reason'='writeoff_zone_refused'
		AND payload->>'detail' LIKE '%approver bob not a zone operator%'`, id) != 1 {
		t.Fatal("no change.cancelled with writeoff_zone_refused")
	}
	if e.count(`SELECT count(*) FROM btc_writeoffs`) != 0 || e.posted(HotAccount(e.part)) != -40_000 {
		t.Fatal("a refused write-off booked something")
	}
	if code, r := e.request(rec, "k2"); code != 201 {
		t.Fatalf("a new request after the refusal: %d %v", code, r)
	}
}

// VW2 (b): an approved write-off the zone has not marked by its expiry is cancelled at the next tick with writeoff_unverified_expired; before the expiry it
// waits, and the metric shows how long it has waited.
func TestWriteoffUnverifiedPastExpiryEndsCancelled(t *testing.T) {
	e := newWoEnv(t)
	rec, _ := e.lost(change.HoldingHot, 40_000)
	_, out := e.request(rec, "k1")
	id := out["change"].(string)
	e.approve(id, "alice", "cred-a")
	e.approve(id, "bob", "cred-b")
	if _, err := e.s.Pool.Exec(e.ctx, `UPDATE change_requests SET updated_at = now() - interval '2 hours' WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	if st := e.tick(id); st != ChangeApproved {
		t.Fatalf("before the expiry: %s", st)
	}
	e.reconcile()
	var m bytes.Buffer
	WriteBooksChainMetrics(&m)
	re := regexp.MustCompile(`qv_btc_writeoff_unverified_seconds\{chain="btc-reg"\} (\d+)`)
	if g := re.FindStringSubmatch(m.String()); g == nil || atoi(g[1]) < 7200 || atoi(g[1]) > 7500 {
		t.Fatalf("unverified seconds:\n%s", m.String())
	}
	c, _ := e.s.GetChange(e.ctx, id)
	e.s.Now = func() time.Time { return c.ExpiresAt.Add(time.Second) }
	if st := e.tick(id); st != ChangeCancelled {
		t.Fatalf("after the expiry: %s", st)
	}
	if e.count(`SELECT count(*) FROM outbox WHERE topic='qv.audit' AND payload->>'type'='change.cancelled' AND payload->>'change'=$1 AND payload->>'reason'='writeoff_unverified_expired'`, id) != 1 {
		t.Fatal("no change.cancelled with writeoff_unverified_expired")
	}
	if e.count(`SELECT count(*) FROM btc_writeoffs`) != 0 {
		t.Fatal("booked")
	}
	e.reconcile()
	m.Reset()
	WriteBooksChainMetrics(&m)
	if !strings.Contains(m.String(), `qv_btc_writeoff_unverified_seconds{chain="btc-reg"} 0`) {
		t.Fatalf("unverified seconds after:\n%s", m.String())
	}
}

func atoi(s string) int {
	n, _ := strconv.Atoi(s)
	return n
}

// writeoffVerdictsCheck is Reconcile's writeoff_verdicts check.
func writeoffVerdictsCheck(t *testing.T, rep Report) Check {
	t.Helper()
	for _, c := range rep.Checks {
		if c.Name == "writeoff_verdicts" {
			return c
		}
	}
	t.Fatalf("no writeoff_verdicts check in %+v", rep.Checks)
	return Check{}
}

func verdictInvalidMetric(t *testing.T) string {
	t.Helper()
	var m bytes.Buffer
	WriteBooksChainMetrics(&m)
	g := regexp.MustCompile(`qv_btc_writeoff_verdict_invalid\{chain="btc-reg"\} (\d+)`).FindStringSubmatch(m.String())
	if g == nil {
		t.Fatalf("no qv_btc_writeoff_verdict_invalid:\n%s", m.String())
	}
	return g[1]
}

// VW1-fix2a: the core books a write-off only on a zone verdict whose signature verifies. A forged signature, a signature over another prefix, a change to any
// one signed field, an unknown kid: each one refuses the apply (nothing booked, the change stays approved), turns Reconcile red (writeoff_verdicts) and raises
// qv_btc_writeoff_verdict_invalid (which pages). A valid verdict then lets an identical write-off apply.
func TestWriteoffVerdictMustVerify(t *testing.T) {
	_, otherKey, _ := ed25519.GenerateKey(rand.Reader)
	type tamperFn = func(signed, stored *change.Verdict, kid *string, sig *[]byte)
	cases := map[string]func(zoneKey ed25519.PrivateKey) tamperFn{
		"forged signature": func(ed25519.PrivateKey) tamperFn {
			return func(signed, _ *change.Verdict, _ *string, sig *[]byte) { *sig = signed.Sign(otherKey) }
		},
		"wrong prefix": func(zk ed25519.PrivateKey) tamperFn { // the zone's own key over the same fields under another prefix
			return func(signed, _ *change.Verdict, _ *string, sig *[]byte) {
				*sig = ed25519.Sign(zk, append([]byte("qv-writeoff-verdict-v0"), signed.Bytes()[len(change.VerdictPrefix):]...))
			}
		},
		"field org": func(ed25519.PrivateKey) tamperFn {
			return func(signed, _ *change.Verdict, _ *string, _ *[]byte) { signed.Org = "org-2" }
		},
		"field change_id": func(ed25519.PrivateKey) tamperFn {
			return func(signed, _ *change.Verdict, _ *string, _ *[]byte) {
				signed.ChangeID = "00000000-0000-0000-0000-000000000001"
			}
		},
		"field change_hash": func(ed25519.PrivateKey) tamperFn {
			return func(signed, _ *change.Verdict, _ *string, _ *[]byte) { signed.ChangeHash = make([]byte, 32) }
		},
		"field ok": func(ed25519.PrivateKey) tamperFn {
			return func(signed, _ *change.Verdict, _ *string, _ *[]byte) { signed.OK = false }
		},
		"field operators": func(ed25519.PrivateKey) tamperFn {
			return func(_, stored *change.Verdict, _ *string, _ *[]byte) { stored.Operators = []string{"alice", "carol"} }
		},
		"field verified_at": func(ed25519.PrivateKey) tamperFn {
			return func(_, stored *change.Verdict, _ *string, _ *[]byte) {
				stored.VerifiedAt = stored.VerifiedAt.Add(time.Second)
			}
		},
		"unknown kid": func(ed25519.PrivateKey) tamperFn {
			return func(_, _ *change.Verdict, kid *string, _ *[]byte) { *kid = "zone-9" }
		},
	}
	for name, tamper := range cases {
		t.Run(name, func(t *testing.T) {
			e := newWoEnv(t)
			rec, _ := e.lost(change.HoldingHot, 40_000)
			hot := HotAccount(e.part)
			before := e.posted(hot)
			_, out := e.request(rec, "k1")
			id := out["change"].(string)
			e.approve(id, "alice", "cred-a")
			e.approve(id, "bob", "cred-b")
			e.zoneMark(id, true, "", tamper(e.vkey))
			out2, err := e.s.ApplyBTCWriteoff(e.ctx, id)
			if err != nil || out2 != WriteoffVerdictInvalid {
				t.Fatalf("apply: %q %v", out2, err)
			}
			if st := e.tick(id); st != ChangeApproved || e.count(`SELECT count(*) FROM btc_writeoffs`) != 0 || e.posted(hot) != before {
				t.Fatalf("booked or moved: %s", st)
			}
			rep := e.reconcile()
			if ck := writeoffVerdictsCheck(t, rep); ck.OK || !strings.Contains(ck.Detail, id) || rep.Clean {
				t.Fatalf("Reconcile: %+v clean=%v", ck, rep.Clean)
			}
			if g := verdictInvalidMetric(t); g != "1" {
				t.Fatalf("qv_btc_writeoff_verdict_invalid %s", g)
			}
			// at the window's end the change is cancelled, the reason audited, and the gauge drops
			c, _ := e.s.GetChange(e.ctx, id)
			e.s.Now = func() time.Time { return c.ExpiresAt.Add(time.Second) }
			if st := e.tick(id); st != ChangeCancelled {
				t.Fatalf("after the expiry: %s", st)
			}
			if e.count(`SELECT count(*) FROM outbox WHERE topic='qv.audit' AND payload->>'type'='change.cancelled' AND payload->>'change'=$1 AND payload->>'reason'='writeoff_verdict_invalid'`, id) != 1 {
				t.Fatal("no change.cancelled with writeoff_verdict_invalid")
			}
			e.reconcile()
			if g := verdictInvalidMetric(t); g != "0" {
				t.Fatalf("qv_btc_writeoff_verdict_invalid after the cancel %s", g)
			}
		})
	}
}

// A mark with no signature at all (written by a database superuser past the trigger, as an attacker with the business database would): refused, red, paged.
// And an applied write-off whose stored verdict is changed afterwards turns Reconcile red on the next run (the check covers every applied write-off).
func TestWriteoffVerdictMissingAndAppliedTampered(t *testing.T) {
	e := newWoEnv(t)
	var super bool
	if err := e.s.Pool.QueryRow(e.ctx, `SELECT rolsuper FROM pg_roles WHERE rolname = current_user`).Scan(&super); err != nil || !super {
		t.Skip("the test database user is not a superuser: cannot write past the trigger")
	}
	bypass := func(q string, args ...any) {
		t.Helper()
		if err := InTx(e.ctx, e.s.Pool, func(tx pgx.Tx) error {
			if _, err := tx.Exec(e.ctx, `SET LOCAL session_replication_role = replica`); err != nil {
				return err
			}
			_, err := tx.Exec(e.ctx, q, args...)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	rec, _ := e.lost(change.HoldingHot, 40_000)
	hot := HotAccount(e.part)
	before := e.posted(hot)
	_, out := e.request(rec, "k1")
	id := out["change"].(string)
	e.approve(id, "alice", "cred-a")
	e.approve(id, "bob", "cred-b")
	bypass(`UPDATE change_requests SET zone_applied_at = now() WHERE id = $1`, id)
	if o, err := e.s.ApplyBTCWriteoff(e.ctx, id); err != nil || o != WriteoffVerdictInvalid || e.posted(hot) != before {
		t.Fatalf("a mark with no signature: %q %v", o, err)
	}
	if ck := writeoffVerdictsCheck(t, e.reconcile()); ck.OK || !strings.Contains(ck.Detail, "no signature") {
		t.Fatalf("Reconcile: %+v", ck)
	}

	// a second record, verified and applied properly; then its stored verdict is changed
	rec2, _ := e.lost(change.HoldingHot, 50_000)
	_, out = e.request(rec2, "k2")
	id2 := out["change"].(string)
	e.approve(id2, "alice", "cred-a")
	e.approve(id2, "bob", "cred-b")
	e.zone(id2, true, "")
	if st := e.tick(id2); st != ChangeApplied {
		t.Fatalf("a valid verdict: %s", st)
	}
	if e.posted(hot) != -40_000 {
		t.Fatalf("not booked: hot %d", e.posted(hot))
	}
	bypass(`UPDATE change_requests SET status = 'cancelled' WHERE id = $1`, id) // the first one out of the way
	if ck := writeoffVerdictsCheck(t, e.reconcile()); !ck.OK || ck.Ledger != "1" {
		t.Fatalf("an applied write-off with a valid verdict: %+v", ck)
	}
	bypass(`UPDATE change_requests SET zone_verdict_operators = ARRAY['alice','carol'] WHERE id = $1`, id2)
	if ck := writeoffVerdictsCheck(t, e.reconcile()); ck.OK || !strings.Contains(ck.Detail, "(change "+id2+"): the zone verdict") {
		t.Fatalf("an applied write-off with a changed verdict: %+v", ck)
	}
	// two failures: the row's verdict (writeoff_verdicts) and the loss it books, no longer explained by a verified row (loss_account)
	if g := verdictInvalidMetric(t); g != "2" {
		t.Fatalf("qv_btc_writeoff_verdict_invalid %s", g)
	}
}

// A verdict made under the old kid still lets the write-off apply while both kids are configured (a rotation), and the info metric shows both keys'
// fingerprints.
func TestWriteoffVerdictRotationAndKeyInfo(t *testing.T) {
	e := newWoEnv(t)
	newPub, newKey, _ := ed25519.GenerateKey(rand.Reader)
	e.s.Cfg.WriteoffVerdictKeys = append([]change.VerdictKey{{Kid: "zone-2", Key: newPub}}, e.s.Cfg.WriteoffVerdictKeys...)
	rec, _ := e.lost(change.HoldingHot, 40_000)
	hot := HotAccount(e.part)
	_, out := e.request(rec, "k1")
	id := out["change"].(string)
	e.approve(id, "alice", "cred-a")
	e.approve(id, "bob", "cred-b")
	e.zone(id, true, "") // signed under zone-1, the old kid
	if st := e.tick(id); st != ChangeApplied || e.posted(hot) != 0 {
		t.Fatalf("old kid during the rotation: %s", st)
	}
	rec2, _ := e.lost(change.HoldingHot, 50_000)
	_, out = e.request(rec2, "k2")
	id2 := out["change"].(string)
	e.approve(id2, "alice", "cred-a")
	e.approve(id2, "bob", "cred-b")
	e.zoneMark(id2, true, "", func(signed, _ *change.Verdict, kid *string, sig *[]byte) { *kid, *sig = "zone-2", signed.Sign(newKey) })
	if st := e.tick(id2); st != ChangeApplied {
		t.Fatalf("new kid: %s", st)
	}
	if ck := writeoffVerdictsCheck(t, e.reconcile()); !ck.OK || ck.Ledger != "2" {
		t.Fatalf("both verdicts: %+v", ck)
	}
	PublishVerdictKeys(e.s.Cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	var m bytes.Buffer
	WriteBooksChainMetrics(&m)
	for _, k := range e.s.Cfg.WriteoffVerdictKeys {
		line := fmt.Sprintf("qv_writeoff_verdict_key_info{kid=%q,fingerprint=%q} 1", k.Kid, k.Fingerprint())
		if !strings.Contains(m.String(), line) {
			t.Fatalf("no %s in\n%s", line, m.String())
		}
	}
}

// A core with no verdict key takes no write-off request: it could book none.
func TestWriteoffRefusedWithoutVerdictKeys(t *testing.T) {
	e := newWoEnv(t)
	e.s.Cfg.WriteoffVerdictKeys = nil
	rec, _ := e.lost(change.HoldingHot, 40_000)
	code, out := e.request(rec, "k1")
	if code != 503 || out["error"] != "writeoff_verdict_keys_off" {
		t.Fatalf("%d %v", code, out)
	}
}

// asCore runs q in a transaction under the real qv_core role (SET LOCAL ROLE): what someone with only the core's database rights can do.
func (e *woEnv) asCore(q string, args ...any) error {
	return InTx(e.ctx, e.s.Pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(e.ctx, `SET LOCAL ROLE qv_core`); err != nil {
			return err
		}
		_, err := tx.Exec(e.ctx, q, args...)
		return err
	})
}

// pastTriggers runs q with triggers off (a database superuser's session_replication_role = replica).
func (e *woEnv) pastTriggers(q string, args ...any) {
	e.t.Helper()
	if err := e.pastTriggersErr(q, args...); err != nil {
		e.t.Fatal(err)
	}
}

func (e *woEnv) pastTriggersErr(q string, args ...any) error {
	return InTx(e.ctx, e.s.Pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(e.ctx, `SET LOCAL session_replication_role = replica`); err != nil {
			return err
		}
		_, err := tx.Exec(e.ctx, q, args...)
		return err
	})
}

func checkNamed(t *testing.T, rep Report, name string) Check {
	t.Helper()
	for _, c := range rep.Checks {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("no %s check in %+v", name, rep.Checks)
	return Check{}
}

// VW1-fix3 P1 and fix3a: the forge paths of a role with only qv_core's rights. A bare ledger post writeoff:<record> (loss -> hot), which qv_core may write,
// turns Reconcile red (loss_account) and pages; the row that would hide it is refused by the insert guard, whether it names an unrelated change or another
// record's verified change. And should a row get past the guard (a superuser), writeoff_verdicts, driven from btc_writeoffs, turns red on it.
func TestWriteoffForgeAsCoreTurnsReconcileRed(t *testing.T) {
	e := newWoEnv(t)
	hot := HotAccount(e.part)
	loss := LossAccount("btc-reg", "BTC")
	rec, op := e.lost(change.HoldingHot, 40_000)
	// another record, written off properly: its change is applied and verified
	rec2, _ := e.lost(change.HoldingHot, 50_000)
	_, out := e.request(rec2, "k2")
	id2 := out["change"].(string)
	e.approve(id2, "alice", "cred-a")
	e.approve(id2, "bob", "cred-b")
	e.zone(id2, true, "")
	if st := e.tick(id2); st != ChangeApplied {
		t.Fatalf("the honest write-off: %s", st)
	}
	if ck := checkNamed(t, e.reconcile(), "loss_account"); !ck.OK || ck.Ledger != "-50000" {
		t.Fatalf("loss_account after the honest write-off: %+v", ck)
	}
	// a gate_setting-like unrelated change id, and an approved but unverified write-off of rec
	_, out = e.request(rec, "k1")
	idOwn := out["change"].(string)

	// 1. the bare post, as qv_core
	txn := "writeoff:" + rec
	if err := e.asCore(`INSERT INTO ledger_txns (id, kind) VALUES ($1, 'transfer')`, txn); err != nil {
		t.Fatalf("qv_core ledger txn: %v", err)
	}
	if err := e.asCore(`INSERT INTO ledger_entries (txn_id, account_id, amount) VALUES ($1, $2, -40000), ($1, $3, 40000)`, txn, loss, hot); err != nil {
		t.Fatalf("qv_core ledger entries: %v", err)
	}
	rep := e.reconcile()
	if ck := checkNamed(t, rep, "loss_account"); ck.OK || !strings.Contains(ck.Detail, txn) || rep.Clean {
		t.Fatalf("a bare ledger post: %+v clean=%v", ck, rep.Clean)
	}
	if g := verdictInvalidMetric(t); g == "0" {
		t.Fatal("a bare ledger post does not page")
	}
	// 2. the row that would hide it, as qv_core: refused by the insert guard in every variant
	ins := `INSERT INTO btc_writeoffs (record_id, change_id, ledger_txn, chain, outpoint, value, account) VALUES ($1, $2::uuid, $3, 'btc-reg', $4, 40000, $5)`
	for name, tc := range map[string]struct{ change, want string }{
		"an unrelated change id":           {"00000000-0000-0000-0000-00000000abcd", "is not a btc_writeoff change"},
		"another record's verified change": {id2, "is not approved and verified by the zone"}, // applied already; still approved: TestBTCWriteoffsForgePathsAsCore
		"its own change, not verified":     {idOwn, "is not approved and verified by the zone"},
	} {
		if err := e.asCore(ins, rec, tc.change, txn, op, hot); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want the insert guard's %q", name, err, tc.want)
		}
	}
	// 3. past the guard (a superuser): another record's verified change is refused by btc_writeoffs' UNIQUE (change_id), it already has its row; the
	// others reach the table, and writeoff_verdicts is red on the row while the loss account stays red
	if err := e.pastTriggersErr(ins, rec, id2, txn, op, hot); err == nil || !strings.Contains(err.Error(), "btc_writeoffs_change_id_key") {
		t.Errorf("another record's verified change, past the guard: err = %v, want the UNIQUE (change_id)", err)
	}
	for name, change := range map[string]string{"an unrelated change id": "00000000-0000-0000-0000-00000000abcd", "its own change, not verified": idOwn} {
		t.Run(name, func(t *testing.T) {
			if err := e.pastTriggersErr(ins, rec, change, txn, op, hot); err != nil {
				t.Fatal(err)
			}
			rep := e.reconcile()
			if ck := checkNamed(t, rep, "writeoff_verdicts"); ck.OK || !strings.Contains(ck.Detail, rec+" (change "+change+")") {
				t.Fatalf("writeoff_verdicts: %+v", ck)
			}
			if ck := checkNamed(t, rep, "loss_account"); ck.OK {
				t.Fatalf("loss_account: %+v", ck)
			}
			if rep.Clean {
				t.Fatal("Reconcile is clean")
			}
			if err := e.pastTriggersErr(`DELETE FROM btc_writeoffs WHERE record_id = $1`, rec); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// VW1-fix3 P3-3: the zone refuses a change because it verified after the window ended (its signed time is past expires_at): the change is cancelled as
// writeoff_unverified_expired, not writeoff_zone_refused. A refusal within the window stays writeoff_zone_refused (TestWriteoffZoneRefusalEndsCancelled).
func TestWriteoffZoneRefusalAfterTheWindowIsUnverifiedExpired(t *testing.T) {
	e := newWoEnv(t)
	rec, _ := e.lost(change.HoldingHot, 40_000)
	_, out := e.request(rec, "k1")
	id := out["change"].(string)
	e.approve(id, "alice", "cred-a")
	e.approve(id, "bob", "cred-b")
	c, err := e.s.GetChange(e.ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	late := c.ExpiresAt.Add(time.Second).UTC()
	e.zoneMark(id, false, "the approval window ended at "+c.ExpiresAt.UTC().Format(time.RFC3339), func(signed, stored *change.Verdict, _ *string, _ *[]byte) {
		signed.VerifiedAt, stored.VerifiedAt = late, late
	})
	if st := e.tick(id); st != ChangeCancelled {
		t.Fatalf("status %s", st)
	}
	if e.count(`SELECT count(*) FROM outbox WHERE topic='qv.audit' AND payload->>'type'='change.cancelled' AND payload->>'change'=$1 AND payload->>'reason'='writeoff_unverified_expired'`, id) != 1 {
		t.Fatal("no change.cancelled with writeoff_unverified_expired")
	}
}

// VW1b (a): a verified verdict dated after the approval window (the zone refuses those, so a wrong clock or a forger with its key) is never booked: the
// change is cancelled as writeoff_unverified_expired, and the btc_writeoffs insert guard would refuse the row anyway (0063).
func TestWriteoffVerifiedAfterTheWindowIsNotBooked(t *testing.T) {
	e := newWoEnv(t)
	hot := HotAccount(e.part)
	rec, _ := e.lost(change.HoldingHot, 40_000)
	_, out := e.request(rec, "k1")
	id := out["change"].(string)
	e.approve(id, "alice", "cred-a")
	e.approve(id, "bob", "cred-b")
	c, err := e.s.GetChange(e.ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	late := c.ExpiresAt.Add(time.Second).UTC()
	e.zoneMark(id, true, "", func(signed, stored *change.Verdict, _ *string, _ *[]byte) {
		signed.VerifiedAt, stored.VerifiedAt = late, late
	})
	if st := e.tick(id); st != ChangeCancelled {
		t.Fatalf("status %s", st)
	}
	if e.count(`SELECT count(*) FROM outbox WHERE topic='qv.audit' AND payload->>'type'='change.cancelled' AND payload->>'change'=$1 AND payload->>'reason'='writeoff_unverified_expired'`, id) != 1 {
		t.Fatal("no change.cancelled with writeoff_unverified_expired")
	}
	if e.posted(hot) != -40_000 || e.count(`SELECT count(*) FROM btc_writeoffs`) != 0 {
		t.Fatal("booked")
	}
}

// VB3b-fix1 P2-3. Reconcile counts the outputs a settled payment left held as claimed for its intent, and the age of the oldest
// (qv_btc_claimed_outputs, qv_btc_claimed_oldest_seconds; the rule QVBtcClaimedHeld). A legacy drift: quarantine is not one of them.
func TestReconcileCountsOutputsHeldAsClaimed(t *testing.T) {
	e := newWoEnv(t)
	for i, owner := range []string{"w-held", "drift:gone:withdrawal:w9"} {
		if _, err := e.s.Pool.Exec(e.ctx, `INSERT INTO btc_utxos (chain, txid, vout, value, partition_id, path, status, owner_kind, owner_id, updated_at)
			VALUES ($1, $2, 0, 1000, $3, '1/0', 'reserved', $4, $5, now() - interval '2 hours')`, e.s.Cfg.Chain, fmt.Sprintf("%064x", i+1), e.part, btc.OwnerKindClaimed, owner); err != nil {
			t.Fatal(err)
		}
	}
	e.reconcile()
	var m bytes.Buffer
	WriteBooksChainMetrics(&m)
	if !strings.Contains(m.String(), `qv_btc_claimed_outputs{chain="btc-reg"} 1`+"\n") {
		t.Fatalf("metrics:\n%s", m.String())
	}
	var secs float64
	for _, l := range strings.Split(m.String(), "\n") {
		if strings.HasPrefix(l, `qv_btc_claimed_oldest_seconds{chain="btc-reg"} `) {
			fmt.Sscan(strings.Fields(l)[1], &secs)
		}
	}
	if secs < 7000 || secs > 7400 {
		t.Fatalf("oldest held %v s, want about 2 hours", secs)
	}
}
