package consoleflows

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ws4charlie/quorum-vault/internal/auth"
	"github.com/ws4charlie/quorum-vault/internal/ceremony"
	"github.com/ws4charlie/quorum-vault/internal/custody"
	"github.com/ws4charlie/quorum-vault/internal/db/dbtest"
	"github.com/ws4charlie/quorum-vault/internal/flow"
)

type dkgRig struct {
	pool *pgxpool.Pool
	svc  *custody.Service
	reg  *flow.Registry
	e    *flow.Engine
	keys []ed25519.PrivateKey
}

func newDKGRig(t *testing.T) *dkgRig {
	t.Helper()
	ceremony.RegisterChangeKinds()
	pool := dbtest.New(t)
	svc := custody.New(pool, &custody.Config{Chain: "eth"}, nil, nil)
	r := &dkgRig{pool: pool, svc: svc}
	var pubs [][]byte
	for i := 0; i < 3; i++ {
		pub, priv, _ := ed25519.GenerateKey(rand.Reader)
		r.keys, pubs = append(r.keys, priv), append(pubs, pub)
	}
	svc.ChangeCfg = custody.ChangeSettings{Org: org, Production: true, TTL: time.Hour, DKG: custody.DKGSettings{AdminKeys: pubs, Threshold: 2, Domain: "prod", MaxWindow: time.Hour}}
	r.reg = flow.NewRegistry(auth.Production)
	if err := r.reg.Register(DKG(svc)); err != nil {
		t.Fatal(err)
	}
	r.e = &flow.Engine{Pool: pool, Reg: r.reg, Poll: 10 * time.Millisecond, WaitPoll: 10 * time.Millisecond}
	return r
}

func (r *dkgRig) start(t *testing.T, params, key string) *flow.Flow {
	t.Helper()
	k, _ := r.reg.Get("dkg")
	p, err := k.Validate(json.RawMessage(params))
	if err != nil {
		t.Fatal(err)
	}
	f, _, err := flow.Create(context.Background(), r.pool, flow.CreateIn{Org: org, RequestedBy: "carol", Key: key, Kind: k, Params: p})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func (r *dkgRig) until(t *testing.T, id uuid.UUID, ok func(*flow.Flow) bool) *flow.Flow {
	t.Helper()
	for i := 0; i < 400; i++ {
		if _, err := r.e.Once(context.Background()); err != nil {
			t.Fatal(err)
		}
		f, err := flow.Get(context.Background(), r.pool, org, id)
		if err != nil {
			t.Fatal(err)
		}
		if ok(f) {
			return f
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("the flow did not get there")
	return nil
}

func (r *dkgRig) sign(t *testing.T, changeID string, k ed25519.PrivateKey) error {
	t.Helper()
	c, err := r.svc.GetChange(context.Background(), changeID)
	if err != nil {
		t.Fatal(err)
	}
	p, _ := ceremony.ParsePayload(c.Payload)
	msg, _ := ceremony.Message(p)
	_, err = r.svc.AddPartySignature(context.Background(), changeID, k.Public().(ed25519.PublicKey), ed25519.Sign(k, msg))
	return err
}

func (r *dkgRig) changeOf(t *testing.T, f *flow.Flow) (string, string) {
	t.Helper()
	var p dkgProposed
	json.Unmarshal(f.Steps[0].Result, &p)
	return p.ChangeID, p.KeysetID
}

// The whole flow with the runner played by its marker: propose, the admins' signatures (M = 2), the runner's marker, the result with the key and address; the change ends applied; the
// audit trail has the signatures and the approval; no secret anywhere.
func TestDKGFlowEndToEnd(t *testing.T) {
	r := newDKGRig(t)
	ctx := context.Background()
	f := r.until(t, r.start(t, `{"scheme":"ecdsa-2of3"}`, "d1").ID, waitingAt("await_approval"))
	changeID, keyset := r.changeOf(t, f)
	if !strings.HasPrefix(keyset, "ks-") || keyset != ceremony.MintKeysetID(f.ID.String()) {
		t.Fatalf("keyset %q", keyset)
	}
	if err := r.sign(t, changeID, r.keys[0]); err != nil {
		t.Fatal(err)
	}
	if got := r.until(t, f.ID, waitingAt("await_approval")); got.Status != flow.FlowWaiting {
		t.Fatal("one signature moved the flow")
	}
	if err := r.sign(t, changeID, r.keys[1]); err != nil {
		t.Fatal(err)
	}
	f = r.until(t, f.ID, waitingAt("await_ceremony"))
	// the runner's marker (the owner calls the function the runner calls; the grants are tested in internal/db)
	pub := "02" + strings.Repeat("9a", 32)
	res := `{"keyset_id":"` + keyset + `","public_key":"` + pub + `","generation":1,"scheme":"ecdsa-2of3","addresses":{"evm":"0x0000000000000000000000000000000000000001"}}`
	var ok bool
	if err := r.pool.QueryRow(ctx, `SELECT zone_dkg_change_mark($1::uuid, true, $2::jsonb, NULL)`, changeID, res).Scan(&ok); err != nil || !ok {
		t.Fatalf("marker: %v %v", ok, err)
	}
	f = r.until(t, f.ID, status(flow.FlowSucceeded))
	var out map[string]any
	json.Unmarshal(f.Steps[3].Result, &out)
	if out["keyset_id"] != keyset || out["public_key"] != pub || out["generation"] != float64(1) {
		t.Errorf("the result: %v", out)
	}
	c, _ := r.svc.GetChange(ctx, changeID)
	if c.Status != custody.ChangeApplied {
		t.Errorf("the change is %s", c.Status)
	}
	for _, typ := range []string{"change.party_signature", "change.approved", "console.change.applied"} {
		var n int
		r.pool.QueryRow(ctx, `SELECT count(*) FROM outbox WHERE topic='qv.audit' AND payload->>'type'=$1 AND payload->>'change'=$2`, typ, changeID).Scan(&n)
		if n == 0 {
			t.Errorf("no %s audit event", typ)
		}
	}
	// no secret: the rows hold public keys, signatures and a public result
	var all string
	r.pool.QueryRow(ctx, `SELECT coalesce(string_agg(x::text, ' '), '') FROM (SELECT f::text FROM flows f UNION ALL SELECT s::text FROM flow_steps s UNION ALL SELECT payload::text FROM outbox UNION ALL SELECT c::text FROM change_requests c) t(x)`).Scan(&all)
	for _, k := range r.keys {
		if strings.Contains(all, hex.EncodeToString(k.Seed())) {
			t.Error("an admin's private seed is in a row")
		}
	}
	if strings.Contains(strings.ToLower(all), "private key") {
		t.Error("private key text in a row")
	}
}

// The runner's refusal fails the step with its reason; the change is never applied; a window that passes before the signatures fails the flow; a window above the parties' cap is refused.
func TestDKGFlowFailures(t *testing.T) {
	r := newDKGRig(t)
	ctx := context.Background()
	f := r.until(t, r.start(t, `{"scheme":"ed25519-2of3"}`, "d2").ID, waitingAt("await_approval"))
	changeID, _ := r.changeOf(t, f)
	r.sign(t, changeID, r.keys[0])
	r.sign(t, changeID, r.keys[1])
	f = r.until(t, f.ID, waitingAt("await_ceremony"))
	var ok bool
	if err := r.pool.QueryRow(ctx, `SELECT zone_dkg_change_mark($1::uuid, false, NULL, 'the runner refuses the request: expired')`, changeID).Scan(&ok); err != nil || !ok {
		t.Fatal(err)
	}
	f = r.until(t, f.ID, status(flow.FlowFailed))
	st := f.Steps[2]
	if st.ErrorCode == nil || *st.ErrorCode != "ceremony_refused" || st.ErrorMsg == nil || !strings.Contains(*st.ErrorMsg, "expired") {
		t.Fatalf("the refusal: %+v", st)
	}
	if c, _ := r.svc.GetChange(ctx, changeID); c.Status == custody.ChangeApplied {
		t.Error("a refused ceremony's change was applied")
	}
	// a window above the cap
	f2 := r.until(t, r.start(t, `{"scheme":"ecdsa-2of3","window_seconds":7200}`, "d3").ID, status(flow.FlowFailed))
	if f2.Steps[0].ErrorCode == nil || *f2.Steps[0].ErrorCode != "window_too_long" {
		t.Errorf("a window above the parties' cap: %+v", f2.Steps[0])
	}
	// the window passes before the signatures: the core's clock moves past it
	f3 := r.until(t, r.start(t, `{"scheme":"ecdsa-2of3","window_seconds":120}`, "d4").ID, waitingAt("await_approval"))
	c3, _ := r.changeOf(t, f3)
	var exp int64
	r.pool.QueryRow(ctx, `SELECT (payload->>'expires_unix')::bigint FROM change_requests WHERE id=$1`, c3).Scan(&exp)
	if _, err := r.pool.Exec(ctx, `UPDATE flow_steps SET result = jsonb_set(result, '{request_expires_unix}', to_jsonb($2::bigint)) WHERE flow_id=$1 AND name='propose'`, f3.ID, time.Now().Unix()-10); err != nil {
		t.Skipf("cannot move the window in this database: %v", err)
	}
	f3 = r.until(t, f3.ID, status(flow.FlowFailed))
	if f3.Steps[1].ErrorCode == nil || *f3.Steps[1].ErrorCode != "request_window_passed" {
		t.Errorf("the window passed: %+v", f3.Steps[1])
	}
}

func TestDKGParams(t *testing.T) {
	k := DKG(nil)
	for name, p := range map[string]string{
		"no scheme": `{}`, "rsa": `{"scheme":"rsa"}`, "hd without a curve": `{"scheme":"hd"}`, "a curve with 2of3": `{"scheme":"ecdsa-2of3","curve":"secp256k1"}`,
		"a short window": `{"scheme":"ecdsa-2of3","window_seconds":5}`, "a long window": `{"scheme":"ecdsa-2of3","window_seconds":999999}`, "unknown field": `{"scheme":"ecdsa-2of3","admin":"x"}`,
	} {
		if _, err := k.Validate(json.RawMessage(p)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	for _, p := range []string{`{"scheme":"ecdsa-2of3"}`, `{"scheme":"hd","curve":"secp256k1","window_seconds":1800}`} {
		if _, err := k.Validate(json.RawMessage(p)); err != nil {
			t.Errorf("%s: %v", p, err)
		}
	}
}
