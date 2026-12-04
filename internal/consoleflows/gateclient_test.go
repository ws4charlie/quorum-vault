package consoleflows

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ws4charlie/quorum-vault/internal/auth"
	"github.com/ws4charlie/quorum-vault/internal/db/dbtest"
	"github.com/ws4charlie/quorum-vault/internal/flow"
	"github.com/ws4charlie/quorum-vault/internal/idp"
	"github.com/ws4charlie/quorum-vault/internal/idp/idptest"
)

type syncBuf struct {
	mu sync.Mutex
	b  strings.Builder
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

// capture is a Deliverer that stands for the Secret of Gate's namespace: it keeps the secret where a test can find it, and says what a k8s_secret delivery says.
type capture struct {
	mu      sync.Mutex
	secrets map[string]string
}

func (c *capture) Tag(req idp.DeliveryRequest) string { return idp.Deliveries{}.Tag(req) }

func (c *capture) Deliver(_ context.Context, clientID string, s idp.Secret, req idp.DeliveryRequest) (idp.Delivered, error) {
	if req.Mode == idp.ModeSealed {
		return idp.Deliveries{}.Deliver(context.Background(), clientID, s, req)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.secrets[clientID] = s.Reveal()
	return idp.Delivered{Mode: idp.ModeK8sSecret, Target: "k8s:gate-ns/gate-credentials", At: time.Now().UTC()}, nil
}

type idpRig struct {
	pool *pgxpool.Pool
	reg  *flow.Registry
	e    *flow.Engine
	fake *idptest.Fake
	kc   *idp.Keycloak
	cap  *capture
	logs *syncBuf
}

func newIDPRig(t *testing.T) *idpRig {
	t.Helper()
	pool := dbtest.New(t)
	fake, dir := idptest.New(t)
	kc, err := idp.NewKeycloak(idp.KeycloakConfig{BaseURL: fake.URL, Realm: fake.Realm, CredentialsDir: dir, AllowHTTP: true})
	if err != nil {
		t.Fatal(err)
	}
	c := &capture{secrets: map[string]string{}}
	reg := flow.NewRegistry(auth.Test)
	if err := reg.Register(GateClient(&IDPDeps{Adapter: kc, Deliver: c, Audience: "qv-core"})); err != nil {
		t.Fatal(err)
	}
	logs := &syncBuf{}
	e := &flow.Engine{Pool: pool, Reg: reg, Log: slog.New(slog.NewJSONHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})), Poll: 10 * time.Millisecond, WaitPoll: 10 * time.Millisecond}
	return &idpRig{pool: pool, reg: reg, e: e, fake: fake, kc: kc, cap: c, logs: logs}
}

func (r *idpRig) start(t *testing.T, params string) *flow.Flow {
	t.Helper()
	k, _ := r.reg.Get("gate_client")
	p, err := k.Validate(json.RawMessage(params))
	if err != nil {
		t.Fatal(err)
	}
	f, _, err := flow.Create(context.Background(), r.pool, flow.CreateIn{Org: org, RequestedBy: "carol", Key: "k-" + params[:12] + time.Now().String(), Kind: k, Params: p})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func (r *idpRig) until(t *testing.T, id string, ok func(*flow.Flow) bool) *flow.Flow {
	t.Helper()
	var f *flow.Flow
	for i := 0; i < 400; i++ {
		if _, err := r.e.Once(context.Background()); err != nil {
			t.Fatal(err)
		}
		fl, err := flow.Get(context.Background(), r.pool, org, uuidOf(t, id))
		if err != nil {
			t.Fatal(err)
		}
		f = fl
		if ok(f) {
			return f
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("flow stayed %s", f.Status)
	return nil
}

// everything a flow leaves behind that a person or a log shipper can read: the flow and step rows, the audit outbox, and the engine's log
func (r *idpRig) leftovers(t *testing.T) string {
	t.Helper()
	var sb strings.Builder
	for _, q := range []string{`SELECT coalesce(string_agg(f::text, ' '), '') FROM flows f`, `SELECT coalesce(string_agg(s::text, ' '), '') FROM flow_steps s`, `SELECT coalesce(string_agg(payload::text, ' '), '') FROM outbox`} {
		var s string
		if err := r.pool.QueryRow(context.Background(), q).Scan(&s); err != nil {
			t.Fatal(err)
		}
		sb.WriteString(s)
	}
	sb.WriteString(r.logs.String())
	return sb.String()
}

func (r *idpRig) audit(t *testing.T, typ string) []map[string]any {
	t.Helper()
	rows, err := r.pool.Query(context.Background(), `SELECT payload FROM outbox WHERE topic = 'qv.audit' AND payload->>'type' = $1`, typ)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []map[string]any
	for rows.Next() {
		var b []byte
		rows.Scan(&b)
		var m map[string]any
		json.Unmarshal(b, &m)
		out = append(out, m)
	}
	return out
}

func stepResult(t *testing.T, f *flow.Flow) EnsureGateClientResult {
	t.Helper()
	var res EnsureGateClientResult
	if err := json.Unmarshal(f.Steps[0].Result, &res); err != nil {
		t.Fatal(err)
	}
	return res
}

// Guard (k8s_secret mode): the flow makes the client and delivers its secret; the plaintext secret is in NO flow row, audit payload or log line; the record holds the
// client id, the mode and delivered with its time; the audit has idp.client_ensured and idp.secret_delivered without the secret.
func TestGateClientFlowKeepsTheSecretOutOfEverything(t *testing.T) {
	r := newIDPRig(t)
	f := r.until(t, r.start(t, `{"slug":"acme","delivery":{"mode":"k8s_secret"}}`).ID.String(), func(f *flow.Flow) bool { return f.Status == flow.FlowSucceeded })
	res := stepResult(t, f)
	if res.ClientID != "agentgate-acme" || len(res.Roles) != 1 || res.Roles[0] != "gate" || !res.Delivery.Delivered || res.Delivery.Mode != idp.ModeK8sSecret || res.Delivery.At == "" || res.Delivery.Target != "k8s:gate-ns/gate-credentials" || res.Delivery.Sealed != "" {
		t.Fatalf("the record: %+v", res)
	}
	secret := r.fake.Secret("agentgate-acme")
	if secret == "" || r.cap.secrets["agentgate-acme"] != secret {
		t.Fatalf("the secret was not delivered: %q", secret)
	}
	left := r.leftovers(t)
	if strings.Contains(left, secret) {
		t.Fatalf("the plaintext secret is in the flow rows, audit or logs")
	}
	if b64 := base64.StdEncoding.EncodeToString([]byte(secret)); strings.Contains(left, b64) {
		t.Fatal("the secret, base64, is in the flow rows, audit or logs")
	}
	ens, del := r.audit(t, "idp.client_ensured"), r.audit(t, "idp.secret_delivered")
	if len(ens) != 1 || len(del) != 1 {
		t.Fatalf("audit events: %d ensured, %d delivered", len(ens), len(del))
	}
	if ens[0]["client_id"] != "agentgate-acme" || ens[0]["mode"] != "k8s_secret" || ens[0]["flow_id"] != f.ID.String() || del[0]["target"] != "k8s:gate-ns/gate-credentials" || del[0]["client_id"] != "agentgate-acme" {
		t.Errorf("audit: %v / %v", ens[0], del[0])
	}
	if roles, _ := json.Marshal(ens[0]["roles"]); string(roles) != `["gate"]` {
		t.Errorf("audited roles %s", roles)
	}
}

// Guard (sealed mode): the record holds the ciphertext; Gate's private key opens it to the client's real secret; the plaintext is nowhere else.
func TestGateClientFlowSealed(t *testing.T) {
	r := newIDPRig(t)
	k, _ := idp.GenerateSealKey()
	params, _ := json.Marshal(map[string]any{"slug": "sealed1", "delivery": map[string]any{"mode": "sealed", "sealed_public_key": base64.StdEncoding.EncodeToString(k.Public[:])}})
	f := r.until(t, r.start(t, string(params)).ID.String(), func(f *flow.Flow) bool { return f.Status == flow.FlowSucceeded })
	res := stepResult(t, f)
	if res.Delivery.Mode != "sealed" || !res.Delivery.Delivered || res.Delivery.Sealed == "" {
		t.Fatalf("the record: %+v", res)
	}
	id, sec, err := idp.OpenSealed(k, res.Delivery.Sealed)
	if err != nil || id != "agentgate-sealed1" || sec.Reveal() != r.fake.Secret("agentgate-sealed1") {
		t.Fatalf("open: %q %v", id, err)
	}
	other, _ := idp.GenerateSealKey()
	if _, _, err := idp.OpenSealed(other, res.Delivery.Sealed); err == nil {
		t.Error("another key opened it")
	}
	if left := r.leftovers(t); strings.Contains(left, sec.Reveal()) {
		t.Fatal("the plaintext secret is in the flow rows, audit or logs")
	}
}

// Guard: a transient IdP failure is not a failure of the flow: the step waits and the flow goes on when the IdP is back. A long outage fails it with a clear code.
func TestGateClientFlowWaitsOutATransientFailure(t *testing.T) {
	r := newIDPRig(t)
	r.fake.Fail = 3
	f := r.start(t, `{"slug":"flaky","delivery":{"mode":"k8s_secret"}}`)
	got := r.until(t, f.ID.String(), func(f *flow.Flow) bool { return f.Status == flow.FlowWaiting || f.Status == flow.FlowFailed })
	if got.Status != flow.FlowWaiting {
		t.Fatalf("a 503 failed the flow: %+v", got.Steps[0])
	}
	got = r.until(t, f.ID.String(), func(f *flow.Flow) bool { return f.Status == flow.FlowSucceeded || f.Status == flow.FlowFailed })
	if got.Status != flow.FlowSucceeded {
		t.Fatalf("the flow did not recover: %+v", got.Steps[0])
	}
	if r.fake.Count("agentgate-flaky") != 1 {
		t.Errorf("%d clients after the retries", r.fake.Count("agentgate-flaky"))
	}
}

// Guard: a client with other roles fails the flow with idp_refused and the reason; nothing is delivered and the secret is not in the failure.
func TestGateClientFlowRefusalIsAFailureWithTheReason(t *testing.T) {
	r := newIDPRig(t)
	if _, _, err := r.kc.EnsureGateClient(context.Background(), idp.GateClientSpec{Slug: "taken", Audience: "qv-core", Owner: "f0", DeliveryTag: idp.Deliveries{}.Tag(idp.DeliveryRequest{Mode: idp.ModeK8sSecret})}); err != nil {
		t.Fatal(err)
	}
	r.fake.GrantRole("agentgate-taken", "operator")
	f := r.until(t, r.start(t, `{"slug":"taken","delivery":{"mode":"k8s_secret"}}`).ID.String(), func(f *flow.Flow) bool { return f.Status == flow.FlowFailed })
	st := f.Steps[0]
	if st.ErrorCode == nil || *st.ErrorCode != "idp_refused" || st.ErrorMsg == nil || !strings.Contains(*st.ErrorMsg, "operator") {
		t.Fatalf("step %+v", st)
	}
	if len(r.cap.secrets) != 0 {
		t.Error("a secret was delivered for a refused client")
	}
	if strings.Contains(r.leftovers(t), r.fake.Secret("agentgate-taken")) {
		t.Error("the secret is in the failure")
	}
}

// Params: the kind refuses a bad slug, a bad mode, a missing or bad sealing key and unknown fields; production has no gate_client kind.
func TestGateClientParams(t *testing.T) {
	k, _ := newIDPRig(t).reg.Get("gate_client")
	sk, _ := idp.GenerateSealKey()
	good := base64.StdEncoding.EncodeToString(sk.Public[:])
	for name, p := range map[string]string{
		"no slug":          `{"delivery":{"mode":"k8s_secret"}}`,
		"upper slug":       `{"slug":"Acme","delivery":{"mode":"k8s_secret"}}`,
		"long slug":        `{"slug":"` + strings.Repeat("a", 33) + `","delivery":{"mode":"k8s_secret"}}`,
		"no mode":          `{"slug":"a","delivery":{}}`,
		"email":            `{"slug":"a","delivery":{"mode":"email"}}`,
		"sealed no key":    `{"slug":"a","delivery":{"mode":"sealed"}}`,
		"sealed short key": `{"slug":"a","delivery":{"mode":"sealed","sealed_public_key":"AAAA"}}`,
		"key with k8s":     `{"slug":"a","delivery":{"mode":"k8s_secret","sealed_public_key":"` + good + `"}}`,
		"unknown field":    `{"slug":"a","delivery":{"mode":"k8s_secret"},"admin_password":"x"}`,
	} {
		if _, err := k.Validate(json.RawMessage(p)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := k.Validate(json.RawMessage(`{"slug":"a-1","delivery":{"mode":"sealed","sealed_public_key":"` + good + `"}}`)); err != nil {
		t.Errorf("a good sealed request: %v", err)
	}
	if _, ok := flow.NewRegistry(auth.Production).Get("gate_client"); ok {
		t.Error("production registry has gate_client") // it is registered by the programs only in dev and test
	}
}

func uuidOf(t *testing.T, s string) uuid.UUID {
	t.Helper()
	u, err := uuid.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// Guard (V11 fix1, P2-3): an operator who starts gate_client for an existing Gate's slug with their own sealing key (or another delivery) does not get the live client's secret; a client the adapter
// did not make is not adopted; the same target again works.
func TestGateClientFlowDoesNotHandALiveClientsSecretToAnotherTarget(t *testing.T) {
	r := newIDPRig(t)
	ka, _ := idp.GenerateSealKey()
	kb, _ := idp.GenerateSealKey()
	params := func(slug string, k idp.SealKey) string {
		b, _ := json.Marshal(map[string]any{"slug": slug, "delivery": map[string]any{"mode": "sealed", "sealed_public_key": base64.StdEncoding.EncodeToString(k.Public[:])}})
		return string(b)
	}
	done := func(f *flow.Flow) bool { return f.Status == flow.FlowSucceeded || f.Status == flow.FlowFailed }
	first := r.until(t, r.start(t, params("live", ka)).ID.String(), done)
	if first.Status != flow.FlowSucceeded {
		t.Fatalf("the first flow: %+v", first.Steps[0])
	}
	// another key, same slug: refused, no blob
	thief := r.until(t, r.start(t, params("live", kb)).ID.String(), done)
	st := thief.Steps[0]
	if thief.Status != flow.FlowFailed || st.ErrorCode == nil || *st.ErrorCode != "idp_refused" || strings.Contains(string(st.Result), "qv-sealed") {
		t.Fatalf("a second key for a live client: %s %+v", thief.Status, st)
	}
	// the same key again (the same Gate retrying): works
	again := r.until(t, r.start(t, params("live", ka)).ID.String(), done)
	if again.Status != flow.FlowSucceeded {
		t.Fatalf("the same target again: %+v", again.Steps[0])
	}
	// a k8s_secret flow for that slug is another target too
	k8s := r.until(t, r.start(t, `{"slug":"live","delivery":{"mode":"k8s_secret"}}`).ID.String(), done)
	if k8s.Status != flow.FlowFailed || len(r.cap.secrets) != 0 {
		t.Errorf("a k8s_secret flow for a sealed client: %s (delivered %v)", k8s.Status, r.cap.secrets)
	}
	// an unmarked client is not adopted
	if _, _, err := r.kc.EnsureGateClient(context.Background(), idp.GateClientSpec{Slug: "hand", Audience: "qv-core", Owner: "f0", DeliveryTag: "k8s_secret:"}); err != nil {
		t.Fatal(err)
	}
	delete(r.fake.Client("agentgate-hand")["attributes"].(map[string]any), "qv.managed")
	hand := r.until(t, r.start(t, params("hand", ka)).ID.String(), done)
	if hand.Status != flow.FlowFailed || hand.Steps[0].ErrorCode == nil || *hand.Steps[0].ErrorCode != "idp_refused" {
		t.Errorf("an unmarked client: %s %+v", hand.Status, hand.Steps[0])
	}
}
