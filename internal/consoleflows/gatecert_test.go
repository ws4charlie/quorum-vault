package consoleflows

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ws4charlie/quorum-vault/internal/auth"
	"github.com/ws4charlie/quorum-vault/internal/custody"
	"github.com/ws4charlie/quorum-vault/internal/db/dbtest"
	"github.com/ws4charlie/quorum-vault/internal/flow"
	"github.com/ws4charlie/quorum-vault/internal/pki"
)

const certOrg = "org-1"

// bao is a fake of OpenBao's sign endpoint for the role gate-client: it signs what the request says (as the real role does with use_csr_sans off) and counts the calls.
type bao struct {
	*httptest.Server
	mu    sync.Mutex
	calls int
	fail  int  // answer 503 this many times
	deny  bool // the worker's token is refused (403 everywhere)
}

func newBao(t *testing.T) (*bao, *pki.CSRSigner) {
	t.Helper()
	ck, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true}
	cder, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &ck.PublicKey, ck)
	ca, _ := x509.ParseCertificate(cder)
	b := &bao{}
	b.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b.mu.Lock()
		defer b.mu.Unlock()
		if strings.HasSuffix(r.URL.Path, "/auth/token/renew-self") {
			if b.deny {
				w.WriteHeader(403)
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"auth": map[string]any{"lease_duration": 720 * 3600, "renewable": true}})
			return
		}
		b.calls++
		if b.deny {
			w.WriteHeader(403)
			return
		}
		if b.fail > 0 {
			b.fail--
			w.WriteHeader(503)
			return
		}
		var req map[string]string
		json.NewDecoder(r.Body).Decode(&req)
		blk, _ := pem.Decode([]byte(req["csr"]))
		csr, _ := x509.ParseCertificateRequest(blk.Bytes)
		ttl, _ := time.ParseDuration(req["ttl"])
		u, _ := url.Parse(req["uri_sans"])
		c := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: req["common_name"]}, URIs: []*url.URL{u}, NotBefore: time.Now().Add(-5 * time.Minute), NotAfter: time.Now().Add(ttl),
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
		der, _ := x509.CreateCertificate(rand.Reader, c, ca, csr.PublicKey, ck)
		json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"certificate": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), "serial_number": "01:02:03",
			"ca_chain": []string{string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw}))}}})
	}))
	t.Cleanup(b.Close)
	tok := filepath.Join(t.TempDir(), "token")
	os.WriteFile(tok, []byte("t"), 0o600)
	s, err := pki.NewCSRSigner(b.URL, tok, nil, 720*time.Hour, true)
	if err != nil {
		t.Fatal(err)
	}
	return b, s
}

type certRig struct {
	pool *pgxpool.Pool
	svc  *custody.Service
	reg  *flow.Registry
	e    *flow.Engine
	bao  *bao
	key  *ecdsa.PrivateKey
}

func newCertRig(t *testing.T) *certRig {
	t.Helper()
	pool := dbtest.New(t)
	svc := custody.New(pool, &custody.Config{Chain: "eth"}, nil, nil)
	svc.ChangeCfg = custody.ChangeSettings{Org: certOrg, Production: true, TTL: time.Hour}
	b, signer := newBao(t)
	reg := flow.NewRegistry(auth.Production)
	if err := reg.Register(GateCert(&CertDeps{Svc: svc, Signer: signer, RequireRegistered: true, MinInterval: -1})); err != nil {
		t.Fatal(err)
	}
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	return &certRig{pool: pool, svc: svc, reg: reg, e: &flow.Engine{Pool: pool, Reg: reg, Poll: 10 * time.Millisecond, WaitPoll: 10 * time.Millisecond}, bao: b, key: k}
}

func (r *certRig) csr(t *testing.T) string {
	t.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "gate"}}, r.key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

func (r *certRig) register(t *testing.T, slug string) string {
	t.Helper()
	name, _ := custody.GateClientName(slug)
	if err := custody.InTx(context.Background(), r.pool, func(tx pgx.Tx) error {
		_, err := r.svc.RegisterGateClient(context.Background(), tx, name, "test")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return name
}

func (r *certRig) start(t *testing.T, slug, csr, key string) *flow.Flow {
	t.Helper()
	k, _ := r.reg.Get("gate_cert")
	p, _ := json.Marshal(GateCertParams{Slug: slug, CSRPEM: csr})
	p, err := k.Validate(p)
	if err != nil {
		t.Fatal(err)
	}
	f, _, err := flow.Create(context.Background(), r.pool, flow.CreateIn{Org: certOrg, RequestedBy: "carol", Key: key, Kind: k, Params: p})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func (r *certRig) until(t *testing.T, id uuid.UUID, ok func(*flow.Flow) bool) *flow.Flow {
	t.Helper()
	for i := 0; i < 300; i++ {
		if _, err := r.e.Once(context.Background()); err != nil {
			t.Fatal(err)
		}
		f, err := flow.Get(context.Background(), r.pool, certOrg, id)
		if err != nil {
			t.Fatal(err)
		}
		if ok(f) {
			return f
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("the flow did not finish")
	return nil
}

var done = func(f *flow.Flow) bool { return f.Status == flow.FlowSucceeded || f.Status == flow.FlowFailed }

// Guard: a registered Gate's CSR becomes a certificate with only its identity; the flow records the end of the certificate on the client (so the expiry alert sees it before the
// first call), audits console.cert.issued, and leaves no private material in any flow row, audit payload or issuance row.
func TestGateCertFlowIssuesRecordsAndAudits(t *testing.T) {
	r := newCertRig(t)
	ctx := context.Background()
	name := r.register(t, "acme")
	f := r.until(t, r.start(t, "acme", r.csr(t), "k1").ID, done)
	if f.Status != flow.FlowSucceeded {
		t.Fatalf("flow %s: %+v", f.Status, f.Steps)
	}
	var res GateCertResult
	json.Unmarshal(f.Steps[1].Result, &res)
	blk, _ := pem.Decode([]byte(res.CertPEM))
	c, err := x509.ParseCertificate(blk.Bytes)
	if err != nil || len(c.URIs) != 1 || c.URIs[0].String() != name || len(c.DNSNames) != 0 || res.Serial != "01:02:03" || res.Client != name || res.CAChain == "" {
		t.Fatalf("the result: %+v (%v)", res, err)
	}
	if !r.key.PublicKey.Equal(c.PublicKey) {
		t.Error("the certificate is for another key")
	}
	// the issued certificate is in gate_cert_issuances and NOT on the client's row: the expiry check shows it only because the core has not seen the client yet
	var na time.Time
	if err := r.pool.QueryRow(ctx, `SELECT cert_not_after FROM gate_clients WHERE name = $1`, name).Scan(&na); err != nil || na.After(time.Unix(0, 0)) {
		t.Fatalf("the flow wrote the client's observed certificate: %v (%v)", na, err)
	}
	rows, err := custody.GateClients(ctx, r.pool, time.Now())
	if err != nil || len(rows) != 1 || rows[0].Name != name || rows[0].DaysLeft(time.Now()) < 29 {
		t.Fatalf("the expiry check does not see the client before its first call: %+v %v", rows, err)
	}
	// audit: name, serial, not_after, flow_id, requested_by
	var ev map[string]any
	var b []byte
	if err := r.pool.QueryRow(ctx, `SELECT payload FROM outbox WHERE topic='qv.audit' AND payload->>'type'='console.cert.issued'`).Scan(&b); err != nil {
		t.Fatal(err)
	}
	json.Unmarshal(b, &ev)
	if ev["name"] != name || ev["serial"] != "01:02:03" || ev["flow_id"] != f.ID.String() || ev["requested_by"] != "carol" || ev["not_after"] == "" {
		t.Errorf("audit: %v", ev)
	}
	// no private material anywhere a person or a log shipper can read
	for _, q := range []string{`SELECT coalesce(string_agg(f::text, ' '), '') FROM flows f`, `SELECT coalesce(string_agg(s::text, ' '), '') FROM flow_steps s`, `SELECT coalesce(string_agg(payload::text, ' '), '') FROM outbox`, `SELECT coalesce(string_agg(i::text, ' '), '') FROM gate_cert_issuances i`} {
		var all string
		if err := r.pool.QueryRow(ctx, q).Scan(&all); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(all, "PRIVATE KEY") {
			t.Errorf("private key material in %s", q)
		}
	}
}

// Guard: the issuing step is idempotent by flow id: run twice (a crash after the issue, before the step committed), OpenBao is asked once and both runs give the same certificate.
func TestGateCertIssueStepIsIdempotentByFlowID(t *testing.T) {
	r := newCertRig(t)
	ctx := context.Background()
	r.register(t, "acme")
	f := r.start(t, "acme", r.csr(t), "k2")
	steps := GateCertSteps(&CertDeps{Svc: r.svc, Signer: mustSigner(t, r), RequireRegistered: true, MinInterval: -1})
	in := &flow.In{FlowID: f.ID, Org: certOrg, RequestedBy: "carol", Params: f.Params, Step: "issue", Now: time.Now(), StartedAt: time.Now()}
	a, err := steps[1].Run(ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	b, err := steps[1].Run(ctx, in)
	if err != nil || string(a) != string(b) {
		t.Fatalf("the second run: %v (same: %v)", err, string(a) == string(b))
	}
	if r.bao.calls != 1 {
		t.Errorf("OpenBao was asked %d times", r.bao.calls)
	}
	var n int
	r.pool.QueryRow(ctx, `SELECT count(*) FROM gate_cert_issuances WHERE flow_id=$1`, f.ID).Scan(&n)
	if n != 1 {
		t.Errorf("%d issuance rows", n)
	}
}

func mustSigner(t *testing.T, r *certRig) *pki.CSRSigner {
	tok := filepath.Join(t.TempDir(), "t")
	os.WriteFile(tok, []byte("t"), 0o600)
	s, err := pki.NewCSRSigner(r.bao.URL, tok, nil, 720*time.Hour, true)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// Guard: an unregistered slug is refused at the validate step and nothing is issued; a disabled client too; a bad CSR is refused when the flow is created.
func TestGateCertFlowRefusals(t *testing.T) {
	r := newCertRig(t)
	ctx := context.Background()
	f := r.until(t, r.start(t, "ghost", r.csr(t), "k3").ID, done)
	st := f.Steps[0]
	if f.Status != flow.FlowFailed || st.ErrorCode == nil || *st.ErrorCode != "client_not_registered" || r.bao.calls != 0 {
		t.Fatalf("an unregistered slug: %s %+v (calls %d)", f.Status, st, r.bao.calls)
	}
	name := r.register(t, "off")
	if err := custody.InTx(ctx, r.pool, func(tx pgx.Tx) error { return r.svc.SetGateClientStatus(ctx, tx, name, "disabled", "test") }); err != nil {
		t.Fatal(err)
	}
	f = r.until(t, r.start(t, "off", r.csr(t), "k4").ID, done)
	if f.Status != flow.FlowFailed || r.bao.calls != 0 {
		t.Fatalf("a disabled client: %s (calls %d)", f.Status, r.bao.calls)
	}
	// the CSR is checked when the flow is created
	k, _ := r.reg.Get("gate_cert")
	for name, csr := range map[string]string{"garbage": "x", "a key": "-----BEGIN EC PRIVATE KEY-----\nAAAA\n-----END EC PRIVATE KEY-----\n", "a certificate": "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"} {
		p, _ := json.Marshal(GateCertParams{Slug: "acme", CSRPEM: csr})
		if _, err := k.Validate(p); err == nil {
			t.Errorf("%s accepted as a CSR", name)
		}
	}
	for _, slug := range []string{"", "Acme", strings.Repeat("a", 33), "a b"} {
		p, _ := json.Marshal(GateCertParams{Slug: slug, CSRPEM: r.csr(t)})
		if _, err := k.Validate(p); err == nil {
			t.Errorf("slug %q accepted", slug)
		}
	}
}

// Guard: a transient OpenBao failure is waited out.
func TestGateCertFlowWaitsOutOpenBao(t *testing.T) {
	r := newCertRig(t)
	r.register(t, "acme")
	r.bao.fail = 2
	f := r.start(t, "acme", r.csr(t), "k5")
	got := r.until(t, f.ID, func(f *flow.Flow) bool { return f.Status == flow.FlowWaiting || f.Status == flow.FlowFailed })
	if got.Status != flow.FlowWaiting {
		t.Fatalf("a 503 failed the flow: %+v", got.Steps)
	}
	if got = r.until(t, f.ID, done); got.Status != flow.FlowSucceeded {
		t.Fatalf("the flow did not recover: %+v", got.Steps)
	}
}

// Guard (V12 fix1, P2-1): a certificate someone else had issued for the client never moves the expiry alert of the certificate the core has SEEN. Before the first call the newest
// issued one is what alerts; once a certificate has been seen, the seen one decides, however many are issued.
func TestIssuedCertificatesNeverMaskTheSeenCertificatesExpiry(t *testing.T) {
	r := newCertRig(t)
	ctx := context.Background()
	name := r.register(t, "acme")
	now := time.Now()
	issue := func(flowID, serial string, na time.Time) {
		if _, err := r.pool.Exec(ctx, `INSERT INTO gate_cert_issuances (flow_id, client, serial, cert_not_before, cert_not_after, cert_pem, ca_pem, csr_sha256, requested_by)
			VALUES ($1, $2, $3, $4, $5, '-----BEGIN CERTIFICATE-----', 'ca', decode(repeat('ab', 32), 'hex'), 'u')`, flowID, name, serial, na.Add(-30*24*time.Hour), na); err != nil {
			t.Fatal(err)
		}
	}
	days := func() int {
		rows, err := custody.GateClients(ctx, r.pool, now)
		if err != nil || len(rows) != 1 {
			t.Fatalf("rows %+v %v", rows, err)
		}
		return rows[0].DaysLeft(now)
	}
	// before any call: the issued certificate alerts (this one ends in 3 days); a newer one (30 days) is the newest and replaces it
	issue("11111111-1111-4111-8111-111111111111", "01", now.Add(3*24*time.Hour+time.Hour))
	if d := days(); d != 3 {
		t.Fatalf("before the first call: %d days left, want 3", d)
	}
	issue("22222222-2222-4222-8222-222222222222", "02", now.Add(30*24*time.Hour+time.Hour))
	if d := days(); d != 30 {
		t.Fatalf("the newest issued certificate does not decide before the first call: %d", d)
	}
	// the core sees the certificate Gate really uses: it ends in 2 days. From now on only that one decides
	if err := custody.UpsertGateClient(ctx, r.pool, name, now.Add(-28*24*time.Hour), now.Add(2*24*time.Hour+time.Hour), now); err != nil {
		t.Fatal(err)
	}
	if d := days(); d != 2 {
		t.Fatalf("the seen certificate does not decide: %d days left, want 2", d)
	}
	// an operator has another certificate issued for the client (30 days): the alert does not move
	issue("33333333-3333-4333-8333-333333333333", "03", now.Add(30*24*time.Hour+2*time.Hour))
	if d := days(); d != 2 {
		t.Fatalf("an extra issued certificate moved the alert: %d days left, want 2", d)
	}
	var checks []string
	if got, err := custody.NewGateCertChecker().Check(ctx, r.pool, now, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	} else {
		checks = got
	}
	if len(checks) != 1 {
		t.Errorf("the daily check does not alert for the seen certificate that ends in 2 days: %v", checks)
	}
}

// Guard (V12 fix1): the worker's own OpenBao token being refused is a flow failure of its own (pki_auth), not cert_refused, and it is not stored as an issuance; a second gate_cert for
// the same Gate while one runs, or right after one was issued, is refused.
func TestGateCertFlowAuthFailureAndRateLimit(t *testing.T) {
	r := newCertRig(t)
	ctx := context.Background()
	r.register(t, "acme")
	r.bao.deny = true
	f := r.until(t, r.start(t, "acme", r.csr(t), "k7").ID, done)
	st := f.Steps[1]
	if f.Status != flow.FlowFailed || st.ErrorCode == nil || *st.ErrorCode != "pki_auth" {
		t.Fatalf("a refused token: %s %+v", f.Status, st)
	}
	var n int
	r.pool.QueryRow(ctx, `SELECT count(*) FROM gate_cert_issuances`).Scan(&n)
	if n != 0 {
		t.Errorf("%d issuances after a refused token", n)
	}
	// the rate limit: with it on (default 10 minutes), the first issues, an immediate second is refused at validate
	r.bao.deny = false
	k, _ := r.reg.Get("gate_cert")
	_ = k
	limited := flow.NewRegistry(auth.Production)
	signer := mustSigner(t, r)
	limited.Register(GateCert(&CertDeps{Svc: r.svc, Signer: signer, RequireRegistered: true}))
	r.e = &flow.Engine{Pool: r.pool, Reg: limited, Poll: 10 * time.Millisecond, WaitPoll: 10 * time.Millisecond}
	r.reg = limited
	if f = r.until(t, r.start(t, "acme", r.csr(t), "k8").ID, done); f.Status != flow.FlowSucceeded {
		t.Fatalf("the first flow: %+v", f.Steps)
	}
	f = r.until(t, r.start(t, "acme", r.csr(t), "k9").ID, done)
	if f.Status != flow.FlowFailed || f.Steps[0].ErrorCode == nil || *f.Steps[0].ErrorCode != "cert_rate_limited" {
		t.Fatalf("a second flow right after: %s %+v", f.Status, f.Steps[0])
	}
}
