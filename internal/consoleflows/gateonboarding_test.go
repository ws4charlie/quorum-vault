package consoleflows

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ws4charlie/quorum-vault/internal/auth"
	"github.com/ws4charlie/quorum-vault/internal/ceremony"
	"github.com/ws4charlie/quorum-vault/internal/chain/evm"
	"github.com/ws4charlie/quorum-vault/internal/custody"
	"github.com/ws4charlie/quorum-vault/internal/db/dbtest"
	"github.com/ws4charlie/quorum-vault/internal/flow"
	"github.com/ws4charlie/quorum-vault/internal/gateway"
	"github.com/ws4charlie/quorum-vault/internal/pki"
	"github.com/ws4charlie/quorum-vault/internal/pki/pkitest"
	"github.com/ws4charlie/quorum-vault/internal/shardrec"
)

const onbOrg = "org-1"

type onbRig struct {
	pool   *pgxpool.Pool    // the owner: set-up, the zone's markers, reads of rows
	core   *pgxpool.Pool    // qv_core, with its own certificate: what the console's API does (create, confirm, cancel, the admins' signatures, the operators' approvals)
	worker *pgxpool.Pool    // qv_worker: what the flow engine and the steps run as, so a grant the steps need but the worker lacks fails here
	svc    *custody.Service // the core's
	wsvc   *custody.Service // the worker's
	reg    *flow.Registry
	e      *flow.Engine
	d      *OnboardingDeps
	logs   *syncBuf
	admins []ed25519.PrivateKey
	key    *ecdsa.PrivateKey // Gate's TLS key: the CSR
	gate   ed25519.PublicKey // Gate's credential key
	dkgKey *ecdsa.PrivateKey // the keyset the "parties" made
	sealed bool
	start0 int64 // the setting version the zone started at (0: its bootstrap setting; 1: a setting made before the onboarding)
}

const usdcCap = 1_000_000_000

const (
	onbCoreAudience = "qv-gate-cred" // the core's gate section: the audience of Gate's credentials
	onbBootKID      = "boot-1"       // a key of the zone's bootstrap setting
	onbBootWallet   = "00000000-0000-4000-8000-0000000000b0"
)

// newOnbRig is a zone that already holds a setting at version 1 (made by hand before the onboarding), with the core's audience. newOnbRigV0 is a fresh zone.
func newOnbRig(t *testing.T) *onbRig { return newOnbRigAt(t, 1) }

// newOnbRigV0 is a zone that never had a gate setting change: the gateway reports its bootstrap setting, version 0, with NO audience, one bootstrap key and one bootstrap wallet.
func newOnbRigV0(t *testing.T) *onbRig { return newOnbRigAt(t, 0) }

func newOnbRigAt(t *testing.T, version int64) *onbRig {
	t.Helper()
	gateway.RegisterChangeKinds()
	ceremony.RegisterChangeKinds()
	pool := dbtest.New(t)
	hot0 := common.HexToAddress("0x00000000000000000000000000000000000000a0")
	cfg := &custody.Config{Family: custody.FamilyEVM, Entity: "qv-us", Chain: "evm-kind", Native: "ETH", HotShards: []common.Address{hot0}, AssetList: []string{"ETH", "USDC"},
		Gate: &custody.GateConfig{Audience: onbCoreAudience, Skew: 45 * time.Second},
		EVM:  evm.Config{X402: map[string]evm.X402Token{"USDC": {Name: "USDC", Version: "2", MaxWindowSeconds: 600, PerPaymentLimit: big.NewInt(usdcCap)}}}}
	rolePool := func(cert, role string) *pgxpool.Pool {
		p, err := pgxpool.New(context.Background(), pkitest.WithCert(dbtest.ServiceDSN(t, dbtest.DSN(pool), role), pki.ZoneBusiness, cert, pki.ZoneBusiness))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(p.Close)
		return p
	}
	corePool, workerPool := rolePool("core", dbtest.RoleCore), rolePool("worker", dbtest.RoleWorker)
	svc := custody.New(corePool, cfg, nil, nil)
	wsvc := custody.New(workerPool, cfg, nil, nil) // the same config: a restart with the new config is a change of this one value
	r := &onbRig{pool: pool, core: corePool, worker: workerPool, svc: svc, wsvc: wsvc, logs: &syncBuf{}, start0: version}
	var pubs [][]byte
	for i := 0; i < 3; i++ {
		pub, priv, _ := ed25519.GenerateKey(rand.Reader)
		r.admins, pubs = append(r.admins, priv), append(pubs, pub)
	}
	for _, x := range []*custody.Service{svc, wsvc} {
		x.ChangeCfg = custody.ChangeSettings{Org: onbOrg, Production: true, TTL: time.Hour, GateSettingApprovals: 2, DKG: custody.DKGSettings{AdminKeys: pubs, Threshold: 2, Domain: "prod", MaxWindow: time.Hour}}
	}
	// the assets of the chain (what the core's Bootstrap records): the registry's partitions of a new shard refer to them
	for _, a := range []struct {
		sym, contract string
		dec           int
	}{{"ETH", "", 18}, {"USDC", "0x00000000000000000000000000000000000000c1", 6}} {
		var contract any
		if a.contract != "" {
			contract = a.contract
		}
		if _, err := pool.Exec(context.Background(), `INSERT INTO assets (chain, symbol, decimals, contract_address, min_deposit) VALUES ('evm-kind', $1, $2, $3, 0)`, a.sym, a.dec, contract); err != nil {
			t.Fatal(err)
		}
	}
	_, signer := newBao(t)
	r.d = &OnboardingDeps{Svc: wsvc, Cert: &CertDeps{Svc: wsvc, Signer: signer, RequireRegistered: true, MinInterval: -1}, Audience: "qv-core", IDPAssisted: true,
		Log: slog.New(slog.NewTextHandler(r.logs, nil))}
	r.reg = flow.NewRegistry(auth.Production)
	if err := r.reg.Register(GateOnboarding(r.d)); err != nil {
		t.Fatal(err)
	}
	if err := r.reg.Register(HotShard(r.d)); err != nil {
		t.Fatal(err)
	}
	svc.OnShardRegistered = OnboardingShardHook(svc) // the core registers a Gate onboarding's client and wallet with the shard
	r.e = &flow.Engine{Pool: workerPool, Reg: r.reg, Log: slog.New(slog.NewTextHandler(r.logs, nil)), Poll: 10 * time.Millisecond, WaitPoll: 10 * time.Millisecond}
	r.key, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	r.gate, _, _ = ed25519.GenerateKey(rand.Reader)
	r.dkgKey, _ = crypto.GenerateKey()
	// the signing zone reports the setting in force: version 1 (no Gate yet, the core's audience), or the bootstrap setting at version 0 (no audience, a key and a wallet nobody asked for)
	pub := gateway.PublicGateSetting{Version: version, Audience: onbCoreAudience, Keys: []gateway.PublicGateKey{}, Wallets: []gateway.PublicGateWallet{}, Signers: []string{}}
	if version == 0 {
		pub.Audience = ""
		pub.Keys = []gateway.PublicGateKey{{KID: onbBootKID, PublicKey: base64.RawURLEncoding.EncodeToString(make([]byte, 32))}}
		pub.Wallets = []gateway.PublicGateWallet{{WalletID: onbBootWallet, Partition: "qv-us/evm-kind/USDC/hot/omnibus/0"}}
	}
	pubj, _ := json.Marshal(pub)
	for _, n := range []string{"gateway", "cosigner-b", "cosigner-c"} {
		if _, err := pool.Exec(context.Background(), `INSERT INTO zone_status (name, heartbeat, setting_version, gate_setting) VALUES ($1, now(), $2, $3)`, n, version, pubj); err != nil {
			t.Fatal(err)
		}
	}
	return r
}

func (r *onbRig) csr(t *testing.T) string {
	t.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "gate"}}, r.key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

func (r *onbRig) params(t *testing.T, mutate func(m map[string]any)) json.RawMessage {
	t.Helper()
	m := map[string]any{"slug": "acme", "chain": "evm-kind", "gate_kid": "acme-1", "gate_public_key": base64.RawURLEncoding.EncodeToString(r.gate), "name": "acme-main",
		"delivery": map[string]any{"mode": "k8s_secret"}, "limits": map[string]any{"USDC": map[string]string{"per_payment": "50000", "per_hour": "500000", "per_day": "5000000"}},
		"csr_pem": r.csr(t), "dkg": map[string]any{"scheme": "ecdsa-2of3"}}
	if mutate != nil {
		mutate(m)
	}
	b, _ := json.Marshal(m)
	return b
}

func (r *onbRig) start(t *testing.T, by, key string, params json.RawMessage) (*flow.Flow, error) {
	t.Helper()
	k, _ := r.reg.Get("gate_onboarding")
	p, err := k.Validate(params)
	if err != nil {
		return nil, err
	}
	f, _, err := flow.Create(context.Background(), r.core, flow.CreateIn{Org: onbOrg, RequestedBy: by, Key: key, Kind: k, Params: p})
	return f, err
}

func (r *onbRig) until(t *testing.T, id uuid.UUID, ok func(*flow.Flow) bool) *flow.Flow {
	t.Helper()
	var f *flow.Flow
	for i := 0; i < 600; i++ {
		if _, err := r.svc.RegisterShards(context.Background(), slog.New(slog.NewTextHandler(r.logs, nil))); err != nil { // the core's loop
			t.Fatal(err)
		}
		if _, err := r.e.Once(context.Background()); err != nil {
			t.Fatal(err)
		}
		var err error
		if f, err = flow.Get(context.Background(), r.pool, onbOrg, id); err != nil {
			t.Fatal(err)
		}
		if ok(f) {
			return f
		}
		time.Sleep(5 * time.Millisecond)
	}
	lg := r.logs.String()
	if len(lg) > 2500 {
		lg = lg[len(lg)-2500:]
	}
	t.Fatalf("flow %s stayed %s at %v: %s\nlogs: %s", id, f.Status, f.CurrentStep, stepsOf(f), lg)
	return nil
}

func stepsOf(f *flow.Flow) string {
	var s []string
	for _, st := range f.Steps {
		e := ""
		if st.ErrorCode != nil {
			e = "(" + *st.ErrorCode + ")"
		}
		s = append(s, st.Name+":"+st.Status+e)
	}
	return strings.Join(s, " ")
}

func stepOf(f *flow.Flow, name string) flow.StepRow {
	for _, s := range f.Steps {
		if s.Name == name {
			return s
		}
	}
	return flow.StepRow{}
}

func (r *onbRig) changeID(t *testing.T, f *flow.Flow, step string) string {
	t.Helper()
	var p struct {
		ChangeID string `json:"change_id"`
	}
	json.Unmarshal(stepOf(f, step).Result, &p)
	if p.ChangeID == "" {
		t.Fatalf("no change in step %s: %s", step, stepsOf(f))
	}
	return p.ChangeID
}

func (r *onbRig) sign(t *testing.T, changeID string, k ed25519.PrivateKey) {
	t.Helper()
	c, err := r.svc.GetChange(context.Background(), changeID)
	if err != nil {
		t.Fatal(err)
	}
	p, _ := ceremony.ParsePayload(c.Payload)
	msg, _ := ceremony.Message(p)
	if _, err := r.svc.AddPartySignature(context.Background(), changeID, k.Public().(ed25519.PublicKey), ed25519.Sign(k, msg)); err != nil {
		t.Fatal(err)
	}
}

// ceremonyResult is what the runner marks for the keyset: the key r.dkgKey, its real address, and party A's report. mutate forges.
func (r *onbRig) ceremonyResult(keyset string, mutate func(*ceremony.Result)) string {
	pub := fmt.Sprintf("%x", crypto.CompressPubkey(&r.dkgKey.PublicKey))
	res := ceremony.Result{KeysetID: keyset, PublicKey: pub, Generation: 1, Scheme: "ecdsa-2of3", Addresses: ceremony.AddressesOf("ecdsa-2of3", pub),
		Health: &ceremony.KeysetHealth{PublicKey: pub, Generation: 1, Resolved: true, Scheme: "ecdsa-2of3"}}
	if mutate != nil {
		mutate(&res)
	}
	b, _ := json.Marshal(res)
	return string(b)
}

func (r *onbRig) mark(t *testing.T, changeID, result string) {
	t.Helper()
	var ok bool
	if err := r.pool.QueryRow(context.Background(), `SELECT zone_dkg_change_mark($1::uuid, true, $2::jsonb, NULL)`, changeID, result).Scan(&ok); err != nil || !ok {
		t.Fatalf("marker: %v %v", ok, err)
	}
}

// toDKG drives the flow to the end of the DKG with the given ceremony result.
func (r *onbRig) toCeremony(t *testing.T, f *flow.Flow) (*flow.Flow, string, string) {
	t.Helper()
	f = r.until(t, f.ID, waitingAt("dkg_await_approval"))
	cid := r.changeID(t, f, "dkg_propose")
	var p dkgProposed
	json.Unmarshal(stepOf(f, "dkg_propose").Result, &p)
	r.sign(t, cid, r.admins[0])
	r.sign(t, cid, r.admins[2])
	f = r.until(t, f.ID, waitingAt("dkg_ceremony"))
	return f, cid, p.KeysetID
}

func (r *onbRig) address() string {
	return strings.ToLower(crypto.PubkeyToAddress(r.dkgKey.PublicKey).Hex())
}

// approveShard plays the zone's operators and the approvers of withdrawals (two quorums: four distinct people here) on the shard record, and zoneShard plays the zone: the gateway applied it and the
// gateway and both cosigners report the chain of records that ends with it.
func (r *onbRig) approveShard(t *testing.T, id string) {
	t.Helper()
	for _, a := range []string{"bob", "dave", "erin", "frank"} {
		if _, err := r.svc.AddChangeApproval(context.Background(), id, custody.ChangeApproval{Actor: a, Signature: make([]byte, 64)}); err != nil {
			t.Fatal(err)
		}
	}
}

func (r *onbRig) zoneShard(t *testing.T, id string) {
	t.Helper()
	ctx := context.Background()
	if _, err := r.pool.Exec(ctx, `UPDATE change_requests SET zone_applied_at = now() WHERE id = $1`, id); err != nil {
		t.Fatal(err)
	}
	rows, err := r.pool.Query(ctx, `SELECT hash, (payload ->> 'version')::bigint FROM change_requests WHERE kind = 'shard_activation' AND zone_applied_at IS NOT NULL ORDER BY (payload ->> 'version')::bigint`)
	if err != nil {
		t.Fatal(err)
	}
	var prev []byte
	var ver int64
	for rows.Next() {
		var h []byte
		rows.Scan(&h, &ver)
		sum := sha256.Sum256(append(append([]byte{}, prev...), h...))
		prev = sum[:]
	}
	rows.Close()
	if _, err := r.pool.Exec(ctx, `UPDATE zone_status SET shard_version = $1, shard_hash = $2, heartbeat = now() WHERE name IN ('gateway', 'cosigner-b', 'cosigner-c')`, ver, hex.EncodeToString(prev)); err != nil {
		t.Fatal(err)
	}
}

// shardToZone plays approvers and zone for the flow's shard record.
func (r *onbRig) shardToZone(t *testing.T, f *flow.Flow) {
	t.Helper()
	id := r.changeID(t, f, "shard_propose")
	r.approveShard(t, id)
	r.zoneShard(t, id)
}

func (r *onbRig) zone(t *testing.T, version int64) {
	t.Helper()
	if _, err := r.pool.Exec(context.Background(), `UPDATE zone_status SET setting_version = $1`, version); err != nil {
		t.Fatal(err)
	}
}

// secrets is what must be in no row, audit event or log of any flow.
func (r *onbRig) assertNoSecret(t *testing.T, extra ...string) {
	t.Helper()
	banned := append([]string{"PRIVATE KEY", "BEGIN EC PRIVATE", "client_secret", "admin.seed", "seed=", "password"}, extra...)
	for _, q := range []string{`SELECT params::text FROM flows`, `SELECT coalesce(result::text,'') || coalesce(error_msg,'') FROM flow_steps`, `SELECT payload::text FROM outbox`, `SELECT payload::text FROM change_requests`} {
		rows, err := r.pool.Query(context.Background(), q)
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var s string
			rows.Scan(&s)
			for _, b := range banned {
				if strings.Contains(s, b) {
					t.Errorf("%q is in %s: %.200s", b, q, s)
				}
			}
		}
		rows.Close()
	}
	for _, b := range banned {
		if strings.Contains(r.logs.String(), b) {
			t.Errorf("%q is in the logs", b)
		}
	}
}

// runToFinish drives a whole onboarding, confirming the assisted steps.
func (r *onbRig) runToFinish(t *testing.T, at ...func(f *flow.Flow)) *flow.Flow {
	t.Helper()
	ctx := context.Background()
	hook := func(f *flow.Flow) {
		for _, h := range at {
			h(f)
		}
	}
	f, err := r.start(t, "carol", "onb-1", r.params(t, nil))
	if err != nil {
		t.Fatal(err)
	}
	f, cid, keyset := r.toCeremony(t, f)
	r.mark(t, cid, r.ceremonyResult(keyset, nil))
	f = r.until(t, f.ID, waitingAt("shard_await_approval"))
	// the record carries the key as the zone's signer config wants it (65 bytes, the point of the verified address), the DKG change and one partition per asset
	var pl shardrec.ShardPayload
	c, _ := r.svc.GetChange(ctx, r.changeID(t, f, "shard_propose"))
	json.Unmarshal(c.Payload, &pl)
	if b, _ := hex.DecodeString(pl.Shard.PublicKey); len(b) != 65 {
		t.Errorf("the record's public key: %q", pl.Shard.PublicKey)
	} else if k, err := crypto.UnmarshalPubkey(b); err != nil || strings.ToLower(crypto.PubkeyToAddress(*k).Hex()) != r.address() {
		t.Errorf("the record's public key is not the verified key's point: %v", err)
	}
	if pl.Shard.DKGChangeID != cid || pl.Shard.Use != shardrec.UseGate || pl.Shard.Index != 1 || len(pl.Shard.Partitions) != 2 {
		t.Errorf("the record: %s", c.Payload)
	}
	r.shardToZone(t, f) // approved by the operators and the approvers, applied by the zone; the CORE registers the shard and the Gate
	f = r.until(t, f.ID, waitingAt("setting_await_approval"))
	hook(f)
	scid := r.changeID(t, f, "setting_propose")
	for _, a := range []string{"bob", "dave"} {
		if _, err := r.svc.AddChangeApproval(ctx, scid, custody.ChangeApproval{Actor: a, Signature: make([]byte, 64)}); err != nil {
			t.Fatal(err)
		}
	}
	f = r.until(t, f.ID, waitingAt("setting_await_apply"))
	if _, err := r.pool.Exec(ctx, `SELECT zone_gate_change_mark($1::uuid, true, NULL)`, scid); err != nil {
		t.Fatal(err)
	}
	r.zone(t, r.start0+1)
	f = r.until(t, f.ID, waitingAt("idp"))
	hook(f)
	if _, err := flow.ConfirmBy(ctx, r.core, r.reg, onbOrg, f.ID, "idp", "admin-1"); err != nil {
		t.Fatal(err)
	}
	return r.until(t, f.ID, status(flow.FlowSucceeded))
}

// The whole flow end to end, the runner and the operators played by their markers and approvals: the key is verified, the shard record proposed and applied, the assisted step confirmed, the Gate and
// its wallet registered, the setting applied, the certificate issued; the result has everything; every audit event carries flow_id and requested_by; no secret anywhere.
func TestGateOnboardingEndToEnd(t *testing.T) {
	r := newOnbRig(t)
	ctx := context.Background()
	wantClient, _ := custody.GateClientName("acme")
	f := r.runToFinish(t)
	want := []string{"validate", "dkg_propose", "dkg_await_approval", "dkg_ceremony", "verify_key", "shard_propose", "shard_await_approval", "shard_await_apply", "register", "setting_propose", "setting_await_approval",
		"setting_await_apply", "idp_spec", "idp", "cert", "await_funding", "finish"}
	if len(f.Steps) != len(want) {
		t.Fatalf("steps: %s", stepsOf(f))
	}
	for i, n := range want {
		if f.Steps[i].Name != n || f.Steps[i].Status != flow.StepDone {
			t.Errorf("step %d: %s %s (want %s done)", i, f.Steps[i].Name, f.Steps[i].Status, n)
		}
	}
	irr := map[string]bool{"dkg_ceremony": true, "shard_await_apply": true, "setting_await_apply": true}
	assisted := map[string]bool{"idp": true} // no assisted shard step: the zone takes the record, nobody applies a patch
	for _, s := range f.Steps {
		if s.Irreversible != irr[s.Name] || s.Assisted != assisted[s.Name] {
			t.Errorf("step %s: irreversible %v assisted %v", s.Name, s.Irreversible, s.Assisted)
		}
	}
	var fin struct {
		WalletID, Address, ClientID, Partition string
		Version                                int64          `json:"gate_setting_version"`
		Keyset                                 map[string]any `json:"keyset"`
		Certificate                            map[string]any `json:"certificate"`
	}
	raw := stepOf(f, "finish").Result
	json.Unmarshal(raw, &struct{}{})
	var m map[string]any
	json.Unmarshal(raw, &m)
	fin.WalletID, _ = m["wallet_id"].(string)
	fin.Address, _ = m["address"].(string)
	fin.ClientID, _ = m["client_id"].(string)
	fin.Partition, _ = m["partition"].(string)
	if fin.Address != r.address() || fin.ClientID != wantClient || fin.Partition != "qv-us/evm-kind/USDC/hot/omnibus/1" || m["gate_setting_version"] != float64(2) {
		t.Errorf("finish: %s", raw)
	}
	if cm, _ := m["certificate"].(map[string]any); cm["serial"] == nil || cm["not_after"] == nil {
		t.Errorf("finish has no certificate: %s", raw)
	}
	// the registry
	w, ok, err := r.svc.GateWallet(ctx, fin.WalletID)
	if err != nil || !ok || w.Client != wantClient || w.Partition != fin.Partition || w.Address == nil || *w.Address != r.address() {
		t.Errorf("wallet %+v %v %v", w, ok, err)
	}
	if !uuidV4(fin.WalletID) {
		t.Errorf("wallet id %q is not a UUIDv4", fin.WalletID)
	}
	// the gate setting change carries Gate's key and the wallet with its limits, on top of the setting in force
	var pl gateway.GatePayload
	c, _ := r.svc.GetChange(ctx, r.changeID(t, f, "setting_propose"))
	json.Unmarshal(c.Payload, &pl)
	if pl.Setting.Audience != onbCoreAudience || len(pl.Setting.Keys) != 1 || pl.Setting.Keys[0].KID != "acme-1" || len(pl.Setting.Wallets) != 1 || pl.Setting.Wallets[0].WalletID != fin.WalletID ||
		pl.Setting.Wallets[0].Limits["USDC"].PerDay != "5000000" {
		t.Errorf("setting %s", c.Payload)
	}
	// every audit event of the flow carries flow_id and requested_by; the expected ones are there
	rows, err := r.pool.Query(ctx, `SELECT payload->>'type', payload->>'flow_id', payload->>'requested_by' FROM outbox WHERE topic = 'qv.audit' AND payload->>'flow_id' = $1`, f.ID.String())
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for rows.Next() {
		var typ, fid, by string
		rows.Scan(&typ, &fid, &by)
		seen[typ] = true
		if fid != f.ID.String() || by != "carol" {
			t.Errorf("event %s: flow_id %q requested_by %q", typ, fid, by)
		}
	}
	rows.Close()
	for _, typ := range []string{"console.flow.created", "console.flow.step_confirmed", "console.onboarding.key_verified", "console.shard.proposed",
		"console.onboarding.registered", "console.onboarding.idp_confirmed", "console.cert.issued"} {
		if !seen[typ] {
			t.Errorf("no audit event %s", typ)
		}
	}
	r.assertNoSecret(t)
}

func uuidV4(s string) bool {
	u, err := uuid.Parse(s)
	return err == nil && u.Version() == 4 && u.Variant() == uuid.RFC4122 && u.String() == s
}

// Guard (verify_key): a ceremony result whose address was forged, whose public key does not match party A's report, or that has no report fails the flow at verify_key with
// key_mismatch and an ALERT; no later step runs and nothing is registered. (Mutation check: with VerifyResult's body returning nil, every case here registers a wallet.)
func TestGateOnboardingVerifyKeyRefusesForgedResults(t *testing.T) {
	other, _ := crypto.GenerateKey()
	for name, mutate := range map[string]func(*ceremony.Result){
		"a forged address": func(res *ceremony.Result) {
			res.Addresses = map[string]string{"evm": crypto.PubkeyToAddress(other.PublicKey).Hex()}
		},
		"party A reports another key": func(res *ceremony.Result) {
			res.Health.PublicKey = fmt.Sprintf("%x", crypto.CompressPubkey(&other.PublicKey))
		},
		"no report of party A": func(res *ceremony.Result) { res.Health = nil },
	} {
		t.Run(name, func(t *testing.T) {
			r := newOnbRig(t)
			f, err := r.start(t, "carol", "onb-f", r.params(t, nil))
			if err != nil {
				t.Fatal(err)
			}
			f, cid, keyset := r.toCeremony(t, f)
			r.mark(t, cid, r.ceremonyResult(keyset, mutate))
			f = r.until(t, f.ID, status(flow.FlowFailed))
			vk := stepOf(f, "verify_key")
			if vk.Status != flow.StepFailed || vk.ErrorCode == nil || *vk.ErrorCode != "key_mismatch" {
				t.Fatalf("verify_key: %s", stepsOf(f))
			}
			for _, s := range f.Steps[5:] {
				if s.Status != flow.StepPending {
					t.Errorf("step %s ran after a failed verify_key: %s", s.Name, s.Status)
				}
			}
			var n int
			r.pool.QueryRow(context.Background(), `SELECT (SELECT count(*) FROM gate_wallets) + (SELECT count(*) FROM gate_clients WHERE registered_at > 'epoch')`).Scan(&n)
			if n != 0 {
				t.Errorf("%d registry rows after a refused key", n)
			}
			if !strings.Contains(r.logs.String(), "ALERT shard flow") {
				t.Error("no ALERT")
			}
		})
	}
}

// Guard (assisted confirm): only an assisted step, only while it waits; nothing before; the same confirmation twice is one; the database refuses a confirmation of a step that is not assisted
// even when the code does not; every confirmation is audited with flow_id, requested_by, the step and who. (The idp step is the one assisted step of the flow in production: the shard is no
// longer assisted, the zone takes the record.)
func TestAssistedConfirmGuards(t *testing.T) {
	r := newOnbRig(t)
	ctx := context.Background()
	f, err := r.start(t, "carol", "onb-c", r.params(t, nil))
	if err != nil {
		t.Fatal(err)
	}
	// a step that has not started has nothing to confirm; a step that is not assisted cannot be confirmed (the shard steps are not assisted any more)
	if _, err := flow.ConfirmBy(ctx, r.core, r.reg, onbOrg, f.ID, "idp", "admin-1"); !errors.Is(err, flow.ErrStepNotWaiting) {
		t.Errorf("an assisted step that has not started: %v", err)
	}
	for _, name := range []string{"validate", "shard_propose", "shard_await_apply", "register"} {
		if _, err := flow.ConfirmBy(ctx, r.core, r.reg, onbOrg, f.ID, name, "admin-1"); !errors.Is(err, flow.ErrStepNotAssisted) {
			t.Errorf("%s is not assisted: %v", name, err)
		}
	}
	if _, err := flow.ConfirmBy(ctx, r.core, r.reg, onbOrg, f.ID, "no_such_step", "admin-1"); !errors.Is(err, flow.ErrStepNotFound) {
		t.Errorf("no such step: %v", err)
	}
	if _, err := flow.ConfirmBy(ctx, r.core, r.reg, "other-org", f.ID, "idp", "admin-1"); !errors.Is(err, flow.ErrNotFound) {
		t.Errorf("another org's flow: %v", err)
	}
	// the database holds "only assisted steps" whatever the code does
	if _, err := r.pool.Exec(ctx, `INSERT INTO flow_confirmations (flow_id, step, confirmed_by) VALUES ($1, 'validate', 'x')`, f.ID); err == nil {
		t.Error("the database took a confirmation of a step that is not assisted")
	}
	f, cid, keyset := r.toCeremony(t, f)
	r.mark(t, cid, r.ceremonyResult(keyset, nil))
	f = r.until(t, f.ID, waitingAt("shard_await_approval"))
	r.shardToZone(t, f)
	f = r.until(t, f.ID, waitingAt("setting_await_approval"))
	scid := r.changeID(t, f, "setting_propose")
	for _, a := range []string{"bob", "dave"} {
		r.svc.AddChangeApproval(ctx, scid, custody.ChangeApproval{Actor: a, Signature: make([]byte, 64)})
	}
	r.until(t, f.ID, waitingAt("setting_await_apply"))
	r.pool.Exec(ctx, `SELECT zone_gate_change_mark($1::uuid, true, NULL)`, scid)
	r.zone(t, r.start0+1)
	f = r.until(t, f.ID, waitingAt("idp"))
	if _, err := flow.ConfirmBy(ctx, r.core, r.reg, onbOrg, f.ID, "idp", "admin-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := flow.ConfirmBy(ctx, r.core, r.reg, onbOrg, f.ID, "idp", "admin-1"); err != nil { // the same again: one row, one event
		t.Fatal(err)
	}
	f = r.until(t, f.ID, status(flow.FlowSucceeded))
	var n int
	r.pool.QueryRow(ctx, `SELECT count(*) FROM outbox WHERE payload->>'type' = 'console.flow.step_confirmed' AND payload->>'flow_id' = $1 AND payload->>'step' = 'idp' AND payload->>'actor' = 'admin-1' AND payload->>'requested_by' = 'carol'`, f.ID.String()).Scan(&n)
	if n != 1 {
		t.Errorf("%d audit events of the confirmation, want 1", n)
	}
	r.pool.QueryRow(ctx, `SELECT count(*) FROM gate_wallets WHERE address = $1`, r.address()).Scan(&n)
	if n != 1 {
		t.Errorf("%d wallets at the verified address, want 1", n)
	}
	// a confirmed step that is over cannot be confirmed again
	if _, err := flow.ConfirmBy(ctx, r.core, r.reg, onbOrg, f.ID, "idp", "admin-1"); !errors.Is(err, flow.ErrStepNotWaiting) {
		t.Errorf("a done step: %v", err)
	}
}

// Guard (cancel at each phase): before the DKG is approved cancel withdraws the pending change; once the admins approved it, once the ceremony has started, and once the operators
// approved the setting, cancel is refused and the changes stay.
func TestGateOnboardingCancelAtEachPhase(t *testing.T) {
	ctx := context.Background()
	t.Run("before the DKG is approved", func(t *testing.T) {
		r := newOnbRig(t)
		f, _ := r.start(t, "carol", "onb-x1", r.params(t, nil))
		f = r.until(t, f.ID, waitingAt("dkg_await_approval"))
		cid := r.changeID(t, f, "dkg_propose")
		g, err := flow.CancelBy(ctx, r.core, r.reg, onbOrg, f.ID, "carol", false)
		if err != nil || g.Status != flow.FlowCancelled {
			t.Fatalf("cancel: %v %v", g, err)
		}
		if c, _ := r.svc.GetChange(ctx, cid); c.Status != custody.ChangeCancelled {
			t.Errorf("the DKG change is %s", c.Status)
		}
		if err := r.sign2(cid, r.admins[0]); err == nil {
			t.Error("an admin signed a withdrawn change")
		}
	})
	t.Run("cancelled before it proposed", func(t *testing.T) {
		r := newOnbRig(t)
		f, _ := r.start(t, "carol", "onb-x0", r.params(t, nil))
		if g, err := flow.CancelBy(ctx, r.core, r.reg, onbOrg, f.ID, "carol", false); err != nil || g.Status != flow.FlowCancelled {
			t.Fatalf("cancel: %v %v", g, err)
		}
	})
	t.Run("another person cannot cancel, an admin can", func(t *testing.T) {
		r := newOnbRig(t)
		f, _ := r.start(t, "carol", "onb-x5", r.params(t, nil))
		f = r.until(t, f.ID, waitingAt("dkg_await_approval"))
		if _, err := flow.CancelBy(ctx, r.core, r.reg, onbOrg, f.ID, "mallory", false); !errors.Is(err, flow.ErrNotRequester) {
			t.Errorf("another person: %v", err)
		}
		if g, err := flow.CancelBy(ctx, r.core, r.reg, onbOrg, f.ID, "mallory", true); err != nil || g.Status != flow.FlowCancelled {
			t.Errorf("an admin: %v %v", g, err)
		}
	})
	t.Run("after the admins approved the DKG", func(t *testing.T) {
		r := newOnbRig(t)
		f, _ := r.start(t, "carol", "onb-x2", r.params(t, nil))
		f, cid, _ := r.toCeremony(t, f)
		if _, err := flow.CancelBy(ctx, r.core, r.reg, onbOrg, f.ID, "carol", false); !errors.Is(err, flow.ErrIrreversible) {
			t.Errorf("cancel after the ceremony step started: %v", err)
		}
		if c, _ := r.svc.GetChange(ctx, cid); c.Status != custody.ChangeApproved {
			t.Errorf("the DKG change is %s", c.Status)
		}
	})
	t.Run("approved but the ceremony step not started yet", func(t *testing.T) {
		// the change is approved (the engine has not moved the flow to the ceremony step): the kind's hook refuses
		r := newOnbRig(t)
		f, _ := r.start(t, "carol", "onb-x3", r.params(t, nil))
		f = r.until(t, f.ID, waitingAt("dkg_await_approval"))
		cid := r.changeID(t, f, "dkg_propose")
		r.sign(t, cid, r.admins[0])
		r.sign(t, cid, r.admins[1])
		if _, err := flow.CancelBy(ctx, r.core, r.reg, onbOrg, f.ID, "carol", false); !errors.Is(err, flow.ErrIrreversible) {
			t.Errorf("cancel with an approved DKG change: %v", err)
		}
	})
	t.Run("after the ceremony, with the shard record pending, approved, and in the zone", func(t *testing.T) {
		// the ceremony is irreversible (a key exists): from there on cancel is refused whatever the phase, and the shard record is left as it is
		r := newOnbRig(t)
		f, _ := r.start(t, "carol", "onb-x6", r.params(t, nil))
		f, cid, keyset := r.toCeremony(t, f)
		r.mark(t, cid, r.ceremonyResult(keyset, nil))
		f = r.until(t, f.ID, waitingAt("shard_await_approval"))
		sid := r.changeID(t, f, "shard_propose")
		if _, err := flow.CancelBy(ctx, r.core, r.reg, onbOrg, f.ID, "carol", false); !errors.Is(err, flow.ErrIrreversible) {
			t.Errorf("cancel with a pending shard record: %v", err)
		}
		if c, _ := r.svc.GetChange(ctx, sid); c.Status != custody.ChangeApproved && c.Status != custody.ChangePending {
			t.Errorf("the shard record is %s", c.Status)
		}
		r.shardToZone(t, f)
		f = r.until(t, f.ID, waitingAt("setting_await_approval"))
		if _, err := flow.CancelBy(ctx, r.core, r.reg, onbOrg, f.ID, "carol", false); !errors.Is(err, flow.ErrIrreversible) {
			t.Errorf("cancel after the shard is in the zone: %v", err)
		}
	})
	t.Run("after the operators approved the setting", func(t *testing.T) {
		r := newOnbRig(t)
		f, _ := r.start(t, "carol", "onb-x4", r.params(t, nil))
		f, cid, keyset := r.toCeremony(t, f)
		r.mark(t, cid, r.ceremonyResult(keyset, nil))
		f = r.until(t, f.ID, waitingAt("shard_await_approval"))
		r.shardToZone(t, f)
		f = r.until(t, f.ID, waitingAt("setting_await_approval"))
		scid := r.changeID(t, f, "setting_propose")
		r.svc.AddChangeApproval(ctx, scid, custody.ChangeApproval{Actor: "bob", Signature: make([]byte, 64)})
		r.svc.AddChangeApproval(ctx, scid, custody.ChangeApproval{Actor: "dave", Signature: make([]byte, 64)})
		if _, err := flow.CancelBy(ctx, r.core, r.reg, onbOrg, f.ID, "carol", false); !errors.Is(err, flow.ErrIrreversible) {
			t.Errorf("cancel after approval of the setting: %v", err)
		}
	})
}

func (r *onbRig) sign2(changeID string, k ed25519.PrivateKey) error {
	c, err := r.svc.GetChange(context.Background(), changeID)
	if err != nil {
		return err
	}
	p, _ := ceremony.ParsePayload(c.Payload)
	msg, _ := ceremony.Message(p)
	_, err = r.svc.AddPartySignature(context.Background(), changeID, k.Public().(ed25519.PublicKey), ed25519.Sign(k, msg))
	return err
}

// Guard (resume): every step is idempotent by the flow's id. After the flow is done each step is run AGAIN with the results the engine stored (what a worker that lost its lease does):
// none makes a second change, a second wallet, a second certificate or a second event of its effect, and the result is the same. A crash between the effect and its commit is exactly this.
func TestGateOnboardingEveryStepIsIdempotent(t *testing.T) {
	r := newOnbRig(t)
	ctx := context.Background()
	k, _ := r.reg.Get("gate_onboarding")
	count := func(q string) (n int) { r.pool.QueryRow(ctx, q).Scan(&n); return }
	rows := func() [5]int {
		return [5]int{count(`SELECT count(*) FROM change_requests`), count(`SELECT count(*) FROM gate_wallets`), count(`SELECT count(*) FROM gate_cert_issuances`), count(`SELECT count(*) FROM gate_clients`),
			count(`SELECT count(*) FROM flow_confirmations`)}
	}
	again := func(f *flow.Flow) {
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
			in := &flow.In{FlowID: f.ID, Org: onbOrg, Kind: "gate_onboarding", RequestedBy: "carol", Params: f.Params, Step: s.Name, Attempt: 2, StartedAt: time.Now(), Now: time.Now(), Results: results, Q: r.worker}
			got, err := s.Run(ctx, in)
			ran++
			if err != nil {
				t.Errorf("step %s run again (flow at %v): %v", s.Name, *f.CurrentStep, err)
				continue
			}
			if !sameJSON(got, results[s.Name]) {
				t.Errorf("step %s run again gave another result:\n  %s\n  %s", s.Name, got, results[s.Name])
			}
		}
		if after := rows(); before != after {
			t.Errorf("rows (changes, wallets, issuances, clients, confirmations) went from %v to %v by running the done steps again (flow at %v)", before, after, *f.CurrentStep)
		}
		if ran < 4 {
			t.Errorf("only %d steps were run again", ran)
		}
	}
	// at two points of the flow, with a different set of steps done each time: after the changes and the registry, and after the setting, the IdP and the certificate
	r.runToFinish(t, again, again)
}

func sameJSON(a, b json.RawMessage) bool {
	var x, y any
	if json.Unmarshal(a, &x) != nil || json.Unmarshal(b, &y) != nil {
		return string(a) == string(b)
	}
	ja, _ := json.Marshal(x)
	jb, _ := json.Marshal(y)
	return string(ja) == string(jb)
}

// The params are checked when the flow is created (the CSR with V12's CheckCSR, the key, the kid, the chain, the limits against the core's cap), and the slug is held by one onboarding.
func TestGateOnboardingParamsAndSlug(t *testing.T) {
	r := newOnbRig(t)
	for name, mutate := range map[string]func(m map[string]any){
		"a bad slug":          func(m map[string]any) { m["slug"] = "Acme!" },
		"another chain":       func(m map[string]any) { m["chain"] = "mainnet" },
		"a bad kid":           func(m map[string]any) { m["gate_kid"] = "has space" },
		"a short public key":  func(m map[string]any) { m["gate_public_key"] = "AAAA" },
		"a bad name":          func(m map[string]any) { m["name"] = "Bad_Name" },
		"a bad delivery mode": func(m map[string]any) { m["delivery"] = map[string]any{"mode": "email"} },
		"no limits":           func(m map[string]any) { m["limits"] = map[string]any{} },
		"a token Vault lacks": func(m map[string]any) {
			m["limits"] = map[string]any{"DAI": map[string]string{"per_payment": "1", "per_hour": "1", "per_day": "1"}}
		},
		"a limit above the cap": func(m map[string]any) {
			m["limits"] = map[string]any{"USDC": map[string]string{"per_payment": fmt.Sprint(usdcCap + 1), "per_hour": "1", "per_day": "1"}}
		},
		"a limit that is text": func(m map[string]any) {
			m["limits"] = map[string]any{"USDC": map[string]string{"per_payment": "1e3", "per_hour": "1", "per_day": "1"}}
		},
		"a CSR of another kind": func(m map[string]any) {
			m["csr_pem"] = "-----BEGIN CERTIFICATE REQUEST-----\nAAAA\n-----END CERTIFICATE REQUEST-----\n"
		},
		"a hd keyset":        func(m map[string]any) { m["dkg"] = map[string]any{"scheme": "hd"} },
		"a window too short": func(m map[string]any) { m["dkg"] = map[string]any{"scheme": "ecdsa-2of3", "window_seconds": 5} },
		"funding in another asset": func(m map[string]any) {
			m["await_funding"] = map[string]any{"asset": "ETH", "min": "1"}
		},
		"an unknown field": func(m map[string]any) { m["surprise"] = true },
	} {
		if _, err := r.start(t, "carol", "k-"+strings.ReplaceAll(name, " ", "-"), r.params(t, mutate)); err == nil {
			t.Errorf("%s: accepted", name)
		} else if _, ok := err.(*flow.ParamError); !ok {
			t.Errorf("%s: %v is not a ParamError", name, err)
		}
	}
	// the slug: an unfinished onboarding blocks another; a registered client blocks its slug
	f1, err := r.start(t, "carol", "s1", r.params(t, nil))
	if err != nil {
		t.Fatal(err)
	}
	f2, err := r.start(t, "carol", "s2", r.params(t, func(m map[string]any) { m["slug"] = "other" }))
	if err != nil {
		t.Fatal(err)
	}
	f2 = r.until(t, f2.ID, status(flow.FlowFailed))
	if s := stepOf(f2, "validate"); s.ErrorCode == nil || *s.ErrorCode != "onboarding_in_progress" {
		t.Errorf("a second onboarding at once: %s", stepsOf(f2))
	}
	if g, _ := flow.Get(context.Background(), r.pool, onbOrg, f1.ID); stepOf(g, "validate").Status != flow.StepDone {
		t.Errorf("the older onboarding was stopped by the newer: %s", stepsOf(g))
	}
	flow.CancelBy(context.Background(), r.core, r.reg, onbOrg, f1.ID, "carol", true)
	tx, _ := r.pool.Begin(context.Background())
	takenName, _ := custody.GateClientName("taken")
	r.svc.RegisterGateClient(context.Background(), tx, takenName, "ops")
	tx.Commit(context.Background())
	f3, _ := r.start(t, "carol", "s3", r.params(t, func(m map[string]any) { m["slug"] = "taken" }))
	f3 = r.until(t, f3.ID, status(flow.FlowFailed))
	if s := stepOf(f3, "validate"); s.ErrorCode == nil || *s.ErrorCode != "slug_taken" {
		t.Errorf("a registered slug: %s", stepsOf(f3))
	}
}

var _ = io.Discard
