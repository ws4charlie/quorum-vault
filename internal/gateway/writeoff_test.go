package gateway

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ws4charlie/quorum-vault/internal/change"
	"github.com/ws4charlie/quorum-vault/internal/webauthn"
	"github.com/ws4charlie/quorum-vault/internal/webauthn/webauthntest"
)

// SIMULATED passkeys (webauthntest). VW2: the zone verifies a btc_writeoff change's approvals at the signature level, on its own operators, and records its verdict.

type woOpt struct {
	org, kind, requester, payloadRequester string
	expires                                time.Time
}

// woEnvelope builds the canonical bytes of a btc_writeoff change (no approvals yet).
func (r *envRig) woEnvelope(o woOpt) GateEnvelope {
	r.t.Helper()
	if o.org == "" {
		o.org = envOrg
	}
	if o.kind == "" {
		o.kind = ChangeKindBTCWriteoff
	}
	if o.requester == "" {
		o.requester = "ops"
	}
	if o.payloadRequester == "" {
		o.payloadRequester = o.requester
	}
	now := r.clock().UTC().Truncate(time.Second)
	if o.expires.IsZero() {
		o.expires = now.Add(24 * time.Hour)
	}
	w := change.BTCWriteoff{Chain: "btc", Record: "bcd-1", Outpoint: strings.Repeat("ab", 32) + ":0", ValueSats: "30000000", Asset: "BTC", Partition: "p1",
		Holding: change.HoldingHot, Reason: "spent outside", Incident: "INC-1", RequestedBy: o.payloadRequester}
	w.Account = change.HoldingAccount(w.Holding, w.Chain, w.Asset, w.Partition)
	pj, err := json.Marshal(w)
	if err != nil {
		r.t.Fatal(err)
	}
	canon, err := change.Canonical(change.Header{ID: uuid.NewString(), Org: o.org, Kind: o.kind, RequestedBy: o.requester, CreatedAt: now, ExpiresAt: o.expires}, pj)
	if err != nil {
		r.t.Fatal(err)
	}
	return GateEnvelope{Canonical: canon}
}

func (r *envRig) woGood() GateEnvelope {
	env := r.woEnvelope(woOpt{})
	return r.signed(env, r.edApproval(env), r.pkApproval(env, r.pk, "alice", webauthntest.Options{}))
}

func TestWriteoffVerifyAndRefusals(t *testing.T) {
	r := newEnvRig(t)
	now := r.clock()
	hash, ops, err := r.cfg.VerifyWriteoff(r.woGood(), now)
	if err != nil || strings.Join(ops, ",") != "op-ed,op-pk" || len(hash) != 32 {
		t.Fatalf("a valid quorum (an Ed25519 operator and a passkey operator): %v %v", ops, err)
	}
	other := r.woEnvelope(woOpt{})
	cases := map[string]struct {
		env  func() GateEnvelope
		want string
	}{
		"a forged Ed25519 signature (over other bytes)": {func() GateEnvelope {
			e := r.woEnvelope(woOpt{})
			return r.signed(e, r.edApproval(other), r.pkApproval(e, r.pk, "alice", webauthntest.Options{}))
		}, "1 valid signatures"},
		"a passkey assertion with a wrong challenge": {func() GateEnvelope {
			e := r.woEnvelope(woOpt{})
			return r.signed(e, r.edApproval(e), r.pkApproval(other, r.pk, "alice", webauthntest.Options{}))
		}, "1 valid signatures"},
		"a wrong origin": {func() GateEnvelope {
			e := r.woEnvelope(woOpt{})
			return r.signed(e, r.edApproval(e), r.pkApproval(e, r.pk, "alice", webauthntest.Options{Origin: "https://evil.example"}))
		}, "1 valid signatures"},
		"a wrong RP ID": {func() GateEnvelope {
			e := r.woEnvelope(woOpt{})
			return r.signed(e, r.edApproval(e), r.pkApproval(e, r.pk, "alice", webauthntest.Options{RPID: "evil.example"}))
		}, "1 valid signatures"},
		"no user verification": {func() GateEnvelope {
			e := r.woEnvelope(woOpt{})
			return r.signed(e, r.edApproval(e), r.pkApproval(e, r.pk, "alice", webauthntest.Options{NoUV: true}))
		}, "1 valid signatures"},
		"a signature by the requester": {func() GateEnvelope {
			e := r.woEnvelope(woOpt{requester: "eve"})
			return r.signed(e, r.edApproval(e), r.pkApproval(e, r.pk, "alice", webauthntest.Options{}))
		}, "is the requester"},
		"one operator twice": {func() GateEnvelope {
			e := r.woEnvelope(woOpt{})
			return r.signed(e, r.pkApproval(e, r.pk, "alice", webauthntest.Options{}), r.pkApproval(e, r.pk, "alice", webauthntest.Options{}))
		}, "1 valid signatures"},
		"an approver who is not a zone operator": {func() GateEnvelope {
			e := r.woEnvelope(woOpt{})
			return r.signed(e, r.edApproval(e), r.pkApproval(e, r.pk, "alice", webauthntest.Options{}), r.pkApproval(e, r.pk, "zed", webauthntest.Options{}))
		}, "approver zed not a zone operator"},
		"no approvals": {func() GateEnvelope { return r.woEnvelope(woOpt{}) }, "no approvals"},
		"another kind": {func() GateEnvelope { e := r.good(envOpt{}); return e }, "not btc_writeoff"},
		"another org":  {func() GateEnvelope { e := r.woEnvelope(woOpt{org: "org-2"}); return r.signed(e, r.edApproval(e)) }, "not this zone's"},
		"a window too long": {func() GateEnvelope {
			e := r.woEnvelope(woOpt{expires: now.Add(8 * 24 * time.Hour)})
			return r.signed(e, r.edApproval(e))
		}, "longer than"},
		"a payload naming another requester": {func() GateEnvelope {
			e := r.woEnvelope(woOpt{payloadRequester: "the-cfo"})
			return r.signed(e, r.edApproval(e), r.pkApproval(e, r.pk, "alice", webauthntest.Options{}))
		}, `names requester "the-cfo"`},
	}
	for name, c := range cases {
		_, ops, err := r.cfg.VerifyWriteoff(c.env(), now)
		if !errors.Is(err, ErrWriteoffRefused) || !strings.Contains(err.Error(), c.want) || ops != nil {
			t.Errorf("%s: %v %v, want a refusal with %q", name, ops, err, c.want)
		}
	}
	// the approval window ended
	if _, _, err := r.cfg.VerifyWriteoff(r.woGood(), now.Add(25*time.Hour)); !errors.Is(err, ErrWriteoffRefused) || !strings.Contains(err.Error(), "window ended") {
		t.Errorf("after the window: %v", err)
	}
	// the quorum is never below two, whatever min_operators says
	r.cfg.Operators.Min = 1
	e := r.woEnvelope(woOpt{})
	if _, _, err := r.cfg.VerifyWriteoff(r.signed(e, r.edApproval(e)), now); !errors.Is(err, ErrWriteoffRefused) || !strings.Contains(err.Error(), "at least 2") {
		t.Errorf("one operator with min_operators 1: %v", err)
	}
}

// One person with two credentials (a retired passkey and its replacement) counts once; a retired operator's approval counts only for a write-off created at
// or before its retired_after.writeoff.
func TestWriteoffRetiredAndRotatedOperators(t *testing.T) {
	r := newEnvRig(t)
	now := r.clock()
	old := webauthntest.New(t, webauthn.ES256, waRP, waOrigin)
	edPub := r.edPriv.Public().(ed25519.PublicKey)
	build := func(bound int64) {
		t.Helper()
		retired := passkeyFile(old, "alice")
		retired.RetiredAfter = &RetiredAfter{Writeoff: bound}
		oc, err := (&OperatorsFile{Keys: map[string]OperatorFile{"a-old": retired, "op-pk": passkeyFile(r.pk, "alice"), "op-ed": edFile(edPub, "eve"),
			"op-3": passkeyFile(r.third, "carol")}, MinOperators: 2}).build(nil)
		if err != nil {
			t.Fatal(err)
		}
		r.cfg.Operators = oc
	}
	created := now.UTC().Truncate(time.Second).Unix()
	build(created + 3600) // the old passkey still counts for this change
	e := r.woEnvelope(woOpt{})
	if _, _, err := r.cfg.VerifyWriteoff(r.signed(e, r.pkApproval(e, old, "alice", webauthntest.Options{}), r.pkApproval(e, r.pk, "alice", webauthntest.Options{})), now); err == nil ||
		!strings.Contains(err.Error(), "1 valid signatures") {
		t.Errorf("one person, two credentials: %v", err)
	}
	if _, ops, err := r.cfg.VerifyWriteoff(r.signed(e, r.pkApproval(e, old, "alice", webauthntest.Options{}), r.edApproval(e)), now); err != nil || strings.Join(ops, ",") != "a-old,op-ed" {
		t.Errorf("a retired operator within its bound: %v %v", ops, err)
	}
	build(created - 1) // retired before the change was created
	if _, _, err := r.cfg.VerifyWriteoff(r.signed(e, r.pkApproval(e, old, "alice", webauthntest.Options{}), r.edApproval(e)), now); err == nil ||
		!strings.Contains(err.Error(), "1 valid signatures") {
		t.Errorf("a retired operator past its bound: %v", err)
	}
	// VW1-fix3 P3-2: the change was created before the bound, but the zone verifies after it: the retired key no longer counts (a backdated created_at
	// cannot stretch its window)
	build(created + 60)
	if _, _, err := r.cfg.VerifyWriteoff(r.signed(e, r.pkApproval(e, old, "alice", webauthntest.Options{}), r.edApproval(e)), now.Add(2*time.Minute)); err == nil ||
		!strings.Contains(err.Error(), "1 valid signatures") {
		t.Errorf("a retired operator, the zone's clock past its bound: %v", err)
	}
	if _, _, err := r.cfg.VerifyWriteoff(r.signed(e, r.pkApproval(e, old, "alice", webauthntest.Options{}), r.edApproval(e)), now); err != nil {
		t.Errorf("a retired operator, the zone's clock within its bound: %v", err)
	}
}

type fakeWoSource struct {
	pending []PendingChange
	marks   map[string]string // id -> "ok" or the reason
	signed  map[string]WriteoffMark
}

func (f *fakeWoSource) PendingWriteoffs(context.Context) ([]PendingChange, error) {
	return f.pending, nil
}
func (f *fakeWoSource) MarkWriteoff(_ context.Context, id string, m WriteoffMark) (bool, error) {
	reason := m.Reason
	if m.OK {
		reason = "ok"
	}
	f.marks[id] = reason
	if f.signed == nil {
		f.signed = map[string]WriteoffMark{}
	}
	f.signed[id] = m
	return true, nil
}

func woID(t *testing.T, e GateEnvelope) string {
	t.Helper()
	f, err := change.Parse(e.Canonical)
	if err != nil {
		t.Fatal(err)
	}
	return f.ID
}

func testVerdictSigner(t *testing.T) *VerdictSigner {
	t.Helper()
	_, priv := newEd(t)
	return &VerdictSigner{Kid: "zone-test", Key: priv}
}

// A round: each pending write-off gets its verdict recorded in the zone's own audit chain (writeoff.verified with the change hash and the operators, or
// writeoff.refused with the reason), then the mark.
func TestWriteoffVerifierRecordsThenMarks(t *testing.T) {
	r := newEnvRig(t)
	good := r.woGood()
	bad := r.woEnvelope(woOpt{})
	bad = r.signed(bad, r.edApproval(bad), r.pkApproval(bad, r.pk, "zed", webauthntest.Options{}))
	gid, bid := woID(t, good), woID(t, bad)
	other := r.woGood() // a row whose id is not the one its bytes name: a fixed uuid, never equal to a generated one (gid[:35]+"f" equalled gid 1 run in 16)
	const wrongID = "00000000-0000-4000-8000-00000000beef"
	if gid == wrongID || bid == wrongID {
		t.Fatal("generated id collides with the fixed wrong id")
	}
	src := &fakeWoSource{pending: []PendingChange{{ID: gid, Envelope: good}, {ID: bid, Envelope: bad}, {ID: wrongID, Envelope: other}}, marks: map[string]string{}}
	signer := testVerdictSigner(t)
	n, err := VerifyPendingWriteoffs(context.Background(), src, r.guard, r.cfg, signer, r.clock(), slog.Default())
	if err != nil || n != 3 {
		t.Fatalf("round: %d %v", n, err)
	}
	if src.marks[gid] != "ok" || src.marks[bid] != "approver zed not a zone operator" || !strings.Contains(src.marks[wrongID], "another change id") {
		t.Fatalf("marks %v", src.marks)
	}
	// VW1-fix2a: every mark carries the zone's signature over the verdict (org, id, hash, ok, the operators' identities sorted, the verify time)
	keys := []change.VerdictKey{{Kid: signer.Kid, Key: signer.Key.Public().(ed25519.PublicKey)}}
	gm := src.signed[gid]
	gh := sha256.Sum256(good.Canonical)
	if strings.Join(gm.Operators, ",") != "alice,eve" || gm.Kid != "zone-test" || !gm.VerifiedAt.Equal(r.clock().UTC().Truncate(time.Second)) {
		t.Fatalf("signed mark %+v", gm)
	}
	if err := change.VerifyVerdict(keys, gm.Kid, gm.Signature, change.Verdict{Org: r.cfg.ChangeOrg, ChangeID: gid, ChangeHash: gh[:], OK: true, Operators: gm.Operators,
		VerifiedAt: gm.VerifiedAt}); err != nil {
		t.Fatalf("verified verdict: %v", err)
	}
	bm := src.signed[bid]
	bh := sha256.Sum256(bad.Canonical)
	if len(bm.Operators) != 0 || change.VerifyVerdict(keys, bm.Kid, bm.Signature, change.Verdict{Org: r.cfg.ChangeOrg, ChangeID: bid, ChangeHash: bh[:], OK: false,
		VerifiedAt: bm.VerifiedAt}) != nil {
		t.Fatalf("refused verdict: %+v", bm)
	}
	if change.VerifyVerdict(keys, gm.Kid, gm.Signature, change.Verdict{Org: r.cfg.ChangeOrg, ChangeID: gid, ChangeHash: gh[:], OK: false, Operators: gm.Operators,
		VerifiedAt: gm.VerifiedAt}) == nil {
		t.Fatal("a verified verdict also verifies as refused")
	}
	if _, err := VerifyPendingWriteoffs(context.Background(), src, r.guard, r.cfg, nil, r.clock(), slog.Default()); err == nil {
		t.Fatal("a round without a verdict key")
	}
	h := sha256.Sum256(good.Canonical)
	var ops string
	if err := r.guard.Querier().QueryRow(context.Background(), `SELECT payload->>'operators' FROM audit_log WHERE type = $1 AND payload->>'change_id' = $3 AND payload->>'change_hash' = $2 AND payload->>'kid' = 'zone-test'`,
		EventWriteoffVerified, hex.EncodeToString(h[:]), gid).Scan(&ops); err != nil || ops != `["op-ed", "op-pk"]` {
		t.Fatalf("writeoff.verified: %q %v", ops, err)
	}
	var reason string
	if err := r.guard.Querier().QueryRow(context.Background(), `SELECT payload->>'reason' FROM audit_log WHERE type = $1 AND payload->>'change_id' = $2`, EventWriteoffRefused, bid).Scan(&reason); err != nil ||
		reason != "approver zed not a zone operator" {
		t.Fatalf("writeoff.refused: %q %v", reason, err)
	}
}

// The verdict key: loaded from its file, and refused when it is an operator's or an approver's key (a key of its own, used for nothing else).
func TestLoadVerdictKey(t *testing.T) {
	r := newEnvRig(t)
	dir := t.TempDir()
	write := func(name string, seed []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(hex.EncodeToString(seed)+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	if v, err := LoadVerdictKey(&Config{}); v != nil || err != nil {
		t.Fatalf("no key configured: %v %v", v, err)
	}
	_, own := newEd(t)
	cfg := *r.cfg
	cfg.WriteoffVerdict = &VerdictKeyFile{Kid: "zone-1", PrivateKeyFile: write("own.key", own.Seed())}
	v, err := LoadVerdictKey(&cfg)
	if err != nil || v.Kid != "zone-1" || !v.Key.Equal(own) || !strings.HasPrefix(v.Fingerprint(), "SHA256:") {
		t.Fatalf("own key: %v %v", v, err)
	}
	// VW1-fix3 P3-4: like the HSM PIN file, no group write bit and no world bit (0440 and 0600 pass)
	for mode, ok := range map[os.FileMode]bool{0o600: true, 0o400: true, 0o440: true, 0o640: true, 0o660: false, 0o604: false, 0o644: false, 0o666: false} {
		p := write(fmt.Sprintf("mode-%o.key", mode), own.Seed())
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		cfg.WriteoffVerdict = &VerdictKeyFile{Kid: "zone-1", PrivateKeyFile: p}
		if _, err := LoadVerdictKey(&cfg); (err == nil) != ok || (err != nil && !strings.Contains(err.Error(), "mode")) {
			t.Errorf("mode %04o: %v", mode, err)
		}
	}
	cfg.WriteoffVerdict = &VerdictKeyFile{Kid: "zone-1", PrivateKeyFile: write("op.key", r.edPriv.Seed())}
	if _, err := LoadVerdictKey(&cfg); err == nil || !strings.Contains(err.Error(), "operator") {
		t.Fatalf("an operator's key: %v", err)
	}
	cfg.WriteoffVerdict = &VerdictKeyFile{Kid: "zone-1", PrivateKeyFile: filepath.Join(dir, "missing.key")}
	if _, err := LoadVerdictKey(&cfg); err == nil {
		t.Fatal("a missing file")
	}
	if err := os.WriteFile(filepath.Join(dir, "bad.key"), []byte("not hex"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.WriteoffVerdict = &VerdictKeyFile{Kid: "zone-1", PrivateKeyFile: filepath.Join(dir, "bad.key")}
	if _, err := LoadVerdictKey(&cfg); err == nil {
		t.Fatal("a file that is not a seed")
	}
}

// flakyMark fails the first n marks (the database was away): the verifier verifies again next round.
type flakyMark struct {
	*fakeWoSource
	fail int
}

func (f *flakyMark) MarkWriteoff(ctx context.Context, id string, m WriteoffMark) (bool, error) {
	if f.fail > 0 {
		f.fail--
		return false, errors.New("the business database is away")
	}
	return f.fakeWoSource.MarkWriteoff(ctx, id, m)
}

// VW1-fix3 P3-1: a change whose mark keeps failing is recorded once, not every round, and the mark that finally takes carries the recorded time (so the
// signed verdict is the one the zone's audit chain describes). A different verdict later (the window ended since) is recorded once more.
func TestWriteoffVerifierRecordsAVerdictOnce(t *testing.T) {
	r := newEnvRig(t)
	good := r.woGood()
	id := woID(t, good)
	src := &flakyMark{fakeWoSource: &fakeWoSource{pending: []PendingChange{{ID: id, Envelope: good}}, marks: map[string]string{}}, fail: 3}
	signer := testVerdictSigner(t)
	t0 := r.clock()
	for i := 0; i < 4; i++ {
		_, _ = VerifyPendingWriteoffs(context.Background(), src, r.guard, r.cfg, signer, t0.Add(time.Duration(i)*5*time.Second), slog.Default())
	}
	var n int
	if err := r.guard.Querier().QueryRow(context.Background(), `SELECT count(*) FROM audit_log WHERE type = $1 AND payload->>'change_id' = $2`, EventWriteoffVerified, id).Scan(&n); err != nil || n != 1 {
		t.Fatalf("writeoff.verified records: %d %v, want 1", n, err)
	}
	m := src.signed[id]
	if src.marks[id] != "ok" || !m.VerifiedAt.Equal(t0.UTC().Truncate(time.Second)) {
		t.Fatalf("the mark: %v at %v, want the first round's time %v", src.marks[id], m.VerifiedAt, t0.UTC().Truncate(time.Second))
	}
	// past the window the verdict is a refusal: recorded once more, then not again
	late := &flakyMark{fakeWoSource: &fakeWoSource{pending: []PendingChange{{ID: id, Envelope: good}}, marks: map[string]string{}}, fail: 1}
	f, _ := change.Parse(good.Canonical)
	for i := 0; i < 2; i++ {
		_, _ = VerifyPendingWriteoffs(context.Background(), late, r.guard, r.cfg, signer, f.ExpiresAt.Add(time.Minute+time.Duration(i)*5*time.Second), slog.Default())
	}
	if err := r.guard.Querier().QueryRow(context.Background(), `SELECT count(*) FROM audit_log WHERE type = $1 AND payload->>'change_id' = $2`, EventWriteoffRefused, id).Scan(&n); err != nil || n != 1 {
		t.Fatalf("writeoff.refused records: %d %v, want 1", n, err)
	}
}

// VW1b (c): a re-mark signs the operator identities the record names, not a recount under the config of the moment (a rotation or a retirement between
// rounds must not make the mark name other people than the audit chain does).
func TestWriteoffReMarkSignsTheRecordedOperators(t *testing.T) {
	r := newEnvRig(t)
	good := r.woGood()
	id := woID(t, good)
	hash := sha256.Sum256(good.Canonical)
	t0 := r.clock().UTC().Truncate(time.Second)
	recorded := []string{"recorded-a", "recorded-b"}
	if err := r.guard.RecordWriteoffVerdict(context.Background(), id, hash[:], []string{"op-a", "op-b"}, recorded, "", t0, "zone-1"); err != nil {
		t.Fatal(err)
	}
	src := &fakeWoSource{pending: []PendingChange{{ID: id, Envelope: good}}, marks: map[string]string{}}
	if _, err := VerifyPendingWriteoffs(context.Background(), src, r.guard, r.cfg, testVerdictSigner(t), t0.Add(10*time.Second), slog.Default()); err != nil {
		t.Fatal(err)
	}
	m := src.signed[id]
	if src.marks[id] != "ok" || strings.Join(m.Operators, ",") != strings.Join(recorded, ",") || !m.VerifiedAt.Equal(t0) {
		t.Fatalf("the re-mark: %s operators %v at %v, want the recorded %v at %v", src.marks[id], m.Operators, m.VerifiedAt, recorded, t0)
	}
	var n int
	if err := r.guard.Querier().QueryRow(context.Background(), `SELECT count(*) FROM audit_log WHERE type = $1 AND payload->>'change_id' = $2`, EventWriteoffVerified, id).Scan(&n); err != nil || n != 1 {
		t.Fatalf("records: %d %v, want 1 (no new record on a re-mark)", n, err)
	}
	// the lookup uses the partial index
	var idx int
	if err := r.guard.Querier().QueryRow(context.Background(), `SELECT count(*) FROM pg_indexes WHERE indexname = 'audit_log_writeoff_verdict'`).Scan(&idx); err != nil || idx != 1 {
		t.Fatalf("index audit_log_writeoff_verdict: %d %v", idx, err)
	}
}
