package console

import (
	"context"
	"encoding/json"
	"fmt"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ws4charlie/quorum-vault/internal/auth"
	"github.com/ws4charlie/quorum-vault/internal/auth/authtest"
	"github.com/ws4charlie/quorum-vault/internal/change"
	"github.com/ws4charlie/quorum-vault/internal/console/zoneread"
	"github.com/ws4charlie/quorum-vault/internal/db/dbtest"
)

func zoneRig(t *testing.T, now func() time.Time) (*rig, *pgxpool.Pool) {
	t.Helper()
	pool := dbtest.New(t)
	is := authtest.New(tIss, tAud)
	cauth, err := NewAuthenticator(is.Config(), auth.Test)
	if err != nil {
		t.Fatal(err)
	}
	a, err := New(Config{Org: tOrg, ApprovalOrigin: tApproval, Limits: Limits{ReadsPerMin: 100000, WritesPerMin: 10}}, Deps{Authn: cauth, Pool: pool, ChainID: chain, Now: now,
		Wallets: WalletsConfig{Assets: map[string]WalletAsset{"USDC": {Asset: chain + "/erc20:" + token1, Decimals: 6}}}})
	if err != nil {
		t.Fatal(err)
	}
	return &rig{is: is, api: a, h: a.Handler()}, pool
}

// zoneRow1 inserts a report whose heartbeat is age seconds old by the database's clock (the clock "up" is decided by).
func zoneRow1(t *testing.T, pool *pgxpool.Pool, name string, age float64, version *int, gate string) {
	t.Helper()
	var v any
	if version != nil {
		v = *version
	}
	var gs any
	if gate != "" {
		gs = gate
	}
	if _, err := pool.Exec(context.Background(), `INSERT INTO zone_status (name, heartbeat, setting_version, approver_seq, keyset_seq, gate_setting) VALUES ($1, now() - make_interval(secs => $2), $3, 4, 5, $4::jsonb)`, name, age, v, gs); err != nil {
		t.Fatal(err)
	}
}

func ip(n int) *int { return &n }

func (g *rig) health(t *testing.T) healthResponse {
	t.Helper()
	w := g.get(g.h, "/console/v1/health", g.consoleToken("v", viewer, nil))
	if w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	var h healthResponse
	if err := json.Unmarshal(w.Body.Bytes(), &h); err != nil {
		t.Fatal(err)
	}
	return h
}

const gateJSON = `{"version":%d,"audience":"aud-1","skew_seconds":30,"max_ttl_seconds":600,"keys":[{"kid":"k1","public_key":"AAAA","not_before":0,"not_after":0}],
	"wallets":[{"wallet_id":"` + wallet1 + `","partition":"qv-us/evm-kind/USDC/hot/omnibus/1","limits":{"USDC":{"per_payment":"1000000","per_hour":"5000000","per_day":"20000000"}}}],"signers":["op1","op2"]}`

func gj(v int) string { return strings.Replace(gateJSON, "%d", string(rune('0'+v)), 1) }

// Guard: the zone is up while the gateway's heartbeat is younger than 60 s by the database's clock: 59 s is up, 61 s is down; a checker that never reported is
// down with null fields. The exact boundary is the row's Up.
func TestZoneHeartbeatBoundary(t *testing.T) {
	for age, up := range map[time.Duration]bool{0: true, 59*time.Second + 999*time.Millisecond: true, 60 * time.Second: false, 61 * time.Second: false} {
		if got := (zoneread.Row{Age: age}).Up(); got != up {
			t.Errorf("age %s: up %v, want %v", age, got, up)
		}
	}
	g, pool := zoneRig(t, nil)
	h := g.health(t)
	if h.SigningZone == nil || h.SigningZone.Up || h.SigningZone.LastSeen != nil || len(h.SigningZone.Cosigners) != 2 || h.GuardsSettingVersion == nil || h.GuardsSettingVersion.Consistent {
		t.Fatalf("nobody reported: %+v %+v", h.SigningZone, h.GuardsSettingVersion)
	}
	zoneRow1(t, pool, "gateway", 59, ip(3), gj(3))
	zoneRow1(t, pool, "cosigner-b", 61, ip(3), gj(3))
	zoneRow1(t, pool, "cosigner-c", 600, ip(3), "")
	z := g.health(t).SigningZone
	if !z.Up || !z.Gateway.Up || z.LastSeen == nil {
		t.Errorf("59 s: %+v", z)
	}
	if z.Cosigners[0].Name != "cosigner-b" || z.Cosigners[0].Up || z.Cosigners[1].Name != "cosigner-c" || z.Cosigners[1].Up {
		t.Errorf("61 s and 600 s are down: %+v", z.Cosigners)
	}
	if z.Gateway.ApproverSeq == nil || *z.Gateway.ApproverSeq != 4 || z.Gateway.KeysetSeq == nil || *z.Gateway.KeysetSeq != 5 {
		t.Errorf("gateway seqs: %+v", z.Gateway)
	}
	if _, err := pool.Exec(context.Background(), `UPDATE zone_status SET heartbeat = now() - interval '61 seconds' WHERE name = 'gateway'`); err != nil {
		t.Fatal(err)
	}
	if g.health(t).SigningZone.Up {
		t.Error("a heartbeat of 61 s counts as up")
	}
}

// Guard: the read-only views show the GATEWAY's setting (the cosigners' rows are worker-writable, so the lowest checker no longer decides), and `consistent` is false, with each checker's
// version shown, on a mismatch, a missing report or a checker that is not up.
func TestZoneSettingViewIsTheGatewaysAndFlagsDisagreement(t *testing.T) {
	g, pool := zoneRig(t, nil)
	zoneRow1(t, pool, "gateway", 1, ip(3), gj(3))
	zoneRow1(t, pool, "cosigner-b", 1, ip(2), gj(2))
	h := g.health(t)
	gv := h.GuardsSettingVersion
	if gv.Gateway == nil || *gv.Gateway != 3 || gv.CosignerB == nil || *gv.CosignerB != 2 || gv.CosignerC != nil || gv.Consistent {
		t.Errorf("guards: %+v", gv)
	}
	w := g.get(g.h, "/console/v1/gate-settings", g.consoleToken("v", viewer, nil))
	var gs gateSettingView
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &gs) != nil {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if gs.Version != 3 || gs.Consistent || gs.Audience != "aud-1" || gs.MaxTTLSeconds != 600 || len(gs.Keys) != 1 || strings.Join(gs.Signers, ",") != "op1,op2" || len(gs.Wallets) != 1 || len(gs.Checkers) != 3 {
		t.Errorf("setting: %+v", gs)
	}
	// every checker up and on the same version: consistent
	zoneRow1(t, pool, "cosigner-c", 1, ip(3), gj(3))
	if _, err := pool.Exec(context.Background(), `UPDATE zone_status SET setting_version = 3, gate_setting = $1::jsonb WHERE name = 'cosigner-b'`, gj(3)); err != nil {
		t.Fatal(err)
	}
	if h = g.health(t); !h.GuardsSettingVersion.Consistent {
		t.Errorf("all on 3: %+v", h.GuardsSettingVersion)
	}
	w = g.get(g.h, "/console/v1/gate-settings", g.consoleToken("v", viewer, nil))
	_ = json.Unmarshal(w.Body.Bytes(), &gs)
	if gs.Version != 3 || !gs.Consistent {
		t.Errorf("all on 3: %+v", gs)
	}
	// a checker that went quiet: its (older) version is shown, it does not decide the version in force, and the three no longer count as consistent
	if _, err := pool.Exec(context.Background(), `UPDATE zone_status SET heartbeat = now() - interval '5 minutes', setting_version = 1 WHERE name = 'cosigner-c'`); err != nil {
		t.Fatal(err)
	}
	h = g.health(t)
	if h.GuardsSettingVersion.Consistent || h.GuardsSettingVersion.CosignerC == nil || *h.GuardsSettingVersion.CosignerC != 1 {
		t.Errorf("a stale checker: %+v", h.GuardsSettingVersion)
	}
	w = g.get(g.h, "/console/v1/gate-settings", g.consoleToken("v", viewer, nil))
	_ = json.Unmarshal(w.Body.Bytes(), &gs)
	if gs.Version != 3 || gs.Consistent {
		t.Errorf("the stale checker decided or the zone looks consistent: %+v", gs)
	}
	// nothing live: 503, not the stale value
	if _, err := pool.Exec(context.Background(), `UPDATE zone_status SET heartbeat = now() - interval '5 minutes'`); err != nil {
		t.Fatal(err)
	}
	wantError(t, g.get(g.h, "/console/v1/gate-settings", g.consoleToken("v", viewer, nil)), 503, CodeUnavailable)
	wantError(t, g.get(g.h, "/console/v1/gate-settings/"+wallet1, g.consoleToken("v", viewer, nil)), 503, CodeUnavailable)
}

func TestGateSettingsBeforeAnyReportAndRoles(t *testing.T) {
	g, _ := zoneRig(t, nil)
	wantError(t, g.get(g.h, "/console/v1/gate-settings", g.consoleToken("v", viewer, nil)), 404, CodeNotFound)
	wantError(t, g.get(g.h, "/console/v1/gate-settings/"+wallet1, g.consoleToken("v", viewer, nil)), 404, CodeNotFound)
	wantError(t, g.get(g.h, "/console/v1/gate-settings/nope", g.consoleToken("v", viewer, nil)), 400, CodeInvalidRequest)
	for _, p := range []string{"/console/v1/gate-settings", "/console/v1/gate-settings/" + wallet1} {
		wantError(t, g.get(g.h, p, g.consoleToken("u", []string{"operator"}, nil)), 403, CodeForbidden)
		wantError(t, g.get(g.h, p, ""), 401, CodeUnauthorized)
		for _, r := range []string{"console-viewer", "console-operator", "console-approver", "console-admin"} {
			if w := g.get(g.h, p, g.consoleToken("u", []string{r}, nil)); w.Code != 404 { // allowed, and nothing reported
				t.Errorf("%s %s: %d", r, p, w.Code)
			}
		}
	}
}

// The wallet's limits come from the setting in force, and usage from the core's own gate.request rows: signed ones only, the last hour and the last day,
// chained and pending, for this wallet.
func TestGateWalletLimitsAndUsage(t *testing.T) {
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	g, pool := zoneRig(t, func() time.Time { return now })
	zoneRow1(t, pool, "gateway", 1, ip(3), gj(3))
	mk := func(n int, mut func(*ev)) ev {
		e := ev{n: n, wallet: wallet1, kid: "k1", outcome: "signed", amount: "100", asset: token1, payee: payee1, at: now.Add(-30 * time.Minute)}
		if mut != nil {
			mut(&e)
		}
		return e
	}
	addChained(t, pool, mk(1, nil), "gate.request")                                                               // 100 in the hour
	addChained(t, pool, mk(2, func(e *ev) { e.at = now.Add(-5 * time.Hour); e.amount = "1000" }), "gate.request") // in the day, not the hour
	addChained(t, pool, mk(3, func(e *ev) { e.at = now.Add(-25 * time.Hour); e.amount = "7" }), "gate.request")   // too old
	addChained(t, pool, mk(4, func(e *ev) { e.outcome, e.code = "refused", "limit_exceeded" }), "gate.request")   // refused: not usage
	addChained(t, pool, mk(5, func(e *ev) { e.wallet = wallet2 }), "gate.request")                                // another wallet
	addChained(t, pool, mk(6, func(e *ev) { e.asset = "native"; e.amount = "9" }), "gate.request")                // another asset
	addPending(t, pool, mk(7, func(e *ev) { e.amount = "10" }))                                                   // pending, in the hour
	w := g.get(g.h, "/console/v1/gate-settings/"+wallet1, g.consoleToken("v", viewer, nil))
	var ws gateWalletSetting
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &ws) != nil {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if ws.WalletID != wallet1 || ws.Partition != "qv-us/evm-kind/USDC/hot/omnibus/1" || ws.Version != 3 || len(ws.Limits) != 1 {
		t.Fatalf("wallet: %+v", ws)
	}
	l := ws.Limits[0]
	if l.Symbol != "USDC" || l.PerPayment.Amount != "1000000" || l.PerHour.Amount != "5000000" || l.PerDay.Amount != "20000000" || l.PerDay.Asset != chain+"/erc20:"+token1 ||
		l.PerDay.Decimals == nil || *l.PerDay.Decimals != 6 {
		t.Errorf("limits: %+v", l)
	}
	if l.UsedHour.Amount != "110" || l.UsedDay.Amount != "1110" {
		t.Errorf("usage: hour %s day %s, want 110 and 1110", l.UsedHour.Amount, l.UsedDay.Amount)
	}
	wantError(t, g.get(g.h, "/console/v1/gate-settings/"+wallet2, g.consoleToken("v", viewer, nil)), 404, CodeNotFound) // not Gate-governed
}

// Guard: the core never decides from zone_status. Three things are checked over every non-test Go source of the repository:
//   - the table is named only by the console's reader (internal/console/zoneread), the zone's own writer (internal/gateway/zonestatus.go) and the worker's reader of
//     the cosigners' topics (internal/zonestatus);
//   - zoneread is imported by the console's own package alone (its handlers), and internal/zonestatus by cmd/qv-worker alone.
//
// This is a convention that the code follows, not enforcement: the core's database role may SELECT the table (the console runs in the core's process), so a change
// that read it elsewhere would work at run time. This test is what stops it from merging.
func TestOnlyConsoleHandlersReadZoneStatus(t *testing.T) {
	root := "../.."
	nameAllowed := func(rel string) bool {
		return strings.HasPrefix(rel, "internal/console/zoneread/") || strings.HasPrefix(rel, "internal/zonestatus/") || rel == "internal/gateway/zonestatus.go"
	}
	// importer -> who may import it (a directory prefix, or an exact file)
	importRules := map[string]func(rel string) bool{
		// the console's handlers, and the one flow step that proposes the NEXT setting from the one in force (V13b gate_onboarding: it only writes a proposal that two operators approve and
		// the signing zone verifies; nothing is decided from what it reads)
		"/internal/console/zoneread": func(rel string) bool {
			return filepath.ToSlash(filepath.Dir(rel)) == "internal/console" || rel == "internal/consoleflows/gateonboarding.go"
		},
		"/internal/zonestatus": func(rel string) bool { return rel == "cmd/qv-worker/main.go" },
	}
	var hits, bad []string
	found := 0
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", ".deps", "node_modules", ".claude", "vendor", "migrations", "ci":
				return fs.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		f, err := parser.ParseFile(token.NewFileSet(), p, b, parser.ImportsOnly)
		if err != nil {
			return nil
		}
		found++
		if !nameAllowed(rel) && strings.Contains(string(b), "zone_status") {
			hits = append(hits, rel)
		}
		for _, im := range f.Imports {
			path := strings.Trim(im.Path.Value, `"`)
			for suffix, ok := range importRules {
				if strings.HasSuffix(path, suffix) && !strings.HasPrefix(rel, strings.TrimPrefix(suffix, "/")+"/") && !ok(rel) {
					bad = append(bad, rel+" imports "+path)
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if found < 100 {
		t.Fatalf("only %d Go files found: the scan did not walk the repository", found)
	}
	if len(hits) != 0 {
		t.Errorf("these files name zone_status; only the console's reader, the zone's writer and the worker's reader may: %v", hits)
	}
	if len(bad) != 0 {
		t.Errorf("only the console may import zoneread and only cmd/qv-worker internal/zonestatus: %v", bad)
	}
}

// Guard (V13b fix2): a planted cosigner row (the worker may write those) changes neither the draft nor the settings views: the base is the core's record confirmed by the gateway; when the
// gateway disagrees with the record the draft says so (base_confirmed false) and shows the gateway's setting, never a cosigner's.
func TestPlantedCosignerRowDoesNotChangeTheDraftOrTheViews(t *testing.T) {
	g, pool := zoneRig(t, nil)
	zoneRow1(t, pool, "gateway", 1, ip(3), gj(3))
	zoneRow1(t, pool, "cosigner-b", 1, ip(3), gj(3))
	zoneRow1(t, pool, "cosigner-c", 1, ip(3), gj(3))
	tok := g.consoleToken("v", viewer, nil)
	draft := func() gateDraft {
		w := g.get(g.h, "/console/v1/gate-settings/draft", tok)
		var d gateDraft
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &d) != nil {
			t.Fatalf("draft: %d %s", w.Code, w.Body)
		}
		return d
	}
	before := draft()
	if before.Version != 3 || !before.BaseConfirmed || len(before.Setting.Wallets) != 1 {
		t.Fatalf("the draft: %+v", before)
	}
	// planted: a low-version cosigner with an empty setting
	empty := `{"version":1,"audience":"evil","keys":[],"wallets":[],"signers":[]}`
	if _, err := pool.Exec(context.Background(), `UPDATE zone_status SET setting_version = 1, gate_setting = $1::jsonb WHERE name = 'cosigner-b'`, empty); err != nil {
		t.Fatal(err)
	}
	after := draft()
	if after.Version != 3 || after.Setting.Audience != before.Setting.Audience || len(after.Setting.Wallets) != 1 || !after.BaseConfirmed {
		t.Errorf("a planted cosigner row changed the draft: %+v", after)
	}
	w := g.get(g.h, "/console/v1/gate-settings", tok)
	var gs gateSettingView
	json.Unmarshal(w.Body.Bytes(), &gs)
	if gs.Version != 3 || gs.Audience != before.Setting.Audience || len(gs.Wallets) != 1 || gs.Consistent {
		t.Errorf("a planted cosigner row changed the settings view (or hid its disagreement): %+v", gs)
	}
	// a change applied by the core at version 2 while the gateway reports 3: the base is unconfirmed, the gateway's setting is shown
	if _, err := pool.Exec(context.Background(), `UPDATE zone_status SET setting_version = 3, gate_setting = $1::jsonb WHERE name = 'cosigner-b'`, gj(3)); err != nil {
		t.Fatal(err)
	}
	insertAppliedGateChange(t, pool, 2)
	d := draft()
	if d.BaseConfirmed || d.BaseNote == "" || d.Version != 3 || len(d.Setting.Wallets) != 1 {
		t.Errorf("the gateway disagrees with the last applied change: %+v", d)
	}
}

// insertAppliedGateChange makes a gate_setting change of the given version that is `applied`, as the owner (the state machine and the zone's marker are bypassed on purpose: the test is of the reader).
func insertAppliedGateChange(t *testing.T, pool *pgxpool.Pool, version int) {
	t.Helper()
	ctx := context.Background()
	id := "00000000-0000-4000-8000-0000000000d1"
	now := time.Now().Truncate(time.Second)
	payload := fmt.Sprintf(`{"version":%d,"setting":{"audience":"aud-1","wallets":[]}}`, version)
	canon, err := change.Canonical(change.Header{ID: id, Org: "o", Kind: "gate_setting", RequestedBy: "r", CreatedAt: now, ExpiresAt: now.Add(time.Hour)}, []byte(payload))
	if err != nil {
		t.Fatal(err)
	}
	h := change.Hash(canon)
	for _, q := range []string{
		fmt.Sprintf(`INSERT INTO change_requests (id, org, kind, payload, canonical, hash, requested_by, created_at, expires_at, idempotency_key, request_hash)
			VALUES ('%s', 'o', 'gate_setting', '%s', decode('%x', 'hex'), decode('%x', 'hex'), 'r', to_timestamp(%d), to_timestamp(%d), 'k', '\x02')`, id, payload, canon, h[:], now.Unix(), now.Add(time.Hour).Unix()),
		`ALTER TABLE change_requests DISABLE TRIGGER USER`,
		`UPDATE change_requests SET status = 'applied' WHERE id = '` + id + `'`,
		`ALTER TABLE change_requests ENABLE TRIGGER USER`,
	} {
		if _, err := pool.Exec(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
}
