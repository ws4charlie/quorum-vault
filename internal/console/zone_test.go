package console

import (
	"context"
	"encoding/json"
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
	a, err := New(Config{Org: tOrg, Limits: Limits{ReadsPerMin: 100000, WritesPerMin: 10}}, Deps{Authn: cauth, Pool: pool, ChainID: chain, Now: now,
		Wallets: WalletsConfig{Assets: map[string]WalletAsset{"USDC": {Asset: chain + "/erc20:" + token1, Decimals: 6}}}})
	if err != nil {
		t.Fatal(err)
	}
	return &rig{is: is, api: a, h: a.Handler()}, pool
}

func zoneRow1(t *testing.T, pool *pgxpool.Pool, name string, beat time.Time, version *int, gate string) {
	t.Helper()
	var v any
	if version != nil {
		v = *version
	}
	var gs any
	if gate != "" {
		gs = gate
	}
	if _, err := pool.Exec(context.Background(), `INSERT INTO zone_status (name, heartbeat, setting_version, approver_seq, keyset_seq, gate_setting) VALUES ($1, $2, $3, 4, 5, $4::jsonb)`, name, beat, v, gs); err != nil {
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

// Guard: the zone is up while the gateway's heartbeat is younger than 60 s: 59 s is up, 60 s is down; a checker that never reported is down with null fields.
func TestZoneHeartbeatBoundary(t *testing.T) {
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	g, pool := zoneRig(t, func() time.Time { return now })
	h := g.health(t)
	if h.SigningZone == nil || h.SigningZone.Up || h.SigningZone.LastSeen != nil || len(h.SigningZone.Cosigners) != 2 || h.GuardsSettingVersion == nil || h.GuardsSettingVersion.Consistent {
		t.Fatalf("nobody reported: %+v %+v", h.SigningZone, h.GuardsSettingVersion)
	}
	zoneRow1(t, pool, "gateway", now.Add(-59*time.Second), ip(3), gj(3))
	zoneRow1(t, pool, "cosigner-b", now.Add(-60*time.Second), ip(3), gj(3))
	zoneRow1(t, pool, "cosigner-c", now.Add(-61*time.Second), ip(3), "")
	h = g.health(t)
	z := h.SigningZone
	if !z.Up || !z.Gateway.Up || z.LastSeen == nil || !z.LastSeen.Equal(now.Add(-59*time.Second)) {
		t.Errorf("59 s: %+v", z)
	}
	if z.Cosigners[0].Name != "cosigner-b" || z.Cosigners[0].Up || z.Cosigners[1].Name != "cosigner-c" || z.Cosigners[1].Up {
		t.Errorf("60 s and 61 s are down: %+v", z.Cosigners)
	}
	if z.Gateway.ApproverSeq == nil || *z.Gateway.ApproverSeq != 4 || z.Gateway.KeysetSeq == nil || *z.Gateway.KeysetSeq != 5 {
		t.Errorf("gateway seqs: %+v", z.Gateway)
	}
	now = now.Add(time.Second) // the gateway's beat is now 60 s old
	if h = g.health(t); h.SigningZone.Up {
		t.Error("a heartbeat of exactly 60 s counts as up")
	}
}

// Guard: the version in force is the lowest across the checkers, and consistent is false on a mismatch (or a missing report).
func TestZoneVersionInForceIsTheLowest(t *testing.T) {
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	g, pool := zoneRig(t, func() time.Time { return now })
	zoneRow1(t, pool, "gateway", now, ip(3), gj(3))
	zoneRow1(t, pool, "cosigner-b", now, ip(2), gj(2))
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
	if gs.Version != 2 || gs.Consistent || gs.Audience != "aud-1" || gs.MaxTTLSeconds != 600 || len(gs.Keys) != 1 || strings.Join(gs.Signers, ",") != "op1,op2" || len(gs.Wallets) != 1 || len(gs.Checkers) != 3 {
		t.Errorf("setting: %+v", gs)
	}
	// every checker on the same version: consistent
	zoneRow1(t, pool, "cosigner-c", now, ip(3), gj(3))
	if _, err := pool.Exec(context.Background(), `UPDATE zone_status SET setting_version = 3, gate_setting = $1::jsonb WHERE name = 'cosigner-b'`, gj(3)); err != nil {
		t.Fatal(err)
	}
	h = g.health(t)
	if !h.GuardsSettingVersion.Consistent {
		t.Errorf("all on 3: %+v", h.GuardsSettingVersion)
	}
	w = g.get(g.h, "/console/v1/gate-settings", g.consoleToken("v", viewer, nil))
	_ = json.Unmarshal(w.Body.Bytes(), &gs)
	if gs.Version != 3 || !gs.Consistent {
		t.Errorf("all on 3: %+v", gs)
	}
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
	zoneRow1(t, pool, "gateway", now, ip(3), gj(3))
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

// Guard: the core never decides from zone_status. Only the console handlers, the zone's own writer and the worker's reader of the cosigners' topics
// (internal/zonestatus, imported by cmd/qv-worker alone) name the table: any other source file that does fails this test, and so does any other importer
// of the reader.
func TestOnlyConsoleHandlersReadZoneStatus(t *testing.T) {
	root := "../.."
	allowed := map[string]bool{"internal/gateway/zonestatus.go": true}
	var hits []string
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
		if strings.HasPrefix(rel, "internal/console/") || strings.HasPrefix(rel, "internal/zonestatus/") || allowed[rel] {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if _, err := parser.ParseFile(token.NewFileSet(), p, b, parser.PackageClauseOnly); err != nil {
			return nil
		}
		if strings.Contains(string(b), "zone_status") {
			hits = append(hits, rel)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(hits) != 0 {
		t.Errorf("these files name zone_status; only the console handlers, the zone's writer and the worker's reader may: %v", hits)
	}
	// the reader package has one importer: the worker's command
	var importers []string
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", ".deps", "node_modules", ".claude", "vendor":
				return fs.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		if strings.HasPrefix(rel, "internal/zonestatus/") {
			return nil
		}
		f, err := parser.ParseFile(token.NewFileSet(), p, nil, parser.ImportsOnly)
		if err != nil {
			return nil
		}
		for _, im := range f.Imports {
			if strings.HasSuffix(strings.Trim(im.Path.Value, `"`), "/internal/zonestatus") && rel != "cmd/qv-worker/main.go" {
				importers = append(importers, rel)
			}
		}
		return nil
	})
	if len(importers) != 0 {
		t.Errorf("only cmd/qv-worker may import the zone status reader: %v", importers)
	}
}
