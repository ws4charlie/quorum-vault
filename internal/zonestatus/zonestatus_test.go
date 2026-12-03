package zonestatus

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/ws4charlie/quorum-vault/internal/db/dbtest"
	"github.com/ws4charlie/quorum-vault/internal/gateway"
)

var t0 = time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

func msg(name string, at time.Time, version int64) []byte {
	v := version
	gs, _ := json.Marshal(gateway.PublicGateSetting{Version: version, Audience: "aud", Keys: []gateway.PublicGateKey{}, Wallets: []gateway.PublicGateWallet{}, Signers: []string{"op1"}})
	b, _ := json.Marshal(gateway.ZoneStatus{Name: name, At: at, SettingVersion: &v, ApproverSeq: &v, KeysetSeq: &v, GateSetting: gs})
	return b
}

// Guard: a message whose name is not its topic's checker is dropped (the topic says who wrote it), and so is one that is too old, too far ahead, unknown or
// not a report.
func TestParseDropsWhatIsNotTheTopicsChecker(t *testing.T) {
	bTopic, cTopic := gateway.ZoneStatusTopic("cosigner-b"), gateway.ZoneStatusTopic("cosigner-c")
	if st, err := Parse(bTopic, msg("cosigner-b", t0, 3), t0.Add(time.Second)); err != nil || st.Name != "cosigner-b" || *st.SettingVersion != 3 {
		t.Fatalf("a good one: %+v %v", st, err)
	}
	for name, c := range map[string]struct {
		topic string
		value []byte
		now   time.Time
	}{
		"c's report on b's topic":   {bTopic, msg("cosigner-c", t0, 3), t0},
		"the gateway's name":        {bTopic, msg("gateway", t0, 3), t0},
		"b's report on c's topic":   {cTopic, msg("cosigner-b", t0, 3), t0},
		"too old":                   {bTopic, msg("cosigner-b", t0, 3), t0.Add(MaxAge + time.Second)},
		"too far ahead":             {bTopic, msg("cosigner-b", t0, 3), t0.Add(-MaxAhead - time.Second)},
		"an unknown topic":          {"qv.zone.status.gateway", msg("gateway", t0, 3), t0},
		"another topic":             {"qv.withdrawals", msg("cosigner-b", t0, 3), t0},
		"a prefix is not a topic":   {gateway.ZoneStatusTopicPrefix, msg("cosigner-b", t0, 3), t0},
		"not json":                  {bTopic, []byte("hello"), t0},
		"data after the value":      {bTopic, append(msg("cosigner-b", t0, 3), []byte(` {"x":1}`)...), t0},
		"over 64 KB":                {bTopic, append(msg("cosigner-b", t0, 3), make([]byte, MaxMessage)...), t0},
		"a negative version":        {bTopic, []byte(`{"name":"cosigner-b","at":"2026-12-01T10:00:00Z","setting_version":-1}`), t0},
		"a setting that is not one": {bTopic, []byte(`{"name":"cosigner-b","at":"2026-12-01T10:00:00Z","gate_setting":{"private_key":"x"}}`), t0},
	} {
		if _, err := Parse(c.topic, c.value, c.now); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// a top-level field this build does not know is tolerated (a rolling upgrade), and is not stored
	if st, err := Parse(bTopic, []byte(`{"name":"cosigner-b","at":"2026-12-01T10:00:00Z","new_field":"x","setting_version":2}`), t0); err != nil || *st.SettingVersion != 2 {
		t.Errorf("an unknown top-level field: %+v %v", st, err)
	}
	// a field the public setting does not have is refused, so nothing else rides along into the table
	withExtra := []byte(`{"name":"cosigner-b","at":"2026-12-01T10:00:00Z","gate_setting":{"version":1,"audience":"a","skew_seconds":1,"max_ttl_seconds":2,"keys":[],"wallets":[],"signers":[],"extra":"x"}}`)
	if _, err := Parse(bTopic, withExtra, t0); err == nil {
		t.Error("a setting with an extra field was accepted")
	}
}

func settingWith(mut func(*gateway.PublicGateSetting)) []byte {
	p := gateway.PublicGateSetting{Version: 1, Audience: "aud", Keys: []gateway.PublicGateKey{}, Wallets: []gateway.PublicGateWallet{}, Signers: []string{"op1"}}
	mut(&p)
	gs, _ := json.Marshal(p)
	b, _ := json.Marshal(gateway.ZoneStatus{Name: "cosigner-b", At: t0, GateSetting: gs})
	return b
}

// Guard: the counts and forms of the public setting are limited: keys, wallets, limits per wallet, signers, text length, and every limit amount is whole base units.
func TestParseLimitsTheSetting(t *testing.T) {
	b := gateway.ZoneStatusTopic("cosigner-b")
	okLimits := map[string]gateway.PublicGateLimit{"USDC": {PerPayment: "1", PerHour: "2", PerDay: "3"}}
	if _, err := Parse(b, settingWith(func(p *gateway.PublicGateSetting) {
		p.Wallets = []gateway.PublicGateWallet{{WalletID: "w", Partition: "p", Limits: okLimits}}
	}), t0); err != nil {
		t.Fatalf("a good setting: %v", err)
	}
	many := func(n int) []gateway.PublicGateKey { return make([]gateway.PublicGateKey, n) }
	for name, mut := range map[string]func(*gateway.PublicGateSetting){
		"too many keys":    func(p *gateway.PublicGateSetting) { p.Keys = many(MaxKeys + 1) },
		"too many wallets": func(p *gateway.PublicGateSetting) { p.Wallets = make([]gateway.PublicGateWallet, MaxWallets+1) },
		"too many signers": func(p *gateway.PublicGateSetting) { p.Signers = make([]string, MaxSigners+1) },
		"too many limits": func(p *gateway.PublicGateSetting) {
			l := map[string]gateway.PublicGateLimit{}
			for i := 0; i <= MaxLimitsPerWallet; i++ {
				l[fmt.Sprint("A", i)] = gateway.PublicGateLimit{PerPayment: "1", PerHour: "1", PerDay: "1"}
			}
			p.Wallets = []gateway.PublicGateWallet{{WalletID: "w", Partition: "p", Limits: l}}
		},
		"a long audience":    func(p *gateway.PublicGateSetting) { p.Audience = strings.Repeat("a", 300) },
		"a negative version": func(p *gateway.PublicGateSetting) { p.Version = -1 },
		"a limit that is not digits": func(p *gateway.PublicGateSetting) {
			p.Wallets = []gateway.PublicGateWallet{{WalletID: "w", Partition: "p", Limits: map[string]gateway.PublicGateLimit{"USDC": {PerPayment: "1e6", PerHour: "2", PerDay: "3"}}}}
		},
		"a negative limit": func(p *gateway.PublicGateSetting) {
			p.Wallets = []gateway.PublicGateWallet{{WalletID: "w", Partition: "p", Limits: map[string]gateway.PublicGateLimit{"USDC": {PerPayment: "1", PerHour: "-2", PerDay: "3"}}}}
		},
		"an empty limit": func(p *gateway.PublicGateSetting) {
			p.Wallets = []gateway.PublicGateWallet{{WalletID: "w", Partition: "p", Limits: map[string]gateway.PublicGateLimit{"USDC": {PerPayment: "", PerHour: "2", PerDay: "3"}}}}
		},
		"a 79-digit limit": func(p *gateway.PublicGateSetting) {
			p.Wallets = []gateway.PublicGateWallet{{WalletID: "w", Partition: "p", Limits: map[string]gateway.PublicGateLimit{"USDC": {PerPayment: strings.Repeat("9", 79), PerHour: "2", PerDay: "3"}}}}
		},
	} {
		if _, err := Parse(b, settingWith(mut), t0); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// Guard: the stored heartbeat is the database's time at receipt, whatever the cosigner's clock says: a report stamped 5 minutes ago or ahead (but inside the
// accepted window), and a clock that steps back between two reports, all leave the cosigner "up" as long as reports arrive.
func TestStoredHeartbeatIsTheDatabasesNotTheCheckers(t *testing.T) {
	pool := dbtest.New(t)
	ctx := context.Background()
	log := slog.New(slog.DiscardHandler)
	b := gateway.ZoneStatusTopic("cosigner-b")
	age := func() float64 {
		var a float64
		if err := pool.QueryRow(ctx, `SELECT extract(epoch FROM now() - heartbeat) FROM zone_status WHERE name = 'cosigner-b'`).Scan(&a); err != nil {
			t.Fatal(err)
		}
		return a
	}
	now := time.Now()
	for name, at := range map[string]time.Time{"on time": now, "a minute behind": now.Add(-MaxAge + 10*time.Second), "30 s ahead": now.Add(MaxAhead - 30*time.Second),
		"a clock stepped back": now.Add(-90 * time.Second)} {
		if _, err := pool.Exec(ctx, `DELETE FROM zone_status`); err != nil {
			t.Fatal(err)
		}
		if err := Handle(ctx, pool, b, msg("cosigner-b", at, 3), now, log); err != nil {
			t.Fatal(err)
		}
		if a := age(); a < 0 || a > 5 {
			t.Errorf("%s: the stored heartbeat is %.1f s old, want about 0 (the database's time at receipt)", name, a)
		}
	}
	// a report outside the window is dropped: nothing is stored, so a replay never looks alive
	if _, err := pool.Exec(ctx, `DELETE FROM zone_status`); err != nil {
		t.Fatal(err)
	}
	if err := Handle(ctx, pool, b, msg("cosigner-b", now.Add(-10*time.Minute), 3), now, log); err != nil {
		t.Fatal(err)
	}
	var n int
	_ = pool.QueryRow(ctx, `SELECT count(*) FROM zone_status`).Scan(&n)
	if n != 0 {
		t.Errorf("a 10-minute-old report was stored")
	}
}

// The reader stores cosigner rows; a message of the wrong name is dropped and nothing is stored; the latest report is what is kept.
func TestHandleStoresTheLatestReport(t *testing.T) {
	pool := dbtest.New(t)
	ctx := context.Background()
	log := slog.New(slog.DiscardHandler)
	b := gateway.ZoneStatusTopic("cosigner-b")
	now := time.Now()
	if err := Handle(ctx, pool, b, msg("cosigner-b", now, 4), now, log); err != nil {
		t.Fatal(err)
	}
	if err := Handle(ctx, pool, b, msg("cosigner-c", now, 9), now, log); err != nil { // dropped, not an error
		t.Fatal(err)
	}
	if err := Handle(ctx, pool, gateway.ZoneStatusTopic("cosigner-c"), msg("gateway", now, 9), now, log); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM zone_status`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("%d rows after one good and two dropped messages (%v)", n, err)
	}
	if err := Handle(ctx, pool, b, msg("cosigner-b", now, 5), now, log); err != nil {
		t.Fatal(err)
	}
	var v int64
	var gs string
	if err := pool.QueryRow(ctx, `SELECT setting_version, gate_setting::text FROM zone_status WHERE name = 'cosigner-b'`).Scan(&v, &gs); err != nil {
		t.Fatal(err)
	}
	if v != 5 || !strings.Contains(gs, `"version": 5`) {
		t.Errorf("stored: version %d setting %s", v, gs)
	}
}
