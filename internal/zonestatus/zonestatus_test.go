package zonestatus

import (
	"context"
	"encoding/json"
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
		"an unknown field":          {bTopic, []byte(`{"name":"cosigner-b","at":"2026-12-01T10:00:00Z","secret":"x"}`), t0},
		"a negative version":        {bTopic, []byte(`{"name":"cosigner-b","at":"2026-12-01T10:00:00Z","setting_version":-1}`), t0},
		"a setting that is not one": {bTopic, []byte(`{"name":"cosigner-b","at":"2026-12-01T10:00:00Z","gate_setting":{"private_key":"x"}}`), t0},
	} {
		if _, err := Parse(c.topic, c.value, c.now); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// a field the public setting does not have is refused, so nothing else rides along into the table
	withExtra := []byte(`{"name":"cosigner-b","at":"2026-12-01T10:00:00Z","gate_setting":{"version":1,"audience":"a","skew_seconds":1,"max_ttl_seconds":2,"keys":[],"wallets":[],"signers":[],"extra":"x"}}`)
	if _, err := Parse(bTopic, withExtra, t0); err == nil {
		t.Error("a setting with an extra field was accepted")
	}
}

// The reader stores cosigner rows; a message of the wrong name is dropped and nothing is stored; an older heartbeat never replaces a newer one.
func TestHandleStoresAndNeverGoesBackward(t *testing.T) {
	pool := dbtest.New(t)
	ctx := context.Background()
	log := slog.New(slog.DiscardHandler)
	b := gateway.ZoneStatusTopic("cosigner-b")
	if err := Handle(ctx, pool, b, msg("cosigner-b", t0, 4), t0, log); err != nil {
		t.Fatal(err)
	}
	if err := Handle(ctx, pool, b, msg("cosigner-c", t0, 9), t0, log); err != nil { // dropped, not an error
		t.Fatal(err)
	}
	if err := Handle(ctx, pool, gateway.ZoneStatusTopic("cosigner-c"), msg("gateway", t0, 9), t0, log); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM zone_status`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("%d rows after one good and two dropped messages (%v)", n, err)
	}
	// a newer heartbeat replaces; an older one (a delayed message) does not
	if err := Handle(ctx, pool, b, msg("cosigner-b", t0.Add(30*time.Second), 5), t0.Add(30*time.Second), log); err != nil {
		t.Fatal(err)
	}
	if err := Handle(ctx, pool, b, msg("cosigner-b", t0.Add(15*time.Second), 99), t0.Add(31*time.Second), log); err != nil {
		t.Fatal(err)
	}
	var v int64
	var beat time.Time
	var gs string
	if err := pool.QueryRow(ctx, `SELECT setting_version, heartbeat, gate_setting::text FROM zone_status WHERE name = 'cosigner-b'`).Scan(&v, &beat, &gs); err != nil {
		t.Fatal(err)
	}
	if v != 5 || !beat.Equal(t0.Add(30*time.Second)) || !strings.Contains(gs, `"version": 5`) {
		t.Errorf("stored: version %d beat %s setting %s", v, beat, gs)
	}
}
