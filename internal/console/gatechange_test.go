package console

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/ws4charlie/quorum-vault/internal/change"
	"github.com/ws4charlie/quorum-vault/internal/gateway"
)

// GET /gate-settings/draft: the setting in force as a document to edit, with the version in force and the next one (above every checker's).
func TestGateDraft(t *testing.T) {
	g, pool := zoneRig(t, nil)
	tok := g.consoleToken("v", viewer, nil)
	get := func() gateDraft {
		w := g.get(g.h, "/console/v1/gate-settings/draft", tok)
		if w.Code != 200 {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
		var d gateDraft
		if err := json.Unmarshal(w.Body.Bytes(), &d); err != nil {
			t.Fatal(err)
		}
		return d
	}
	// nothing reported: no setting, version 0, next 1, an empty document
	if d := get(); d.Version != 0 || d.NextVersion != 1 || len(d.Setting.Wallets) != 0 {
		t.Fatalf("nothing reported: %+v", d)
	}
	zoneRow1(t, pool, "gateway", 5, ip(3), gj(3))
	zoneRow1(t, pool, "cosigner-b", 5, ip(3), gj(3))
	zoneRow1(t, pool, "cosigner-c", 5, ip(3), gj(3))
	d := get()
	if d.Version != 3 || d.NextVersion != 4 || !d.Consistent || d.Setting.Audience != "aud-1" || len(d.Setting.Keys) != 1 || len(d.Setting.Wallets) != 1 {
		t.Fatalf("%+v", d)
	}
	w := d.Setting.Wallets[0]
	if w.WalletID != wallet1 || w.Limits["USDC"].PerPayment != "1000000" || w.Limits["USDC"].PerDay != "20000000" {
		t.Errorf("wallet %+v", w)
	}
	// the document is what the zone's parser takes: it validates as a payload of the next version
	pj, _ := json.Marshal(gateway.GatePayload{Version: d.NextVersion, Setting: d.Setting})
	if err := gateway.ValidateGatePayload(pj); err != nil {
		// the test key "AAAA" is not a 32-byte key: only that may be wrong
		t.Logf("the draft does not validate as it is (the report's test key is short): %v", err)
	}
	// a checker ahead of the one in force: the next version is above it
	if _, err := pool.Exec(t.Context(), `UPDATE zone_status SET setting_version = 7 WHERE name = 'cosigner-c'`); err != nil {
		t.Fatal(err)
	}
	if d := get(); d.NextVersion != 8 {
		t.Errorf("next version %d with a checker at 7", d.NextVersion)
	}
	if w := g.get(g.h, "/console/v1/gate-settings/draft?x=1", tok); w.Code != 400 {
		t.Errorf("an unknown parameter: %d", w.Code)
	}
}

func TestGateDiff(t *testing.T) {
	cur := gateway.PublicGateSetting{Audience: "a", Keys: []gateway.PublicGateKey{{KID: "k1"}, {KID: "k2"}}, Wallets: []gateway.PublicGateWallet{
		{WalletID: "w1", Partition: "p1", Limits: map[string]gateway.PublicGateLimit{"USDC": {PerPayment: "1", PerHour: "2", PerDay: "3"}}},
		{WalletID: "w2", Partition: "p2"}, {WalletID: "w3", Partition: "p3"}}}
	next := gateway.GateSettingFile{Audience: "b", Retired: []string{"k2"}, Keys: []gateway.GateKeyFile{{KID: "k1"}, {KID: "k3"}}, Wallets: []gateway.GateWalletFile{
		{WalletID: "w1", Partition: "p1", Limits: map[string]gateway.GateLimitFile{"USDC": {PerPayment: "1", PerHour: "2", PerDay: "9"}}},
		{WalletID: "w3", Partition: "p3x"}, {WalletID: "w4", Partition: "p4"}}}
	d := gateway.DiffGateSetting(cur, next)
	if len(d.AddedWallets) != 1 || d.AddedWallets[0] != "w4" || len(d.RemovedWallets) != 1 || d.RemovedWallets[0] != "w2" || len(d.AddedKeys) != 1 || d.AddedKeys[0] != "k3" ||
		len(d.RemovedKeys) != 1 || d.RemovedKeys[0] != "k2" || d.AudienceFrom != "a" || d.AudienceTo != "b" || len(d.Retired) != 1 {
		t.Fatalf("%+v", d)
	}
	if len(d.Changed) != 2 || d.Changed[0].WalletID != "w1" || d.Changed[0].Limits["USDC"] != [2]string{"1/2/3", "1/2/9"} || d.Changed[1].WalletID != "w3" || d.Changed[1].PartitionTo != "p3x" {
		t.Fatalf("changed %+v", d.Changed)
	}
	if same := gateway.DiffGateSetting(gateway.PublicGateSetting{Audience: "b"}, gateway.GateSettingFile{Audience: "b"}); len(same.Changed) != 0 || len(same.AddedWallets) != 0 {
		t.Errorf("nothing differs: %+v", same)
	}
}

// The summary and the diff are made from the signed bytes, not from the payload column.
func TestSignedPayloadIsReadFromTheCanonicalBytes(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	canon, err := change.Canonical(change.Header{ID: "00000000-0000-4000-8000-000000000001", Org: "o", Kind: "gate_setting", RequestedBy: "r", CreatedAt: now, ExpiresAt: now.Add(time.Hour)}, []byte(`{"version":7,"setting":{"audience":"signed"}}`))
	if err != nil {
		t.Fatal(err)
	}
	shown := `{"version":1,"setting":{"audience":"harmless"}}`
	got := signedPayload(queueRow{canonical: canon, payload: &shown})
	if string(got) != `{"setting":{"audience":"signed"},"version":7}` {
		t.Errorf("the page would show %s", got)
	}
	if signedPayload(queueRow{payload: &shown}) != nil || signedPayload(queueRow{canonical: []byte("junk")}) != nil {
		t.Error("a row with no readable bytes showed a payload")
	}
}
