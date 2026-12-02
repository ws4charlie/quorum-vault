package gateway

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// The report holds what the checker enforces: the versions of its own guard database, and the effective Gate setting as public data. A cosigner on an older
// setting reports the older version; nothing but public data is in the JSON.
func TestZoneStatusReportsWhatTheCheckerHolds(t *testing.T) {
	z := newGateZone(t, 84532)
	ctx := context.Background()
	before := z.guard.ZoneStatus(ctx, z.cfg, "gateway", z.clock())
	if before.SettingVersion == nil || *before.SettingVersion != 0 || before.ApproverSeq == nil || before.KeysetSeq == nil || len(before.GateSetting) == 0 {
		t.Fatalf("no setting yet: %+v", before)
	}
	z.govern()                        // v1 everywhere
	z.apply(z.settingFile(), z.guard) // v2 on the gateway only
	gw := z.guard.ZoneStatus(ctx, z.cfg, "gateway", z.clock())
	cos := z.cosGuard.ZoneStatus(ctx, z.cfg, "cosigner-b", z.clock())
	if *gw.SettingVersion != 2 || *cos.SettingVersion != 1 || cos.Name != "cosigner-b" || !gw.At.Equal(z.clock().UTC()) {
		t.Fatalf("versions: gateway %v cosigner %v", *gw.SettingVersion, *cos.SettingVersion)
	}
	var pub PublicGateSetting
	if err := json.Unmarshal(gw.GateSetting, &pub); err != nil {
		t.Fatal(err)
	}
	if pub.Version != 2 || pub.Audience == "" || pub.MaxTTLSeconds != 600 || pub.SkewSeconds != 30 || len(pub.Keys) != 2 || len(pub.Wallets) != 1 || strings.Join(pub.Signers, ",") != "op1,op2" {
		t.Errorf("public setting: %+v", pub)
	}
	if w := pub.Wallets[0]; w.WalletID != z.wallet || w.Partition != testPartition || w.Limits["USDT"].PerPayment == "" {
		t.Errorf("wallet: %+v", w)
	}
	for _, k := range pub.Keys {
		if k.KID == "" || len(k.PublicKey) != 43 { // 32 bytes in base64url without padding
			t.Errorf("key: %+v", k)
		}
	}
	// only public names are in the JSON: the keys of every object
	var any map[string]any
	_ = json.Unmarshal(gw.GateSetting, &any)
	for k := range any {
		switch k {
		case "version", "audience", "skew_seconds", "max_ttl_seconds", "keys", "wallets", "signers":
		default:
			t.Errorf("unexpected field %q in the public setting", k)
		}
	}
	// the report round-trips as the wire form
	b, _ := json.Marshal(gw)
	var back ZoneStatus
	if json.Unmarshal(b, &back) != nil || *back.SettingVersion != 2 || back.Name != "gateway" {
		t.Errorf("wire form: %s", b)
	}
	_ = time.Second
}
