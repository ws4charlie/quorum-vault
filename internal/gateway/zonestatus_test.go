package gateway

import (
	"context"
	"encoding/json"
	"log/slog"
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

type capturePub struct {
	topic, key string
	payload    []byte
	n          int
}

func (c *capturePub) PublishStatus(_ context.Context, topic, key string, payload []byte) error {
	c.topic, c.key, c.payload = topic, key, payload
	c.n++
	return nil
}

// The cosigner's reporter publishes its own report on its own topic, keyed by its name, and refuses any name that is not a cosigner's.
func TestCosignerStatusIsPublishedOnItsOwnTopic(t *testing.T) {
	z := newGateZone(t, 84532)
	z.govern()
	pub := &capturePub{}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- RunZoneStatusPublisher(ctx, pub, z.cosGuard, z.cfg, "cosigner-b", time.Hour, slog.New(slog.DiscardHandler))
	}()
	deadline := time.Now().Add(5 * time.Second)
	for pub.n == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done
	var st ZoneStatus
	if pub.topic != "qv.zone.status.cosigner-b" || pub.key != "cosigner-b" || json.Unmarshal(pub.payload, &st) != nil || st.Name != "cosigner-b" || st.SettingVersion == nil || *st.SettingVersion != 1 {
		t.Fatalf("published %q %q %s", pub.topic, pub.key, pub.payload)
	}
	for _, bad := range []string{"gateway", "cosigner-d", ""} {
		if err := RunZoneStatusPublisher(context.Background(), pub, z.cosGuard, z.cfg, bad, time.Second, slog.New(slog.DiscardHandler)); err == nil {
			t.Errorf("%q accepted as a cosigner name", bad)
		}
	}
}
