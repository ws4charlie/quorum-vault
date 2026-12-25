package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/ws4charlie/quorum-vault/internal/gatecred"
	"github.com/ws4charlie/quorum-vault/internal/gateway"
)

func TestPauseSetting(t *testing.T) {
	in := gateway.GateSettingFile{Audience: "qv-kind", SkewSeconds: 30, MaxTTLSeconds: 600, Retired: []string{"old"},
		Keys: []gateway.GateKeyFile{{KID: "gate-1", PublicKey: "x"}},
		Wallets: []gateway.GateWalletFile{{WalletID: "w1", Partition: "qv-us/base/USDC/hot/omnibus/1",
			Limits: map[string]gateway.GateLimitFile{"USDC": {PerPayment: "50000", PerHour: "500000", PerDay: "1000000"}}}}}
	// the line as the gateway writes it
	line := func(db string, s gateway.GateSetting) string {
		return fmt.Sprintf("%-12s %s (next version %d)\n", db, s.Describe(), s.Version+1)
	}
	live := gateway.GateSetting{Version: 4, Audience: "qv-kind", Keys: []gateway.GateKey{{KID: "gate-1"}},
		Wallets: []gateway.GateWallet{{WalletID: "w1", Partition: "qv-us/base/USDC/hot/omnibus/1"}, {WalletID: "w2", Partition: "qv-us/base/USDC/hot/omnibus/2"}}}
	dead := live
	dead.Version, dead.Keys = 5, []gateway.GateKey{{KID: pausedKID}}
	parse := func(text string) []shownSetting {
		t.Helper()
		s, err := parseShown(text)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}

	p, err := pauseSetting(in, parse(line("gateway", live)))
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Keys) != 1 || p.Keys[0].KID != pausedKID || p.Audience != in.Audience || len(p.Retired) != 1 {
		t.Errorf("pause %+v", p)
	}
	if len(p.Wallets) != 2 { // a wallet only the databases know stays governed: dropping it would let its shard pay without a credential
		t.Errorf("wallets %+v, want w1 and w2", p.Wallets)
	}
	for _, w := range p.Wallets {
		if len(w.Limits) != 0 {
			t.Errorf("wallet %s keeps limits %v", w.WalletID, w.Limits)
		}
	}
	// the services' own parser takes the key
	k, err := base64.RawURLEncoding.DecodeString(p.Keys[0].PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := gatecred.NewConfig("qv-kind", map[string]ed25519.PublicKey{pausedKID: k}, 30*time.Second, 600*time.Second); err != nil {
		t.Error(err)
	}
	if _, err := pauseSetting(gateway.GateSettingFile{}, nil); err == nil {
		t.Error("a pause with no wallet was made")
	}

	all := line("gateway", dead) + line("cosigner-b", dead) + line("cosigner-c", dead)
	if err := checkShown(parse(all), true); err != nil {
		t.Error(err)
	}
	for _, c := range []struct{ text, want string }{
		{line("gateway", dead) + line("cosigner-b", dead), "cosigner-c"},
		{line("gateway", dead) + line("cosigner-b", live) + line("cosigner-c", dead), "cosigner-b"},
		{line("gateway", dead) + line("cosigner-b", dead) + line("cosigner-c", gateway.GateSetting{}), "cosigner-c"},
	} {
		if err := checkShown(parse(c.text), true); err == nil || !strings.Contains(err.Error(), c.want+": not shown as paused") {
			t.Errorf("%q: %v", c.text, err)
		}
	}
	if err := checkShown(parse(all), false); err == nil {
		t.Error("a paused zone passed as resumed")
	}
	if _, err := parseShown("gateway something else"); err == nil {
		t.Error("a line that is not gate-show's was accepted")
	}
	if u := unknownWallets(in, parse(line("gateway", live))); len(u) != 1 || u[0] != "w2" {
		t.Errorf("unknown wallets %v", u)
	}
}
