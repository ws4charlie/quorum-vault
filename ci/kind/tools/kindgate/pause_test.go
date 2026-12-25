package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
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

	p, _, err := pauseSetting(in, parse(line("gateway", live)))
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
	if _, _, err := pauseSetting(gateway.GateSettingFile{}, nil); err == nil {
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
}

// item 3 of the review: a stop is made whatever the databases disagree on. The one with the highest version wins.
func TestPauseSettingOnADisagreement(t *testing.T) {
	part := func(n int) string { return fmt.Sprintf("qv-us/base/USDC/hot/omnibus/%d", n) }
	in := gateway.GateSettingFile{Audience: "a", Wallets: []gateway.GateWalletFile{{WalletID: "w1", Partition: part(1)}}}
	for name, c := range map[string]struct {
		shown []shownSetting
		want  string
	}{
		"one wallet, two partitions": {[]shownSetting{{DB: "gateway", Version: 3, Wallets: map[string]string{"w1": part(1)}},
			{DB: "cosigner-b", Version: 5, Wallets: map[string]string{"w1": part(2)}}}, "w1=" + part(2)},
		"two wallets, one shard": {[]shownSetting{{DB: "gateway", Version: 5, Wallets: map[string]string{"w2": part(1)}},
			{DB: "cosigner-b", Version: 3, Wallets: map[string]string{"w1": part(1)}}}, "w2=" + part(1)},
		"two assets of one shard": {[]shownSetting{{DB: "gateway", Version: 5, Wallets: map[string]string{"w2": "qv-us/base/ETH/hot/omnibus/1"}},
			{DB: "cosigner-b", Version: 3, Wallets: map[string]string{"w1": part(1)}}}, "w2=qv-us/base/ETH/hot/omnibus/1"},
	} {
		p, notes, err := pauseSetting(in, c.shown)
		if err != nil {
			t.Errorf("%s: %v: nothing would be paused", name, err)
			continue
		}
		var got []string
		for _, w := range p.Wallets {
			got = append(got, w.WalletID+"="+w.Partition)
		}
		if strings.Join(got, ",") != c.want || len(notes) == 0 {
			t.Errorf("%s: %v with notes %v, want %s and a warning", name, got, notes, c.want)
		}
	}
}

// item 2: resume goes ahead only over kind-gate's own settings and their pauses.
func TestOnlyOurs(t *testing.T) {
	mk := func(kid, perDay string, wallets ...string) gateway.GateSettingFile {
		f := gateway.GateSettingFile{Audience: "a", Keys: []gateway.GateKeyFile{{KID: kid, PublicKey: "k"}}}
		for i, w := range wallets {
			f.Wallets = append(f.Wallets, gateway.GateWalletFile{WalletID: w, Partition: fmt.Sprintf("qv-us/base/USDC/hot/omnibus/%d", i+1),
				Limits: map[string]gateway.GateLimitFile{"USDC": {PerPayment: "5", PerHour: "5", PerDay: perDay}}})
		}
		return f
	}
	pause := func(f gateway.GateSettingFile) gateway.GateSettingFile {
		p, _, err := pauseSetting(f, nil)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	s, s0 := mk("k1", "100", "w1"), mk("k0", "100", "w1") // the setting to put back; an earlier one of kind-gate
	p := pause(s)
	limit, noKey, wallet := mk("k1", "999", "w1"), mk("k2", "100", "w1"), mk("k1", "100", "w1", "w2")
	pLimit := pause(s)
	pLimit.Wallets = append([]gateway.GateWalletFile(nil), limit.Wallets...)
	type S = []gateway.GateSettingFile
	rule := func(h map[string][]pastSetting, own S, drop string) error {
		f, err := onlyOurs(h, own)
		if err != nil {
			return err
		}
		return checkDrop(f, drop)
	}
	for name, c := range map[string]struct {
		b  S // cosigner-b's history; the other two have s, p
		ok bool
	}{
		"kind-gate, pause":                      {S{s, p}, true},
		"pause not applied here":                {S{s}, true},
		"resume half done":                      {S{s, p, s}, true},
		"paused twice":                          {S{s, p, p}, true},
		"a new key by kind-gate while paused":   {S{s0, p}, true},
		"restored while paused":                 {S{p}, true},
		"a change kind-gate then overwrote":     {S{s, limit, s, p}, true},
		"a limit changed before the pause":      {S{s, limit, p}, false},
		"a key changed before the pause":        {S{s, noKey, p}, false},
		"a wallet added before the pause":       {S{s, wallet, pause(wallet)}, false},
		"a limit changed during the pause":      {S{s, p, pLimit}, false},
		"the same, then kind-gate paused again": {S{s, p, limit, p}, false},
	} {
		h := map[string][]pastSetting{}
		for n, l := range map[string]S{"gateway": {s, p}, "cosigner-b": c.b, "cosigner-c": {s, p}} {
			h[n] = []pastSetting{}
			for i, f := range l {
				b, _ := json.Marshal(f)
				h[n] = append(h[n], pastSetting{Version: int64(i + 1), Setting: b})
			}
		}
		if err := rule(h, S{s, s0}, ""); (err == nil) != c.ok {
			t.Errorf("%s: %v, want ok %v", name, err, c.ok)
		} else if err != nil && !strings.Contains(err.Error(), "cosigner-b:") {
			t.Errorf("%s: %v does not name the database", name, err)
		}
	}
	b, _ := json.Marshal(s)
	h := map[string][]pastSetting{"gateway": {{Version: 1, Setting: b}}, "cosigner-b": {{Version: 1, Setting: b}}, "cosigner-c": {{Version: 1, Setting: b, Envelope: true}}}
	if err := rule(h, S{s}, ""); err == nil {
		t.Error("a console change passed as kind-gate's")
	}
	if err := inForce(h, s); err != nil {
		t.Error(err)
	}
	if err := inForce(h, limit); err == nil {
		t.Error("another setting passed as the one in force")
	}
	delete(h, "gateway")
	if err := rule(h, S{s}, ""); err == nil {
		t.Error("a database that was not read passed")
	}
}

func TestCheckDropNamesExactlyTheForeignChanges(t *testing.T) {
	f := []string{"gateway:2", "gateway:3", "cosigner-b:2"}
	for drop, ok := range map[string]bool{
		"gateway:2,gateway:3,cosigner-b:2": true, "cosigner-b:2, gateway:3,gateway:2": true,
		"": false, "1": false, "gateway:2,gateway:3": false, "gateway:2,gateway:3,cosigner-b:2,cosigner-c:2": false, "gateway:2,gateway:3,cosigner-b:4": false,
	} {
		if err := checkDrop(f, drop); (err == nil) != ok {
			t.Errorf("%q: %v, want ok %v", drop, err, ok)
		} else if err != nil && !strings.Contains(err.Error(), "gateway:2,gateway:3,cosigner-b:2") {
			t.Errorf("%q: %v does not list the changes", drop, err)
		}
	}
	if err := checkDrop(nil, ""); err != nil {
		t.Error(err)
	}
	if err := checkDrop(nil, "gateway:2"); err == nil {
		t.Error("a left-over list passed with nothing to drop")
	}
}

func TestAnyPausedFailsWhenItCannotTell(t *testing.T) {
	l := func(db, kid string) string {
		return fmt.Sprintf("%-12s version 1, audience \"a\", keys %s, wallets w1 (p) (next version 2)\n", db, kid)
	}
	fresh := func(db string) string {
		return fmt.Sprintf("%-12s no signed version: no wallet is Gate-governed (next version 1)\n", db)
	}
	for name, c := range map[string]struct {
		text     string
		yes, err bool
	}{
		"none":           {l("gateway", "k") + l("cosigner-b", "k") + l("cosigner-c", "k"), false, false},
		"fresh":          {fresh("gateway") + fresh("cosigner-b") + fresh("cosigner-c"), false, false},
		"one":            {l("gateway", "k") + l("cosigner-b", pausedKID) + l("cosigner-c", "k"), true, false},
		"a strange line": {l("gateway", "k") + "cosigner-b   something else\n" + l("cosigner-c", "k"), false, true},
		"one missing":    {l("gateway", "k") + l("cosigner-c", "k"), false, true},
		"empty":          {"", false, true},
	} {
		if yes, err := anyPaused(c.text); yes != c.yes || (err != nil) != c.err {
			t.Errorf("%s: %v %v", name, yes, err)
		}
	}
}
