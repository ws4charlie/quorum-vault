package main

// The pause of Gate's wallet (ci/kind/pause.sh, README "Stop and resume"): a gate setting that keeps every governed wallet governed, so nothing pays from its shard
// without a credential, and leaves no key that can sign one: its only Gate key is a public key nobody has the private half of, and no wallet has a fast-lane limit
// (an asset not listed has all three limits at 0). It is an ordinary signed version, so resume is one more version; `retired` is not used, it is for good.

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"

	"github.com/ws4charlie/quorum-vault/internal/gateway"
)

const pausedKID = "kind-gate-paused"

// pausedKey is a hash, not a generated key: no private key for it was ever made.
func pausedKey() string {
	h := sha256.Sum256([]byte("quorumvault kind lane: Gate is paused, no private key exists for this value"))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

// shownSetting is one line of `qv-approvers gate-show` (gateway.GateSetting.Describe).
type shownSetting struct {
	DB      string
	Keys    []string
	Wallets map[string]string // wallet id -> partition
}

var (
	reShown  = regexp.MustCompile(`^(\S+)\s+version \d+, audience "[^"]*", keys (\S*), wallets (.*) \(next version \d+\)$`)
	reWallet = regexp.MustCompile(`^(\S+) \(([^()]+)\)$`)
)

func parseShown(text string) ([]shownSetting, error) {
	var out []shownSetting
	for _, l := range strings.Split(text, "\n") {
		if l = strings.TrimSpace(l); l == "" || strings.HasPrefix(l, "WARNING:") || strings.Contains(l, "no signed version:") {
			continue
		}
		m := reShown.FindStringSubmatch(l)
		if m == nil {
			return nil, fmt.Errorf("gate-show line not understood: %q", l)
		}
		s := shownSetting{DB: m[1], Keys: strings.Split(m[2], ","), Wallets: map[string]string{}}
		for _, w := range strings.Split(m[3], ", ") {
			if w == "" {
				continue
			}
			wm := reWallet.FindStringSubmatch(w)
			if wm == nil {
				return nil, fmt.Errorf("gate-show wallet not understood: %q", w)
			}
			s.Wallets[wm[1]] = wm[2]
		}
		out = append(out, s)
	}
	return out, nil
}

// pauseSetting is the pause of setting in: the same audience, clocks and retired kids, every wallet of in and of the databases, none with a limit, and the dead key.
func pauseSetting(in gateway.GateSettingFile, shown []shownSetting) (gateway.GateSettingFile, error) {
	out := in
	out.Keys = []gateway.GateKeyFile{{KID: pausedKID, PublicKey: pausedKey()}}
	wallets := map[string]string{}
	add := func(id, part string) error {
		if p, ok := wallets[id]; ok && p != part {
			return fmt.Errorf("wallet %s is on %s and on %s", id, p, part)
		}
		wallets[id] = part
		return nil
	}
	for _, s := range shown {
		for id, p := range s.Wallets {
			if err := add(id, p); err != nil {
				return out, err
			}
		}
	}
	for _, w := range in.Wallets {
		if _, ok := wallets[w.WalletID]; !ok { // a wallet the databases know keeps the partition they have
			wallets[w.WalletID] = w.Partition
		}
	}
	if len(wallets) == 0 {
		return out, errors.New("no Gate wallet: nothing to pause")
	}
	ids := make([]string, 0, len(wallets))
	for id := range wallets {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	out.Wallets = nil
	for _, id := range ids {
		out.Wallets = append(out.Wallets, gateway.GateWalletFile{WalletID: id, Partition: wallets[id]})
	}
	return out, nil
}

var guardNames = []string{"gateway", "cosigner-b", "cosigner-c"}

// checkShown fails unless each of the three databases is shown once and every one is paused (paused true) or none is.
func checkShown(shown []shownSetting, paused bool) error {
	state := map[string]bool{}
	for _, s := range shown {
		state[s.DB] = len(s.Keys) == 1 && s.Keys[0] == pausedKID
	}
	var bad []string
	for _, n := range guardNames {
		if p, ok := state[n]; !ok || p != paused {
			bad = append(bad, n)
		}
	}
	if len(bad) > 0 {
		return fmt.Errorf("%s: not shown as %s", strings.Join(bad, ", "), map[bool]string{true: "paused", false: "resumed"}[paused])
	}
	return nil
}

// unknownWallets are the wallets of the databases that in does not name (added by the console): applying in would drop them.
func unknownWallets(in gateway.GateSettingFile, shown []shownSetting) []string {
	known := map[string]bool{}
	for _, w := range in.Wallets {
		known[w.WalletID] = true
	}
	seen := map[string]bool{}
	var out []string
	for _, s := range shown {
		for id := range s.Wallets {
			if !known[id] && !seen[id] {
				seen[id] = true
				out = append(out, id)
			}
		}
	}
	sort.Strings(out)
	return out
}

// pauseCmd: pause -show FILE -setting S -out F writes the pause of S; -check paused|resumed fails unless all three databases show it; -known fails when a database
// has a wallet that S does not name.
func pauseCmd(args []string) error {
	fs := flag.NewFlagSet("pause", flag.ExitOnError)
	show := fs.String("show", "", "output of qv-approvers gate-show")
	setting := fs.String("setting", "", "the setting kind-gate made (setting.json)")
	out := fs.String("out", "", "write the pause of -setting here")
	check := fs.String("check", "", "paused or resumed: what every database must show")
	known := fs.Bool("known", false, "fail when a database governs a wallet -setting does not name")
	fs.Parse(args)
	var shown []shownSetting
	if *show != "" {
		b, err := os.ReadFile(*show)
		if err != nil {
			return err
		}
		if shown, err = parseShown(string(b)); err != nil {
			return err
		}
	}
	if *check != "" {
		if *check != "paused" && *check != "resumed" {
			return fmt.Errorf("-check %q: want paused or resumed", *check)
		}
		return checkShown(shown, *check == "paused")
	}
	var in gateway.GateSettingFile
	if err := readJSON(*setting, &in); err != nil {
		return err
	}
	if *known {
		if u := unknownWallets(in, shown); len(u) > 0 {
			return fmt.Errorf("the zone governs wallets kind-gate did not make (%s): the setting before the pause is not only kind-gate's", strings.Join(u, ", "))
		}
		return nil
	}
	p, err := pauseSetting(in, shown)
	if err != nil {
		return err
	}
	return writeJSON(*out, p)
}
