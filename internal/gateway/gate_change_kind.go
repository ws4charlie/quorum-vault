package gateway

import (
	"fmt"
	"sort"
	"strings"
	"sync"

	"github.com/ws4charlie/quorum-vault/internal/change"
)

// The console's change kind `gate_setting` (V9): a whole next Gate setting and its version. The core checks the payload with the zone's own parser, as a
// library, so the console cannot propose what the zone would refuse for its form; the zone checks everything again (and what only it can: its own config).

var registerOnce sync.Once

// RegisterChangeKinds adds the kinds this package owns to the change registry (once). The core and the worker call it at start-up.
func RegisterChangeKinds() {
	registerOnce.Do(func() {
		change.Register(change.Kind{Name: ChangeKindGateSetting, Validate: ValidateGatePayload, Summarize: SummarizeGatePayload})
		registerShardKind()
	})
}

// ValidateGatePayload checks the payload of a gate_setting change: exactly {"version", "setting"}, the setting in the form the zone parses, with every key in the
// strict format. What needs the zone's configuration (which partitions and assets exist there) is the zone's check alone.
func ValidateGatePayload(payload []byte) error {
	var p GatePayload
	if err := strictJSON(payload, &p); err != nil {
		return fmt.Errorf("payload: %v", err)
	}
	if p.Version < 1 {
		return fmt.Errorf("version is at least 1")
	}
	var empty Config
	s := empty.StaticGate()
	if err := s.apply(&empty, GateChange{Version: p.Version, Setting: p.Setting}, false); err != nil {
		return err
	}
	for _, kf := range p.Setting.Keys {
		if _, err := kf.build(); err != nil {
			return err
		}
	}
	if len(p.Setting.Wallets) > 1000 || len(p.Setting.Keys) > 64 {
		return fmt.Errorf("a setting has at most 1000 wallets and 64 keys")
	}
	return nil
}

// SummarizeGatePayload puts a valid payload into words.
func SummarizeGatePayload(payload []byte) change.Summary {
	var p GatePayload
	if strictJSON(payload, &p) != nil {
		return change.Summary{Text: "Gate setting (unreadable)", Fields: map[string]string{}}
	}
	var wallets []string
	for _, w := range p.Setting.Wallets {
		wallets = append(wallets, w.WalletID)
	}
	sort.Strings(wallets)
	var kids []string
	for _, k := range p.Setting.Keys {
		kids = append(kids, k.KID)
	}
	f := map[string]string{"version": fmt.Sprint(p.Version), "audience": p.Setting.Audience, "wallets": strings.Join(wallets, ","), "keys": strings.Join(kids, ","),
		"retired": strings.Join(p.Setting.Retired, ",")}
	return change.Summary{Text: fmt.Sprintf("Gate setting version %d: %d wallet(s), %d key(s)", p.Version, len(p.Setting.Wallets), len(p.Setting.Keys)), Fields: f}
}

// GateDiff is what a proposed setting changes against the one in force, per wallet, for the people who approve it.
type GateDiff struct {
	AddedWallets   []string         `json:"added_wallets"`
	RemovedWallets []string         `json:"removed_wallets"`
	Changed        []GateWalletDiff `json:"changed_wallets"`
	AddedKeys      []string         `json:"added_keys"`
	RemovedKeys    []string         `json:"removed_keys"`
	Retired        []string         `json:"retired"`
	AudienceFrom   string           `json:"audience_from,omitempty"`
	AudienceTo     string           `json:"audience_to,omitempty"`
}

// GateWalletDiff is one wallet whose limits or partition change: each asset's limits as "per_payment/per_hour/per_day", from and to ("" = none).
type GateWalletDiff struct {
	WalletID      string               `json:"wallet_id"`
	PartitionFrom string               `json:"partition_from,omitempty"`
	PartitionTo   string               `json:"partition_to,omitempty"`
	Limits        map[string][2]string `json:"limits"`
}

func limitText(l PublicGateLimit) string { return l.PerPayment + "/" + l.PerHour + "/" + l.PerDay }

// DiffGateSetting compares the setting in force (the public view the zone reports) with a proposed one.
func DiffGateSetting(cur PublicGateSetting, next GateSettingFile) GateDiff {
	d := GateDiff{AddedWallets: []string{}, RemovedWallets: []string{}, Changed: []GateWalletDiff{}, AddedKeys: []string{}, RemovedKeys: []string{}, Retired: append([]string{}, next.Retired...)}
	if cur.Audience != next.Audience {
		d.AudienceFrom, d.AudienceTo = cur.Audience, next.Audience
	}
	curW := map[string]PublicGateWallet{}
	for _, w := range cur.Wallets {
		curW[w.WalletID] = w
	}
	nextW := map[string]GateWalletFile{}
	for _, w := range next.Wallets {
		nextW[w.WalletID] = w
		old, had := curW[w.WalletID]
		if !had {
			d.AddedWallets = append(d.AddedWallets, w.WalletID)
			continue
		}
		wd := GateWalletDiff{WalletID: w.WalletID, Limits: map[string][2]string{}}
		if old.Partition != w.Partition {
			wd.PartitionFrom, wd.PartitionTo = old.Partition, w.Partition
		}
		assets := map[string]bool{}
		for a := range old.Limits {
			assets[a] = true
		}
		for a := range w.Limits {
			assets[a] = true
		}
		for a := range assets {
			var from, to string
			if l, ok := old.Limits[a]; ok {
				from = limitText(l)
			}
			if l, ok := w.Limits[a]; ok {
				to = l.PerPayment + "/" + l.PerHour + "/" + l.PerDay
			}
			if from != to {
				wd.Limits[a] = [2]string{from, to}
			}
		}
		if wd.PartitionFrom != "" || len(wd.Limits) > 0 {
			d.Changed = append(d.Changed, wd)
		}
	}
	for id := range curW {
		if _, ok := nextW[id]; !ok {
			d.RemovedWallets = append(d.RemovedWallets, id)
		}
	}
	curK := map[string]bool{}
	for _, k := range cur.Keys {
		curK[k.KID] = true
	}
	nextK := map[string]bool{}
	for _, k := range next.Keys {
		nextK[k.KID] = true
		if !curK[k.KID] {
			d.AddedKeys = append(d.AddedKeys, k.KID)
		}
	}
	for kid := range curK {
		if !nextK[kid] {
			d.RemovedKeys = append(d.RemovedKeys, kid)
		}
	}
	sort.Strings(d.AddedWallets)
	sort.Strings(d.RemovedWallets)
	sort.Strings(d.AddedKeys)
	sort.Strings(d.RemovedKeys)
	sort.Slice(d.Changed, func(i, j int) bool { return d.Changed[i].WalletID < d.Changed[j].WalletID })
	return d
}

// SettingFileOf writes the public view of a setting back as the document operators edit.
func SettingFileOf(p PublicGateSetting) GateSettingFile {
	f := GateSettingFile{Audience: p.Audience, SkewSeconds: p.SkewSeconds, MaxTTLSeconds: p.MaxTTLSeconds, Wallets: []GateWalletFile{}}
	for _, k := range p.Keys {
		f.Keys = append(f.Keys, GateKeyFile{KID: k.KID, PublicKey: k.PublicKey, NotBefore: k.NotBefore, NotAfter: k.NotAfter})
	}
	for _, w := range p.Wallets {
		wf := GateWalletFile{WalletID: w.WalletID, Partition: w.Partition}
		if len(w.Limits) > 0 {
			wf.Limits = map[string]GateLimitFile{}
			for asset, l := range w.Limits {
				wf.Limits[asset] = GateLimitFile{PerPayment: l.PerPayment, PerHour: l.PerHour, PerDay: l.PerDay}
			}
		}
		f.Wallets = append(f.Wallets, wf)
	}
	return f
}

// PublicOfFile is a setting file in the public view, at a version: what the zone would report for it (keys and wallets with their limits; no signers). The console builds the base of
// a proposal and of an approver's diff from the last applied change with it.
func PublicOfFile(version int64, f GateSettingFile) PublicGateSetting {
	p := PublicGateSetting{Version: version, Audience: f.Audience, SkewSeconds: f.SkewSeconds, MaxTTLSeconds: f.MaxTTLSeconds, Keys: []PublicGateKey{}, Wallets: []PublicGateWallet{}, Signers: []string{}}
	for _, k := range f.Keys {
		p.Keys = append(p.Keys, PublicGateKey{KID: k.KID, PublicKey: k.PublicKey, NotBefore: k.NotBefore, NotAfter: k.NotAfter})
	}
	for _, w := range f.Wallets {
		pw := PublicGateWallet{WalletID: w.WalletID, Partition: w.Partition, Limits: map[string]PublicGateLimit{}}
		for a, l := range w.Limits {
			pw.Limits[a] = PublicGateLimit{PerPayment: l.PerPayment, PerHour: l.PerHour, PerDay: l.PerDay}
		}
		p.Wallets = append(p.Wallets, pw)
	}
	return p
}
