package consoleflows

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/ws4charlie/quorum-vault/internal/console/zoneread"
	"github.com/ws4charlie/quorum-vault/internal/flow"
	"github.com/ws4charlie/quorum-vault/internal/gateway"
)

// OB1: on a zone that never had a gate setting change (version 0, its bootstrap setting has NO audience), the onboarding builds the zone's first setting itself: the core's audience, skew,
// max_ttl 600, the bootstrap keys plus Gate's key, and the new wallet only. Before, setting_propose failed with invalid_setting after the DKG and the shard had spent a key and an index.
func TestGateOnboardingBuildsTheZonesFirstSetting(t *testing.T) {
	r := newOnbRigV0(t)                                         // a real v0 zone: nothing pre-seeded at version 1
	cur, err := zoneread.GateBase(context.Background(), r.pool) // what the approvers' "before" is: the base as the console reads it
	if err != nil {
		t.Fatal(err)
	}
	var pl gateway.GatePayload
	var wallet string
	f := r.runToFinish(t, func(f *flow.Flow) {
		if f.CurrentStep == nil || *f.CurrentStep != "setting_await_approval" {
			return
		}
		c, err := r.svc.GetChange(context.Background(), r.changeID(t, f, "setting_propose"))
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(c.Payload, &pl); err != nil {
			t.Fatal(err)
		}
	})
	var fin map[string]any
	json.Unmarshal(stepOf(f, "finish").Result, &fin)
	wallet, _ = fin["wallet_id"].(string)
	if pl.Version != 1 {
		t.Fatalf("the first setting has version %d, want 1", pl.Version)
	}
	s := pl.Setting
	if s.Audience != onbCoreAudience || s.SkewSeconds != 45 || s.MaxTTLSeconds != 600 {
		t.Errorf("audience %q skew %d max_ttl %d, want the core's %q, 45, 600", s.Audience, s.SkewSeconds, s.MaxTTLSeconds, onbCoreAudience)
	}
	kids := []string{}
	for _, k := range s.Keys {
		kids = append(kids, k.KID)
	}
	if strings.Join(kids, ",") != onbBootKID+",acme-1" {
		t.Errorf("keys %v, want the bootstrap key and Gate's", kids)
	}
	if len(s.Wallets) != 1 || s.Wallets[0].WalletID != wallet {
		t.Errorf("wallets %+v, want only the new wallet %s (not the bootstrap one)", s.Wallets, wallet)
	}
	// what the approvers see: the audience going from "" to the core's, the key and the wallet
	d := gateway.DiffGateSetting(cur, s)
	if d.AudienceFrom != "" || d.AudienceTo != onbCoreAudience || len(d.AddedKeys) != 1 || d.AddedKeys[0] != "acme-1" || len(d.AddedWallets) != 1 || d.AddedWallets[0] != wallet {
		t.Errorf("the approvers' diff: %+v", d)
	}
}

// OB1: validate refuses, before any DKG change exists, when the first setting cannot be built.
func TestGateOnboardingValidateRefusesWhenTheSettingCannotBeBuilt(t *testing.T) {
	ctx := context.Background()
	for name, c := range map[string]struct {
		rig  func(t *testing.T) *onbRig
		set  func(t *testing.T, r *onbRig)
		code string
	}{
		"no gate section": {newOnbRigV0, func(t *testing.T, r *onbRig) { r.wsvc.Cfg.Gate = nil }, "gate_not_configured"},
		"a silent gateway": {newOnbRigV0, func(t *testing.T, r *onbRig) {
			if _, err := r.pool.Exec(ctx, `DELETE FROM zone_status WHERE name = 'gateway'`); err != nil {
				t.Fatal(err)
			}
		}, "setting_base_unknown"},
		"the zone and the last applied change disagree": {newOnbRig, func(t *testing.T, r *onbRig) {
			r.runToFinish(t) // a first onboarding applies setting version 2
			if _, err := r.pool.Exec(ctx, `UPDATE zone_status SET setting_version = 7 WHERE name = 'gateway'`); err != nil {
				t.Fatal(err)
			}
		}, "setting_base_unknown"},
		"a base above version 0 with another audience": {newOnbRig, func(t *testing.T, r *onbRig) {
			if _, err := r.pool.Exec(ctx, `UPDATE zone_status SET gate_setting = jsonb_set(gate_setting, '{audience}', '"another-aud"')`); err != nil {
				t.Fatal(err)
			}
		}, "audience_mismatch"},
	} {
		t.Run(name, func(t *testing.T) {
			r := c.rig(t)
			c.set(t, r)
			f, err := r.start(t, "carol", "v-"+strings.ReplaceAll(name, " ", "-"), r.params(t, func(m map[string]any) { m["slug"], m["gate_kid"] = "second", "second-1" }))
			if err != nil {
				t.Fatal(err)
			}
			f = r.until(t, f.ID, func(f *flow.Flow) bool { return f.Status == flow.FlowFailed })
			v := stepOf(f, "validate")
			if v.ErrorCode == nil || *v.ErrorCode != c.code {
				t.Errorf("validate: %v, want %s", v.ErrorCode, c.code)
			}
			var n int
			if err := r.pool.QueryRow(ctx, `SELECT count(*) FROM change_requests WHERE idempotency_key LIKE 'flow-' || $1::text || '%'`, f.ID.String()).Scan(&n); err != nil || n != 0 {
				t.Errorf("%d changes of the refused flow exist (a key or an index would have been spent): %v", n, err)
			}
		})
	}
}
