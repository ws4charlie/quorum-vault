package consoleflows

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ws4charlie/quorum-vault/internal/custody"
	"github.com/ws4charlie/quorum-vault/internal/flow"
	"github.com/ws4charlie/quorum-vault/internal/gateway"
)

// setPub rewrites the setting the zone's three checkers report (the version in the rows and in the published setting), as a setting applied outside the flow would.
func (r *onbRig) setPub(t *testing.T, mutate func(p *gateway.PublicGateSetting)) {
	t.Helper()
	var pub gateway.PublicGateSetting
	var raw []byte
	if err := r.pool.QueryRow(context.Background(), `SELECT gate_setting FROM zone_status WHERE name = 'gateway'`).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &pub); err != nil {
		t.Fatal(err)
	}
	mutate(&pub)
	b, _ := json.Marshal(pub)
	if _, err := r.pool.Exec(context.Background(), `UPDATE zone_status SET setting_version = $1, gate_setting = $2`, pub.Version, b); err != nil {
		t.Fatal(err)
	}
}

// manualLands is a setting applied by hand while the onboarding waits: the zone reports version v with one more key.
func (r *onbRig) manualLands(t *testing.T, v int64) {
	t.Helper()
	r.setPub(t, func(p *gateway.PublicGateSetting) {
		p.Version = v
		if p.Audience == "" {
			p.Audience = onbCoreAudience
		}
		k := make([]byte, 32)
		k[0] = byte(v) + 1
		p.Keys = append(p.Keys, gateway.PublicGateKey{KID: "manual-" + strconv.FormatInt(v, 10), PublicKey: base64.RawURLEncoding.EncodeToString(k)})
	})
}

// toSettingApproval runs a flow on to setting_await_approval.
func (r *onbRig) toSettingApproval(t *testing.T) *flow.Flow {
	t.Helper()
	f, err := r.start(t, "carol", "onb-re", r.params(t, nil))
	if err != nil {
		t.Fatal(err)
	}
	f, cid, keyset := r.toCeremony(t, f)
	r.mark(t, cid, r.ceremonyResult(keyset, nil))
	f = r.until(t, f.ID, waitingAt("shard_await_approval"))
	r.shardToZone(t, f)
	return r.until(t, f.ID, waitingAt("setting_await_approval"))
}

func (r *onbRig) settingChange(t *testing.T, f *flow.Flow, suffix string) (custody.Change, error) {
	t.Helper()
	return r.svc.ChangeByKey(context.Background(), "carol", "flow-"+f.ID.String()+suffix)
}

func payloadOf(t *testing.T, c custody.Change) gateway.GatePayload {
	t.Helper()
	var p gateway.GatePayload
	if err := json.Unmarshal(c.Payload, &p); err != nil {
		t.Fatal(err)
	}
	return p
}

// OB2: a setting applied by hand wins the race: the flow's change is cancelled as superseded, and setting_propose proposes again on the new base under the key -setting-r1, which the operators
// approve and the zone applies; the flow finishes. Before, it ended at setting_superseded.
func TestGateOnboardingReproposesAfterTheSettingIsSuperseded(t *testing.T) {
	ctx := context.Background()
	r := newOnbRigV0(t)
	f := r.toSettingApproval(t)
	first, err := r.settingChange(t, f, "-setting")
	if err != nil || payloadOf(t, first).Version != 1 {
		t.Fatalf("first change: %v %s", err, first.Payload)
	}
	r.manualLands(t, 1) // the zone now reports a version 1 nobody in this flow made
	r.until(t, f.ID, func(*flow.Flow) bool { _, e := r.settingChange(t, f, "-setting-r1"); return e == nil })
	re, err := r.settingChange(t, f, "-setting-r1")
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := r.svc.GetChange(ctx, first.ID); got.Status != custody.ChangeCancelled {
		t.Errorf("the first change is %s, want cancelled", got.Status)
	}
	if sup, _ := r.svc.GateChangeSuperseded(ctx, first.ID); !sup {
		t.Error("the first change was not recorded as superseded")
	}
	p := payloadOf(t, re)
	var kids []string
	for _, k := range p.Setting.Keys {
		kids = append(kids, k.KID)
	}
	if p.Version != 2 || !strings.Contains(strings.Join(kids, ","), "manual-1") || !strings.Contains(strings.Join(kids, ","), "acme-1") {
		t.Errorf("the re-proposal: version %d keys %v, want version 2 on the new base (the manual key and Gate's)", p.Version, kids)
	}
	// a crash and a re-run of the propose step finds the same change
	in := &flow.In{FlowID: f.ID, Org: onbOrg, RequestedBy: "carol", Params: f.Params, Results: map[string]json.RawMessage{}}
	raw, err := proposeW(ctx, r.wsvc, in, onboardingSettingWiring(r.wsvc))
	var pr proposed
	if err != nil || json.Unmarshal(raw, &pr) != nil || pr.ChangeID != re.ID {
		t.Fatalf("the re-run proposed %s (%v), want %s", raw, err, re.ID)
	}
	if _, err := r.settingChange(t, f, "-setting-r2"); !errors.Is(err, custody.ErrNotFound) {
		t.Errorf("the re-run made another change: %v", err)
	}
	// the operators approve it and the zone applies it
	for _, a := range []string{"bob", "dave"} {
		if _, err := r.svc.AddChangeApproval(ctx, re.ID, custody.ChangeApproval{Actor: a, Signature: make([]byte, 64)}); err != nil {
			t.Fatal(err)
		}
	}
	f = r.until(t, f.ID, waitingAt("setting_await_apply"))
	if _, err := r.pool.Exec(ctx, `SELECT zone_gate_change_mark($1::uuid, true, NULL)`, re.ID); err != nil {
		t.Fatal(err)
	}
	r.setPub(t, func(p *gateway.PublicGateSetting) { p.Version = 2 })
	f = r.until(t, f.ID, waitingAt("idp"))
	if _, err := flow.ConfirmBy(ctx, r.core, r.reg, onbOrg, f.ID, "idp", "admin-1"); err != nil {
		t.Fatal(err)
	}
	f = r.until(t, f.ID, status(flow.FlowSucceeded))
	var fin map[string]any
	json.Unmarshal(stepOf(f, "finish").Result, &fin)
	if fin["gate_setting_version"] != float64(2) {
		t.Errorf("the result's gate_setting_version %v, want 2 (the re-proposal's)", fin["gate_setting_version"])
	}
}

// OB2: the re-proposals are bounded: after onbSettingReproposeMax of them, the next supersede fails the flow with setting_superseded.
func TestGateOnboardingRepropositionIsBounded(t *testing.T) {
	r := newOnbRigV0(t)
	f := r.toSettingApproval(t)
	v := int64(1)
	for n := 1; n <= onbSettingReproposeMax; n++ {
		r.manualLands(t, v)
		suffix := "-setting-r" + strconv.Itoa(n)
		r.until(t, f.ID, func(*flow.Flow) bool { _, e := r.settingChange(t, f, suffix); return e == nil })
		v++
	}
	r.manualLands(t, v) // supersedes the last allowed proposal
	f = r.until(t, f.ID, status(flow.FlowFailed))
	if st := stepOf(f, "setting_await_approval"); st.ErrorCode == nil || *st.ErrorCode != "setting_superseded" {
		t.Errorf("setting_await_approval: %+v, want setting_superseded", st)
	}
	if _, err := r.settingChange(t, f, "-setting-r"+strconv.Itoa(onbSettingReproposeMax+1)); !errors.Is(err, custody.ErrNotFound) {
		t.Errorf("a change past the bound exists: %v", err)
	}
}

// OB2 (OB1 review): validate refuses, before any DKG change exists, a Gate key or kid that collides with the setting in force, a skew that is not whole seconds, and a cosigner that reports a
// version beyond the gateway's.
func TestGateOnboardingValidateRefusesCollisionsAndSkewAndVersionSkew(t *testing.T) {
	ctx := context.Background()
	for name, c := range map[string]struct {
		rig  func(t *testing.T) *onbRig
		set  func(t *testing.T, r *onbRig)
		code string
	}{
		"the kid is in the setting with another key": {newOnbRig, func(t *testing.T, r *onbRig) {
			r.setPub(t, func(p *gateway.PublicGateSetting) {
				p.Keys = append(p.Keys, gateway.PublicGateKey{KID: "acme-1", PublicKey: base64.RawURLEncoding.EncodeToString(make([]byte, 32))})
			})
		}, "kid_in_use"},
		"the key is in the setting under another kid": {newOnbRig, func(t *testing.T, r *onbRig) {
			r.setPub(t, func(p *gateway.PublicGateSetting) {
				p.Keys = append(p.Keys, gateway.PublicGateKey{KID: "other-kid", PublicKey: base64.RawURLEncoding.EncodeToString(r.gate)})
			})
		}, "key_in_use"},
		"a skew of 500ms": {newOnbRigV0, func(t *testing.T, r *onbRig) { r.wsvc.Cfg.Gate.Skew = 500 * time.Millisecond }, "gate_skew_not_whole_seconds"},
		"a cosigner ahead of the gateway": {newOnbRig, func(t *testing.T, r *onbRig) {
			if _, err := r.pool.Exec(ctx, `UPDATE zone_status SET setting_version = 2 WHERE name = 'cosigner-b'`); err != nil {
				t.Fatal(err)
			}
		}, "setting_base_unknown"},
	} {
		t.Run(name, func(t *testing.T) {
			r := c.rig(t)
			c.set(t, r)
			f, err := r.start(t, "carol", "v-"+strings.ReplaceAll(name, " ", "-"), r.params(t, nil))
			if err != nil {
				t.Fatal(err)
			}
			f = r.until(t, f.ID, func(f *flow.Flow) bool { return f.Status == flow.FlowFailed })
			if v := stepOf(f, "validate"); v.ErrorCode == nil || *v.ErrorCode != c.code {
				t.Errorf("validate: %v, want %s", v.ErrorCode, c.code)
			}
			var n int
			if err := r.pool.QueryRow(ctx, `SELECT count(*) FROM change_requests WHERE idempotency_key LIKE 'flow-' || $1::text || '%'`, f.ID.String()).Scan(&n); err != nil || n != 0 {
				t.Errorf("%d changes of the refused flow exist: %v", n, err)
			}
		})
	}
}
