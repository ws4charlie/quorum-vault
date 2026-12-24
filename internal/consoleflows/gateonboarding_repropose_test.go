package consoleflows

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"github.com/ethereum/go-ethereum/crypto"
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
func (r *onbRig) toSettingApproval(t *testing.T, slug, kid string) *flow.Flow {
	t.Helper()
	f, err := r.start(t, "carol", "onb-re-"+slug, r.params(t, func(m map[string]any) { m["slug"], m["gate_kid"], m["name"] = slug, kid, slug+"-main" }))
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

// scenario is where the onboarding stands when a setting applied outside the flow wins the race.
type scenario struct {
	name    string
	above   bool // the zone already holds an applied gate_setting change (a first onboarding applied version 2): the base is that change, not the bootstrap setting
	request bool // the superseding setting is a change request of the core (a console change), marked applied when the test says; false: applied by the CLI, the core never recorded it
}

var scenarios = []scenario{{"v0, a console change", false, true}, {"v0, applied outside the core", false, false}, {"above v0, a console change", true, true}}

// setup returns a rig whose flow waits at setting_await_approval, and the version the superseding setting will have (the one the flow proposed).
func (sc scenario) setup(t *testing.T) (*onbRig, *flow.Flow, int64) {
	t.Helper()
	if !sc.above {
		r := newOnbRigV0(t)
		return r, r.toSettingApproval(t, "acme", "acme-1"), 1
	}
	r := newOnbRig(t)
	r.runToFinish(t) // the first onboarding applies version 2 as a change of the core
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	r.gate = pub
	r.dkgKey, _ = crypto.GenerateKey() // another keyset: another shard
	return r, r.toSettingApproval(t, "second", "second-1"), 3
}

// manualChange is a gate_setting change made by hand for version v: the setting in force plus a key, approved by two operators and handed over by the zone (zone_gate_change_mark). Its id; the
// zone's reports are NOT moved yet (land does), and the core does not record it as applied (apply does).
func (r *onbRig) manualChange(t *testing.T, v int64) string {
	t.Helper()
	ctx := context.Background()
	var pub gateway.PublicGateSetting
	var raw []byte
	if err := r.pool.QueryRow(ctx, `SELECT gate_setting FROM zone_status WHERE name = 'gateway'`).Scan(&raw); err != nil || json.Unmarshal(raw, &pub) != nil {
		t.Fatal(err)
	}
	st := gateway.SettingFileOf(pub)
	st.Audience = onbCoreAudience
	k := make([]byte, 32)
	k[0] = byte(v) + 1
	st.Keys = append(st.Keys, gateway.GateKeyFile{KID: "manual-" + strconv.FormatInt(v, 10), PublicKey: base64.RawURLEncoding.EncodeToString(k)})
	payload, _ := json.Marshal(gateway.GatePayload{Version: v, Setting: st})
	c, _, err := r.svc.CreateChange(ctx, custody.ChangeRequest{Kind: gateway.ChangeKindGateSetting, Payload: payload, RequestedBy: "eve", IdempotencyKey: "manual-" + strconv.FormatInt(v, 10)})
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range []string{"bob", "dave"} {
		if _, err := r.svc.AddChangeApproval(ctx, c.ID, custody.ChangeApproval{Actor: a, Signature: make([]byte, 64)}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := r.pool.Exec(ctx, `SELECT zone_gate_change_mark($1::uuid, true, NULL)`, c.ID); err != nil {
		t.Fatal(err)
	}
	return c.ID
}

// land makes the zone report the setting of the change (all three checkers), as the zone does after it applied it.
func (r *onbRig) land(t *testing.T, id string) {
	t.Helper()
	c, err := r.svc.GetChange(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	p := payloadOf(t, c)
	r.setPub(t, func(g *gateway.PublicGateSetting) { *g = gateway.PublicOfFile(p.Version, p.Setting) })
}

// apply is the core's record that the change was applied (what the flow of a console change, or the operator's confirmation, does).
func (r *onbRig) apply(t *testing.T, id string) {
	t.Helper()
	if err := r.wsvc.MarkGateChangeApplied(context.Background(), id); err != nil {
		t.Fatal(err)
	}
}

// supersede makes a setting win over the flow at version v, the way the scenario says; the core's record of it is returned as a func to call later (nil when there is none).
func (sc scenario) supersede(t *testing.T, r *onbRig, v int64) (record func()) {
	t.Helper()
	if !sc.request {
		r.manualLands(t, v)
		return nil
	}
	id := r.manualChange(t, v)
	r.land(t, id)
	return func() { r.apply(t, id) }
}

// settle is the core recording the superseding change as applied. Above version 0 the base is unknown until it does, and the step waits and says why meanwhile (checked here); at version 0 the
// gateway's own report is the base, so nothing waits.
func (sc scenario) settle(t *testing.T, r *onbRig, f *flow.Flow, record func(), absent string) *flow.Flow {
	t.Helper()
	if record == nil {
		return f
	}
	if sc.above {
		f = r.until(t, f.ID, func(f *flow.Flow) bool {
			return strings.Contains(string(stepOf(f, "setting_await_approval").Result), "reason")
		})
		if st := stepOf(f, "setting_await_approval"); st.Status != flow.StepWaiting {
			t.Fatalf("setting_await_approval is %s, want waiting", st.Status)
		}
		if _, err := r.settingChange(t, f, absent); !errors.Is(err, custody.ErrNotFound) {
			t.Fatalf("a re-proposal %s on an unknown base: %v", absent, err)
		}
	}
	record()
	return f
}

func (r *onbRig) untilChange(t *testing.T, f *flow.Flow, suffix string) custody.Change {
	t.Helper()
	r.until(t, f.ID, func(*flow.Flow) bool { _, e := r.settingChange(t, f, suffix); return e == nil })
	c, err := r.settingChange(t, f, suffix)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// OB2: a setting applied outside the flow wins the race: the flow's change is cancelled as superseded, and the setting steps propose again on the new base under the key -setting-rN, which the
// operators approve and the zone applies; the flow finishes. Before, it ended at setting_superseded. Above version 0 the superseding change is a change request that the core only records as applied
// after the zone reports it: until then the base is unknown and the step waits (OB2 fix1).
func TestGateOnboardingReproposesAfterTheSettingIsSuperseded(t *testing.T) {
	for _, sc := range scenarios {
		t.Run(sc.name, func(t *testing.T) {
			ctx := context.Background()
			r, f, v := sc.setup(t)
			first, err := r.settingChange(t, f, "-setting")
			if err != nil || payloadOf(t, first).Version != v {
				t.Fatalf("first change: %v %s", err, first.Payload)
			}
			record := sc.supersede(t, r, v)
			f = sc.settle(t, r, f, record, "-setting-r1")
			re := r.untilChange(t, f, "-setting-r1")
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
			joined := strings.Join(kids, ",")
			if p.Version != v+1 || !strings.Contains(joined, "manual-"+strconv.FormatInt(v, 10)) || !strings.Contains(joined, p.Setting.Keys[len(p.Setting.Keys)-1].KID) {
				t.Errorf("the re-proposal: version %d keys %v, want version %d on the new base (the manual key and Gate's)", p.Version, kids, v+1)
			}
			// the live change is in the waiting step's note, while setting_propose still names the first
			f = r.until(t, f.ID, func(f *flow.Flow) bool {
				return strings.Contains(string(stepOf(f, "setting_await_approval").Result), re.ID)
			})
			if !strings.Contains(string(stepOf(f, "setting_propose").Result), first.ID) {
				t.Errorf("setting_propose no longer names the first change: %s", stepOf(f, "setting_propose").Result)
			}
			// a crash and a re-run of the propose step finds the same change
			in := &flow.In{FlowID: f.ID, Org: onbOrg, RequestedBy: "carol", Params: f.Params, Results: map[string]json.RawMessage{}}
			raw, err := proposeW(ctx, r.wsvc, in, onboardingSettingWiring(r.wsvc, r.d.baseWait))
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
			r.land(t, re.ID)
			f = r.until(t, f.ID, waitingAt("idp"))
			if _, err := flow.ConfirmBy(ctx, r.core, r.reg, onbOrg, f.ID, "idp", "admin-1"); err != nil {
				t.Fatal(err)
			}
			f = r.until(t, f.ID, status(flow.FlowSucceeded))
			var fin map[string]any
			json.Unmarshal(stepOf(f, "finish").Result, &fin)
			if fin["gate_setting_version"] != float64(v+1) {
				t.Errorf("the result's gate_setting_version %v, want %d (the re-proposal's)", fin["gate_setting_version"], v+1)
			}
		})
	}
}

// OB2: the re-proposals are bounded: after onbSettingReproposeMax of them, the next supersede fails the flow with setting_superseded.
func TestGateOnboardingRepropositionIsBounded(t *testing.T) {
	for _, sc := range scenarios {
		t.Run(sc.name, func(t *testing.T) {
			r, f, v := sc.setup(t)
			for n := 1; n <= onbSettingReproposeMax; n++ {
				f = sc.settle(t, r, f, sc.supersede(t, r, v), "-setting-r"+strconv.Itoa(n))
				r.untilChange(t, f, "-setting-r"+strconv.Itoa(n))
				v++
			}
			sc.supersede(t, r, v) // supersedes the last allowed proposal: the flow fails at once, without waiting for the base
			f = r.until(t, f.ID, status(flow.FlowFailed))
			if st := stepOf(f, "setting_await_approval"); st.ErrorCode == nil || *st.ErrorCode != "setting_superseded" {
				t.Errorf("setting_await_approval: %+v, want setting_superseded", st)
			}
			if _, err := r.settingChange(t, f, "-setting-r"+strconv.Itoa(onbSettingReproposeMax+1)); !errors.Is(err, custody.ErrNotFound) {
				t.Errorf("a change past the bound exists: %v", err)
			}
		})
	}
}

// OB2 fix1: a setting the zone applies but the core never records as applied (the CLI's gate-apply) leaves the base unknown for good: the wait is bounded, shows its reason, and ends in
// setting_base_unknown. Above version 0 only (at version 0 the gateway's own report is the base).
func TestGateOnboardingBaseUnknownWaitIsBounded(t *testing.T) {
	r, f, v := scenarios[2].setup(t)
	r.d.BaseWait = 300 * time.Millisecond
	r.manualLands(t, v) // applied outside the core: the gateway reports it, no change request says so
	f = r.until(t, f.ID, func(f *flow.Flow) bool {
		return strings.Contains(string(stepOf(f, "setting_await_approval").Result), "reason")
	})
	if st := stepOf(f, "setting_await_approval"); st.Status != flow.StepWaiting || !strings.Contains(string(st.Result), "waiting_for") {
		t.Errorf("while it waits: %+v", st)
	}
	f = r.until(t, f.ID, status(flow.FlowFailed))
	if st := stepOf(f, "setting_await_approval"); st.ErrorCode == nil || *st.ErrorCode != "setting_base_unknown" {
		t.Errorf("setting_await_approval: %+v, want setting_base_unknown", st)
	} else if len(st.Result) != 0 && string(st.Result) != "null" {
		t.Errorf("the failed step keeps its wait note: %s", st.Result) // it would survive a Retry
	}
	if _, err := r.settingChange(t, f, "-setting-r1"); !errors.Is(err, custody.ErrNotFound) {
		t.Errorf("a re-proposal on an unknown base: %v", err)
	}
}

// OB2 fix2: the base wait is timed from when the wait began, not from the step's start: a step that waited for approvals longer than BaseWait still waits for a manual change to be recorded.
func TestGateOnboardingBaseWaitCountsFromItsOwnStart(t *testing.T) {
	ctx := context.Background()
	r, f, v := scenarios[2].setup(t)
	r.d.BaseWait = 2 * time.Second
	began := time.Now()
	f = r.until(t, f.ID, func(*flow.Flow) bool { return time.Since(began) > 3*time.Second }) // the approvals take longer than BaseWait
	if st := stepOf(f, "setting_await_approval"); st.Status != flow.StepWaiting {
		t.Fatalf("setting_await_approval %s, want waiting", st.Status)
	}
	id := r.manualChange(t, v)
	r.land(t, id) // the zone reports it; the core has not recorded it
	f = r.until(t, f.ID, func(f *flow.Flow) bool {
		return strings.Contains(string(stepOf(f, "setting_await_approval").Result), "reason")
	})
	if st := stepOf(f, "setting_await_approval"); st.Status != flow.StepWaiting {
		t.Fatalf("the step is %s (%v), want waiting: its wait began just now", st.Status, st.ErrorCode)
	}
	if !strings.Contains(string(stepOf(f, "setting_await_approval").Result), "since") {
		t.Errorf("the zone-wait note has no since: %s", stepOf(f, "setting_await_approval").Result)
	}
	r.apply(t, id)
	re := r.untilChange(t, f, "-setting-r1")
	if payloadOf(t, re).Version != v+1 {
		t.Errorf("the re-proposal has version %d, want %d", payloadOf(t, re).Version, v+1)
	}
	_ = ctx
}

// OB2 fix1: the same key in another base64 form is the same key.
func TestSameKeyComparesBytes(t *testing.T) {
	k := make([]byte, 32)
	k[0], k[31] = 0xfb, 0xff // characters that differ between the URL and the standard alphabet
	forms := []string{base64.RawURLEncoding.EncodeToString(k), base64.URLEncoding.EncodeToString(k), base64.RawStdEncoding.EncodeToString(k), base64.StdEncoding.EncodeToString(k)}
	other := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	for _, a := range forms {
		for _, b := range forms {
			if !sameKey(a, b) {
				t.Errorf("%q and %q are the same key", a, b)
			}
		}
		if sameKey(a, other) {
			t.Errorf("%q is not %q", a, other)
		}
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
				p.Keys = append(p.Keys, gateway.PublicGateKey{KID: "other-kid", PublicKey: base64.StdEncoding.EncodeToString(r.gate)}) // another form of the same bytes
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
