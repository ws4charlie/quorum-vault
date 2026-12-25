package workflow

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"go.temporal.io/sdk/activity"
	"go.temporal.io/sdk/temporal"
	"go.temporal.io/sdk/testsuite"
	"go.temporal.io/sdk/workflow"

	"github.com/ws4charlie/quorum-vault/internal/custody"
)

// pkRun is one ParkedResolve run against mocked activities.
type pkRun struct {
	kind      string
	st        custody.ResolutionState    // what LoadResolution answers (Open, Resolving and OwnerKind are filled in when zero)
	discarded bool                       // DiscardBatch: the batch had nothing signed
	cancel    string                     // EnqueueCancel: "job", "none" (no cancel on this chain), "cannot" (ErrCannotBump)
	free      bool                       // NothingToFree with no cancel
	job       string                     // the cancel job: "done", "rejected"
	looks     []string                   // what WaitNonce answers, in order (the last repeats)
	owner     []string                   // what OwnerOutcome answers, in order (the last repeats): "pending" (default), "mined" (below depth), "send_settled", "cancel_settled"
	renew     []custody.ResolutionCancel // what EnqueueResolutionCancel answers in the renewal loop, in order (the last repeats); none: final
	first     []custody.ResolutionCancel // what it answers to the start's one real try, in order (the last repeats); none: NoTrack (EnqueueCancel)
	jobs      map[string]string          // WaitJob's answer per job ("done", "rejected", "gateway"), else job
	abandon   []custody.AbandonOutcome   // PC2: what ReleaseAbandon answers, in order (the last repeats)
}

type pkResult struct {
	calls  []string
	status string // EndResolution's status
	result string
	err    error
}

func (o pkRun) run(t *testing.T) pkResult {
	t.Helper()
	var ts testsuite.WorkflowTestSuite
	ts.SetLogger(&errLog{})
	env := ts.NewTestWorkflowEnvironment()
	env.RegisterWorkflow(ParkedResolveWorkflow)
	var mu sync.Mutex
	var res pkResult
	rec := func(c string) { mu.Lock(); res.calls = append(res.calls, c); mu.Unlock() }
	reg := func(name string, fn any) { env.RegisterActivityWithOptions(fn, activity.RegisterOptions{Name: name}) }
	st := o.st
	if st.OwnerKind == "" {
		st.OwnerKind, st.OwnerID, st.Part, st.Open, st.Resolving, st.OwnerStatus = o.kind, "o1", "p", true, true, "broadcast"
	}
	reg("LoadResolution", func(context.Context, string) (custody.ResolutionState, error) { return st, nil })
	reg("EndResolution", func(_ context.Context, _ string, status, result string) error {
		rec("End:" + status)
		mu.Lock()
		res.status, res.result = status, result
		mu.Unlock()
		return nil
	})
	freed := false // NothingToFree gave back what an unsigned attempt held: the batch can then be discarded
	reg("DiscardBatch", func(_ context.Context, _ string, why string, refused bool) (bool, error) {
		mu.Lock()
		ok := o.discarded || freed
		mu.Unlock()
		rec(fmt.Sprintf("DiscardBatch:%v", ok))
		return ok, nil
	})
	reg("EnqueueCancel", func(context.Context, OwnerArg) (string, error) {
		rec("EnqueueCancel")
		switch o.cancel {
		case "none":
			return "", nil
		case "cannot":
			return "", temporal.NewNonRetryableApplicationError("cannot bump: the inputs cannot pay the fee", errCannotBump, nil)
		}
		return "cancel:" + o.kind + ":o1:a1", nil
	})
	reg("NothingToFree", func(context.Context, OwnerArg) (FreeResult, error) {
		mu.Lock()
		freed = o.free
		mu.Unlock()
		return FreeResult{Free: o.free, Why: "an attempt was broadcast"}, nil
	})
	nr := 0
	nf := 0
	reg("EnqueueResolutionCancel", func(_ context.Context, _ OwnerArg, first bool) (custody.ResolutionCancel, error) {
		if first {
			if len(o.first) == 0 {
				return custody.ResolutionCancel{NoTrack: true}, nil
			}
			mu.Lock()
			k := min(nf, len(o.first)-1)
			nf++
			mu.Unlock()
			rc := o.first[k]
			switch {
			case rc.Wait:
				rec("First:wait")
			case rc.Handed:
				rec("First:handed")
			default:
				rec("First:" + rc.Case + ":" + rc.Job)
			}
			return rc, nil
		}
		if len(o.renew) == 0 {
			rec("Renew:final")
			return custody.ResolutionCancel{Final: "signer_refused: keyset_state: no successor"}, nil // custody gives the refusal itself
		}
		mu.Lock()
		k := min(nr, len(o.renew)-1)
		nr++
		mu.Unlock()
		rc := o.renew[k]
		switch {
		case rc.Expired:
			rec("Renew:expired")
		case rc.Handed:
			rec("Renew:handed")
		case rc.Wait:
			rec("Renew:wait")
		case rc.Final != "":
			rec("Renew:final")
		default:
			rec("Renew:" + rc.Case + ":" + rc.Job)
		}
		return rc, nil
	})
	reg("WaitJob", func(_ context.Context, job string, _ time.Duration) (JobResult, error) {
		switch o.jobs[job] {
		case "done":
			return JobResult{Status: custody.JobDone}, nil
		case "rejected": // the cosigner: the keyset lag past not_after
			return JobResult{Status: custody.JobRejected, Reason: "signer_refused: party B: authorizer on B refused: keyset_state: generation 1 is compromised and its successor is not active, and the intent has expired"}, nil
		case "gateway": // the gateway: the same lag
			return JobResult{Status: custody.JobRejected, Reason: "keyset_state: generation 1 is compromised and its successor is not active, and the intent has expired"}, nil
		case "final":
			return JobResult{Status: custody.JobRejected, Reason: "signer_refused: party B: authorizer on B refused: replay_cancel_claims: x:0 is not claimed by any signed intent: a cancel only spends what an attempt claimed"}, nil
		case "drain":
			return JobResult{Status: custody.JobRejected, Reason: "keyset_state: x:0 is claimed by a drain: a compromised key's cancel does not take over a drain"}, nil
		}
		if o.job == "rejected" {
			return JobResult{Status: custody.JobRejected, Reason: "signer_refused: keyset_state: no successor"}, nil
		}
		return JobResult{Status: custody.JobDone}, nil
	})
	reg("BroadcastJob", func(_ context.Context, _ OwnerArg, job string) (string, error) {
		rec("Broadcast:" + job)
		return "k1", nil
	})
	reg("RecordBroadcast", func(context.Context, OwnerArg, string) error { rec("RecordBroadcast"); return nil })
	n := 0
	reg("WaitNonce", func(context.Context, OwnerArg, time.Duration) (NonceResult, error) {
		mu.Lock()
		k := min(n, len(o.looks)-1)
		n++
		mu.Unlock()
		switch o.looks[k] {
		case "cancel_settled":
			return NonceResult{State: custody.AttemptCancelled, Hash: "k1"}, nil
		case "send_settled":
			return NonceResult{State: custody.AttemptMined, Hash: "v1"}, nil
		case "send_reverted":
			return NonceResult{State: custody.AttemptReverted, Hash: "v1"}, nil
		case "consumed":
			return NonceResult{State: custody.AttemptConsumed}, nil
		}
		return NonceResult{State: custody.AttemptPending}, nil // signed or in the mempool, below depth, or reorged out: not settled
	})
	no := 0
	reg("OwnerOutcome", func(context.Context, OwnerArg) (OwnerLook, error) {
		seq := o.owner
		if len(seq) == 0 {
			seq = []string{"pending"}
		}
		mu.Lock()
		k := min(no, len(seq)-1)
		no++
		mu.Unlock()
		rec("Look:" + seq[k])
		switch seq[k] {
		case "send_settled":
			return OwnerLook{State: custody.AttemptMined, Hash: "v1"}, nil
		case "cancel_settled":
			return OwnerLook{State: custody.AttemptCancelled, Hash: "k0"}, nil
		case "mined":
			return OwnerLook{State: custody.AttemptPending, Mined: true}, nil
		}
		return OwnerLook{State: custody.AttemptPending}, nil
	})
	reg("ConsumedInfo", func(context.Context, OwnerArg) (string, error) { return "foreign_spend: x:0", nil })
	reg("Park", func(_ context.Context, _ OwnerArg, why string) error { rec("Park:" + why); return nil })
	reg("EnqueueReplacement", func(context.Context, OwnerArg, string, int) (string, error) { return "", nil })
	for _, name := range []string{"VoidWithdrawal", "FailSweep", "FailColdMove", "FailDrain", "FailRebalance"} {
		name := name
		reg(name, func(_ context.Context, _ string, why, h string) error { rec(name + ":" + h); return nil })
	}
	reg("FailConsolidation", func(_ context.Context, _ string, why string) error { rec("FailConsolidation"); return nil })
	for _, name := range []string{"SettleWithdrawal", "SettleBatch", "SettleBatchCancel", "SettleConsolidation"} {
		name := name
		reg(name, func(_ context.Context, _ string, h string) error { rec(name + ":" + h); return nil })
	}
	for _, name := range []string{"SettleSweep", "SettleColdMove", "SettleDrain", "SettleRebalance"} {
		name := name
		reg(name, func(_ context.Context, _ string, h string, reverted bool) error {
			rec(fmt.Sprintf("%s:%s:%v", name, h, reverted))
			return nil
		})
	}
	reg("TrueUp", func(context.Context, string) (bool, error) { return true, nil })
	na := 0
	reg("ReleaseAbandon", func(context.Context, string) (custody.AbandonOutcome, error) {
		mu.Lock()
		k := min(na, len(o.abandon)-1)
		na++
		mu.Unlock()
		out := o.abandon[k]
		rec("ReleaseAbandon:" + out.Status)
		if out.Status == custody.ResolutionAbandoned {
			rec("End:" + custody.ResolutionAbandoned) // ReleaseAbandon ends the resolution in its own transaction
		}
		return out, nil
	})
	env.ExecuteWorkflow(ParkedResolveWorkflow, ParkedInput{ChangeID: "c1", T: Timings{SignTimeout: time.Second, StuckAfter: time.Hour, MaxReplacements: 0, HotPoll: time.Second}})
	if !env.IsWorkflowCompleted() {
		t.Fatal("workflow did not complete")
	}
	res.err = env.GetWorkflowError()
	return res
}

// releases are the calls that release an owner's hold (void, fail, a batch's cancel settle or discard); captures are those that book it as paid.
func releases(calls []string) []string {
	var out []string
	for _, c := range calls {
		if strings.HasPrefix(c, "Void") || strings.HasPrefix(c, "Fail") || strings.HasPrefix(c, "SettleBatchCancel") || c == "DiscardBatch:true" ||
			(strings.HasPrefix(c, "Settle") && strings.Contains(c, ":k1")) {
			out = append(out, c)
		}
	}
	return out
}

func captures(calls []string) []string {
	var out []string
	for _, c := range calls {
		if strings.HasPrefix(c, "Settle") && strings.Contains(c, ":v1") {
			out = append(out, c)
		}
	}
	return out
}

// PC1 enumeration (task Tests, Gate addition 1): owner kind × our cancel (absent / refused / cannot be built / signed and not settled / settled /
// reorged then the send settled) × our send (not settled / settled / reverted). The one assertion: a hold is released only after our cancel settled, and
// captured only when a version of the owner's send settled; nothing else releases or captures it, and nothing parks through the resolution.
func TestParkedResolveReleasesOnlyAfterOurCancelSettled(t *testing.T) {
	kinds := []string{"withdrawal", "sweep", custody.OwnerKindToCold, custody.OwnerKindConsolidate, custody.OwnerKindDrain, custody.OwnerKindRebalance, custody.OwnerKindBatch}
	cases := []struct {
		name    string
		run     pkRun
		status  string // the resolution's end
		release bool
		capture bool
	}{
		{"our cancel settled", pkRun{cancel: "job", job: "done", looks: []string{"pending", "cancel_settled"}}, custody.ResolutionSettled, true, false},
		{"our cancel signed, the send settles first", pkRun{cancel: "job", job: "done", looks: []string{"pending", "send_settled"}}, custody.ResolutionSettledAsPaid, false, true},
		{"our cancel reorged out, then the send settles", pkRun{cancel: "job", job: "done", looks: []string{"pending", "pending", "send_settled"}}, custody.ResolutionSettledAsPaid, false, true},
		{"our cancel refused by the zone", pkRun{cancel: "job", job: "rejected", looks: []string{"pending"}}, custody.ResolutionRefused, false, false},
		{"our cancel cannot be built", pkRun{cancel: "cannot", looks: []string{"pending"}}, custody.ResolutionRefused, false, false},
		{"no cancel on the chain, not clean", pkRun{cancel: "none", free: false, looks: []string{"pending"}}, custody.ResolutionRefused, false, false},
		{"no cancel on the chain, clean", pkRun{cancel: "none", free: true, looks: []string{"pending"}}, custody.ResolutionSettled, true, false},
		{"our cancel's input taken by a foreign spend", pkRun{cancel: "job", job: "done", looks: []string{"consumed"}}, custody.ResolutionRefused, false, false},
	}
	for _, kind := range kinds {
		for _, c := range cases {
			t.Run(kind+"/"+c.name, func(t *testing.T) {
				r := c.run
				r.kind = kind
				res := r.run(t)
				if res.err != nil {
					t.Fatalf("workflow error: %v (calls %v)", res.err, res.calls)
				}
				if res.status != c.status {
					t.Fatalf("ended %q (%s), want %q; calls %v", res.status, res.result, c.status, res.calls)
				}
				rel, capt := releases(res.calls), captures(res.calls)
				if c.release != (len(rel) > 0) || c.capture != (len(capt) > 0) {
					t.Fatalf("released %v, captured %v; want release %v capture %v (calls %v)", rel, capt, c.release, c.capture, res.calls)
				}
				if c.release && kind == "withdrawal" && c.run.cancel == "job" && !has(res.calls, "VoidWithdrawal:k1") {
					t.Fatalf("a withdrawal is voided with the cancel's fee: %v", res.calls)
				}
				if c.release && kind == custody.OwnerKindBatch && c.run.cancel == "job" && !has(res.calls, "SettleBatchCancel:k1") {
					t.Fatalf("a batch's members go back with resend_of through SettleBatchCancel: %v", res.calls)
				}
				if has(res.calls, "RecordBroadcast") {
					t.Fatalf("the cancel's hash is not recorded as the owner's send: %v", res.calls)
				}
			})
		}
	}
}

// A refused resolution says why (the zone's reason, the cannot-build error, the park the drive would have made).
func TestParkedResolveRefusalSaysWhy(t *testing.T) {
	for _, c := range []struct {
		run  pkRun
		want string
	}{
		{pkRun{kind: "withdrawal", cancel: "job", job: "rejected", looks: []string{"pending"}}, "the gateway refused the cancel: signer_refused: keyset_state"},
		{pkRun{kind: "withdrawal", cancel: "cannot", looks: []string{"pending"}}, custody.ParkedReasonCannotBuildCancel + "cannot bump"},
		{pkRun{kind: "withdrawal", cancel: "job", job: "done", looks: []string{"consumed"}}, "the cancel stopped: "},
	} {
		res := c.run.run(t)
		if res.status != custody.ResolutionRefused || !strings.Contains(res.result, c.want) {
			t.Errorf("%s %q, want refused with %q", res.status, res.result, c.want)
		}
	}
}

// A batch with nothing signed is discarded in one step (its members back in the queue), with no cancel.
func TestParkedResolveDiscardsAnUnsignedBatch(t *testing.T) {
	res := pkRun{kind: custody.OwnerKindBatch, discarded: true, looks: []string{"pending"}}.run(t)
	if res.status != custody.ResolutionSettled || has(res.calls, "EnqueueCancel") {
		t.Fatalf("%s %v", res.status, res.calls)
	}
}

// Restart (Gate addition 2): a run that finds the owner already released (it died after the release, before the end) ends as the owner ended; a run on a
// resolution already ended does nothing; one whose owner no longer carries this resolution's reason ends refused, touching nothing.
func TestParkedResolveRestarts(t *testing.T) {
	for _, c := range []struct {
		st     custody.ResolutionState
		status string
	}{
		{custody.ResolutionState{Open: true, OwnerKind: "withdrawal", OwnerID: "o1", OwnerStatus: "failed"}, custody.ResolutionSettled},
		{custody.ResolutionState{Open: true, OwnerKind: "withdrawal", OwnerID: "o1", OwnerStatus: "confirmed"}, custody.ResolutionSettledAsPaid},
		{custody.ResolutionState{Open: true, OwnerKind: custody.OwnerKindBatch, OwnerID: "o1", OwnerStatus: custody.BatchCancelled}, custody.ResolutionSettled},
		{custody.ResolutionState{Open: false, OwnerKind: "withdrawal", OwnerID: "o1", OwnerStatus: "broadcast"}, ""},
		{custody.ResolutionState{Open: true, OwnerKind: "withdrawal", OwnerID: "o1", OwnerStatus: "broadcast", Resolving: false}, custody.ResolutionRefused},
	} {
		res := pkRun{kind: c.st.OwnerKind, st: c.st, looks: []string{"pending"}}.run(t)
		if res.err != nil || res.status != c.status || has(res.calls, "EnqueueCancel") || len(releases(res.calls)) > 0 {
			t.Errorf("%+v: %q %v %v", c.st, res.status, res.calls, res.err)
		}
	}
}

var _ = errors.New

// PC1-fix1 item 3: the send can win before ParkedResolve starts, or while it runs up to a refused end. For each of the three ends that refuse (cannot build,
// nothing to free and not clean, the gateway refused the cancel), a send settled before the start, or settled by the time of the refused end, or mined
// below depth and then settled, ends settled_as_paid with the hold captured and nothing released; a send mined below depth that falls out of its block
// (reorged) leaves the refusal as it was.
func TestParkedResolveSendWonBeforeTheStart(t *testing.T) {
	ends := map[string]pkRun{
		"cannot build":               {cancel: "cannot", looks: []string{"pending"}},
		"nothing to free, not clean": {cancel: "none", free: false, looks: []string{"pending"}},
		"gateway refused the cancel": {cancel: "job", job: "rejected", looks: []string{"pending"}},
	}
	sends := []struct {
		name    string
		owner   []string
		status  string
		enqueue bool // the cancel was built
	}{
		{"settled before the start", []string{"send_settled"}, custody.ResolutionSettledAsPaid, false},
		{"settled before the refused end", []string{"pending", "send_settled"}, custody.ResolutionSettledAsPaid, true},
		{"mined below depth, then settled", []string{"pending", "mined", "mined", "send_settled"}, custody.ResolutionSettledAsPaid, true},
		{"mined below depth, then reorged out", []string{"pending", "mined", "pending"}, custody.ResolutionRefused, true},
	}
	for _, kind := range []string{"withdrawal", "sweep", custody.OwnerKindToCold, custody.OwnerKindConsolidate, custody.OwnerKindDrain, custody.OwnerKindRebalance} {
		for en, run := range ends {
			for _, sd := range sends {
				t.Run(kind+"/"+en+"/"+sd.name, func(t *testing.T) {
					r := run
					r.kind, r.owner = kind, sd.owner
					res := r.run(t)
					if res.err != nil || res.status != sd.status {
						t.Fatalf("%q %q %v; calls %v", res.status, res.result, res.err, res.calls)
					}
					if has(res.calls, "EnqueueCancel") != sd.enqueue {
						t.Fatalf("cancel built %v, want %v: %v", has(res.calls, "EnqueueCancel"), sd.enqueue, res.calls)
					}
					paid := sd.status == custody.ResolutionSettledAsPaid
					if rel, capt := releases(res.calls), captures(res.calls); len(rel) > 0 || paid != (len(capt) == 1) {
						t.Fatalf("released %v, captured %v: %v", rel, capt, res.calls)
					}
				})
			}
		}
	}
}

// A cancel of ours that settled while the owner was parked (the owner's own workflow had sent it) is released as a cancel, without building another.
func TestParkedResolveOurEarlierCancelSettled(t *testing.T) {
	res := pkRun{kind: "withdrawal", owner: []string{"cancel_settled"}, looks: []string{"pending"}}.run(t)
	if res.status != custody.ResolutionSettled || has(res.calls, "EnqueueCancel") || !has(res.calls, "VoidWithdrawal:k0") {
		t.Fatalf("%s %v", res.status, res.calls)
	}
}

// PC1-fix1a and fix2: the start's one real try (EnqueueResolutionCancel with first) and the renewal loop, which renews by itself only the keyset lag past
// not_after (custody.RenewableCancelRefusal); custody decides follow / wait / a / b / handed, and the renewal is driven to its settle.
func TestParkedResolveRenewsARefusedCancel(t *testing.T) {
	const a1, n2, n3 = "cancel:withdrawal:o1:a1", "cancel:withdrawal:o1:n2:a1", "cancel:withdrawal:o1:n3:a1"
	rc := func(c, job string) custody.ResolutionCancel {
		return custody.ResolutionCancel{Case: c, Job: job, Track: strings.TrimSuffix(job, ":a1")}
	}
	cases := []struct {
		name   string
		run    pkRun
		status string
		calls  []string // in order, among the First, Renew and Broadcast calls
	}{
		{"gateway lag, case a, settles", pkRun{jobs: map[string]string{a1: "gateway", n2: "done"}, renew: []custody.ResolutionCancel{rc(custody.RenewA, n2)}},
			custody.ResolutionSettled, []string{"Renew:a:" + n2, "Broadcast:" + n2}},
		{"cosigner lag, a sibling in flight, then case b, settles", pkRun{jobs: map[string]string{a1: "rejected", n2: "done"},
			renew: []custody.ResolutionCancel{{Wait: true}, rc(custody.RenewB, n2)}},
			custody.ResolutionSettled, []string{"Renew:wait", "Renew:b:" + n2, "Broadcast:" + n2}},
		{"the lag again (the successor not active yet), renewed again, settles", pkRun{jobs: map[string]string{a1: "rejected", n2: "rejected", n3: "done"},
			renew: []custody.ResolutionCancel{rc(custody.RenewB, n2), rc(custody.RenewB, n3)}},
			custody.ResolutionSettled, []string{"Renew:b:" + n2, "Renew:b:" + n3, "Broadcast:" + n3}},
		{"(i) a claimless cosigner refused (replay_cancel_claims): refused at once, no loop", pkRun{jobs: map[string]string{a1: "final"}, renew: []custody.ResolutionCancel{rc(custody.RenewB, n2)}},
			custody.ResolutionRefused, nil},
		{"(i) the second proposal: the start's real try is case b, settles", pkRun{first: []custody.ResolutionCancel{rc(custody.RenewB, n2)}, jobs: map[string]string{n2: "done"}},
			custody.ResolutionSettled, []string{"First:b:" + n2, "Broadcast:" + n2}},
		{"(ii) a restart after a1 expired and n2 signer_refused: b with n2's intent", pkRun{first: []custody.ResolutionCancel{rc(custody.RenewB, n3)}, jobs: map[string]string{n3: "done"}},
			custody.ResolutionSettled, []string{"First:b:" + n3, "Broadcast:" + n3}},
		{"the start waits for a job with the gateway, then follows it", pkRun{first: []custody.ResolutionCancel{{Wait: true}, rc(custody.RenewFollow, n2)}, jobs: map[string]string{n2: "done"}},
			custody.ResolutionSettled, []string{"First:wait", "First:follow:" + n2, "Broadcast:" + n2}},
		{"fix3a: a1 replay_cancel_claims with a sibling signing: Wait, then (still the real try) case b, settles", pkRun{first: []custody.ResolutionCancel{{Wait: true}, rc(custody.RenewB, n2)}, jobs: map[string]string{n2: "done"}},
			custody.ResolutionSettled, []string{"First:wait", "First:b:" + n2, "Broadcast:" + n2}},
		{"fix3a: the lag past 72 h: expired, no release", pkRun{jobs: map[string]string{a1: "rejected"}, renew: []custody.ResolutionCancel{{Expired: true, Final: "keyset_state: x, and the intent has expired"}}},
			custody.ResolutionExpired, []string{"Renew:expired"}},
		{"fix3a: the send settled at the cap: settled_as_paid", pkRun{jobs: map[string]string{a1: "rejected"}, owner: []string{"pending", "pending", "send_settled"},
			renew: []custody.ResolutionCancel{{Expired: true, Final: "keyset_state: x, and the intent has expired"}}},
			custody.ResolutionSettledAsPaid, []string{"Renew:expired"}},
		{"fix3a: past 72 h with a job signing: waits, then follows the signed attempt and settles", pkRun{jobs: map[string]string{a1: "rejected", n2: "done"},
			renew: []custody.ResolutionCancel{{Wait: true}, rc(custody.RenewFollow, n2)}},
			custody.ResolutionSettled, []string{"Renew:wait", "Renew:follow:" + n2, "Broadcast:" + n2}},
		{"the start's real try refused for good: refused, no loop", pkRun{first: []custody.ResolutionCancel{rc(custody.RenewB, n2)}, jobs: map[string]string{n2: "final"}, renew: []custody.ResolutionCancel{rc(custody.RenewB, n3)}},
			custody.ResolutionRefused, []string{"First:b:" + n2}},
		{"claimed by a drain: refused, no loop", pkRun{jobs: map[string]string{a1: "drain"}, renew: []custody.ResolutionCancel{rc(custody.RenewB, n2)}},
			custody.ResolutionRefused, nil},
		{"two rejected inputs, one not the lag: custody says final", pkRun{jobs: map[string]string{a1: "rejected"}},
			custody.ResolutionRefused, []string{"Renew:final"}},
		{"EVM: handed over to the drain during the wait: nothing to free, released", pkRun{jobs: map[string]string{a1: "rejected"}, free: true, renew: []custody.ResolutionCancel{{Handed: true}}},
			custody.ResolutionSettled, []string{"Renew:handed"}},
		{"EVM: handed over before the start: nothing to free", pkRun{first: []custody.ResolutionCancel{{Handed: true}}, free: true},
			custody.ResolutionSettled, []string{"First:handed"}},
		{"all done: followed", pkRun{jobs: map[string]string{a1: "rejected", n2: "done"}, renew: []custody.ResolutionCancel{rc(custody.RenewFollow, n2)}},
			custody.ResolutionSettled, []string{"Renew:follow:" + n2, "Broadcast:" + n2}},
		{"the renewal is refused for good", pkRun{jobs: map[string]string{a1: "rejected", n2: "final"}, renew: []custody.ResolutionCancel{rc(custody.RenewB, n2)}},
			custody.ResolutionRefused, []string{"Renew:b:" + n2}},
		{"the send settles while the cancel waits for its renewal", pkRun{jobs: map[string]string{a1: "rejected"}, owner: []string{"pending", "send_settled"}},
			custody.ResolutionSettledAsPaid, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			c.run.kind, c.run.cancel = "withdrawal", "job"
			c.run.looks = []string{"pending", "cancel_settled"}
			res := c.run.run(t)
			if res.err != nil || res.status != c.status {
				t.Fatalf("end %q (%s), err %v; calls %v", res.status, res.result, res.err, res.calls)
			}
			var got []string
			for _, k := range res.calls {
				if strings.HasPrefix(k, "Renew:") || strings.HasPrefix(k, "First:") || strings.HasPrefix(k, "Broadcast:") {
					got = append(got, k)
				}
			}
			if fmt.Sprint(got) != fmt.Sprint(c.calls) {
				t.Fatalf("calls %v, want %v", got, c.calls)
			}
			rel, capt := releases(res.calls), captures(res.calls)
			switch c.status {
			case custody.ResolutionSettled:
				if len(rel) != 1 || len(capt) != 0 {
					t.Fatalf("released %v captured %v, want one release", rel, capt)
				}
			case custody.ResolutionSettledAsPaid:
				if len(rel) != 0 || len(capt) != 1 {
					t.Fatalf("released %v captured %v, want one capture", rel, capt)
				}
			default:
				if len(rel)+len(capt) != 0 {
					t.Fatalf("released %v captured %v on a refused end", rel, capt)
				}
			}
		})
	}
}

// PC1-fix2 (P3): a resolution that keeps waiting (the successor not active for a long time) continues as new after maxResolveTurns renewals and looks,
// so its history stays bounded; the new run starts with its one real try.
func TestParkedResolveContinuesAsNew(t *testing.T) {
	res := pkRun{kind: "withdrawal", cancel: "job", looks: []string{"pending"}, jobs: map[string]string{"cancel:withdrawal:o1:a1": "rejected"},
		renew: []custody.ResolutionCancel{{Wait: true}}}.run(t)
	if !workflow.IsContinueAsNewError(res.err) {
		t.Fatalf("err %v, want continue-as-new", res.err)
	}
	n := 0
	for _, c := range res.calls {
		if c == "Renew:wait" {
			n++
		}
	}
	if n != maxResolveTurns-1 || res.status != "" {
		t.Fatalf("%d looks before continue-as-new, end %q", n, res.status)
	}
}

// PC1-fix3 (P3): a restart after the release and before the end decides the end from which transaction settled the owner, not from its status: on Bitcoin
// our cancel settles a sweep, a consolidation or a drain as "confirmed".
func TestParkedResolveRestartAfterTheRelease(t *testing.T) {
	for _, kind := range []string{"sweep", custody.OwnerKindConsolidate, custody.OwnerKindDrain, "withdrawal"} {
		for _, c := range []struct {
			status, look, want string
		}{
			{"confirmed", "cancel_settled", custody.ResolutionSettled},
			{"confirmed", "send_settled", custody.ResolutionSettledAsPaid},
			{"failed", "pending", custody.ResolutionSettled},
			{"confirmed", "pending", custody.ResolutionSettledAsPaid},
		} {
			t.Run(kind+" "+c.status+" "+c.look, func(t *testing.T) {
				res := pkRun{kind: kind, st: custody.ResolutionState{OwnerKind: kind, OwnerID: "o1", Part: "p", Open: true, Resolving: true, OwnerStatus: c.status},
					owner: []string{c.look}}.run(t)
				if res.err != nil || res.status != c.want {
					t.Fatalf("end %q (%s) %v, want %s; calls %v", res.status, res.result, res.err, c.want, res.calls)
				}
				if len(releases(res.calls))+len(captures(res.calls)) != 0 {
					t.Fatalf("released again: %v", res.calls)
				}
			})
		}
	}
}

// PC2: an abandon releases only through ReleaseAbandon (the third check, then one transaction); it never enqueues a cancel, never voids through the
// cancel's release; a wait waits, a refusal or "ours" ends refused saying why, and a send of ours that settles meanwhile settles as paid.
func TestParkedResolveAbandon(t *testing.T) {
	ab := func(st string, why string) custody.AbandonOutcome {
		return custody.AbandonOutcome{Status: st, Why: why}
	}
	st := custody.ResolutionState{OwnerKind: "withdrawal", OwnerID: "o1", Part: "p", Open: true, Resolving: true, OwnerStatus: "broadcast", Action: "abandon"}
	none := func(t *testing.T, r pkResult) {
		t.Helper()
		for _, c := range r.calls {
			if strings.HasPrefix(c, "EnqueueCancel") || strings.HasPrefix(c, "First:") || strings.HasPrefix(c, "Renew:") || strings.HasPrefix(c, "Broadcast") {
				t.Fatalf("an abandon ran the cancel path: %v", r.calls)
			}
		}
		if rel := releases(r.calls); len(rel) != 0 {
			t.Fatalf("an abandon released through the cancel's release: %v", rel)
		}
	}
	t.Run("released", func(t *testing.T) {
		r := pkRun{kind: "withdrawal", st: st, abandon: []custody.AbandonOutcome{ab(custody.ResolutionAbandoned, "abandoned: s1")}}.run(t)
		if r.err != nil || r.status != "" || !slices.Contains(r.calls, "End:abandoned") {
			t.Fatalf("%+v", r)
		}
		none(t, r)
	})
	t.Run("waits, then released", func(t *testing.T) {
		r := pkRun{kind: "withdrawal", st: st, abandon: []custody.AbandonOutcome{ab(custody.AbandonWait, "node"), ab(custody.AbandonWait, "depth"), ab(custody.ResolutionAbandoned, "")}}.run(t)
		if r.err != nil || len(slices.DeleteFunc(slices.Clone(r.calls), func(c string) bool { return c != "ReleaseAbandon:wait" })) != 2 || !slices.Contains(r.calls, "End:abandoned") {
			t.Fatalf("%+v", r)
		}
		none(t, r)
	})
	t.Run("refused at the third check", func(t *testing.T) {
		r := pkRun{kind: "withdrawal", st: st, abandon: []custody.AbandonOutcome{ab(custody.AbandonRefused, "S is no longer in block b1 (a reorg)")}}.run(t)
		if r.status != custody.ResolutionRefused || !strings.Contains(r.result, "re-check failed: S is no longer in block b1") {
			t.Fatalf("%+v", r)
		}
		none(t, r)
	})
	t.Run("ours: refused, settle as", func(t *testing.T) {
		r := pkRun{kind: "withdrawal", st: st, abandon: []custody.AbandonOutcome{{Status: custody.AbandonOurs, TxID: "t9", Why: "ours: settle as t9 (attempt cancel:withdrawal:o1:a1)"}}}.run(t)
		if r.status != custody.ResolutionRefused || !strings.HasPrefix(r.result, "ours: settle as t9") {
			t.Fatalf("%+v", r)
		}
		none(t, r)
	})
	t.Run("a send of ours settles while it waits: settled as paid", func(t *testing.T) {
		r := pkRun{kind: "withdrawal", st: st, owner: []string{"pending", "send_settled"}, abandon: []custody.AbandonOutcome{ab(custody.AbandonWait, "depth")}}.run(t)
		if r.status != custody.ResolutionSettledAsPaid {
			t.Fatalf("%+v", r)
		}
	})
}
