package workflow

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"go.temporal.io/sdk/activity"
	"go.temporal.io/sdk/testsuite"
	"go.temporal.io/sdk/workflow"

	"github.com/ws4charlie/quorum-vault/internal/custody"
)

// anchorRun runs a withdrawal whose first look finds it consumed; gone answers ReplaceGoneInputs. Every later look finds the latest attempt mined.
// old makes the execution one that started before btc-anchor-replace.
func anchorRun(t *testing.T, old bool, gone custody.GoneInputs) (calls []string, err error) {
	t.Helper()
	consumed := 1
	if gone.Wait {
		consumed = 2
	}
	calls, _, err = anchorRunWith(t, runOpts{old: old, gone: gone, maxRepl: 3, consumed: consumed})
	return
}

// errLog keeps the messages the workflow logs at error level (the ALERTs).
type errLog struct {
	mu   sync.Mutex
	msgs []string
}

func (l *errLog) Debug(string, ...any) {}
func (l *errLog) Info(string, ...any)  {}
func (l *errLog) Warn(string, ...any)  {}
func (l *errLog) Error(msg string, kv ...any) {
	l.mu.Lock()
	l.msgs = append(l.msgs, fmt.Sprint(append([]any{msg, " "}, kv...)...))
	l.mu.Unlock()
}

// runOpts: old (started before btc-anchor-replace), gone (what ReplaceGoneInputs answers; as the custody service does, a replacement asked for with the
// budget used up comes back Exhausted), the replacement budget maxRepl, the number of first looks that find the owner consumed, and refuse (the reason a
// replacement job is refused with; "" signs it).
type runOpts struct {
	old      bool
	gone     custody.GoneInputs
	maxRepl  int
	consumed int
	refuse   string
}

// anchorRunWith runs the withdrawal as anchorRun does, with o; it also returns the ALERTs.
func anchorRunWith(t *testing.T, o runOpts) (calls, alerts []string, err error) {
	t.Helper()
	old, gone, maxRepl, consumed := o.old, o.gone, o.maxRepl, o.consumed
	var ts testsuite.WorkflowTestSuite
	lg := &errLog{}
	ts.SetLogger(lg)
	env := ts.NewTestWorkflowEnvironment()
	env.RegisterWorkflow(WithdrawalWorkflow)
	var mu sync.Mutex
	rec := func(name string) { mu.Lock(); calls = append(calls, name); mu.Unlock() }
	reg := func(name string, fn any) { env.RegisterActivityWithOptions(fn, activity.RegisterOptions{Name: name}) }
	reg("LoadWithdrawal", func(context.Context, string) (WdState, error) {
		return WdState{Status: custody.WdSigning, Part: "p"}, nil
	})
	reg("WaitJob", func(_ context.Context, job string, _ time.Duration) (JobResult, error) {
		if o.refuse != "" && strings.Contains(job, ":r") {
			return JobResult{Status: custody.JobRejected, Reason: o.refuse}, nil
		}
		return JobResult{Status: custody.JobDone}, nil
	})
	reg("BroadcastJob", func(_ context.Context, _ OwnerArg, job string) (string, error) {
		rec("Broadcast:" + job)
		return "h-" + job, nil
	})
	reg("RecordBroadcast", func(context.Context, OwnerArg, string) error { return nil })
	n := 0
	reg("WaitNonce", func(context.Context, OwnerArg, time.Duration) (NonceResult, error) {
		mu.Lock()
		n++
		k := n
		mu.Unlock()
		if k <= consumed {
			return NonceResult{State: custody.AttemptConsumed}, nil
		}
		return NonceResult{State: custody.AttemptMined, Hash: "h-r"}, nil
	})
	nr := 0
	reg("ReplaceGoneInputs", func(_ context.Context, _ OwnerArg, k int, exhausted bool) (custody.GoneInputs, error) {
		rec("Replace")
		mu.Lock()
		nr++
		first := nr == 1
		mu.Unlock()
		g := gone
		if gone.Wait && !first {
			g = custody.GoneInputs{Job: "wd:w1:r1"} // the first read was only a pending parent; the next finds the input gone
		}
		if exhausted && g.Job != "" {
			return custody.GoneInputs{Exhausted: true}, nil
		}
		return g, nil
	})
	reg("DropRefusedReplacement", func(_ context.Context, _ OwnerArg, job string) (bool, error) { rec("Drop"); return true, nil })
	reg("ConsumedInfo", func(context.Context, OwnerArg) (string, error) { return "foreign_spend: x:0", nil })
	reg("EnqueueReplacement", func(context.Context, OwnerArg, string, int) (string, error) { rec("Bump"); return "r", nil })
	reg("SettleWithdrawal", func(context.Context, string, string) error { rec("Settle"); return nil })
	reg("VoidWithdrawal", func(context.Context, string, string, string) error { rec("Void"); return nil })
	reg("Park", func(_ context.Context, _ OwnerArg, why string) error { rec("Park:" + why); return nil })
	if old {
		env.OnGetVersion("btc-anchor-replace", workflow.DefaultVersion, 1).Return(workflow.DefaultVersion)
	}
	env.ExecuteWorkflow(WithdrawalWorkflow, Input{ID: "w1", T: Timings{SignTimeout: time.Second, StuckAfter: time.Hour, MaxReplacements: maxRepl, HotPoll: time.Second}})
	if !env.IsWorkflowCompleted() {
		t.Fatal("workflow did not complete")
	}
	lg.mu.Lock()
	defer lg.mu.Unlock()
	return calls, append([]string{}, lg.msgs...), env.GetWorkflowError()
}

// has reports a call that starts with prefix; a prefix with a colon matches the rest anywhere in the call ("Park:x": a park whose reason holds x).
func has(calls []string, prefix string) bool {
	name, arg, _ := strings.Cut(prefix, ":")
	for _, c := range calls {
		if strings.HasPrefix(c, name) && strings.Contains(c, arg) {
			return true
		}
	}
	return false
}

// A consumed withdrawal under the anchor rule is replaced, broadcast and settled, not parked.
func TestConsumedAnchoredWithdrawalIsReplaced(t *testing.T) {
	calls, err := anchorRun(t, false, custody.GoneInputs{Job: "wd:w1:r1"})
	if err != nil {
		t.Fatalf("%v (calls %v)", err, calls)
	}
	if !has(calls, "Replace") || !has(calls, "Broadcast:wd:w1:r1") || !has(calls, "Settle") || has(calls, "Park") {
		t.Fatalf("calls %v", calls)
	}
}

// Not anchored (no job, no park reason): parked as before. The anchor spent: parked with the outpoint.
func TestConsumedNotReplacedParks(t *testing.T) {
	calls, err := anchorRun(t, false, custody.GoneInputs{})
	if err == nil || !has(calls, "Park:foreign_spend: x:0") || has(calls, "Settle") {
		t.Fatalf("err %v, calls %v", err, calls)
	}
	calls, err = anchorRun(t, false, custody.GoneInputs{Park: "foreign_spend: a:0: the anchor of the transaction was spent"})
	if err == nil || !has(calls, "Park:foreign_spend: a:0: the anchor") {
		t.Fatalf("err %v, calls %v", err, calls)
	}
}

// An execution that started before the change parks as it did, without asking for a replacement (replay-safe).
func TestConsumedOldExecutionParksAsBefore(t *testing.T) {
	calls, err := anchorRun(t, true, custody.GoneInputs{Job: "wd:w1:r1"})
	if err == nil || has(calls, "Replace") || !has(calls, "Park") {
		t.Fatalf("err %v, calls %v", err, calls)
	}
}

// Nothing gone for good yet: no ALERT, no park; the workflow looks again, and replaces once the input is gone.
func TestConsumedButNothingGoneLooksAgain(t *testing.T) {
	calls, err := anchorRun(t, false, custody.GoneInputs{Wait: true})
	if err != nil {
		t.Fatalf("%v (calls %v)", err, calls)
	}
	if count(calls, "Replace") != 2 || !has(calls, "Broadcast:wd:w1:r1") || !has(calls, "Settle") || has(calls, "Park") {
		t.Fatalf("calls %v", calls)
	}
}

// VB3-fix1 (P2). Inputs gone with the anchor unspent, on an owner that is not rebuilt around them (a sweep, a consolidation, a drain, or a gone
// cancel output): parked, and the ALERT says books vs chain drift, not a possible compromise. The anchor spent still says compromise.
func TestConsumedDriftParksWithoutCompromise(t *testing.T) {
	why := "books vs chain drift: b:0 (spent) gone, the anchor unspent; not replaced: a sweep's amount is the sum of its inputs"
	calls, alerts, err := anchorRunWith(t, runOpts{gone: custody.GoneInputs{Park: why, Drift: true}, maxRepl: 3, consumed: 1})
	if err == nil || !has(calls, "Park:books vs chain drift: b:0") {
		t.Fatalf("err %v, calls %v", err, calls)
	}
	if !hasAlert(alerts, "books vs chain drift: b:0") || hasAlert(alerts, "compromise") {
		t.Fatalf("alerts %v", alerts)
	}
	_, alerts, _ = anchorRunWith(t, runOpts{gone: custody.GoneInputs{Park: "foreign_spend: a:0: the anchor of the transaction was spent"}, maxRepl: 3, consumed: 1})
	if !hasAlert(alerts, "possible key compromise") {
		t.Fatalf("anchor spent: alerts %v", alerts)
	}
}

// VB3-fix1 (P3-1). The consumed branch keeps to max_replacements: the first anchor replacement uses up the budget of one; consumed again, nothing more is
// built: an ALERT, and the workflow looks again (here the next look finds it mined).
func TestConsumedKeepsToMaxReplacements(t *testing.T) {
	calls, alerts, err := anchorRunWith(t, runOpts{gone: custody.GoneInputs{Job: "wd:w1:r1"}, maxRepl: 1, consumed: 2})
	if err != nil {
		t.Fatalf("%v (calls %v)", err, calls)
	}
	if count(calls, "Replace") != 2 || count(calls, "Broadcast:wd:w1:r1") != 1 || has(calls, "Park") || !has(calls, "Settle") || !hasAlert(alerts, "replacements are exhausted") {
		t.Fatalf("calls %v, alerts %v", calls, alerts)
	}
}

func hasAlert(alerts []string, s string) bool {
	for _, a := range alerts {
		if strings.Contains(a, s) {
			return true
		}
	}
	return false
}

// VB3-fix2 (P1). The budget used up by fee bumps does not hide what the consumed outcome is: the anchor spent outside still parks with the compromise
// ALERT, and drift still parks.
func TestConsumedWithTheBudgetUsedUpStillParks(t *testing.T) {
	calls, alerts, err := anchorRunWith(t, runOpts{gone: custody.GoneInputs{Park: "foreign_spend: a:0: the anchor of the transaction was spent"}, maxRepl: 0, consumed: 1})
	if err == nil || !has(calls, "Park:foreign_spend: a:0") || !hasAlert(alerts, "possible key compromise") {
		t.Fatalf("anchor spent: err %v, calls %v, alerts %v", err, calls, alerts)
	}
	calls, alerts, err = anchorRunWith(t, runOpts{gone: custody.GoneInputs{Park: "books vs chain drift: b:0 (spent) gone", Drift: true}, maxRepl: 0, consumed: 1})
	if err == nil || !has(calls, "Park:books vs chain drift: b:0") || hasAlert(alerts, "compromise") {
		t.Fatalf("drift: err %v, calls %v, alerts %v", err, calls, alerts)
	}
}

// VB3-fix2 (P3-3). The zone refuses the replacement's new inputs because the generation is draining (keyset_state): parked at once, with the hint to
// cancel, instead of building it again and again.
func TestConsumedReplacementRefusedByKeysetParks(t *testing.T) {
	calls, alerts, err := anchorRunWith(t, runOpts{gone: custody.GoneInputs{Job: "wd:w1:r1"}, maxRepl: 3, consumed: 5,
		refuse: "keyset_state: c:0 is free and the inputs are under a draining generation"})
	if err == nil || count(calls, "Replace") != 1 || !has(calls, "Drop") || !has(calls, "Park:keyset_state") || !has(calls, "Park:cancel the send") || has(calls, "Settle") {
		t.Fatalf("err %v, calls %v", err, calls)
	}
	if !hasAlert(alerts, "the generation is draining") {
		t.Fatalf("alerts %v", alerts)
	}
	// Drop comes before Park: the operator's cancel starts from the send the zone signed.
	if i, j := index(calls, "Drop"), index(calls, "Park"); i < 0 || i > j {
		t.Fatalf("calls %v", calls)
	}
	// Another keyset refusal: parked with the zone's reason, no draining hint (VB3-fix3 P3-2).
	calls, _, err = anchorRunWith(t, runOpts{gone: custody.GoneInputs{Job: "wd:w1:r1"}, maxRepl: 3, consumed: 5,
		refuse: "keyset_state: generation 1 of btc is retired: it signs nothing"})
	if err == nil || !has(calls, "Park:it signs nothing") || has(calls, "Park:cancel the send") {
		t.Fatalf("other keyset reason: err %v, calls %v", err, calls)
	}
	// A cosigner's draining refusal arrives wrapped: it parks with the hint too (VB3-fix4 P3-1).
	calls, _, err = anchorRunWith(t, runOpts{gone: custody.GoneInputs{Job: "wd:w1:r1"}, maxRepl: 3, consumed: 5,
		refuse: "signer_refused: cosigner c2: keyset_state: x is free and the inputs are under a draining generation: a replacement takes no new output"})
	if err == nil || !has(calls, "Drop") || !has(calls, "Park:cancel the send") {
		t.Fatalf("wrapped cosigner refusal: err %v, calls %v", err, calls)
	}
}

// VB3-fix3 (P2). A replacement refused for any other reason is undone too before the workflow waits and builds again.
func TestConsumedReplacementNotSignedIsDropped(t *testing.T) {
	calls, _, err := anchorRunWith(t, runOpts{gone: custody.GoneInputs{Job: "wd:w1:r1"}, maxRepl: 3, consumed: 1, refuse: "policy_x: no"})
	if err != nil || !has(calls, "Drop") || has(calls, "Park") {
		t.Fatalf("err %v, calls %v", err, calls)
	}
}

func index(calls []string, prefix string) int {
	for i, c := range calls {
		if strings.HasPrefix(c, prefix) {
			return i
		}
	}
	return -1
}

// VB3b S1. A sweep whose input is gone with the anchor unspent (ReplaceGoneInputs asks for a cancel without it): the sweep's cancel is enqueued,
// signed and broadcast, and once it mines the sweep settles with the cancel's hash, not parked. An execution that started before
// btc-anchor-cancel-bad-input parks as it did.
func TestConsumedSweepIsCancelledWithoutTheGoneInput(t *testing.T) {
	for _, old := range []bool{false, true} {
		t.Run(fmt.Sprint("old=", old), func(t *testing.T) {
			var ts testsuite.WorkflowTestSuite
			lg := &errLog{}
			ts.SetLogger(lg)
			env := ts.NewTestWorkflowEnvironment()
			env.RegisterWorkflow(SweepWorkflow)
			var mu sync.Mutex
			var calls []string
			rec := func(name string) { mu.Lock(); calls = append(calls, name); mu.Unlock() }
			reg := func(name string, fn any) { env.RegisterActivityWithOptions(fn, activity.RegisterOptions{Name: name}) }
			reg("LoadSweep", func(context.Context, string) (SweepState, error) {
				return SweepState{Status: "planned", Part: "p", SettlesCancel: true}, nil
			})
			reg("BuildSweepJob", func(context.Context, string) (string, error) { return "sw:s1:a1", nil })
			reg("WaitJob", func(context.Context, string, time.Duration) (JobResult, error) {
				return JobResult{Status: custody.JobDone}, nil
			})
			reg("BroadcastJob", func(_ context.Context, _ OwnerArg, job string) (string, error) {
				rec("Broadcast:" + job)
				return "h-" + job, nil
			})
			reg("RecordBroadcast", func(context.Context, OwnerArg, string) error { return nil })
			n := 0
			reg("WaitNonce", func(context.Context, OwnerArg, time.Duration) (NonceResult, error) {
				mu.Lock()
				n++
				k := n
				mu.Unlock()
				if k == 1 {
					return NonceResult{State: custody.AttemptConsumed}, nil
				}
				return NonceResult{State: custody.AttemptCancelled, Hash: "h-cancel"}, nil
			})
			reg("ReplaceGoneInputs", func(context.Context, OwnerArg, int, bool) (custody.GoneInputs, error) {
				rec("Replace")
				return custody.GoneInputs{Park: "books vs chain drift: b:0 (spent) gone, the anchor unspent", Drift: true, Cancel: true}, nil
			})
			reg("EnqueueCancel", func(context.Context, OwnerArg) (string, error) { rec("Cancel"); return "cancel:sweep:s1:a1", nil })
			reg("ConsumedInfo", func(context.Context, OwnerArg) (string, error) { return "foreign_spend: b:0", nil })
			reg("EnqueueReplacement", func(context.Context, OwnerArg, string, int) (string, error) { rec("Bump"); return "r", nil })
			reg("SettleSweep", func(_ context.Context, _ string, hash string, _ bool) error { rec("Settle:" + hash); return nil })
			reg("FailSweep", func(_ context.Context, _ string, why, _ string) error { rec("Fail:" + why); return nil })
			reg("TrueUp", func(context.Context, string) (bool, error) { return true, nil })
			reg("Park", func(_ context.Context, _ OwnerArg, why string) error { rec("Park:" + why); return nil })
			if old {
				env.OnGetVersion("btc-anchor-cancel-bad-input", workflow.DefaultVersion, 1).Return(workflow.DefaultVersion)
			}
			env.ExecuteWorkflow(SweepWorkflow, Input{ID: "s1", T: Timings{SignTimeout: time.Second, StuckAfter: time.Hour, MaxReplacements: 3, HotPoll: time.Second}})
			if !env.IsWorkflowCompleted() {
				t.Fatal("workflow did not complete")
			}
			err := env.GetWorkflowError()
			if old {
				if err == nil || !has(calls, "Park:books vs chain drift: b:0") || has(calls, "Cancel") || has(calls, "Settle") {
					t.Fatalf("old: err %v, calls %v", err, calls)
				}
				return
			}
			if err != nil || !has(calls, "Cancel") || !has(calls, "Broadcast:cancel:sweep:s1:a1") || !has(calls, "Settle:h-cancel") || has(calls, "Park") || has(calls, "Fail") {
				t.Fatalf("err %v, calls %v", err, calls)
			}
			if !hasAlert(lg.msgs, "cancelling without it") {
				t.Fatalf("alerts %v", lg.msgs)
			}
		})
	}
}
