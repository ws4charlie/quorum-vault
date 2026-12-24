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
	calls, _, err = anchorRunWith(t, old, gone, 3, consumed)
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

// anchorRunWith is anchorRun with the replacement budget maxRepl and the number of first looks that find the owner consumed; it also returns the ALERTs.
func anchorRunWith(t *testing.T, old bool, gone custody.GoneInputs, maxRepl, consumed int) (calls, alerts []string, err error) {
	t.Helper()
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
		if k <= consumed {
			return NonceResult{State: custody.AttemptConsumed}, nil
		}
		return NonceResult{State: custody.AttemptMined, Hash: "h-r"}, nil
	})
	nr := 0
	reg("ReplaceGoneInputs", func(_ context.Context, _ OwnerArg, k int) (custody.GoneInputs, error) {
		rec("Replace")
		mu.Lock()
		nr++
		first := nr == 1
		mu.Unlock()
		if gone.Wait && !first {
			return custody.GoneInputs{Job: "wd:w1:r1"}, nil // the first read was only a pending parent; the next finds the input gone
		}
		return gone, nil
	})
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
	calls, alerts, err := anchorRunWith(t, false, custody.GoneInputs{Park: why, Drift: true}, 3, 1)
	if err == nil || !has(calls, "Park:books vs chain drift: b:0") {
		t.Fatalf("err %v, calls %v", err, calls)
	}
	if !hasAlert(alerts, "books vs chain drift: b:0") || hasAlert(alerts, "compromise") {
		t.Fatalf("alerts %v", alerts)
	}
	_, alerts, _ = anchorRunWith(t, false, custody.GoneInputs{Park: "foreign_spend: a:0: the anchor of the transaction was spent"}, 3, 1)
	if !hasAlert(alerts, "possible key compromise") {
		t.Fatalf("anchor spent: alerts %v", alerts)
	}
}

// VB3-fix1 (P3-1). The consumed branch keeps to max_replacements: the first anchor replacement uses up the budget of one; consumed again, nothing more is
// built: an ALERT, and the workflow looks again (here the next look finds it mined).
func TestConsumedKeepsToMaxReplacements(t *testing.T) {
	calls, alerts, err := anchorRunWith(t, false, custody.GoneInputs{Job: "wd:w1:r1"}, 1, 2)
	if err != nil {
		t.Fatalf("%v (calls %v)", err, calls)
	}
	if count(calls, "Replace") != 1 || has(calls, "Park") || !has(calls, "Settle") || !hasAlert(alerts, "replacements are exhausted") {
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
