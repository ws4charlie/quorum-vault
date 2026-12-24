package workflow

import (
	"context"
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
	var ts testsuite.WorkflowTestSuite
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
		if k == 1 || (gone.Wait && k == 2) {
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
	env.ExecuteWorkflow(WithdrawalWorkflow, Input{ID: "w1", T: Timings{SignTimeout: time.Second, StuckAfter: time.Hour, MaxReplacements: 3, HotPoll: time.Second}})
	if !env.IsWorkflowCompleted() {
		t.Fatal("workflow did not complete")
	}
	return calls, env.GetWorkflowError()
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
