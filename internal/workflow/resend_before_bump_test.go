package workflow

import (
	"context"
	"sync"
	"testing"
	"time"

	"go.temporal.io/sdk/activity"
	"go.temporal.io/sdk/testsuite"
	"go.temporal.io/sdk/workflow"

	"github.com/ws4charlie/quorum-vault/internal/custody"
)

// resendRun runs a withdrawal whose send is broadcast and then watched; waits answers the n-th WaitNonce. The bump deadline has always passed
// (StuckAfter 0), so every step that may bump does. old makes the execution one that started before btc-resend-before-bump.
func resendRun(t *testing.T, old bool, waits func(n int) NonceResult) (calls []string) {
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
	nWait := 0
	reg("WaitNonce", func(context.Context, OwnerArg, time.Duration) (NonceResult, error) {
		mu.Lock()
		nWait++
		n := nWait
		mu.Unlock()
		rec("WaitNonce")
		return waits(n), nil
	})
	reg("EnqueueReplacement", func(_ context.Context, _ OwnerArg, _ string, n int) (string, error) { rec("Bump"); return "r", nil })
	reg("SettleWithdrawal", func(context.Context, string, string) error { rec("Settle"); return nil })
	reg("VoidWithdrawal", func(context.Context, string, string, string) error { rec("Void"); return nil })
	reg("Park", func(context.Context, OwnerArg, string) error { rec("Park"); return nil })
	if old {
		env.OnGetVersion("btc-resend-before-bump", workflow.DefaultVersion, 1).Return(workflow.DefaultVersion)
	}
	env.ExecuteWorkflow(WithdrawalWorkflow, Input{ID: "w1", T: Timings{SignTimeout: time.Second, StuckAfter: 0, MaxReplacements: 3, HotPoll: time.Second}})
	if !env.IsWorkflowCompleted() {
		t.Fatal("workflow did not complete")
	}
	if err := env.GetWorkflowError(); err != nil {
		t.Fatalf("%v (calls %v)", err, calls)
	}
	return calls
}

// A wait handed back by a stopping worker is not acted on: the next worker looks again (where a forgotten original is sent again) before any bump.
func TestHandedBackWaitIsNotActedOn(t *testing.T) {
	calls := resendRun(t, false, func(n int) NonceResult {
		if n == 1 {
			return NonceResult{State: custody.AttemptPending, Handback: true}
		}
		return NonceResult{State: custody.AttemptMined, Hash: "h-a"}
	})
	if count(calls, "Bump") != 0 || count(calls, "WaitNonce") != 2 || count(calls, "Settle") != 1 {
		t.Fatalf("activities %v: a handed-back wait led to a bump", calls)
	}
}

// The same history on an execution that started before the change keeps the old steps: it bumps on the handed-back wait (replay-safe).
func TestHandedBackWaitOnAnOldExecutionKeepsTheOldSteps(t *testing.T) {
	calls := resendRun(t, true, func(n int) NonceResult {
		if n == 1 {
			return NonceResult{State: custody.AttemptPending, Handback: true}
		}
		return NonceResult{State: custody.AttemptMined, Hash: "h-a"}
	})
	if count(calls, "Bump") != 1 || count(calls, "Settle") != 1 {
		t.Fatalf("activities %v: an old execution must bump as before", calls)
	}
}

// A wait that is not handed back still bumps a stuck send, with or without the version (no change for the common case).
func TestStuckSendIsStillBumped(t *testing.T) {
	for _, old := range []bool{false, true} {
		calls := resendRun(t, old, func(n int) NonceResult {
			if n == 1 {
				return NonceResult{State: custody.AttemptPending}
			}
			return NonceResult{State: custody.AttemptMined, Hash: "h-r"}
		})
		if count(calls, "Bump") != 1 {
			t.Fatalf("old=%v activities %v: a stuck send was not bumped", old, calls)
		}
	}
}

func TestLookBeforeBump(t *testing.T) {
	t0 := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	const after = 6 * time.Second
	due := t0.Add(-time.Second) // the bump deadline has passed
	cases := []struct {
		name           string
		n              NonceResult
		forgotten      bool
		act            bool
		stuckAt        time.Time
		forgottenAfter bool
	}{
		{"handback: not acted on, nothing changes", NonceResult{Handback: true, Resent: true}, false, false, due, false},
		{"seen in the node: the deadline stays", NonceResult{}, false, true, due, false},
		{"resent: the full stuck time again", NonceResult{Resent: true}, false, true, t0.Add(after), false},
		{"first found forgotten: the full stuck time again", NonceResult{Forgotten: true}, false, true, t0.Add(after), true},
		{"still forgotten (the node refuses it): the deadline stays, the bump comes", NonceResult{Forgotten: true}, true, true, due, true},
		{"resent while forgotten: the full stuck time again", NonceResult{Resent: true}, true, true, t0.Add(after), false},
	}
	for _, c := range cases {
		act, at, f := lookBeforeBump(c.n, t0, due, after, c.forgotten)
		if act != c.act || !at.Equal(c.stuckAt) || f != c.forgottenAfter {
			t.Errorf("%s: act=%v stuckAt=%v forgotten=%v, want %v %v %v", c.name, act, at, f, c.act, c.stuckAt, c.forgottenAfter)
		}
	}
	// A later deadline is never pulled earlier.
	later := t0.Add(time.Hour)
	if _, at, _ := lookBeforeBump(NonceResult{Resent: true}, t0, later, after, false); !at.Equal(later) {
		t.Errorf("a later deadline moved to %v", at)
	}
}
