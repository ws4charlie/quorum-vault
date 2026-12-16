package workflow

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/mock"
	"go.temporal.io/sdk/activity"
	"go.temporal.io/sdk/testsuite"
	"go.temporal.io/sdk/workflow"

	"github.com/ws4charlie/quorum-vault/internal/custody"
)

// resendRun runs a withdrawal whose send is broadcast and then watched; waits answers the n-th WaitNonce. The bump deadline has always passed
// (StuckAfter 0), so every step that may bump does. old makes the execution one that started before btc-resend-before-bump.
func resendRun(t *testing.T, old bool, waits func(n int) NonceResult) (calls []string, waitAt []time.Time) {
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
		waitAt = append(waitAt, env.Now())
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
	return calls, waitAt
}

// A wait handed back by a stopping worker is not acted on: the next worker looks again (where a forgotten original is sent again) before any bump.
func TestHandedBackWaitIsNotActedOn(t *testing.T) {
	calls, waitAt := resendRun(t, false, func(n int) NonceResult {
		if n == 1 {
			return NonceResult{State: custody.AttemptPending, Handback: true}
		}
		return NonceResult{State: custody.AttemptMined, Hash: "h-a"}
	})
	if count(calls, "Bump") != 0 || count(calls, "WaitNonce") != 2 || count(calls, "Settle") != 1 {
		t.Fatalf("activities %v: a handed-back wait led to a bump", calls)
	}
	// The look after a handback waits a second first, so a worker that takes a while to stop cannot fill the history with waits.
	if d := waitAt[1].Sub(waitAt[0]); d < time.Second {
		t.Fatalf("the wait after a handback started %v after the handed-back one, want >= 1s", d)
	}
}

// The same history on an execution that started before the change keeps the old steps: it bumps on the handed-back wait (replay-safe).
func TestHandedBackWaitOnAnOldExecutionKeepsTheOldSteps(t *testing.T) {
	calls, _ := resendRun(t, true, func(n int) NonceResult {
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
		calls, _ := resendRun(t, old, func(n int) NonceResult {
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
	due := t0.Add(-time.Second)   // the bump deadline has passed
	start := t0.Add(-time.Minute) // the drive began
	r := t0.Add(-2 * time.Second) // a resend the node took
	fresh := lookState{SeenResend: start}
	cases := []struct {
		name    string
		n       NonceResult
		s       lookState
		act     bool
		stuckAt time.Time
		next    lookState
		again   bool
	}{
		{"handback: not acted on, nothing changes", NonceResult{Handback: true, ResentAt: r}, fresh, false, due, fresh, false},
		{"seen in the node: the deadline stays", NonceResult{}, fresh, true, due, fresh, false},
		{"resent: the stuck time again from the resend", NonceResult{ResentAt: r}, fresh, true, r.Add(after), lookState{SeenResend: r, Forgets: 1, Resent: true}, false},
		{"a resend from before the drive: ignored", NonceResult{ResentAt: start.Add(-time.Second)}, fresh, true, due, fresh, false},
		{"the same resend again (a retried wait): nothing more", NonceResult{ResentAt: r}, lookState{SeenResend: r, Forgets: 1, Resent: true}, true, due, lookState{SeenResend: r, Forgets: 1, Resent: true}, false},
		{"first found forgotten: the stuck time again from now", NonceResult{Forgotten: true}, fresh, true, t0.Add(after), lookState{Forgotten: true, SeenResend: start, Forgets: 1}, false},
		{"still forgotten (the node refuses it): the deadline stays", NonceResult{Forgotten: true}, lookState{Forgotten: true, SeenResend: start, Forgets: 1}, true, due, lookState{Forgotten: true, SeenResend: start, Forgets: 1}, false},
		{"resent while forgotten: the same forgetting, from the resend", NonceResult{ResentAt: r}, lookState{Forgotten: true, SeenResend: start, Forgets: 1}, true, r.Add(after), lookState{SeenResend: r, Forgets: 1, Resent: true}, false},
		{"forgotten again after a resend: no more time, ALERT", NonceResult{Forgotten: true, ResentAt: r}, lookState{SeenResend: r, Forgets: 1, Resent: true}, true, due, lookState{Forgotten: true, SeenResend: r, Forgets: 2}, true},
		{"a second resend taken within the same forgetting (taken, lost again, still Forgotten): no more time, ALERT", NonceResult{Forgotten: true, ResentAt: t0}, lookState{Forgotten: true, SeenResend: r, Forgets: 1, Resent: true}, true, due, lookState{Forgotten: true, SeenResend: t0, Forgets: 2, Resent: true}, true},
		{"resent again after that: no more time, no second ALERT", NonceResult{ResentAt: t0}, lookState{SeenResend: r, Forgets: 2}, true, due, lookState{SeenResend: t0, Forgets: 3, Resent: true}, false},
	}
	for _, c := range cases {
		act, at, next, again := lookBeforeBump(c.n, t0, due, after, c.s)
		if act != c.act || !at.Equal(c.stuckAt) || next != c.next || again != c.again {
			t.Errorf("%s: act=%v stuckAt=%v next=%+v again=%v, want %v %v %+v %v", c.name, act, at, next, again, c.act, c.stuckAt, c.next, c.again)
		}
	}
	// A later deadline is never pulled earlier.
	later := t0.Add(time.Hour)
	if _, at, _, _ := lookBeforeBump(NonceResult{ResentAt: r}, t0, later, after, fresh); !at.Equal(later) {
		t.Errorf("a later deadline moved to %v", at)
	}
}

// alertLog keeps the workflow's error-level messages.
type alertLog struct {
	mu   sync.Mutex
	errs []string
}

func (l *alertLog) Debug(string, ...any) {}
func (l *alertLog) Info(string, ...any)  {}
func (l *alertLog) Warn(string, ...any)  {}
func (l *alertLog) Error(msg string, _ ...any) {
	l.mu.Lock()
	l.errs = append(l.errs, msg)
	l.mu.Unlock()
}

// driveRun runs a withdrawal through driveTx on the workflow's clock: StuckAfter 30s, each WaitNonce takes its 10s slice. look answers the n-th
// WaitNonce (t0 is the start); a non-nil error fails that attempt and Temporal retries it. Once the send is bumped every wait reports it mined. It
// returns when the bump was asked for (zero if never) and the ALERTs logged.
func driveRun(t *testing.T, look func(n int, t0 time.Time) (NonceResult, error)) (bumpAt time.Time, t0 time.Time, alerts []string) {
	t.Helper()
	var ts testsuite.WorkflowTestSuite
	logs := &alertLog{}
	ts.SetLogger(logs)
	env := ts.NewTestWorkflowEnvironment()
	t0 = time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	env.SetStartTime(t0)
	env.RegisterWorkflow(WithdrawalWorkflow)
	reg := func(name string, fn any) { env.RegisterActivityWithOptions(fn, activity.RegisterOptions{Name: name}) }
	reg("LoadWithdrawal", func(context.Context, string) (WdState, error) {
		return WdState{Status: custody.WdSigning, Part: "p"}, nil
	})
	reg("WaitJob", func(context.Context, string, time.Duration) (JobResult, error) {
		return JobResult{Status: custody.JobDone}, nil
	})
	reg("BroadcastJob", func(_ context.Context, _ OwnerArg, job string) (string, error) { return "h-" + job, nil })
	reg("RecordBroadcast", func(context.Context, OwnerArg, string) error { return nil })
	var mu sync.Mutex
	nWait := 0
	reg("WaitNonce", func(context.Context, OwnerArg, time.Duration) (NonceResult, error) { return NonceResult{}, nil })
	reg("EnqueueReplacement", func(context.Context, OwnerArg, string, int) (string, error) {
		mu.Lock()
		bumpAt = env.Now()
		mu.Unlock()
		return "r", nil
	})
	reg("SettleWithdrawal", func(context.Context, string, string) error { return nil })
	reg("VoidWithdrawal", func(context.Context, string, string, string) error { return nil })
	reg("Park", func(context.Context, OwnerArg, string) error { return nil })
	env.OnActivity("WaitNonce", mock.Anything, mock.Anything, mock.Anything).Return(func(context.Context, OwnerArg, time.Duration) (NonceResult, error) {
		mu.Lock()
		defer mu.Unlock()
		if !bumpAt.IsZero() {
			return NonceResult{State: custody.AttemptMined, Hash: "h-r"}, nil
		}
		nWait++
		return look(nWait, t0)
	}).After(10 * time.Second)
	env.ExecuteWorkflow(WithdrawalWorkflow, Input{ID: "w1", T: Timings{SignTimeout: time.Second, StuckAfter: 30 * time.Second, MaxReplacements: 3, HotPoll: time.Second}})
	if !env.IsWorkflowCompleted() {
		t.Fatal("workflow did not complete")
	}
	if err := env.GetWorkflowError(); err != nil {
		t.Fatal(err)
	}
	for _, m := range logs.errs {
		if strings.HasPrefix(m, "ALERT") {
			alerts = append(alerts, m)
		}
	}
	return bumpAt, t0, alerts
}

// The node took the original sent again, then the wait failed (an RPC error, a worker crash) and was retried. The retry sees the original known,
// and only the database still says it was sent again (ResentAt): the stuck time runs from the resend, so the original is not bumped at once.
func TestResendSeenByARetriedWaitPutsTheBumpOff(t *testing.T) {
	bumpAt, t0, alerts := driveRun(t, func(n int, t0 time.Time) (NonceResult, error) {
		switch n {
		case 1:
			return NonceResult{State: custody.AttemptPending}, nil
		case 2: // the node took the resend at t0+15s; then the poll failed
			return NonceResult{}, errors.New("rpc: connection reset")
		}
		return NonceResult{State: custody.AttemptPending, ResentAt: t0.Add(15 * time.Second)}, nil
	})
	if bumpAt.IsZero() || bumpAt.Before(t0.Add(45*time.Second)) {
		t.Fatalf("bumped at %v after the start, want not before 45s (the resend at 15s + the stuck time)", bumpAt.Sub(t0))
	}
	if len(alerts) != 0 {
		t.Fatalf("alerts %v", alerts)
	}
}

// Found forgotten, then sent again and taken: one forgetting. The stuck time runs from the resend; no ALERT.
func TestForgottenThenResentIsOneForgetting(t *testing.T) {
	bumpAt, t0, alerts := driveRun(t, func(n int, t0 time.Time) (NonceResult, error) {
		switch n {
		case 1:
			return NonceResult{State: custody.AttemptPending, Forgotten: true}, nil
		}
		return NonceResult{State: custody.AttemptPending, ResentAt: t0.Add(18 * time.Second)}, nil
	})
	if bumpAt.IsZero() || bumpAt.Before(t0.Add(48*time.Second)) {
		t.Fatalf("bumped at %v after the start, want not before 48s", bumpAt.Sub(t0))
	}
	if len(alerts) != 0 {
		t.Fatalf("alerts %v", alerts)
	}
}

// A node that forgets the original again after it took it back gets no second stuck time: the old deadline applies and an ALERT says why.
func TestForgottenAgainAfterAResendBumpsAtTheOldDeadline(t *testing.T) {
	bumpAt, t0, alerts := driveRun(t, func(n int, t0 time.Time) (NonceResult, error) {
		resent := t0.Add(5 * time.Second) // deadline 35s
		if n <= 2 {
			return NonceResult{State: custody.AttemptPending, ResentAt: resent}, nil
		}
		return NonceResult{State: custody.AttemptPending, ResentAt: resent, Forgotten: true}, nil // from 30s: forgotten again
	})
	if bumpAt.IsZero() || bumpAt.Before(t0.Add(35*time.Second)) || !bumpAt.Before(t0.Add(50*time.Second)) {
		t.Fatalf("bumped at %v after the start, want between 35s and 50s (no second stuck time)", bumpAt.Sub(t0))
	}
	if len(alerts) != 1 || !strings.Contains(alerts[0], "withdrawal w1 original forgotten again after a resend; bumping") {
		t.Fatalf("alerts %v", alerts)
	}
}

// A node that takes every resend and loses it again before the next look (a crash loop; a balanced RPC endpoint whose send and query reach
// different backends): every look says Forgotten with a new ResentAt. Only the first resend gives stuck time; the second is a second forgetting,
// with the ALERT, and the bump comes at that first deadline.
func TestResendTakenAndLostEverySliceBumpsAtTheFirstExtension(t *testing.T) {
	bumpAt, t0, alerts := driveRun(t, func(n int, t0 time.Time) (NonceResult, error) {
		if n <= 30 { // look n ends at n*10s; the resend in it at n*10s-5s
			return NonceResult{State: custody.AttemptPending, Forgotten: true, ResentAt: t0.Add(time.Duration(n)*10*time.Second - 5*time.Second)}, nil
		}
		return NonceResult{State: custody.AttemptPending}, nil
	})
	// The first resend (5s) gives the deadline 35s; the bump must come within one StuckAfter of it.
	if bumpAt.IsZero() || bumpAt.Before(t0.Add(35*time.Second)) || !bumpAt.Before(t0.Add(65*time.Second)) {
		t.Fatalf("bumped at %v after the start, want between 35s and 65s", bumpAt.Sub(t0))
	}
	if len(alerts) != 1 || !strings.Contains(alerts[0], "original forgotten again after a resend; bumping") {
		t.Fatalf("alerts %v", alerts)
	}
}
