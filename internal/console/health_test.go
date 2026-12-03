package console

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ws4charlie/quorum-vault/internal/auth"
	"github.com/ws4charlie/quorum-vault/internal/auth/authtest"
	"github.com/ws4charlie/quorum-vault/internal/custody"
	"github.com/ws4charlie/quorum-vault/internal/db/dbtest"
)

func healthOf(t *testing.T, g *rig) healthResponse {
	t.Helper()
	w := g.get(g.h, "/console/v1/health", g.consoleToken("h-"+t.Name(), viewer, nil))
	if w.Code != http.StatusOK {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	var h healthResponse
	if err := json.Unmarshal(w.Body.Bytes(), &h); err != nil {
		t.Fatal(err)
	}
	return h
}

// The core's part against a real database: db ok, the audit chain's head and how far it is behind, the workflow check.
func TestHealthReadsTheChainAndTheDatabase(t *testing.T) {
	pool := dbtest.New(t)
	is := authtest.New(tIss, tAud)
	cauth, err := NewAuthenticator(is.Config(), auth.Test)
	if err != nil {
		t.Fatal(err)
	}
	var wfErr atomic.Value
	a, err := New(Config{Org: tOrg, ApprovalOrigin: tApproval, Limits: DefaultLimits}, Deps{Authn: cauth, Pool: pool, ChainID: "eip155:31337", Version: "v-test",
		Workflow: func(context.Context) error {
			if e, _ := wfErr.Load().(error); e != nil {
				return e
			}
			return nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	g := &rig{is: is, api: a, h: a.Handler()}

	h := healthOf(t, g)
	if !h.Core.Up || h.Core.Version != "v-test" || h.Core.DB != "ok" || h.Core.Workflow != "ok" || h.Core.AuditChain == nil ||
		h.Core.AuditChain.BehindRows != 0 || h.Core.AuditChain.HeadSeq != 0 || len(h.Core.AuditChain.HeadHash) != 64 || h.Chain.ID != "eip155:31337" {
		t.Fatalf("empty chain: %+v", h)
	}
	if _, err := pool.Exec(context.Background(), `INSERT INTO outbox (id, topic, key, payload) VALUES (gen_random_uuid(), 'qv.audit', 'k', '{}')`); err != nil {
		t.Fatal(err)
	}
	if h := healthOf(t, g); h.Core.AuditChain == nil || h.Core.AuditChain.BehindRows != 1 || h.Core.AuditChain.OldestS < 0 {
		t.Fatalf("one audit event not chained yet: %+v", h.Core.AuditChain)
	}
	wfErr.Store(errors.New("temporal is down"))
	if h := healthOf(t, g); h.Core.Workflow != "down" {
		t.Fatalf("workflow = %q", h.Core.Workflow)
	}
	pool.Close() // the database goes away: the answer says so and still comes
	h = healthOf(t, g)
	if h.Core.DB != "down" || h.Core.AuditChain != nil {
		t.Fatalf("closed pool: %+v", h)
	}
}

// The shared reconcile result (console_reconcile): a request never runs Reconcile; a failed run is unknown (never an old green); an old result is unknown;
// with the refresh off health shows null.
func TestReconcileResultIsSharedAndExpires(t *testing.T) {
	pool := dbtest.New(t)
	now := time.Unix(2_000_000, 0)
	c := &reconcileCache{pool: pool, now: func() time.Time { return now }, every: time.Minute, log: slog.New(slog.DiscardHandler)}
	ctx := context.Background()
	if _, ok := c.get(ctx); ok {
		t.Fatal("a result before any run")
	}
	ran, err := c.refresh(ctx, "eip155:1", func(context.Context) (custody.Report, error) {
		return custody.Report{Clean: true, Height: 10, ScanLag: 2}, nil
	})
	if !ran || err != nil {
		t.Fatal(ran, err)
	}
	if sn, ok := c.get(ctx); !ok || !sn.Report.Clean || sn.Report.Height != 10 || sn.Report.ScanLag != 2 || !sn.At.Equal(now) {
		t.Fatalf("%+v %v", sn, ok)
	}
	off := &reconcileCache{pool: pool, now: c.now, every: 0, log: c.log}
	if _, ok := off.get(ctx); ok {
		t.Fatal("the refresh is off and health still shows a result")
	}
	now = now.Add(3*time.Minute + time.Second)
	if _, ok := c.get(ctx); ok {
		t.Fatal("a green older than three intervals still counts")
	}
	now = now.Add(time.Second)
	if _, err := c.refresh(ctx, "eip155:1", func(context.Context) (custody.Report, error) { return custody.Report{}, errors.New("rpc down") }); err == nil {
		t.Fatal("a failed run reported no error")
	}
	if _, ok := c.get(ctx); ok {
		t.Fatal("a failed run left a result")
	}
}

// Guard: only one replica refreshes. A second one that finds the lock taken skips the run and does not call Reconcile.
func TestOnlyOneRefresherHoldsTheLock(t *testing.T) {
	pool := dbtest.New(t)
	mk := func() *reconcileCache {
		return &reconcileCache{pool: pool, now: time.Now, every: time.Minute, log: slog.New(slog.DiscardHandler)}
	}
	a, b := mk(), mk()
	started, release := make(chan struct{}), make(chan struct{})
	done := make(chan bool)
	go func() {
		ran, _ := a.refresh(context.Background(), "c", func(context.Context) (custody.Report, error) {
			close(started)
			<-release
			return custody.Report{Clean: true}, nil
		})
		done <- ran
	}()
	<-started
	var calls atomic.Int32
	ran, err := b.refresh(context.Background(), "c", func(context.Context) (custody.Report, error) { calls.Add(1); return custody.Report{}, nil })
	if ran || err != nil || calls.Load() != 0 {
		t.Fatalf("the second refresher ran=%v err=%v calls=%d while the first holds the lock", ran, err, calls.Load())
	}
	close(release)
	if !<-done {
		t.Fatal("the first refresher did not run")
	}
	ran, _ = b.refresh(context.Background(), "c", func(context.Context) (custody.Report, error) { calls.Add(1); return custody.Report{Clean: true}, nil })
	if !ran || calls.Load() != 1 {
		t.Fatalf("after the first finished the lock was not free: ran=%v calls=%d", ran, calls.Load())
	}
}

// Guard: the ALERT is logged on a change of state to not clean, not on every run.
func TestAlertOnAChangeOfStateOnly(t *testing.T) {
	pool := dbtest.New(t)
	var buf bytes.Buffer
	c := &reconcileCache{pool: pool, now: time.Now, every: time.Minute, log: slog.New(slog.NewTextHandler(&buf, nil))}
	bad := custody.Report{Chain: "c", Checks: []custody.Check{{Name: "hot_balance", OK: false}}}
	good := custody.Report{Chain: "c", Clean: true}
	runs := []custody.Report{bad, bad, bad, good, bad, bad}
	wantAlerts := []int{1, 1, 1, 1, 2, 2}
	for i, r := range runs {
		r := r
		if _, err := c.refresh(context.Background(), "c", func(ctx context.Context) (custody.Report, error) {
			if !custody.WithoutAlertsSet(ctx) {
				t.Error("Reconcile was not asked to stay quiet")
			}
			return r, nil
		}); err != nil {
			t.Fatal(err)
		}
		if n := strings.Count(buf.String(), "ALERT: the books and the chain disagree"); n != wantAlerts[i] {
			t.Fatalf("after run %d: %d alerts, want %d\n%s", i+1, n, wantAlerts[i], buf.String())
		}
	}
}

func TestReconcileRunsInTheBackgroundOnly(t *testing.T) {
	pool := dbtest.New(t)
	is := authtest.New(tIss, tAud)
	cauth, _ := NewAuthenticator(is.Config(), auth.Test)
	var calls atomic.Int32
	a, err := New(Config{Org: tOrg, ApprovalOrigin: tApproval, Limits: DefaultLimits, ReconcileEvery: time.Hour}, Deps{Authn: cauth, Pool: pool, ChainID: "c",
		Reconcile: func(context.Context) (custody.Report, error) {
			calls.Add(1)
			return custody.Report{Clean: false, Height: 7, ScanLag: 1}, nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	g := &rig{is: is, api: a, h: a.Handler()}
	for i := 0; i < 3; i++ {
		if h := healthOf(t, g); h.Chain.ReconcileClean != nil {
			t.Fatalf("clean before any run: %+v", h.Chain)
		}
	}
	if calls.Load() != 0 {
		t.Fatalf("Reconcile ran %d times for requests", calls.Load())
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go a.Start(ctx)
	deadline := time.Now().Add(5 * time.Second)
	var h healthResponse
	for time.Now().Before(deadline) {
		if h = healthOf(t, g); h.Chain.ReconcileClean != nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if h.Chain.ReconcileClean == nil || *h.Chain.ReconcileClean || h.Chain.Height == nil || *h.Chain.Height != 7 || h.Chain.ScanLagBlocks == nil || *h.Chain.ScanLagBlocks != 1 || h.Chain.ReconcileAt == nil {
		t.Fatalf("%+v", h.Chain)
	}
	for i := 0; i < 5; i++ {
		healthOf(t, g)
	}
	if n := calls.Load(); n != 1 {
		t.Fatalf("Reconcile ran %d times (one background run, none per request)", n)
	}
}

// ReconcileEvery 0: no background run at all.
func TestReconcileOffRunsNothing(t *testing.T) {
	pool := dbtest.New(t)
	is := authtest.New(tIss, tAud)
	cauth, _ := NewAuthenticator(is.Config(), auth.Test)
	var calls atomic.Int32
	a, _ := New(Config{Org: tOrg, ApprovalOrigin: tApproval, Limits: DefaultLimits}, Deps{Authn: cauth, Pool: pool, Reconcile: func(context.Context) (custody.Report, error) { calls.Add(1); return custody.Report{Clean: true}, nil }})
	done := make(chan struct{})
	go func() { a.Start(context.Background()); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Start did not return with the refresh off")
	}
	g := &rig{is: is, api: a, h: a.Handler()}
	if h := healthOf(t, g); calls.Load() != 0 || h.Chain.ReconcileClean != nil {
		t.Fatalf("calls %d, %+v", calls.Load(), h.Chain)
	}
}
