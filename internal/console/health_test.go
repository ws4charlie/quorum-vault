package console

import (
	"context"
	"encoding/json"
	"errors"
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
	a, err := New(Config{Org: tOrg}, Deps{Authn: cauth, Pool: pool, ChainID: "eip155:31337", Version: "v-test",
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

// The reconcile result is cached: a request never runs Reconcile, a failed run is unknown (never an old green), and an old result is unknown.
func TestReconcileCache(t *testing.T) {
	now := time.Unix(2_000_000, 0)
	c := &reconcileCache{now: func() time.Time { return now }, every: time.Minute}
	if _, _, ok := c.get(); ok {
		t.Fatal("a result before any run")
	}
	c.set(custody.Report{Clean: true, Height: 10, ScanLag: 2}, true)
	if r, at, ok := c.get(); !ok || !r.Clean || r.Height != 10 || r.ScanLag != 2 || !at.Equal(now) {
		t.Fatalf("%+v %v %v", r, at, ok)
	}
	now = now.Add(3*time.Minute + time.Second)
	if _, _, ok := c.get(); ok {
		t.Fatal("a green older than three intervals still counts")
	}
	c.set(custody.Report{Clean: true}, false)
	if _, _, ok := c.get(); ok {
		t.Fatal("a failed run left a result")
	}
}

func TestReconcileRunsInTheBackgroundOnly(t *testing.T) {
	var calls atomic.Int32
	g := newRig(t, func(c *Config) { c.ReconcileEvery = time.Hour })
	g.api.d.Reconcile = func(context.Context) (custody.Report, error) {
		calls.Add(1)
		return custody.Report{Clean: false, Height: 7, ScanLag: 1}, nil
	}
	for i := 0; i < 3; i++ { // requests before the first run, and after it, never call Reconcile
		if h := healthOf(t, g); i == 0 && h.Chain.ReconcileClean != nil {
			t.Fatalf("clean before any run: %+v", h.Chain)
		}
	}
	if calls.Load() != 0 {
		t.Fatalf("Reconcile ran %d times for requests", calls.Load())
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go g.api.Start(ctx)
	deadline := time.Now().Add(5 * time.Second)
	for calls.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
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
	if strings.Contains(g.get(g.h, "/console/v1/health", g.consoleToken("x", viewer, nil)).Body.String(), "signing_zone") {
		t.Error("the answer has a signing_zone field before V5 provides one")
	}
}
