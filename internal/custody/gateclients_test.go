package custody

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ws4charlie/quorum-vault/internal/db/dbtest"
)

type storeCall struct {
	name     string
	notAfter time.Time
}

func trackerFor(store func(ctx context.Context, name string, notAfter, at time.Time) error, now func() time.Time) *GateClientTracker {
	return &GateClientTracker{store: store, every: time.Minute, now: now, log: slog.New(slog.DiscardHandler), known: map[string]*gateSeen{}}
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for i := 0; i < 200; i++ {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// Guard: the write is throttled: once a minute per client, sooner when the certificate changed, and one at a time.
func TestGateClientUpsertIsThrottled(t *testing.T) {
	var mu sync.Mutex
	var calls []storeCall
	clock := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	now := func() time.Time { mu.Lock(); defer mu.Unlock(); return clock }
	g := trackerFor(func(_ context.Context, name string, na, _ time.Time) error {
		mu.Lock()
		calls = append(calls, storeCall{name, na})
		mu.Unlock()
		return nil
	}, now)
	n := func() int { mu.Lock(); defer mu.Unlock(); return len(calls) }
	na := clock.Add(90 * 24 * time.Hour)
	for i := 0; i < 500; i++ { // a burst of calls within the minute: one write
		g.Seen("a", na)
	}
	waitFor(t, "the first write", func() bool { return n() == 1 })
	time.Sleep(50 * time.Millisecond)
	if n() != 1 {
		t.Fatalf("%d writes for a burst", n())
	}
	mu.Lock()
	clock = clock.Add(59 * time.Second)
	mu.Unlock()
	g.Seen("a", na)
	time.Sleep(50 * time.Millisecond)
	if n() != 1 {
		t.Fatalf("a write inside the minute: %d", n())
	}
	g.Seen("b", na) // another client has its own interval
	waitFor(t, "client b", func() bool { return n() == 2 })
	g.Seen("a", na.Add(time.Hour)) // a renewed certificate is written at once
	waitFor(t, "the changed certificate", func() bool { return n() == 3 })
	mu.Lock()
	clock = clock.Add(2 * time.Minute)
	mu.Unlock()
	g.Seen("a", na.Add(time.Hour))
	waitFor(t, "the next minute", func() bool { return n() == 4 })
	g.Seen("", na) // no certificate name: nothing
	var nilTracker *GateClientTracker
	nilTracker.Seen("a", na) // a nil tracker is fine
	time.Sleep(30 * time.Millisecond)
	if n() != 4 {
		t.Errorf("%d writes", n())
	}
}

// Guard: a store that blocks does not block the caller, and one that fails or panics is only logged (the call goes on).
func TestGateClientStoreNeverBlocksOrFailsTheCall(t *testing.T) {
	release := make(chan struct{})
	var started atomic.Int32
	g := trackerFor(func(ctx context.Context, _ string, _, _ time.Time) error {
		started.Add(1)
		<-release
		return nil
	}, time.Now)
	done := make(chan struct{})
	go func() {
		for i := 0; i < 100; i++ {
			g.Seen("a", time.Now().Add(time.Hour))
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Seen blocked on a slow store")
	}
	waitFor(t, "the one write in flight", func() bool { return started.Load() == 1 })
	close(release)

	var buf bytes.Buffer
	fail := trackerFor(func(context.Context, string, time.Time, time.Time) error { return errors.New("db down") }, time.Now)
	fail.log = slog.New(slog.NewTextHandler(&buf, nil))
	fail.Seen("a", time.Now().Add(time.Hour))
	waitFor(t, "the failure log", func() bool { return strings.Contains(buf.String(), "db down") })
	boom := trackerFor(func(context.Context, string, time.Time, time.Time) error { panic("boom") }, time.Now)
	boom.Seen("a", time.Now().Add(time.Hour)) // a panic in the write must not take the process down
	time.Sleep(50 * time.Millisecond)
	boom.mu.Lock()
	busy := boom.known["a"].busy
	boom.mu.Unlock()
	if busy {
		t.Error("a panicking write left the client busy for ever")
	}
}

// Guard (through the real handler): an authenticated Gate call records the client's certificate; a failing store does not change the answer.
func TestGateCallRecordsTheClient(t *testing.T) {
	g := gateWorld(t)
	ctx := context.Background()
	w := g.call("POST", "/v2/gate/signatures", gateToken, "agentgate", []byte(`{}`))
	want := w.Code
	waitFor(t, "the gate_clients row", func() bool {
		var n int
		_ = g.s.Pool.QueryRow(ctx, `SELECT count(*) FROM gate_clients`).Scan(&n)
		return n == 1
	})
	var name string
	var na time.Time
	if err := g.s.Pool.QueryRow(ctx, `SELECT name, cert_not_after FROM gate_clients`).Scan(&name, &na); err != nil {
		t.Fatal(err)
	}
	if name != GateClient || !na.Equal(g.certs["agentgate"].PeerCertificates[0].NotAfter) {
		t.Errorf("row: %s %s", name, na)
	}
	// the guardian's certificate on the gate route is refused and not recorded; a call with no certificate is not recorded
	g.call("POST", "/v2/gate/signatures", gateToken, "guardian", []byte(`{}`))
	g.call("POST", "/v2/gate/signatures", gateToken, "", []byte(`{}`))
	time.Sleep(50 * time.Millisecond)
	var n int
	_ = g.s.Pool.QueryRow(ctx, `SELECT count(*) FROM gate_clients`).Scan(&n)
	if n != 1 {
		t.Errorf("%d rows", n)
	}
	// a failing store: the same answer
	g.api.gates = trackerFor(func(context.Context, string, time.Time, time.Time) error { return errors.New("db down") }, time.Now)
	if w2 := g.call("POST", "/v2/gate/signatures", gateToken, "agentgate", []byte(`{}`)); w2.Code != want || w2.Body.String() != w.Body.String() {
		t.Errorf("with a failing store: %d %s, want %d %s", w2.Code, w2.Body, want, w.Body)
	}
}

func TestGateCertCheckAndMetrics(t *testing.T) {
	pool := dbtest.New(t)
	ctx := context.Background()
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	for name, na := range map[string]time.Time{
		"spiffe://x/ok":      now.Add(31*24*time.Hour + time.Hour),
		"spiffe://x/soon":    now.Add(30 * 24 * time.Hour),
		"spiffe://x/expired": now.Add(-time.Hour),
	} {
		if _, err := pool.Exec(ctx, `INSERT INTO gate_clients (name, cert_not_after, last_call_at) VALUES ($1, $2, $3)`, name, na, now.Add(-48*time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	var buf bytes.Buffer
	names, err := CheckGateCerts(ctx, pool, now, slog.New(slog.NewTextHandler(&buf, nil)))
	if err != nil || strings.Join(names, ",") != "spiffe://x/expired,spiffe://x/soon" {
		t.Fatalf("%v %v", names, err)
	}
	if !strings.Contains(buf.String(), "ALERT gate client certificate expires soon") || !strings.Contains(buf.String(), "ALERT gate client certificate has expired") || strings.Contains(buf.String(), "x/ok") {
		t.Errorf("log: %s", buf.String())
	}
	rows, _ := GateClients(ctx, pool)
	days := map[string]int{}
	for _, r := range rows {
		days[r.Name] = r.DaysLeft(now)
	}
	if days["spiffe://x/ok"] != 31 || days["spiffe://x/soon"] != 30 || days["spiffe://x/expired"] != -1 {
		t.Errorf("days left: %v", days)
	}
	var m GateClientMetrics
	var out bytes.Buffer
	m.Write(&out)
	if out.Len() != 0 {
		t.Errorf("metrics before Use: %q", out.String())
	}
	m.Use(pool)
	m.Write(&out)
	if !strings.Contains(out.String(), `qv_gate_cert_days_left{client="spiffe://x/soon"} `) || !strings.Contains(out.String(), "qv_gate_cert_metrics_error 0") {
		t.Errorf("metrics: %s", out.String())
	}
}
