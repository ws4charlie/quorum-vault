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

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) now() time.Time      { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *fakeClock) add(d time.Duration) { c.mu.Lock(); c.t = c.t.Add(d); c.mu.Unlock() }

func trackerFor(store func(ctx context.Context, name string, notBefore, notAfter, at time.Time) error, now func() time.Time) *GateClientTracker {
	return &GateClientTracker{store: store, every: time.Minute, now: now, log: slog.New(slog.DiscardHandler), known: map[string]*gateSeen{}}
}

// Guard: the write is throttled: once a minute per client, at once only for a certificate that ends later than the last attempt's, one at a time.
func TestGateClientUpsertIsThrottled(t *testing.T) {
	var mu sync.Mutex
	var calls []storeCall
	clk := &fakeClock{t: time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)}
	g := trackerFor(func(_ context.Context, name string, _, na, _ time.Time) error {
		mu.Lock()
		calls = append(calls, storeCall{name, na})
		mu.Unlock()
		return nil
	}, clk.now)
	n := func() int { g.Wait(); mu.Lock(); defer mu.Unlock(); return len(calls) }
	nb := clk.now().Add(-time.Hour)
	na := clk.now().Add(90 * 24 * time.Hour)
	for i := 0; i < 500; i++ { // a burst of calls within the minute: one write
		g.Seen("a", nb, na)
	}
	if n() != 1 {
		t.Fatalf("%d writes for a burst", n())
	}
	clk.add(59 * time.Second)
	g.Seen("a", nb, na)
	if n() != 1 {
		t.Fatalf("a write inside the minute: %d", n())
	}
	g.Seen("b", nb, na) // another client has its own interval
	if n() != 2 {
		t.Fatalf("client b: %d", n())
	}
	g.Seen("a", nb, na.Add(time.Hour)) // a renewed certificate (it ends later) is written at once
	if n() != 3 {
		t.Fatalf("the renewed certificate: %d", n())
	}
	g.Seen("a", nb, na) // the old certificate again (another replica's view, or a flip-flop): not due on its own
	g.Seen("a", nb, na.Add(time.Hour))
	if n() != 3 {
		t.Fatalf("an older or equal certificate made a write due: %d", n())
	}
	clk.add(2 * time.Minute)
	g.Seen("a", nb, na)
	if n() != 4 {
		t.Fatalf("the next minute: %d", n())
	}
	g.Seen("", nb, na) // no certificate name: nothing
	var nilTracker *GateClientTracker
	nilTracker.Seen("a", nb, na) // a nil tracker is fine
	nilTracker.Wait()
	if n() != 4 {
		t.Errorf("%d writes", n())
	}
}

// Guard: a store that keeps failing is tried once per interval, not once per call.
func TestGateClientFailingStoreIsThrottledToo(t *testing.T) {
	var attempts atomic.Int32
	clk := &fakeClock{t: time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)}
	g := trackerFor(func(context.Context, string, time.Time, time.Time, time.Time) error {
		attempts.Add(1)
		return errors.New("db down")
	}, clk.now)
	nb, na := clk.now().Add(-time.Hour), clk.now().Add(72*time.Hour)
	for i := 0; i < 500; i++ {
		g.Seen("a", nb, na)
		g.Wait() // each attempt has finished before the next call: only the throttle holds the rest back
	}
	if attempts.Load() != 1 {
		t.Fatalf("%d attempts for 500 calls after a failure, want 1", attempts.Load())
	}
	clk.add(time.Minute)
	for i := 0; i < 500; i++ {
		g.Seen("a", nb, na)
		g.Wait()
	}
	if attempts.Load() != 2 {
		t.Fatalf("%d attempts a minute later, want 2", attempts.Load())
	}
}

// Guard: a store that blocks does not block the caller, and one that fails or panics is only logged (the call goes on).
func TestGateClientStoreNeverBlocksOrFailsTheCall(t *testing.T) {
	release := make(chan struct{})
	var started atomic.Int32
	g := trackerFor(func(ctx context.Context, _ string, _, _, _ time.Time) error {
		started.Add(1)
		<-release
		return nil
	}, time.Now)
	done := make(chan struct{})
	go func() {
		for i := 0; i < 100; i++ {
			g.Seen("a", time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Seen blocked on a slow store")
	}
	close(release)
	g.Wait()
	if started.Load() != 1 {
		t.Errorf("%d writes in flight at once", started.Load())
	}

	var buf bytes.Buffer
	fail := trackerFor(func(context.Context, string, time.Time, time.Time, time.Time) error { return errors.New("db down") }, time.Now)
	fail.log = slog.New(slog.NewTextHandler(&buf, nil))
	fail.Seen("a", time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	fail.Wait()
	if !strings.Contains(buf.String(), "db down") {
		t.Errorf("failure not logged: %s", buf.String())
	}
	boom := trackerFor(func(context.Context, string, time.Time, time.Time, time.Time) error { panic("boom") }, time.Now)
	boom.Seen("a", time.Now().Add(-time.Hour), time.Now().Add(time.Hour)) // a panic in the write must not take the process down
	boom.Wait()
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
	g.api.gates.Wait()
	var name string
	var nb, na time.Time
	if err := g.s.Pool.QueryRow(ctx, `SELECT name, cert_not_before, cert_not_after FROM gate_clients`).Scan(&name, &nb, &na); err != nil {
		t.Fatal(err)
	}
	leaf := g.certs["agentgate"].PeerCertificates[0]
	if name != GateClient || !na.Equal(leaf.NotAfter) || !nb.Equal(leaf.NotBefore) {
		t.Errorf("row: %s %s %s", name, nb, na)
	}
	// the guardian's certificate on the gate route is refused and not recorded; a call with no certificate is not recorded
	g.call("POST", "/v2/gate/signatures", gateToken, "guardian", []byte(`{}`))
	g.call("POST", "/v2/gate/signatures", gateToken, "", []byte(`{}`))
	g.api.gates.Wait()
	var n int
	_ = g.s.Pool.QueryRow(ctx, `SELECT count(*) FROM gate_clients`).Scan(&n)
	if n != 1 {
		t.Errorf("%d rows", n)
	}
	// a failing store: the same answer
	g.api.gates = trackerFor(func(context.Context, string, time.Time, time.Time, time.Time) error { return errors.New("db down") }, time.Now)
	if w2 := g.call("POST", "/v2/gate/signatures", gateToken, "agentgate", []byte(`{}`)); w2.Code != want || w2.Body.String() != w.Body.String() {
		t.Errorf("with a failing store: %d %s, want %d %s", w2.Code, w2.Body, want, w.Body)
	}
	g.api.gates.Wait()
}

// Several replicas write the row in any order: the later last_call_at and the certificate that ends later win, with its start.
func TestGateClientUpsertOrderAcrossReplicas(t *testing.T) {
	pool := dbtest.New(t)
	ctx := context.Background()
	t0 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	oldNB, oldNA := t0.Add(-60*24*time.Hour), t0.Add(30*24*time.Hour)
	newNB, newNA := t0.Add(-time.Hour), t0.Add(90*24*time.Hour)
	if err := UpsertGateClient(ctx, pool, "c", newNB, newNA, t0.Add(time.Minute)); err != nil { // the replica that saw the renewal
		t.Fatal(err)
	}
	if err := UpsertGateClient(ctx, pool, "c", oldNB, oldNA, t0); err != nil { // a replica with the old certificate, an older call, writes after
		t.Fatal(err)
	}
	var nb, na, last time.Time
	if err := pool.QueryRow(ctx, `SELECT cert_not_before, cert_not_after, last_call_at FROM gate_clients WHERE name = 'c'`).Scan(&nb, &na, &last); err != nil {
		t.Fatal(err)
	}
	if !na.Equal(newNA) || !nb.Equal(newNB) || !last.Equal(t0.Add(time.Minute)) {
		t.Errorf("after the old write: %s..%s last %s", nb, na, last)
	}
	if err := UpsertGateClient(ctx, pool, "c", oldNB, oldNA, t0.Add(2*time.Minute)); err != nil { // the old certificate, a later call: only last_call_at moves
		t.Fatal(err)
	}
	_ = pool.QueryRow(ctx, `SELECT cert_not_before, cert_not_after, last_call_at FROM gate_clients WHERE name = 'c'`).Scan(&nb, &na, &last)
	if !na.Equal(newNA) || !nb.Equal(newNB) || !last.Equal(t0.Add(2*time.Minute)) {
		t.Errorf("after the later old call: %s..%s last %s", nb, na, last)
	}
}

func TestGateCertCheckAndMetrics(t *testing.T) {
	pool := dbtest.New(t)
	ctx := context.Background()
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	day := 24 * time.Hour
	add := func(name string, lifetimeDays, daysLeft float64, lastCall time.Time) {
		na := now.Add(time.Duration(daysLeft * float64(day)))
		nb := na.Add(-time.Duration(lifetimeDays * float64(day)))
		if _, err := pool.Exec(ctx, `INSERT INTO gate_clients (name, cert_not_before, cert_not_after, last_call_at) VALUES ($1, $2, $3, $4)`, name, nb, na, lastCall); err != nil {
			t.Fatal(err)
		}
	}
	recent := now.Add(-48 * time.Hour)
	add("spiffe://x/year-31", 365, 31, recent)          // far from the end
	add("spiffe://x/year-30", 365, 30, recent)          // the 30 days of a year-long certificate: warning
	add("spiffe://x/short-2", 3, 2, recent)             // 72 h with 2 days left: not yet (a third is 1 day)
	add("spiffe://x/short-09", 3, 0.9, recent)          // 72 h with 0.9 days left: warning
	add("spiffe://x/expired", 365, -0.04, recent)       // ended
	add("spiffe://x/retired", 365, 5, now.Add(-15*day)) // would warn, but silent for 15 days: no longer counted
	add("spiffe://x/idle-ok", 365, 5, now.Add(-13*day)) // silent for 13 days: still counted
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, nil))
	names, err := CheckGateCerts(ctx, pool, now, log)
	if err != nil || strings.Join(names, ",") != "spiffe://x/expired,spiffe://x/idle-ok,spiffe://x/short-09,spiffe://x/year-30" {
		t.Fatalf("%v %v", names, err)
	}
	out := buf.String()
	for _, c := range []string{"year-31", "short-2\"", "retired"} {
		if strings.Contains(out, c) {
			t.Errorf("an ALERT for %s: %s", c, out)
		}
	}
	if strings.Count(out, "ALERT gate client certificate") != 4 {
		t.Errorf("log: %s", out)
	}
	rows, _ := GateClients(ctx, pool, now)
	days := map[string]int{}
	for _, r := range rows {
		days[r.Name] = r.DaysLeft(now)
	}
	if _, ok := days["spiffe://x/retired"]; ok || len(rows) != 6 || days["spiffe://x/year-31"] != 31 || days["spiffe://x/year-30"] != 30 || days["spiffe://x/expired"] != -1 {
		t.Errorf("rows: %v", days)
	}
	var m GateClientMetrics
	var mo bytes.Buffer
	m.Write(&mo)
	if mo.Len() != 0 {
		t.Errorf("metrics before Use: %q", mo.String())
	}
	m.Use(pool) // the metric reads the real clock: the rows above are relative to a fixed time, so only the shape is checked here
	m.Write(&mo)
	if !strings.Contains(mo.String(), "qv_gate_cert_metrics_error 0") || strings.Contains(mo.String(), "retired") {
		t.Errorf("metrics: %s", mo.String())
	}
}

// Guard: a stale row (no call for 14 days) gives no series, no health row and no ALERT; a live row gives days left and the lifetime.
func TestStaleGateClientHasNoSeries(t *testing.T) {
	pool := dbtest.New(t)
	ctx := context.Background()
	now := time.Now()
	for name, last := range map[string]time.Time{"live": now.Add(-time.Hour), "stale": now.Add(-GateClientMaxIdle - time.Hour)} {
		if _, err := pool.Exec(ctx, `INSERT INTO gate_clients (name, cert_not_before, cert_not_after, last_call_at) VALUES ($1, $2, $3, $4)`, name, now.Add(-24*time.Hour), now.Add(24*time.Hour), last); err != nil {
			t.Fatal(err)
		}
	}
	var m GateClientMetrics
	m.Use(pool)
	var out bytes.Buffer
	m.Write(&out)
	s := out.String()
	if !strings.Contains(s, `qv_gate_cert_days_left{client="live"}`) || !strings.Contains(s, `qv_gate_cert_lifetime_days{client="live"} 2.0000`) || strings.Contains(s, "stale") {
		t.Errorf("metrics: %s", s)
	}
	var buf bytes.Buffer
	names, _ := CheckGateCerts(ctx, pool, now, slog.New(slog.NewTextHandler(&buf, nil))) // live: 1 day left of 2, above a third of the lifetime (0.67 day): no warning
	if len(names) != 0 || strings.Contains(buf.String(), "ALERT") {
		t.Errorf("an ALERT: %v %s", names, buf.String())
	}
	rows, _ := GateClients(ctx, pool, now)
	if len(rows) != 1 || rows[0].Name != "live" {
		t.Errorf("rows: %+v", rows)
	}
}

// The ALERT is logged when a client's state changes and then at most once a day; a recovered client (renewed) starts from nothing.
func TestGateCertAlertIsOncePerStateChange(t *testing.T) {
	pool := dbtest.New(t)
	ctx := context.Background()
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	day := 24 * time.Hour
	set := func(daysLeft float64) {
		na := now.Add(time.Duration(daysLeft * float64(day)))
		if _, err := pool.Exec(ctx, `INSERT INTO gate_clients (name, cert_not_before, cert_not_after, last_call_at) VALUES ('c', $1, $2, $3)
			ON CONFLICT (name) DO UPDATE SET cert_not_before = $1, cert_not_after = $2, last_call_at = $3`, na.Add(-365*day), na, now); err != nil {
			t.Fatal(err)
		}
	}
	var buf bytes.Buffer
	ck := NewGateCertChecker()
	log := slog.New(slog.NewTextHandler(&buf, nil))
	run := func(at time.Time) int {
		buf.Reset()
		if _, err := ck.Check(ctx, pool, at, log); err != nil {
			t.Fatal(err)
		}
		return strings.Count(buf.String(), "ALERT")
	}
	set(20)
	if n := run(now); n != 1 {
		t.Fatalf("first warning: %d", n)
	}
	if n := run(now.Add(time.Hour)); n != 0 {
		t.Fatalf("the same state an hour later: %d", n)
	}
	if n := run(now.Add(25 * time.Hour)); n != 1 { // still warning a day later: once more
		t.Fatalf("a day later: %d", n)
	}
	set(-1)
	if n := run(now.Add(26 * time.Hour)); n != 1 { // a new state: expired
		t.Fatalf("expired: %d", n)
	}
	set(300) // renewed
	if n := run(now.Add(27 * time.Hour)); n != 0 {
		t.Fatalf("renewed: %d", n)
	}
	set(10)
	if n := run(now.Add(28 * time.Hour)); n != 1 { // warns again after a renewal ran out: from nothing
		t.Fatalf("again: %d", n)
	}
}
