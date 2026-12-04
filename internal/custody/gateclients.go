package custody

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"math"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Gate clients: what the core has seen of the certificates AgentGate calls with (migration 0042). The signing API's handler tells the tracker about every
// authenticated call; the tracker writes the row at most once a minute per client (sooner when the certificate changed), in the background, so a slow or failing
// database never touches the Gate request.

// GateCertWarnDays is the longest warning period of a Gate client certificate; a short-lived certificate warns earlier than a third of its lifetime from the
// end instead (GateCertWarnAt).
const GateCertWarnDays = 30

// GateClientMaxIdle is how long a client may stay silent before its row stops counting: a client that was renamed or retired drops out of health, the metric and
// the daily check after this. After a certificate renewal one call updates the row.
const GateClientMaxIdle = 14 * 24 * time.Hour

// GateCertWarnAt is how many days before its end a certificate of the given lifetime (days) starts to warn: a third of the lifetime, at most GateCertWarnDays.
func GateCertWarnAt(lifetimeDays float64) float64 { return math.Min(lifetimeDays/3, GateCertWarnDays) }

// GateClientTracker records the calls of Gate clients.
type GateClientTracker struct {
	store func(ctx context.Context, name string, notBefore, notAfter, at time.Time) error
	every time.Duration
	now   func() time.Time
	log   *slog.Logger
	wg    sync.WaitGroup // the writes in flight (Wait is for tests)

	mu    sync.Mutex
	known map[string]*gateSeen
}

type gateSeen struct {
	tried    time.Time // the last attempt (successful or not)
	notAfter time.Time // the certificate end of the last attempt (successful or not)
	busy     bool
}

// NewGateClientTracker writes to pool. A nil pool makes a tracker that records nothing.
func NewGateClientTracker(pool *pgxpool.Pool, log *slog.Logger) *GateClientTracker {
	if pool == nil {
		return nil
	}
	return &GateClientTracker{store: func(ctx context.Context, name string, notBefore, notAfter, at time.Time) error {
		return UpsertGateClient(ctx, pool, name, notBefore, notAfter, at)
	}, every: time.Minute, now: time.Now, log: log, known: map[string]*gateSeen{}}
}

// UpsertGateClient writes one observation. Several core replicas write the same row, in any order: last_call_at only moves forward, and the certificate kept is
// the one that ends later (with its start), so a replica that still sees the old certificate never puts it back.
func UpsertGateClient(ctx context.Context, pool *pgxpool.Pool, name string, notBefore, notAfter, at time.Time) error {
	_, err := pool.Exec(ctx, `INSERT INTO gate_clients (name, cert_not_before, cert_not_after, first_seen_at, last_call_at) VALUES ($1, $2, $3, $4, $4)
		ON CONFLICT (name) DO UPDATE SET
			last_call_at    = GREATEST(gate_clients.last_call_at, EXCLUDED.last_call_at),
			cert_not_before = CASE WHEN EXCLUDED.cert_not_after > gate_clients.cert_not_after THEN EXCLUDED.cert_not_before ELSE gate_clients.cert_not_before END,
			cert_not_after  = GREATEST(gate_clients.cert_not_after, EXCLUDED.cert_not_after)`, name, notBefore, notAfter, at)
	return err
}

// Seen notes an authenticated call of the client with a certificate valid from notBefore to notAfter. It returns at once and never fails: the write, when one is
// due, runs in its own goroutine with its own deadline, and an error is only logged. A write is due when none was tried yet, when the interval has passed
// since the last attempt (whether it worked or not), or when the certificate ends later than the one of the last attempt (a renewal). An older certificate
// than the last attempt's never makes a write due on its own.
func (g *GateClientTracker) Seen(name string, notBefore, notAfter time.Time) {
	if g == nil || name == "" {
		return
	}
	now := g.now()
	g.mu.Lock()
	s := g.known[name]
	if s == nil {
		s = &gateSeen{}
		g.known[name] = s
	}
	due := !s.busy && (s.tried.IsZero() || now.Sub(s.tried) >= g.every || notAfter.After(s.notAfter))
	if due {
		s.busy, s.tried, s.notAfter = true, now, notAfter
	}
	g.mu.Unlock()
	if !due {
		return
	}
	g.wg.Add(1)
	go func() {
		defer g.wg.Done()
		defer func() {
			if r := recover(); r != nil {
				g.log.Error("gate client record panicked", "panic", fmt.Sprint(r))
			}
			g.mu.Lock()
			s.busy = false
			g.mu.Unlock()
		}()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := g.store(ctx, name, notBefore, notAfter, now); err != nil {
			g.log.Warn("gate client could not be recorded; the next write is due after the interval", "client", name, "error", err.Error())
		}
	}()
}

// Wait returns when the writes started so far have finished (tests).
func (g *GateClientTracker) Wait() {
	if g != nil {
		g.wg.Wait()
	}
}

// GateClientRow is one stored client.
type GateClientRow struct {
	Name          string
	CertNotBefore time.Time
	CertNotAfter  time.Time
	LastCallAt    time.Time
}

// DaysLeft is the whole days until the certificate ends, rounded down (negative once it has ended).
func (r GateClientRow) DaysLeft(now time.Time) int {
	return int(math.Floor(r.CertNotAfter.Sub(now).Hours() / 24))
}

// LifetimeDays is the certificate's whole lifetime in days.
func (r GateClientRow) LifetimeDays() float64 {
	return r.CertNotAfter.Sub(r.CertNotBefore).Hours() / 24
}

// GateClients lists the clients the expiry check and the console's health show: the clients that called within GateClientMaxIdle of now, with the certificate the core has SEEN in
// use; and the registered active clients the core has not seen yet, with the newest certificate the gate_cert flow issued for them (while it has not ended more than
// GateClientMaxIdle ago), so a Gate that has a certificate and has not called yet still alerts. Once a certificate has been seen, only the seen one decides: a certificate issued
// for the client by someone else never moves the alert (gate_cert_issuances is read only for a client with no observation).
func GateClients(ctx context.Context, pool *pgxpool.Pool, now time.Time) ([]GateClientRow, error) {
	cut := now.Add(-GateClientMaxIdle)
	rows, err := pool.Query(ctx, `SELECT c.name,
			CASE WHEN c.cert_not_after > 'epoch' THEN c.cert_not_before ELSE i.nb END,
			CASE WHEN c.cert_not_after > 'epoch' THEN c.cert_not_after ELSE i.na END,
			c.last_call_at
		FROM gate_clients c
		LEFT JOIN LATERAL (SELECT cert_not_before AS nb, cert_not_after AS na FROM gate_cert_issuances WHERE client = c.name ORDER BY cert_not_after DESC LIMIT 1) i ON true
		WHERE c.last_call_at > $1
		   OR (c.registered_at IS NOT NULL AND c.status = 'active' AND c.cert_not_after <= 'epoch' AND i.na > $1)
		ORDER BY c.name`, cut)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []GateClientRow
	for rows.Next() {
		var r GateClientRow
		if err := rows.Scan(&r.Name, &r.CertNotBefore, &r.CertNotAfter, &r.LastCallAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// GateCertChecker logs the ALERT lines of the daily check. A client is logged when its state changes (ok, warning, expired) and again at most once a day while
// it stays in a warning state; a restart of the process starts from nothing, so it may log once more.
type GateCertChecker struct {
	mu    sync.Mutex
	state map[string]gateCertState
}

type gateCertState struct {
	level    int // 0 ok, 1 warning, 2 expired
	loggedAt time.Time
}

// NewGateCertChecker returns an empty checker.
func NewGateCertChecker() *GateCertChecker {
	return &GateCertChecker{state: map[string]gateCertState{}}
}

// Check reads the stored rows and logs an ALERT for a client within the warning period (GateCertWarnAt of its own lifetime) or expired, as above. It returns the
// names it found in either state, whether it logged them or not. Clients silent for GateClientMaxIdle are not read.
func (c *GateCertChecker) Check(ctx context.Context, pool *pgxpool.Pool, now time.Time, log *slog.Logger) ([]string, error) {
	rows, err := GateClients(ctx, pool, now)
	if err != nil {
		return nil, err
	}
	var names []string
	c.mu.Lock()
	defer c.mu.Unlock()
	seen := map[string]bool{}
	for _, r := range rows {
		seen[r.Name] = true
		d := r.CertNotAfter.Sub(now).Hours() / 24
		level := 0
		switch {
		case d <= 0:
			level = 2
		case d <= GateCertWarnAt(r.LifetimeDays()):
			level = 1
		}
		prev := c.state[r.Name]
		if level == 0 {
			c.state[r.Name] = gateCertState{}
			continue
		}
		names = append(names, r.Name)
		if prev.level == level && now.Sub(prev.loggedAt) < 24*time.Hour {
			continue
		}
		c.state[r.Name] = gateCertState{level: level, loggedAt: now}
		if level == 2 {
			log.Error("ALERT gate client certificate has expired: AgentGate's calls are refused until it is renewed", "client", r.Name, "not_after", r.CertNotAfter.UTC().Format(time.RFC3339), "last_call_at", r.LastCallAt.UTC().Format(time.RFC3339))
		} else {
			log.Error("ALERT gate client certificate expires soon: renew it", "client", r.Name, "days_left", int(math.Floor(d)), "not_after", r.CertNotAfter.UTC().Format(time.RFC3339))
		}
	}
	for n := range c.state { // a client that dropped out starts from nothing if it comes back
		if !seen[n] {
			delete(c.state, n)
		}
	}
	sort.Strings(names)
	return names, nil
}

// CheckGateCerts is one check with no memory (every finding is logged).
func CheckGateCerts(ctx context.Context, pool *pgxpool.Pool, now time.Time, log *slog.Logger) ([]string, error) {
	return NewGateCertChecker().Check(ctx, pool, now, log)
}

// RunGateCertCheck checks at once and then every interval (a day) until ctx ends. 0 turns it off.
func RunGateCertCheck(ctx context.Context, pool *pgxpool.Pool, every time.Duration, log *slog.Logger) {
	if every <= 0 {
		return
	}
	c := NewGateCertChecker()
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		if _, err := c.Check(ctx, pool, time.Now(), log); err != nil && ctx.Err() == nil {
			log.Warn("gate certificate check could not read the table", "error", err.Error())
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// GateClientMetrics serves qv_gate_cert_days_left{client} and qv_gate_cert_lifetime_days{client}, read from gate_clients at each scrape (the worker's metrics
// endpoint: cmd/qv-worker). The values are fractional days (days left is negative once the certificate has ended); clients silent for GateClientMaxIdle have no
// series. Until Use, Write says nothing; a scrape that cannot read says so with qv_gate_cert_metrics_error 1. monitoring/gate-cert.rules.yml alerts on them.
type GateClientMetrics struct{ pool atomic.Pointer[pgxpool.Pool] }

// Use gives the metrics their database.
func (m *GateClientMetrics) Use(pool *pgxpool.Pool) { m.pool.Store(pool) }

// Write writes the metrics in the Prometheus text format.
func (m *GateClientMetrics) Write(w io.Writer) {
	pool := m.pool.Load()
	if pool == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	now := time.Now()
	rows, err := GateClients(ctx, pool, now)
	if err != nil {
		fmt.Fprint(w, "# HELP qv_gate_cert_metrics_error 1 when the Gate certificate metrics could not be read from the database.\n# TYPE qv_gate_cert_metrics_error gauge\nqv_gate_cert_metrics_error 1\n")
		return
	}
	fmt.Fprint(w, "# HELP qv_gate_cert_metrics_error 1 when the Gate certificate metrics could not be read from the database.\n# TYPE qv_gate_cert_metrics_error gauge\nqv_gate_cert_metrics_error 0\n")
	fmt.Fprint(w, "# HELP qv_gate_cert_days_left Days until the client certificate AgentGate last called with ends (negative once it has ended); clients silent for 14 days are left out.\n# TYPE qv_gate_cert_days_left gauge\n")
	for _, r := range rows {
		fmt.Fprintf(w, "qv_gate_cert_days_left{client=%q} %.4f\n", r.Name, r.CertNotAfter.Sub(now).Hours()/24)
	}
	fmt.Fprint(w, "# HELP qv_gate_cert_lifetime_days The whole lifetime (not_after - not_before) of that certificate, in days: the warning starts at a third of it, at most 30 days before the end.\n# TYPE qv_gate_cert_lifetime_days gauge\n")
	for _, r := range rows {
		fmt.Fprintf(w, "qv_gate_cert_lifetime_days{client=%q} %.4f\n", r.Name, r.LifetimeDays())
	}
}
