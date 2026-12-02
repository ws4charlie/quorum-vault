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

// GateCertWarnDays is the warning period of a Gate client certificate.
const GateCertWarnDays = 30

// GateClientTracker records the calls of Gate clients.
type GateClientTracker struct {
	store func(ctx context.Context, name string, notAfter, at time.Time) error
	every time.Duration
	now   func() time.Time
	log   *slog.Logger

	mu    sync.Mutex
	known map[string]*gateSeen
}

type gateSeen struct {
	tried    time.Time // the last attempt (successful or not)
	notAfter time.Time // what the last successful write held
	busy     bool
}

// NewGateClientTracker writes to pool. A nil pool makes a tracker that records nothing.
func NewGateClientTracker(pool *pgxpool.Pool, log *slog.Logger) *GateClientTracker {
	if pool == nil {
		return nil
	}
	return &GateClientTracker{store: func(ctx context.Context, name string, notAfter, at time.Time) error {
		_, err := pool.Exec(ctx, `INSERT INTO gate_clients (name, cert_not_after, first_seen_at, last_call_at) VALUES ($1, $2, $3, $3)
			ON CONFLICT (name) DO UPDATE SET cert_not_after = EXCLUDED.cert_not_after, last_call_at = EXCLUDED.last_call_at`, name, notAfter, at)
		return err
	}, every: time.Minute, now: time.Now, log: log, known: map[string]*gateSeen{}}
}

// Seen notes an authenticated call of the client with a certificate that ends at notAfter. It returns at once and never fails: the write, when one is due,
// runs in its own goroutine with its own deadline, and an error is only logged (the next call after the interval tries again).
func (g *GateClientTracker) Seen(name string, notAfter time.Time) {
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
	due := !s.busy && (s.tried.IsZero() || now.Sub(s.tried) >= g.every || !s.notAfter.Equal(notAfter))
	if due {
		s.busy, s.tried = true, now
	}
	g.mu.Unlock()
	if !due {
		return
	}
	go func() {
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
		if err := g.store(ctx, name, notAfter, now); err != nil {
			g.log.Warn("gate client could not be recorded; the next call tries again", "client", name, "error", err.Error())
			return
		}
		g.mu.Lock()
		s.notAfter = notAfter
		g.mu.Unlock()
	}()
}

// GateClientRow is one stored client.
type GateClientRow struct {
	Name         string
	CertNotAfter time.Time
	LastCallAt   time.Time
}

// DaysLeft is the whole days until the certificate ends, rounded down (negative once it has ended).
func (r GateClientRow) DaysLeft(now time.Time) int {
	return int(math.Floor(r.CertNotAfter.Sub(now).Hours() / 24))
}

// GateClients lists the stored clients by name.
func GateClients(ctx context.Context, pool *pgxpool.Pool) ([]GateClientRow, error) {
	rows, err := pool.Query(ctx, `SELECT name, cert_not_after, last_call_at FROM gate_clients ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []GateClientRow
	for rows.Next() {
		var r GateClientRow
		if err := rows.Scan(&r.Name, &r.CertNotAfter, &r.LastCallAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// CheckGateCerts logs an ALERT for every client whose certificate ends within GateCertWarnDays (or has ended) and returns their names. It reads the stored row, so
// a Gate that has been idle for weeks still alerts.
func CheckGateCerts(ctx context.Context, pool *pgxpool.Pool, now time.Time, log *slog.Logger) ([]string, error) {
	rows, err := GateClients(ctx, pool)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, r := range rows {
		d := r.CertNotAfter.Sub(now).Hours() / 24
		switch {
		case d <= 0:
			log.Error("ALERT gate client certificate has expired: AgentGate's calls are refused until it is renewed", "client", r.Name, "not_after", r.CertNotAfter.UTC().Format(time.RFC3339), "last_call_at", r.LastCallAt.UTC().Format(time.RFC3339))
		case d <= GateCertWarnDays:
			log.Error("ALERT gate client certificate expires soon: renew it", "client", r.Name, "days_left", int(math.Floor(d)), "not_after", r.CertNotAfter.UTC().Format(time.RFC3339))
		default:
			continue
		}
		names = append(names, r.Name)
	}
	sort.Strings(names)
	return names, nil
}

// RunGateCertCheck checks at once and then every interval (a day) until ctx ends. 0 turns it off.
func RunGateCertCheck(ctx context.Context, pool *pgxpool.Pool, every time.Duration, log *slog.Logger) {
	if every <= 0 {
		return
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		if _, err := CheckGateCerts(ctx, pool, time.Now(), log); err != nil && ctx.Err() == nil {
			log.Warn("gate certificate check could not read the table", "error", err.Error())
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// GateClientMetrics serves qv_gate_cert_days_left{client}, read from gate_clients at each scrape (the worker's metrics endpoint: cmd/qv-worker). The value is
// fractional days (negative once the certificate has ended). Until Use, Write says nothing; a scrape that cannot read says so with qv_gate_cert_metrics_error 1.
// monitoring/gate-cert.rules.yml alerts on it.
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
	rows, err := GateClients(ctx, pool)
	if err != nil {
		fmt.Fprint(w, "# HELP qv_gate_cert_metrics_error 1 when the Gate certificate metrics could not be read from the database.\n# TYPE qv_gate_cert_metrics_error gauge\nqv_gate_cert_metrics_error 1\n")
		return
	}
	fmt.Fprint(w, "# HELP qv_gate_cert_metrics_error 1 when the Gate certificate metrics could not be read from the database.\n# TYPE qv_gate_cert_metrics_error gauge\nqv_gate_cert_metrics_error 0\n")
	fmt.Fprint(w, "# HELP qv_gate_cert_days_left Days until the client certificate AgentGate last called with ends (negative once it has ended).\n# TYPE qv_gate_cert_days_left gauge\n")
	now := time.Now()
	for _, r := range rows {
		fmt.Fprintf(w, "qv_gate_cert_days_left{client=%q} %.4f\n", r.Name, r.CertNotAfter.Sub(now).Hours()/24)
	}
}
