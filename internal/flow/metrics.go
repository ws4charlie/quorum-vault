package flow

import (
	"context"
	"fmt"
	"io"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

var stepBuckets = []float64{0.05, 0.25, 1, 5, 30, 120, 600}

type stepKey struct{ kind, step string }

type hist struct {
	b      []int64 // cumulative per bucket
	n      int64
	sum    float64
	failed int64
}

// Metrics is what the worker publishes about flows: the flows by kind and status (read from the table at each scrape, so every worker and a restart agree),
// and, counted in this process since it started, how long steps took and how many failed. Until Use there is no database and nothing about flows is
// written; a scrape that cannot read says so with qv_flows_metrics_error 1.
type Metrics struct {
	pool atomic.Pointer[pgxpool.Pool]
	mu   sync.Mutex
	h    map[stepKey]*hist
	unk  map[string]int64
}

// Unknown counts a flow found of a kind this worker does not run.
func (m *Metrics) Unknown(kind string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.unk == nil {
		m.unk = map[string]int64{}
	}
	m.unk[kind]++
}

// Use gives the metrics their database.
func (m *Metrics) Use(pool *pgxpool.Pool) { m.pool.Store(pool) }

func (m *Metrics) observe(kind, step string, d time.Duration, failed bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.h == nil {
		m.h = map[stepKey]*hist{}
	}
	k := stepKey{kind, step}
	h := m.h[k]
	if h == nil {
		h = &hist{b: make([]int64, len(stepBuckets))}
		m.h[k] = h
	}
	s := d.Seconds()
	h.n++
	h.sum += s
	for i, le := range stepBuckets {
		if s <= le {
			h.b[i]++
		}
	}
	if failed {
		h.failed++
	}
}

// Write writes the metrics in the Prometheus text format.
func (m *Metrics) Write(w io.Writer) {
	pool := m.pool.Load()
	if pool == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	const errHelp = "# HELP qv_flows_metrics_error 1 when the flow counts could not be read from the database.\n# TYPE qv_flows_metrics_error gauge\n"
	rows, err := pool.Query(ctx, `SELECT kind, status, count(*) FROM flows GROUP BY kind, status ORDER BY kind, status`)
	if err != nil {
		fmt.Fprint(w, errHelp+"qv_flows_metrics_error 1\n")
		return
	}
	type row struct {
		kind, status string
		n            int64
	}
	var rs []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.kind, &r.status, &r.n); err != nil {
			rows.Close()
			fmt.Fprint(w, errHelp+"qv_flows_metrics_error 1\n")
			return
		}
		rs = append(rs, r)
	}
	rows.Close()
	if rows.Err() != nil {
		fmt.Fprint(w, errHelp+"qv_flows_metrics_error 1\n")
		return
	}
	fmt.Fprint(w, errHelp+"qv_flows_metrics_error 0\n")
	fmt.Fprint(w, "# HELP qv_flows Console flows by kind and status (running, waiting, succeeded, failed, cancelled), from the flows table.\n# TYPE qv_flows gauge\n")
	for _, r := range rs {
		fmt.Fprintf(w, "qv_flows{kind=%q,status=%q} %d\n", r.kind, r.status, r.n)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	keys := make([]stepKey, 0, len(m.h))
	for k := range m.h {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].kind != keys[j].kind {
			return keys[i].kind < keys[j].kind
		}
		return keys[i].step < keys[j].step
	})
	fmt.Fprint(w, "# HELP qv_flow_step_duration_seconds How long steps of console flows took to run in this worker (done or failed; waiting looks are not counted).\n# TYPE qv_flow_step_duration_seconds histogram\n")
	for _, k := range keys {
		h := m.h[k]
		for i, le := range stepBuckets {
			fmt.Fprintf(w, "qv_flow_step_duration_seconds_bucket{kind=%q,step=%q,le=\"%g\"} %d\n", k.kind, k.step, le, h.b[i])
		}
		fmt.Fprintf(w, "qv_flow_step_duration_seconds_bucket{kind=%q,step=%q,le=\"+Inf\"} %d\nqv_flow_step_duration_seconds_sum{kind=%q,step=%q} %g\nqv_flow_step_duration_seconds_count{kind=%q,step=%q} %d\n",
			k.kind, k.step, h.n, k.kind, k.step, h.sum, k.kind, k.step, h.n)
	}
	fmt.Fprint(w, "# HELP qv_flow_unknown_kind_total Flows this worker found of a kind it does not run and left alone (an older worker during a rollout).\n# TYPE qv_flow_unknown_kind_total counter\n")
	for k, n := range m.unk {
		fmt.Fprintf(w, "qv_flow_unknown_kind_total{kind=%q} %d\n", k, n)
	}
	fmt.Fprint(w, "# HELP qv_flow_step_failures_total Steps of console flows that failed in this worker.\n# TYPE qv_flow_step_failures_total counter\n")
	for _, k := range keys {
		fmt.Fprintf(w, "qv_flow_step_failures_total{kind=%q,step=%q} %d\n", k.kind, k.step, m.h[k].failed)
	}
}
