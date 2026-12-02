package console

import (
	"context"
	"log/slog"
	"net/http"
	"runtime/debug"
	"sync"
	"time"

	"github.com/ws4charlie/quorum-vault/internal/audit"
	"github.com/ws4charlie/quorum-vault/internal/auditchain"
	"github.com/ws4charlie/quorum-vault/internal/custody"
)

// The health answer. V1 is the core's part only; the signing zone, the guards' setting version and the Gate clients come with their own tasks and are
// absent until then (no placeholder values).
type healthResponse struct {
	Core  coreHealth  `json:"core"`
	Chain chainHealth `json:"chain"`
}

type coreHealth struct {
	Up         bool         `json:"up"` // the process that answers
	Version    string       `json:"version"`
	DB         string       `json:"db"`       // ok | down
	Workflow   string       `json:"workflow"` // ok | down | unknown (no workflow engine is wired)
	AuditChain *auditHealth `json:"audit_chain"`
}

type auditHealth struct {
	BehindRows int     `json:"behind_rows"` // audit events in the outbox that the chain has not taken yet
	OldestS    float64 `json:"oldest_s"`    // age of the oldest, seconds; 0 when none
	HeadSeq    int64   `json:"head_seq"`
	HeadHash   string  `json:"head_hash"`
}

type chainHealth struct {
	ID             string     `json:"id"`
	Height         *uint64    `json:"height"`          // the pinned safe height of the last reconcile; null until one has run
	ScanLagBlocks  *uint64    `json:"scan_lag_blocks"` // blocks the deposit scan has not read; null until a reconcile has run
	ReconcileClean *bool      `json:"reconcile_clean"` // null: unknown (none yet, it failed to run, or the result is too old to count)
	ReconcileAt    *time.Time `json:"reconcile_at"`
}

func (a *API) health(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	out := healthResponse{Core: coreHealth{Up: true, Version: a.d.Version, DB: "ok", Workflow: "unknown"}, Chain: chainHealth{ID: a.d.ChainID}}
	if err := a.d.Pool.Ping(ctx); err != nil {
		a.d.Log.Warn("console health: database", "error", err.Error())
		out.Core.DB = "down"
	} else {
		behind, oldest, berr := auditchain.Behind(ctx, a.d.Pool)
		head, herr := audit.Head(ctx, a.d.Pool, "core")
		if berr != nil || herr != nil {
			a.d.Log.Warn("console health: audit chain", "behind_error", errString(berr), "head_error", errString(herr))
		} else {
			out.Core.AuditChain = &auditHealth{BehindRows: behind, OldestS: oldest.Seconds(), HeadSeq: int64(head.Seq), HeadHash: head.Hash}
		}
	}
	if a.d.Workflow != nil {
		out.Core.Workflow = "ok"
		if err := a.d.Workflow(ctx); err != nil {
			a.d.Log.Warn("console health: workflow", "error", err.Error())
			out.Core.Workflow = "down"
		}
	}
	rep, at, ok := a.recs.get()
	if ok {
		out.Chain.Height, out.Chain.ScanLagBlocks, out.Chain.ReconcileClean, out.Chain.ReconcileAt = &rep.Height, &rep.ScanLag, &rep.Clean, &at
	}
	WriteJSON(w, http.StatusOK, out)
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// reconcileCache holds the last reconcile result. Reconcile reads the chain and the whole ledger, so it runs on a timer in the background and a
// request only reads what it left.
type reconcileCache struct {
	now   func() time.Time
	every time.Duration
	mu    sync.Mutex
	rep   custody.Report
	at    time.Time
	have  bool
}

// get returns the last result if there is one and it is younger than three intervals: an old green is not green.
func (c *reconcileCache) get() (custody.Report, time.Time, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.have || c.now().Sub(c.at) > 3*c.every {
		return custody.Report{}, time.Time{}, false
	}
	return c.rep, c.at, true
}

func (c *reconcileCache) set(rep custody.Report, ok bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.rep, c.at, c.have = rep, c.now(), ok
}

func (c *reconcileCache) run(ctx context.Context, f func(context.Context) (custody.Report, error), log *slog.Logger) {
	step := func() {
		rctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		defer cancel()
		rep, err := f(rctx)
		if err != nil {
			log.Warn("console: reconcile for the health answer failed", "error", err.Error())
		}
		c.set(rep, err == nil) // a failed run clears the result: unknown, never an old green
	}
	step()
	t := time.NewTicker(c.every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			step()
		}
	}
}

// buildVersion is the VCS revision the binary was built from, or "dev".
func buildVersion() string {
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, s := range bi.Settings {
			if s.Key == "vcs.revision" && s.Value != "" {
				v := s.Value
				if len(v) > 12 {
					v = v[:12]
				}
				return v
			}
		}
	}
	return "dev"
}
