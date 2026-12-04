package console

import (
	"context"
	"log/slog"
	"net/http"
	"runtime/debug"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ws4charlie/quorum-vault/internal/audit"
	"github.com/ws4charlie/quorum-vault/internal/auditchain"
	"github.com/ws4charlie/quorum-vault/internal/console/zoneread"
	"github.com/ws4charlie/quorum-vault/internal/custody"
)

// The health answer: the core's part and the Gate clients' certificates; the signing zone and the guards' setting version come with their own task and are
// absent until then (no placeholder values).
type healthResponse struct {
	Core        coreHealth         `json:"core"`
	Chain       chainHealth        `json:"chain"`
	GateClients []gateClientHealth `json:"gate_clients"` // the Gate client certificates the core has seen; empty until a Gate has called
	// SigningZone and GuardsSettingVersion are what the zone's checkers report about themselves (the zone status table): null when that cannot be read.
	// GateRegistry: how many Gate wallets of the config the core could not put into the registry (their entries are an ALERT at every start); 0 is healthy.
	GateRegistry         gateRegistryHealth `json:"gate_registry"`
	SigningZone          *signingZone       `json:"signing_zone"`
	GuardsSettingVersion *guardsVersion     `json:"guards_setting_version"`
}

type gateRegistryHealth struct {
	UnimportedConfigWallets int `json:"unimported_config_wallets"`
}

type gateClientHealth struct {
	Client       string    `json:"client"` // the certificate's name
	CertNotAfter time.Time `json:"cert_not_after"`
	DaysLeft     int       `json:"days_left"` // whole days, rounded down; negative once the certificate has ended
	LastCallAt   time.Time `json:"last_call_at"`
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
	out := healthResponse{Core: coreHealth{Up: true, Version: a.d.Version, DB: "ok", Workflow: "unknown"}, Chain: chainHealth{ID: a.d.ChainID}, GateClients: []gateClientHealth{}}
	if a.d.Service != nil {
		out.GateRegistry.UnimportedConfigWallets = a.d.Service.GateUnimported()
	}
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
	if out.Core.DB == "ok" {
		if rows, err := custody.GateClients(ctx, a.d.Pool, a.d.Now()); err != nil {
			a.d.Log.Warn("console health: gate clients", "error", err.Error())
		} else {
			now := a.d.Now()
			for _, c := range rows {
				out.GateClients = append(out.GateClients, gateClientHealth{Client: c.Name, CertNotAfter: c.CertNotAfter.UTC(), DaysLeft: c.DaysLeft(now), LastCallAt: c.LastCallAt.UTC()})
			}
		}
	}
	if out.Core.DB == "ok" {
		if rows, err := zoneread.Load(ctx, a.d.Pool); err != nil {
			a.d.Log.Warn("console health: zone status", "error", err.Error())
		} else {
			out.SigningZone, out.GuardsSettingVersion = zoneHealth(rows)
		}
	}
	if a.d.Workflow != nil {
		out.Core.Workflow = "ok"
		if err := a.d.Workflow(ctx); err != nil {
			a.d.Log.Warn("console health: workflow", "error", err.Error())
			out.Core.Workflow = "down"
		}
	}
	if sn, ok := a.recs.get(ctx); ok && out.Core.DB == "ok" {
		rep, at := sn.Report, sn.At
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

// reconcileCache is the last reconcile result, kept in the table console_reconcile. Reconcile reads the chain and the whole ledger, so it runs on a timer
// in the background, in one replica at a time (a Postgres advisory lock: a replica that finds it taken skips the run), and a request only reads the row.
type reconcileCache struct {
	pool  *pgxpool.Pool
	now   func() time.Time
	every time.Duration // 0: no background run, and health shows null
	log   *slog.Logger
}

// lockKey is the advisory lock of the refresher ("qvcnsl01").
const lockKey int64 = 0x7176636e736c3031

type snapshot struct {
	Report custody.Report
	At     time.Time
}

// get returns the stored result if there is one that ended without error and is younger than three intervals: an old green is not green.
func (c *reconcileCache) get(ctx context.Context) (snapshot, bool) {
	if c.every <= 0 {
		return snapshot{}, false
	}
	var clean *bool
	var h, lag *int64
	var at time.Time
	err := c.pool.QueryRow(ctx, `SELECT clean, height, scan_lag, at FROM console_reconcile WHERE id = 1`).Scan(&clean, &h, &lag, &at)
	if err != nil || clean == nil || h == nil || lag == nil || c.now().Sub(at) > 3*c.every {
		return snapshot{}, false
	}
	return snapshot{Report: custody.Report{Clean: *clean, Height: uint64(*h), ScanLag: uint64(*lag)}, At: at}, true
}

// refresh runs f once if no other replica is running it. It stores the result (a failed run stores "unknown", never an old green) and logs the ALERT
// only when the state changes to not clean, not on every run. It reports whether it ran.
func (c *reconcileCache) refresh(ctx context.Context, chain string, f func(context.Context) (custody.Report, error)) (bool, error) {
	conn, err := c.pool.Acquire(ctx)
	if err != nil {
		return false, err
	}
	defer conn.Release()
	var got bool
	if err := conn.QueryRow(ctx, `SELECT pg_try_advisory_lock($1)`, lockKey).Scan(&got); err != nil || !got {
		return false, err
	}
	defer func() {
		if _, err := conn.Exec(context.WithoutCancel(ctx), `SELECT pg_advisory_unlock($1)`, lockKey); err != nil {
			_ = conn.Conn().Close(context.WithoutCancel(ctx)) // a connection that still holds the lock must not go back to the pool
		}
	}()
	var prev *bool
	_ = c.pool.QueryRow(ctx, `SELECT clean FROM console_reconcile WHERE id = 1`).Scan(&prev)

	rep, rerr := f(custody.WithoutAlerts(ctx))
	var clean *bool
	var h, lag *int64
	if rerr == nil {
		cl, hh, ll := rep.Clean, int64(rep.Height), int64(rep.ScanLag)
		clean, h, lag = &cl, &hh, &ll
		if !cl && (prev == nil || *prev) { // the state changed to not clean (or was unknown): say so once
			for _, f := range rep.Failures() {
				c.log.Error("ALERT: the books and the chain disagree", "chain", rep.Chain, "check", f.Name, "subject", f.Subject, "ledger", f.Ledger, "on_chain", f.Chain, "height", rep.Height, "chain_height", rep.ChainHeight, "detail", f.Detail)
			}
			if rep.SkippedChainChecks > 0 {
				c.log.Error("ALERT: the books and the chain disagree", "chain", rep.Chain, "check", "skipped_chain_checks", "detail", "a chain comparison could not be made", "skipped", rep.SkippedChainChecks, "height", rep.Height)
			}
		}
	}
	_, werr := c.pool.Exec(ctx, `INSERT INTO console_reconcile (id, chain, clean, height, scan_lag, at) VALUES (1, $1, $2, $3, $4, $5)
		ON CONFLICT (id) DO UPDATE SET chain = $1, clean = $2, height = $3, scan_lag = $4, at = $5`, chain, clean, h, lag, c.now())
	if rerr != nil {
		return true, rerr
	}
	return true, werr
}

func (c *reconcileCache) run(ctx context.Context, chain string, f func(context.Context) (custody.Report, error)) {
	step := func() {
		rctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		defer cancel()
		if _, err := c.refresh(rctx, chain, f); err != nil {
			c.log.Warn("console: reconcile for the health answer failed", "error", err.Error())
		}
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
