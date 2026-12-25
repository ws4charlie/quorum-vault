package chaincheck

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"sync"
	"time"
)

// Observer is one signing party's chain check as the decider uses it (gateway.Decider.SetChainCheck). The decider runs Evaluate before its guard
// transaction (every call to the node happens there, never under the guard's lock) and Record for the inputs that turned out to be first claims.
// Mode observe only logs and counts; mode enforce also makes the decider refuse (gateway chaincheck_hook.go). Mode off does nothing.
//
// Metrics (monitoring/btc-zone-chain-check.rules.yml), every series written from start at 0 so a first event is an increase Prometheus sees:
//
//	qv_zone_chain_check_mode{party,mode}               1 for the configured mode (off, observe, enforce)
//	qv_zone_chain_check_total{party,result}            checks by outcome (Results)
//	qv_zone_chain_check_mismatch_total{party,reason}   checks whose pin and chain disagree (Mismatches)
//	qv_zone_chain_check_unavailable{party}             1 while the party's node cannot answer (last probe or check), else 0
//
// Labels never carry an outpoint, an address or an amount: those are in the log line.
type Observer struct {
	party string
	cfg   Config
	node  Node
	log   *slog.Logger

	mu          sync.Mutex
	total       map[Reason]uint64
	mismatch    map[Reason]uint64
	unavailable bool
	// lagSince (enforce only) is when this party's node first answered missing or too_few_confirmations for an outpoint, and for which owner (the
	// intent): the start of that outpoint's lag_grace. Another answer from the node drops it; another owner asking after the grace restarts it; the
	// same owner after the grace stays final (its attempts share the intent id). In memory: a restart starts the clock again, so the grace can only grow, never past the job's own expiry.
	lagSince map[string]lagClock
	now      func() time.Time
}

// NewObserver returns party's observer. node may be nil in mode off.
func NewObserver(party string, cfg Config, node Node, log *slog.Logger) *Observer {
	if log == nil {
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return &Observer{party: party, cfg: cfg, node: node, log: log.With("chain_check_party", party), total: map[Reason]uint64{}, mismatch: map[Reason]uint64{},
		lagSince: map[string]lagClock{}, now: time.Now}
}

// SetClock replaces the observer's clock (tests).
func (o *Observer) SetClock(now func() time.Time) { o.now = now }

// Open builds party's observer from its config. In mode observe or enforce it reads the node's auth file, logs the mode and asks the node once: a
// node on another network than the zone's is an ALERT, and in mode enforce an error (the process refuses to start); a node that cannot answer is an
// ALERT and the process starts (enforce refuses its signings as retryable until the node answers). A party with mode off gets an observer that does
// nothing.
func Open(ctx context.Context, party string, cfg Config, log *slog.Logger) (*Observer, error) {
	var node Node
	if cfg.Mode != ModeOff {
		c, err := NewClient(cfg)
		if err != nil {
			return nil, err
		}
		node = c
	}
	o := NewObserver(party, cfg, node, log)
	o.log.Info("zone chain check", "chain_check", cfg.String())
	if err := o.Probe(ctx); err != nil && IsWrongNetwork(err) && cfg.Mode == ModeEnforce {
		return nil, fmt.Errorf("btc_chain_check (enforce): %w: point rpc_url at this party's own node of the zone's network", err)
	}
	return o, nil
}

// Mode is the configured mode.
func (o *Observer) Mode() Mode {
	if o == nil {
		return ModeOff
	}
	return o.cfg.Mode
}

// Active reports whether the check runs (observe or enforce).
func (o *Observer) Active() bool { return o != nil && o.cfg.Mode != ModeOff && o.node != nil }

// Enforce reports whether the check refuses.
func (o *Observer) Enforce() bool { return o.Active() && o.cfg.Mode == ModeEnforce }

// Log is the observer's logger (its lines carry chain_check_party).
func (o *Observer) Log() *slog.Logger { return o.log }

// Party is the party name of the metrics and the log.
func (o *Observer) Party() string { return o.party }

// Config is the configuration (the time budget of the report and the runbook).
func (o *Observer) Config() Config { return o.cfg }

// Result is the outcome of one input.
type Result struct {
	Input  Input
	Reason Reason
	Err    error // nil for ResultOK; Exempt for ResultExempt
	// Pending (set by Record): missing or too_few_confirmations within the outpoint's lag_grace. A retry, not a refusal, and not counted as a mismatch.
	Pending bool
	// FinalAt (with Pending): when the outpoint's lag_grace ends.
	FinalAt time.Time
}

// Evaluate asks the node about every input and returns one result per input, in order; it logs and counts nothing (Record does, for the results the
// caller uses). It asks getblockchaininfo once and gettxout once per input that is not exempt, each call within the timeout and all of them within
// the budget: at most 1 + len(inputs) calls, each repeated once after a 401 that brought new credentials. An input not answered when the budget runs
// out is ChainUnavailable. Mode off: nil.
func (o *Observer) Evaluate(ctx context.Context, inputs []Input) []Result {
	if !o.Active() {
		return nil
	}
	p := ParamsOf(o.cfg)
	bctx, cancel := withTimeout(ctx, o.cfg.Budget)
	defer cancel()
	out := make([]Result, len(inputs))
	var ready error
	asked := false
	for i, in := range inputs {
		out[i].Input = in
		if in.OwnSignedParent {
			out[i].Err = Exempt
		} else if err := staticCheck(in); err != nil {
			out[i].Err = err
		} else {
			if !asked {
				cctx, ccancel := withTimeout(bctx, o.cfg.Timeout)
				ready = Ready(cctx, o.node, p.Network)
				ccancel()
				asked = true
			}
			if ready != nil {
				out[i].Err = &Error{Reason: ChainUnavailable, Outpoint: in.Outpoint(), Detail: ready.Error(), cause: ready}
			} else {
				cctx, ccancel := withTimeout(bctx, o.cfg.Timeout)
				out[i].Err = checkOut(cctx, o.node, p, in)
				ccancel()
			}
		}
		out[i].Reason = ReasonOf(out[i].Err)
	}
	return out
}

// Record judges, logs and counts results of Evaluate (the ones the caller used: the decider passes only the inputs that were first claims) and returns
// them with Pending set: missing or too_few_confirmations for an outpoint whose lag_grace has not run out since this node first gave that answer. Every
// result counts in qv_zone_chain_check_total; only a final mismatch counts in qv_zone_chain_check_mismatch_total and is an ALERT line. The log line of
// a result that is not ok says what the decider does with it in this mode.
func (o *Observer) Record(job string, results []Result) []Result {
	return o.RecordFor(job, job, results)
}

// lagClock is one outpoint's lag_grace: since when, for which owner.
type lagClock struct {
	since time.Time
	owner string
}

// RecordFor is Record with the owner of the lag clock: the intent the job belongs to (its retries come back as the same intent). Another owner that
// asks after an outpoint's grace has ended gets a fresh grace.
func (o *Observer) RecordFor(job, owner string, results []Result) []Result {
	if !o.Active() {
		return results
	}
	enforce := o.cfg.Mode == ModeEnforce
	out := make([]Result, len(results))
	for i, r := range results {
		in := r.Input
		r = o.judge(r, owner)
		out[i] = r
		switch {
		case r.Reason == ResultOK || r.Reason == ResultExempt:
			o.log.Debug("zone chain check passed", "job", job, "outpoint", in.Outpoint(), "result", string(r.Reason))
		case r.Pending:
			o.log.Warn("zone chain check: the party's node may be behind (enforce: retried until lag_grace ends)", "job", job, "outpoint", in.Outpoint(),
				"result", string(r.Reason), "final_at", r.FinalAt.UTC().Format(time.RFC3339), "error", r.Err.Error())
		case r.Reason == ChainUnavailable:
			msg := "zone chain check: the party's node cannot answer"
			if IsWrongNetwork(r.Err) {
				msg = "zone chain check: the party's node is on another network"
			}
			if enforce {
				o.log.Error("ALERT "+msg+" (enforce: retried)", "job", job, "outpoint", in.Outpoint(), "error", r.Err.Error())
			} else {
				o.log.Warn(msg+" (observe: not refused)", "job", job, "outpoint", in.Outpoint(), "error", r.Err.Error())
			}
		case r.Reason == ChainRecheck:
			what := "observe: signed unchecked"
			if enforce {
				what = "enforce: retried"
			}
			o.log.Warn("zone chain check: the input became a first claim after the check ran ("+what+")", "job", job, "outpoint", in.Outpoint())
		default:
			what := "observe: not refused"
			if enforce {
				what = "enforce: refused"
			} else if Lagging(r.Reason) {
				what = "observe: not refused; the node may be behind"
			}
			o.log.Error("ALERT zone chain check mismatch ("+what+")", "job", job, "outpoint", in.Outpoint(), "anchor", in.Anchor,
				"result", string(r.Reason), "error", r.Err.Error())
		}
	}
	return out
}

// judge counts r and, in enforce, decides Pending from the outpoint's lag clock. In observe a lag answer is a mismatch at once: the job signs and
// never comes back, so a grace would never end and the signal would never show.
func (o *Observer) judge(r Result, owner string) Result {
	o.mu.Lock()
	defer o.mu.Unlock()
	op := r.Input.Outpoint()
	now := o.now()
	o.total[r.Reason]++
	switch r.Reason {
	case ChainUnavailable:
		o.unavailable = true
	case ResultExempt, ChainRecheck:
	default:
		o.unavailable = false // the node answered
	}
	switch {
	case Lagging(r.Reason) && o.cfg.Mode == ModeEnforce:
		c, ok := o.lagSince[op]
		if !ok || (c.owner != owner && !now.Before(c.since.Add(o.cfg.LagGrace))) {
			c = lagClock{since: now, owner: owner} // the first lag, or another owner after the grace: a fresh grace
			o.lagSince[op] = c
		}
		if end := c.since.Add(o.cfg.LagGrace); now.Before(end) {
			r.Pending, r.FinalAt = true, end
		}
		// After the grace the clock stays for its intent: the intent's other jobs (the sign jobs of the same transaction's other inputs, a1.1 beside a1,
		// and its replacements: one intent id) at the
		// same coin are final too. Another intent gets a fresh grace (above); the clock goes at the node's next other answer or an hour past its grace.
	case r.Reason != ChainUnavailable && r.Reason != ChainRecheck:
		delete(o.lagSince, op) // the node gave another answer (found, deep enough, or a mismatch): a later lag starts its own clock
	}
	if !r.Pending && slices.Contains(Mismatches, r.Reason) {
		o.mismatch[r.Reason]++
	}
	for k, c := range o.lagSince { // forget clocks of jobs that never came back
		if now.Sub(c.since) > o.cfg.LagGrace+time.Hour {
			delete(o.lagSince, k)
		}
	}
	return r
}

// Observe is Evaluate then Record of every result: the check of every input, logged and counted, never refused here. Mode off: nil.
func (o *Observer) Observe(ctx context.Context, job string, inputs []Input) []Result {
	return o.Record(job, o.Evaluate(ctx, inputs))
}

// Probe asks the node getblockchaininfo and sets qv_zone_chain_check_unavailable from the answer (down, error, initial block download or another
// network than the zone's: 1). It is how a node that went down shows between signings. Mode off: nothing.
func (o *Observer) Probe(ctx context.Context) error {
	if !o.Active() {
		return nil
	}
	cctx, cancel := withTimeout(ctx, o.cfg.Timeout)
	defer cancel()
	err := Ready(cctx, o.node, o.cfg.Network)
	o.mu.Lock()
	was := o.unavailable
	o.unavailable = err != nil
	o.mu.Unlock()
	switch {
	case err != nil && IsWrongNetwork(err):
		o.log.Error("ALERT zone chain check: the party's node is on another network", "mode", string(o.cfg.Mode), "error", err.Error())
	case err != nil && !was:
		o.log.Error("ALERT zone chain check: the party's node cannot answer", "mode", string(o.cfg.Mode), "error", err.Error())
	case err == nil && was:
		o.log.Info("zone chain check: the party's node answers again")
	}
	return err
}

// RunProbe probes at once and then every interval until ctx ends.
func (o *Observer) RunProbe(ctx context.Context, every time.Duration) {
	if !o.Active() {
		return
	}
	for {
		o.Probe(ctx)
		select {
		case <-ctx.Done():
			return
		case <-time.After(every):
		}
	}
}

// WriteMetrics writes the observer's series in the Prometheus text format (all of them, at 0 until the first event). Mode off writes the mode only.
func (o *Observer) WriteMetrics(w io.Writer) {
	if o == nil {
		return
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	fmt.Fprintln(w, "# TYPE qv_zone_chain_check_mode gauge")
	for _, m := range Modes {
		v := 0
		if m == o.cfg.Mode {
			v = 1
		}
		fmt.Fprintf(w, "qv_zone_chain_check_mode{party=%q,mode=%q} %d\n", o.party, m, v)
	}
	if o.cfg.Mode == ModeOff {
		return
	}
	fmt.Fprintln(w, "# TYPE qv_zone_chain_check_total counter")
	for _, r := range Results {
		fmt.Fprintf(w, "qv_zone_chain_check_total{party=%q,result=%q} %d\n", o.party, r, o.total[r])
	}
	fmt.Fprintln(w, "# TYPE qv_zone_chain_check_mismatch_total counter")
	for _, r := range Mismatches {
		fmt.Fprintf(w, "qv_zone_chain_check_mismatch_total{party=%q,reason=%q} %d\n", o.party, r, o.mismatch[r])
	}
	u := 0
	if o.unavailable {
		u = 1
	}
	fmt.Fprintln(w, "# TYPE qv_zone_chain_check_unavailable gauge")
	fmt.Fprintf(w, "qv_zone_chain_check_unavailable{party=%q} %d\n", o.party, u)
}
