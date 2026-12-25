package chaincheck

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"time"
)

// Observer is one signing party's chain check as the decider uses it. In mode observe it runs the check of every input and only logs and counts:
// it never refuses, and a node that is down only shows in the metrics. VB4b calls Observe from the decider before the first claim of an outpoint
// and adds the enforce path.
//
// Metrics (monitoring/btc-zone-chain-check.rules.yml), every series written from start at 0 so a first event is an increase Prometheus sees:
//
//	qv_zone_chain_check_mode{party,mode}               1 for the configured mode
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
	unavailable bool
}

// NewObserver returns party's observer. node may be nil in mode off.
func NewObserver(party string, cfg Config, node Node, log *slog.Logger) *Observer {
	if log == nil {
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return &Observer{party: party, cfg: cfg, node: node, log: log.With("chain_check_party", party), total: map[Reason]uint64{}}
}

// Open builds party's observer from its config: in mode observe it reads the node's auth file and logs the mode. A party with mode off gets an observer
// that does nothing.
func Open(party string, cfg Config, log *slog.Logger) (*Observer, error) {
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
	return o, nil
}

// Mode is the configured mode.
func (o *Observer) Mode() Mode { return o.cfg.Mode }

// Result is the outcome of one input.
type Result struct {
	Input  Input
	Reason Reason
	Err    error // nil for ResultOK and ResultExempt
}

// Observe checks every input against the party's node (mode observe) and logs and counts each outcome. It never refuses: it returns no error, only the
// results, for the caller's log and for tests. In mode off it does nothing and returns nil.
func (o *Observer) Observe(ctx context.Context, job string, inputs []Input) []Result {
	if o == nil || o.cfg.Mode == ModeOff || o.node == nil {
		return nil
	}
	p := ParamsOf(o.cfg)
	out := make([]Result, 0, len(inputs))
	for _, in := range inputs {
		r := Result{Input: in}
		if in.OwnSignedParent {
			r.Reason = ResultExempt
		} else {
			cctx, cancel := withTimeout(ctx, o.cfg.Timeout)
			r.Err = Check(cctx, o.node, p, in)
			cancel()
			r.Reason = ReasonOf(r.Err)
		}
		o.record(r.Reason)
		switch r.Reason {
		case ResultOK, ResultExempt:
			o.log.Debug("zone chain check passed", "job", job, "outpoint", in.Outpoint(), "result", string(r.Reason))
		case ChainUnavailable:
			o.log.Warn("zone chain check: the party's node cannot answer (observe: not refused)", "job", job, "outpoint", in.Outpoint(), "error", r.Err.Error())
		default:
			o.log.Error("ALERT zone chain check mismatch (observe: not refused)", "job", job, "outpoint", in.Outpoint(), "anchor", in.Anchor,
				"result", string(r.Reason), "error", r.Err.Error())
		}
		out = append(out, r)
	}
	return out
}

func (o *Observer) record(r Reason) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.total[r]++
	switch r {
	case ChainUnavailable:
		o.unavailable = true
	case ResultExempt:
	default:
		o.unavailable = false // the node answered
	}
}

// Probe asks the node getblockchaininfo and sets qv_zone_chain_check_unavailable from the answer (down, error or initial block download: 1). It is how
// a node that went down shows between signings. Mode off: nothing.
func (o *Observer) Probe(ctx context.Context) error {
	if o == nil || o.cfg.Mode == ModeOff || o.node == nil {
		return nil
	}
	cctx, cancel := withTimeout(ctx, o.cfg.Timeout)
	defer cancel()
	ci, err := o.node.ChainInfo(cctx)
	if err == nil && ci.InitialBlockDownload {
		err = fmt.Errorf("the node is in initial block download (blocks %d, headers %d)", ci.Blocks, ci.Headers)
	}
	o.mu.Lock()
	was := o.unavailable
	o.unavailable = err != nil
	o.mu.Unlock()
	switch {
	case err != nil && !was:
		o.log.Error("ALERT zone chain check: the party's node cannot answer", "error", err.Error())
	case err == nil && was:
		o.log.Info("zone chain check: the party's node answers again")
	}
	return err
}

// RunProbe probes at once and then every interval until ctx ends.
func (o *Observer) RunProbe(ctx context.Context, every time.Duration) {
	if o == nil || o.cfg.Mode == ModeOff {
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
	for _, m := range []Mode{ModeOff, ModeObserve} {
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
		fmt.Fprintf(w, "qv_zone_chain_check_mismatch_total{party=%q,reason=%q} %d\n", o.party, r, o.total[r])
	}
	u := 0
	if o.unavailable {
		u = 1
	}
	fmt.Fprintln(w, "# TYPE qv_zone_chain_check_unavailable gauge")
	fmt.Fprintf(w, "qv_zone_chain_check_unavailable{party=%q} %d\n", o.party, u)
}
