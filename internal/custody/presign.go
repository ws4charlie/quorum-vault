package custody

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ws4charlie/quorum-vault/internal/chain"
)

// maxDriftBuilds is how many times a build whose inputs the chain does not have is made again from the other outputs before the step fails.
const maxDriftBuilds = 3

// ErrChainCheckUnavailable: the inputs could not be checked on chain before signing (the node did not answer). Nothing was signed and nothing was
// quarantined. The workflow waits for it as for too few outputs (errNoOutputs: a withdrawal or a batch waits up to the hot wait), so a short node
// outage does not void a withdrawal or discard a batch.
var ErrChainCheckUnavailable = errors.New("custody: the inputs could not be checked on chain before signing")

// checkedBuild runs build, which selects and reserves the owner's inputs inside tx, and, on a chain whose transactions spend selected outputs
// (chain.InputChecker, Bitcoin), looks at every input on chain before anything is signed. Every hot kind that selects outputs goes through it
// (withdrawal, to-cold, batch, consolidation, sweep, drain); a CPFP child (it spends our own unconfirmed change) and a cancel (it spends the owner's
// attempt inputs) do not.
//
// The build runs in a savepoint. When the chain does not have an input (missing, or spent by a transaction the books do not know: books vs chain
// drift), the savepoint is rolled back, which gives the other inputs back and drops the attempt row, and the input is quarantined in tx itself: tx
// sees the output as the build did (available, also when the caller made it so, as a rebuild does after UndoUnsent), so the next build cannot take it,
// and no second connection is opened while tx holds one. The quarantine commits with tx; if tx rolls back instead (the step fails), runTx quarantines
// it again once tx is over (quarantineAfterRollback), so the step's retry does not find the same input again. An input that could not be quarantined
// (another owner holds the row) stops the step at once, since a build made again would take it again. The ALERT and qv_btc_presign_drift_total
// come once per outpoint (driftAlerted), for an input quarantined and for one that could not be (that ALERT says who holds it). When every missing
// input was quarantined, the build is made again from the other outputs, at most maxDriftBuilds times. When the chain cannot be asked, the step fails with ErrChainCheckUnavailable: nothing is signed unchecked and nothing is
// quarantined.
func checkedBuild[T any](ctx context.Context, s *Service, tx pgx.Tx, o Owner, build func(pgx.Tx) (T, error), txOf func(T) chain.UnsignedTx) (T, error) {
	var zero T
	ic, ok := s.Chain.(chain.InputChecker)
	if !ok {
		return build(tx)
	}
	var gone []string
	for n := 1; ; n++ {
		sp, err := tx.Begin(ctx) // a savepoint
		if err != nil {
			return zero, err
		}
		v, err := build(sp)
		if err != nil {
			_ = sp.Rollback(ctx)
			return zero, err
		}
		miss, err := ic.MissingInputs(ctx, txOf(v))
		if err != nil {
			_ = sp.Rollback(ctx)
			return zero, fmt.Errorf("%w: %s %s, nothing is signed: %v", ErrChainCheckUnavailable, o.Kind, o.ID, err)
		}
		if len(miss) == 0 {
			return v, sp.Commit(ctx)
		}
		if err := sp.Rollback(ctx); err != nil {
			return zero, err
		}
		var kept []string
		for _, m := range miss {
			held, holder, err := ic.QuarantineInput(ctx, tx, m, o.Kind, o.ID)
			if err != nil {
				return zero, fmt.Errorf("custody: quarantine %s: %w", m.Outpoint, err)
			}
			note := ""
			if held {
				quarantineAfterRollback(tx, pendingQuarantine{ic: ic, m: m, o: o})
			} else {
				note = "; not quarantined: held by " + holder
				kept = append(kept, m.Outpoint+" ("+m.Why+", held by "+holder+")")
			}
			s.alertDrift(o, m, note)
			gone = append(gone, m.Outpoint+" ("+m.Why+")")
		}
		// An input that could not be quarantined is still selectable for this owner (a build that must spend it, or a row another owner holds): a
		// build made again would take it again. Stop: nothing is signed, and the ALERT names who holds it.
		if len(kept) > 0 {
			return zero, fmt.Errorf("custody: %s %s: books vs chain drift: the chain does not have %s; not quarantined, nothing signed",
				o.Kind, o.ID, strings.Join(kept, ", "))
		}
		if n >= maxDriftBuilds {
			return zero, fmt.Errorf("custody: %s %s: books vs chain drift: the chain does not have %s; quarantined, nothing signed, %d builds made",
				o.Kind, o.ID, strings.Join(gone, ", "), n)
		}
	}
}

// driftAlerted is the outpoints already alerted, per service: the ALERT and qv_btc_presign_drift_total come once per outpoint, however often a step
// that finds it is retried, rolled back or rebuilt (a batch that is discarded and built again finds the same held input).
//
// It is never reset while the process runs: if an operator releases a quarantined output and the same outpoint drifts again in the same process, the
// second drift is not alerted again (it is still quarantined, and the build still stops or goes on without it). A restart forgets the set, so
// an outpoint still found missing then is alerted once more. One entry per drifted outpoint is kept, which is small.
var driftAlerted sync.Map // driftKey -> true

type driftKey struct {
	s  *Service
	op string
}

func (s *Service) alertDrift(o Owner, m chain.MissingInput, note string) {
	if _, seen := driftAlerted.LoadOrStore(driftKey{s, m.Outpoint}, true); seen {
		return
	}
	slog.Error(fmt.Sprintf("ALERT: BTC books vs chain drift: %s (%s %s): %s%s", m.Outpoint, o.Kind, o.ID, m.Why, note),
		"outpoint", m.Outpoint, "owner", o.Kind+" "+o.ID, "why", m.Why)
	countDrift(o.Kind)
}

// sameTx is checkedBuild's txOf for a build that returns the transaction itself.
func sameTx(u chain.UnsignedTx) chain.UnsignedTx { return u }

// pendingQuarantine is a quarantine made inside a transaction, to be made again if that transaction rolls back.
type pendingQuarantine struct {
	ic chain.InputChecker
	m  chain.MissingInput
	o  Owner
}

// pendingQuarantines holds, per open transaction (runTx's), the quarantines made in it.
var pendingQuarantines sync.Map // pgx.Tx -> []pendingQuarantine

// trackQuarantines marks tx as runTx's, so quarantines made in it are kept until settleQuarantines (a tx runTx did not open is not tracked: its
// quarantine still commits or rolls back with it, and nothing is kept for it).
func trackQuarantines(tx pgx.Tx) { pendingQuarantines.Store(tx, []pendingQuarantine(nil)) }

func quarantineAfterRollback(tx pgx.Tx, q pendingQuarantine) {
	if v, ok := pendingQuarantines.Load(tx); ok {
		pendingQuarantines.Store(tx, append(v.([]pendingQuarantine), q))
	}
}

// settleQuarantines is called by runTx when tx is over: committed, the quarantines are in; rolled back, they are made again in a transaction of
// their own (tx's connection is back in the pool by then, so this holds one connection at a time). The chain does not have these outputs, so a
// row that the step's own rollback gave back to the owner that found it is quarantined too (QuarantineInput). A failure is logged: the step's retry
// finds the input again.
func settleQuarantines(ctx context.Context, pool *pgxpool.Pool, tx pgx.Tx, committed bool) {
	v, ok := pendingQuarantines.LoadAndDelete(tx)
	if !ok || committed || len(v.([]pendingQuarantine)) == 0 {
		return
	}
	// The step may have failed because its context was cancelled: the re-apply must not fail for that too.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	for _, q := range v.([]pendingQuarantine) {
		err := runPlainTx(ctx, pool, func(qtx pgx.Tx) error {
			_, _, err := q.ic.QuarantineInput(ctx, qtx, q.m, q.o.Kind, q.o.ID)
			return err
		})
		if err != nil {
			slog.Error("the quarantine of an input the chain does not have was lost with its step; the step's retry finds it again",
				"outpoint", q.m.Outpoint, "owner", q.o.Kind+" "+q.o.ID, "error", err.Error())
		}
	}
}

// presignDrift counts, per owner kind, the inputs found missing or spent on chain before signing, since process start.
var presignDrift = struct {
	sync.Mutex
	n map[string]int64
}{n: map[string]int64{}}

func countDrift(kind string) {
	presignDrift.Lock()
	presignDrift.n[kind]++
	presignDrift.Unlock()
}

// presignKinds are the owner kinds that go through checkedBuild: written at zero from the start, so an alert on an increase has a series.
var presignKinds = []string{"withdrawal", OwnerKindToCold, OwnerKindBatch, OwnerKindConsolidate, "sweep", OwnerKindDrain}

// WritePresignMetrics writes qv_btc_presign_drift_total{kind} in the Prometheus text format (cmd/qv-worker serves it).
func WritePresignMetrics(w io.Writer) {
	presignDrift.Lock()
	n := map[string]int64{}
	for _, k := range presignKinds {
		n[k] = 0
	}
	for k, v := range presignDrift.n {
		n[k] = v
	}
	presignDrift.Unlock()
	kinds := make([]string, 0, len(n))
	for k := range n {
		kinds = append(kinds, k)
	}
	sort.Strings(kinds)
	fmt.Fprintln(w, "# HELP qv_btc_presign_drift_total Inputs the chain did not have (missing or spent) when a BTC transaction was checked before signing: quarantined, not signed. Since process start.")
	fmt.Fprintln(w, "# TYPE qv_btc_presign_drift_total counter")
	for _, k := range kinds {
		fmt.Fprintf(w, "qv_btc_presign_drift_total{kind=%q} %d\n", k, n[k])
	}
}
