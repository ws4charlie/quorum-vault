package custody

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"sort"
	"strings"
	"sync"

	"github.com/jackc/pgx/v5"

	"github.com/ws4charlie/quorum-vault/internal/chain"
)

// maxDriftBuilds is how many times a build whose inputs the chain does not have is made again from the other outputs before the step fails.
const maxDriftBuilds = 3

// checkedBuild runs build, which selects and reserves the owner's inputs inside tx, and, on a chain whose transactions spend selected outputs
// (chain.InputChecker, Bitcoin), looks at every input on chain before anything is signed. Every hot kind that selects outputs goes through it
// (withdrawal, to-cold, batch, consolidation, sweep, drain); a CPFP child (it spends our own unconfirmed change) and a cancel (it spends the owner's
// attempt inputs) do not.
//
// The build runs in a savepoint. When the chain does not have an input (missing, or spent by a transaction the books do not know: books vs chain
// drift), the savepoint is rolled back, which gives the other inputs back and drops the attempt row; the input is quarantined in a transaction of
// its own (so the record stays when this step fails), with an ALERT and qv_btc_presign_drift_total; and the build is made again from the other
// outputs, at most maxDriftBuilds times. Without that, the transaction was signed, refused by the node, and the owner parked as a possible key
// compromise. When the chain cannot be asked, the step fails (it is retried): nothing is signed unchecked and nothing is quarantined.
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
			return zero, fmt.Errorf("custody: %s %s: the inputs could not be checked on chain before signing, nothing is signed: %w", o.Kind, o.ID, err)
		}
		if len(miss) == 0 {
			return v, sp.Commit(ctx)
		}
		if err := sp.Rollback(ctx); err != nil {
			return zero, err
		}
		for _, m := range miss {
			if err := s.quarantineInput(ctx, ic, m, o); err != nil {
				return zero, err
			}
			gone = append(gone, m.Outpoint+" ("+m.Why+")")
		}
		if n >= maxDriftBuilds {
			return zero, fmt.Errorf("custody: %s %s: books vs chain drift: the chain does not have %s; quarantined, nothing signed, %d builds made",
				o.Kind, o.ID, strings.Join(gone, ", "), n)
		}
	}
}

// sameTx is checkedBuild's txOf for a build that returns the transaction itself.
func sameTx(u chain.UnsignedTx) chain.UnsignedTx { return u }

// quarantineInput takes the input out of selection in a transaction of its own, then gives the ALERT and counts it. A short lock timeout: the
// caller's transaction is still open, and must not be what the write waits for.
func (s *Service) quarantineInput(ctx context.Context, ic chain.InputChecker, m chain.MissingInput, o Owner) error {
	var held bool
	err := InTx(ctx, s.Pool, func(qtx pgx.Tx) error {
		if _, err := qtx.Exec(ctx, `SET LOCAL lock_timeout = '5s'`); err != nil {
			return err
		}
		var err error
		held, err = ic.QuarantineInput(ctx, qtx, m, o.Kind, o.ID)
		return err
	})
	if err != nil {
		return fmt.Errorf("custody: quarantine %s: %w", m.Outpoint, err)
	}
	slog.Error(fmt.Sprintf("ALERT: BTC books vs chain drift: %s (%s %s): %s", m.Outpoint, o.Kind, o.ID, m.Why),
		"outpoint", m.Outpoint, "owner", o.Kind+" "+o.ID, "why", m.Why, "quarantined", held)
	countDrift(o.Kind)
	return nil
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
