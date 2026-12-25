package custody

import (
	"context"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
	"time"
)

// PC1 item 7 (design §8): parked owners, the Bitcoin outputs reserved to them, and owners in flight with no progress. Measured on every Reconcile run
// (parkedMetrics), written with the core's other Reconcile metrics (WriteBooksChainMetrics):
//
//	qv_parked_owners{chain,kind,reason_class}       parked owners (every kind and class of this chain at 0 from the first run)
//	qv_parked_oldest_seconds{chain}                 how long the oldest parked owner has been parked (since its row last changed; 0 with none)
//	qv_btc_reserved_outputs_of_parked{chain,kind}   Bitcoin outputs reserved to a parked owner, restored ones (ResolveQuarantined) included
//	qv_owner_stalled{chain,kind}                    open owners not parked, signing or broadcast, whose row has not changed for OwnerStalledAfter
//	qv_parked_resolutions{chain,status}             parked resolutions by status (PC2: "abandoned" is the abandon outcome), every status at 0 from the first run

// OwnerStalledAfter is the bound of qv_owner_stalled.
const OwnerStalledAfter = 6 * time.Hour

// The reason classes of qv_parked_owners.
var parkedReasonClasses = []string{"resolving", "replacement_refused", "cannot_build_cancel", "no_cancel_not_clean", "cancel_refused", "nonce_consumed",
	"fee_caps", "batch_member", "other"}

// parkedReasonClass is the class of a parked reason (the text after "parked: ").
func parkedReasonClass(kind, reason string, queued bool) string {
	rest := strings.TrimSpace(strings.TrimPrefix(reason, ParkedPrefix))
	switch {
	case strings.HasPrefix(reason, ParkedResolvingPrefix):
		return "resolving"
	case kind == "withdrawal" && queued:
		return "batch_member"
	case strings.HasPrefix(rest, ParkedReasonReplacementRefused):
		return "replacement_refused"
	case strings.HasPrefix(rest, ParkedReasonCannotBuildCancel):
		return "cannot_build_cancel"
	case strings.HasPrefix(rest, "refused, the chain has no cancel and is not clean"):
		return "no_cancel_not_clean"
	case strings.HasPrefix(rest, "the gateway refused to cancel the nonce"):
		return "cancel_refused"
	case strings.HasPrefix(rest, "nonce consumed by an unknown transaction"), strings.Contains(rest, "spent by a transaction we did not make"),
		// PC2 B6: the Bitcoin ForeignSpend parks say "this system did not make" (chain.ForeignSpend; custody/anchor.go), not "we"
		strings.Contains(rest, "spent by a transaction this system did not make"), strings.Contains(rest, "books vs chain drift"):
		return "nonce_consumed"
	case strings.HasPrefix(rest, "the zone has refused fee caps"):
		return "fee_caps"
	}
	return "other"
}

type parkedChainMetrics struct {
	owners   map[[2]string]int // kind, class
	oldest   float64
	reserved map[string]int // kind
	stalled  map[string]int // kind
	resolved map[string]int // resolution status
}

// resolutionStatuses are the statuses of parked_resolutions (0065, 0066).
var resolutionStatuses = []string{ResolutionOpen, ResolutionSettled, ResolutionSettledAsPaid, ResolutionRefused, ResolutionExpired, ResolutionAbandoned}

var parkedGauge = struct {
	sync.Mutex
	byChain map[string]parkedChainMetrics
}{byChain: map[string]parkedChainMetrics{}}

// parkedMetrics measures this chain's parked and stalled owners.
func (s *Service) parkedMetrics(ctx context.Context) error {
	m := parkedChainMetrics{owners: map[[2]string]int{}, reserved: map[string]int{}, stalled: map[string]int{}, resolved: map[string]int{}}
	rrows, err := s.Pool.Query(ctx, `SELECT status, count(*) FROM parked_resolutions WHERE chain=$1 GROUP BY status`, s.Cfg.Chain)
	if err != nil {
		return err
	}
	for rrows.Next() {
		var st string
		var n int
		if err := rrows.Scan(&st, &n); err != nil {
			rrows.Close()
			return err
		}
		m.resolved[st] = n
	}
	rrows.Close()
	if err := rrows.Err(); err != nil {
		return err
	}
	now := s.Now()
	stalledBefore := now.Add(-OwnerStalledAfter)
	for _, kind := range parkedKinds() {
		table, col, open, _ := ownerTable(kind)
		queued := "false"
		if kind == "withdrawal" {
			queued = "queued_at IS NOT NULL"
		}
		rows, err := s.Pool.Query(ctx, `SELECT `+col+`, updated_at, `+queued+` FROM `+table+` WHERE chain=$1 AND `+open+` AND `+col+` LIKE 'parked:%'`, s.Cfg.Chain)
		if err != nil {
			return err
		}
		for rows.Next() {
			var reason string
			var at time.Time
			var q bool
			if err := rows.Scan(&reason, &at, &q); err != nil {
				rows.Close()
				return err
			}
			m.owners[[2]string{kind, parkedReasonClass(kind, reason, q)}]++
			if age := now.Sub(at).Seconds(); age > m.oldest {
				m.oldest = age
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		var n int
		if err := s.Pool.QueryRow(ctx, `SELECT count(*) FROM `+table+` WHERE chain=$1 AND status IN ('signing','broadcast') AND COALESCE(`+col+`,'') NOT LIKE 'parked:%' AND updated_at < $2`,
			s.Cfg.Chain, stalledBefore).Scan(&n); err != nil {
			return err
		}
		m.stalled[kind] = n
		if s.Cfg.Family == FamilyBTC {
			if err := s.Pool.QueryRow(ctx, `SELECT count(*) FROM btc_utxos u JOIN `+table+` o ON o.id = u.owner_id WHERE u.chain=$1 AND u.status='reserved' AND u.owner_kind=$2
				AND o.`+col+` LIKE 'parked:%'`, s.Cfg.Chain, kind).Scan(&n); err != nil {
				return err
			}
			m.reserved[kind] = n
		}
	}
	parkedGauge.Lock()
	parkedGauge.byChain[s.Cfg.Chain] = m
	parkedGauge.Unlock()
	return nil
}

func parkedKinds() []string {
	return []string{"withdrawal", OwnerKindBatch, "sweep", OwnerKindToCold, OwnerKindConsolidate, OwnerKindDrain, OwnerKindRebalance}
}

func writeParkedMetrics(w io.Writer) {
	parkedGauge.Lock()
	defer parkedGauge.Unlock()
	var chains []string
	for c := range parkedGauge.byChain {
		chains = append(chains, c)
	}
	if len(chains) == 0 {
		return
	}
	sort.Strings(chains)
	fmt.Fprintln(w, "# HELP qv_parked_owners Owners parked for an operator, by kind and reason class, at the last Reconcile run.")
	fmt.Fprintln(w, "# TYPE qv_parked_owners gauge")
	for _, c := range chains {
		for _, k := range parkedKinds() {
			for _, cl := range parkedReasonClasses {
				fmt.Fprintf(w, "qv_parked_owners{chain=%q,kind=%q,reason_class=%q} %d\n", c, k, cl, parkedGauge.byChain[c].owners[[2]string{k, cl}])
			}
		}
	}
	fmt.Fprintln(w, "# HELP qv_parked_oldest_seconds How long the oldest parked owner has been parked (since its row last changed), at the last Reconcile run.")
	fmt.Fprintln(w, "# TYPE qv_parked_oldest_seconds gauge")
	for _, c := range chains {
		fmt.Fprintf(w, "qv_parked_oldest_seconds{chain=%q} %.0f\n", c, parkedGauge.byChain[c].oldest)
	}
	fmt.Fprintln(w, "# HELP qv_btc_reserved_outputs_of_parked Bitcoin outputs reserved to a parked owner (restored ones included), at the last Reconcile run.")
	fmt.Fprintln(w, "# TYPE qv_btc_reserved_outputs_of_parked gauge")
	for _, c := range chains {
		for _, k := range parkedKinds() {
			if n, ok := parkedGauge.byChain[c].reserved[k]; ok {
				fmt.Fprintf(w, "qv_btc_reserved_outputs_of_parked{chain=%q,kind=%q} %d\n", c, k, n)
			}
		}
	}
	fmt.Fprintln(w, "# HELP qv_parked_resolutions Parked resolutions by status (abandoned: the abandon outcome), at the last Reconcile run.")
	fmt.Fprintln(w, "# TYPE qv_parked_resolutions gauge")
	for _, c := range chains {
		for _, st := range resolutionStatuses {
			fmt.Fprintf(w, "qv_parked_resolutions{chain=%q,status=%q} %d\n", c, st, parkedGauge.byChain[c].resolved[st])
		}
	}
	fmt.Fprintln(w, "# HELP qv_owner_stalled Open owners, not parked, signing or broadcast, whose row has not changed for 6 hours, at the last Reconcile run.")
	fmt.Fprintln(w, "# TYPE qv_owner_stalled gauge")
	for _, c := range chains {
		for _, k := range parkedKinds() {
			fmt.Fprintf(w, "qv_owner_stalled{chain=%q,kind=%q} %d\n", c, k, parkedGauge.byChain[c].stalled[k])
		}
	}
}
