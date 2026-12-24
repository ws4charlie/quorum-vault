package custody

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/ws4charlie/quorum-vault/internal/chain"
	"github.com/ws4charlie/quorum-vault/internal/signjob"
)

// GoneInputs is what ReplaceGoneInputs did for an owner whose outcome is consumed.
type GoneInputs struct {
	// Job is the first job of the replacement it enqueued under the same intent; empty when none was built.
	Job string
	// Park, when set, is why the owner must be parked: the anchor itself was spent by a transaction this system did not make (it names the outpoint).
	Park string
	// Wait: no input is gone for good (an input of a transaction still in the mempool reads as consumed): the caller looks again.
	Wait bool
	// Drift: Park is set, and the anchor is unspent: inputs are gone (books vs chain drift), but the owner is not rebuilt around them
	// (chain.GoneNotReplacedError). The ALERT says drift, not a possible compromise.
	Drift bool
}

// ReplaceGoneInputs is the worker side of the anchor rule (VB3, docs/runbooks/btc-anchor-rule.md), for an owner whose outcome is consumed. It enqueues
// the n-th replacement of the owner's track (Track.Replacement(n)): the chain cell drops and quarantines the inputs a transaction we did not make spent,
// keeps the anchor and every good input, and takes free outputs (chain.InputReplacer). The build runs through the pre-sign check (checkedBuild), so a free
// output that is gone too is quarantined and another taken. Each quarantined input is ALERTed once as books vs chain drift, not as a compromise.
//
// It returns an empty GoneInputs when the owner cannot be replaced that way (a chain without the rule, an attempt not built under it, a kind whose inputs
// are bound to its amount): the caller parks as before. Park is set when the anchor itself is gone. An error (no free output, a fee cap) leaves nothing
// quarantined and nothing enqueued: the caller tries again later.
func (s *Service) ReplaceGoneInputs(ctx context.Context, o Owner, n int) (GoneInputs, error) {
	ir, ok := s.Chain.(chain.InputReplacer)
	if !ok {
		return GoneInputs{}, nil
	}
	t := OwnerTrack(o)
	id := t.Replacement(n)
	var res GoneInputs
	err := InTx(ctx, s.Pool, func(tx pgx.Tx) error {
		res = GoneInputs{}
		var have bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM sign_jobs WHERE id=$1)`, JobAt(id, 0)).Scan(&have); err != nil {
			return err
		}
		if have {
			res.Job = id
			return nil
		}
		first, err := signjob.Get(ctx, tx, t.FirstJob())
		if err != nil {
			return err
		}
		type built struct {
			u    chain.UnsignedTx
			gone []chain.MissingInput
		}
		b, err := checkedBuild(ctx, s, tx, o, func(q pgx.Tx) (built, error) {
			u, gone, err := ir.ReplaceGoneInputs(ctx, q, o.Kind, o.ID)
			return built{u, gone}, err
		}, func(b built) chain.UnsignedTx { return b.u })
		var spent *chain.AnchorSpentError
		var kept *chain.GoneNotReplacedError
		switch {
		case errors.Is(err, chain.ErrNotAnchored):
			return nil
		case errors.Is(err, chain.ErrNothingGone):
			res.Wait = true
			return nil
		case errors.As(err, &kept):
			var ops []string
			for _, m := range kept.Gone {
				s.alertDrift(o, m, "; not replaced: "+kept.Why)
				ops = append(ops, m.Outpoint+" ("+m.Why+")")
			}
			res.Park = fmt.Sprintf("books vs chain drift: %s gone, the anchor unspent; not replaced: %s", strings.Join(ops, ", "), kept.Why)
			res.Drift = true
			return nil
		case errors.As(err, &spent):
			res.Park = fmt.Sprintf("%s: %s: the anchor of the transaction was spent by a transaction this system did not make", chain.ForeignSpend, spent.Outpoint)
			return nil
		case err != nil:
			return err
		}
		var ops []string
		for _, m := range b.gone {
			s.alertDrift(o, m, "; replaced under the anchor rule, the anchor and every other input kept")
			ops = append(ops, m.Outpoint+" ("+m.Why+")")
		}
		slog.Warn("btc: a replacement under the anchor rule takes the place of inputs a transaction we did not make spent", "owner", o.Kind+" "+o.ID,
			"gone", strings.Join(ops, ","), "job", id)
		if err := EnqueueUnsigned(ctx, tx, id, first.PartitionID, b.u, first.Intent, first.Approvals); err != nil {
			return err
		}
		res.Job = id
		return nil
	})
	return res, err
}
