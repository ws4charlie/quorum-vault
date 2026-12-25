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
	// Cancel (VB3b S1): with Drift, the gone inputs are quarantined and the owner (a sweep, a consolidation or a drain) is to be cancelled without them,
	// not parked: the caller runs its cancel, which settles like the owner, and the planner starts a new intent. A caller of the version before parks.
	Cancel bool
	// Exhausted: a replacement would have been built, but the replacement budget is used up: nothing was enqueued and the build was rolled back. A free
	// output the pre-sign check found gone on the way stays quarantined (checkedBuild re-applies its quarantine after the rollback, presign.go): that is
	// books vs chain drift found, whatever is built.
	Exhausted bool
}

// errExhausted rolls back a replacement that was built only to classify the outcome (the budget is used up).
var errExhausted = errors.New("custody: the replacement budget is used up")

// ReplaceGoneInputs is the worker side of the anchor rule (VB3, docs/runbooks/btc-anchor-rule.md), for an owner whose outcome is consumed. It enqueues
// the n-th replacement of the owner's track (Track.Replacement(n)): the chain cell drops and quarantines the inputs a transaction we did not make spent,
// keeps the anchor and every good input, and takes free outputs (chain.InputReplacer). The build runs through the pre-sign check (checkedBuild), so a free
// output that is gone too is quarantined and another taken. Each quarantined input is ALERTed once as books vs chain drift, not as a compromise.
//
// It returns an empty GoneInputs when the owner cannot be replaced that way (a chain without the rule, an attempt not built under it, a kind whose inputs
// are bound to its amount): the caller parks as before. Park is set when the anchor itself is gone. An error (no free output, a fee cap) leaves nothing
// quarantined and nothing enqueued: the caller tries again later.
//
// exhausted: the caller's replacement budget is used up. The outcome is classified all the same (the anchor spent parks as a possible compromise, drift
// parks as drift, nothing gone waits), and only a replacement that would be built is not: Exhausted, with everything rolled back.
func (s *Service) ReplaceGoneInputs(ctx context.Context, o Owner, n int, exhausted bool) (GoneInputs, error) {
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
			for _, m := range kept.Gone {
				s.alertDrift(o, m, "; not replaced: "+kept.Why)
			}
			res.Park = "books vs chain drift: " + kept.Summary()
			res.Drift = true
			if kept.Cancel {
				// VB3b S1: cancelled without the gone inputs, once each is quarantined (buildCancel leaves out what is quarantined). One that cannot
				// be (another owner holds it) parks as before, naming the holder.
				return s.quarantineForCancel(ctx, tx, o, kept.Gone, &res)
			}
			return nil
		case errors.As(err, &spent):
			res.Park = fmt.Sprintf("%s: %s: the anchor of the transaction was spent by a transaction this system did not make", chain.ForeignSpend, spent.Outpoint)
			return nil
		case err != nil:
			return err
		}
		if exhausted {
			return errExhausted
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
	if errors.Is(err, errExhausted) {
		return GoneInputs{Exhausted: true}, nil
	}
	return res, err
}

// quarantineForCancel quarantines the gone inputs of an owner that is to be cancelled without them (VB3b S1) and sets res.Cancel when every one is.
func (s *Service) quarantineForCancel(ctx context.Context, tx pgx.Tx, o Owner, gone []chain.MissingInput, res *GoneInputs) error {
	ic, ok := s.Chain.(chain.InputChecker)
	if !ok {
		return nil
	}
	for _, m := range gone {
		held, holder, err := ic.QuarantineInput(ctx, tx, m, o.Kind, o.ID)
		if err != nil {
			return fmt.Errorf("custody: quarantine %s: %w", m.Outpoint, err)
		}
		if !held {
			res.Park += "; " + m.Outpoint + " could not be quarantined (held by " + holder + "), so it is not cancelled without it"
			return nil
		}
	}
	res.Cancel = true
	return nil
}

// DropRefusedReplacement undoes an anchor replacement the signing zone refused (chain.InputReplacer.DropUnsentReplacement): its attempt goes, the
// free outputs it reserved are available again, and the owner's newest send is the one the zone signed, so that the operator's cancel spends what the
// zone holds for the intent. A chain without the anchor rule has nothing to undo.
//
// attempt is the replacement's sign job group. Its free outputs are released only when the gateway itself refused it, which it does before it
// claims anything (gatewayRefusedOnly); after a cosigner's refusal, a signer failure or a partial group the zone may hold them claimed, so they stay
// reserved for the owner; when it settles they are held as claimed by the intent, or available after a cancel (VB3b: Settle).
func (s *Service) DropRefusedReplacement(ctx context.Context, o Owner, attempt string) (bool, error) {
	ir, ok := s.Chain.(chain.InputReplacer)
	if !ok {
		return false, nil
	}
	jobs, err := jobGroup(ctx, s.Pool, attempt)
	if err != nil {
		return false, err
	}
	release := gatewayRefusedOnly(jobs)
	var dropped bool
	err = InTx(ctx, s.Pool, func(tx pgx.Tx) (err error) {
		dropped, err = ir.DropUnsentReplacement(ctx, tx, o.Kind, o.ID, release)
		return err
	})
	return dropped, err
}

// gatewayRefusedOnly reports whether every job of the group was refused by the gateway with its structured mark that it had reserved nothing for the
// digest (signjob.Job.NoClaim, VB3b Z2), so no job reached the point where the gateway commits its claims. Anything else keeps the outputs: a job
// signed, failed or pending, a cosigner's refusal, a refusal of a digest the gateway had reserved (a retry: its reason ends with
// signjob.ClaimsHeldNote, for the operator), and any refusal by a gateway that does not set the mark.
func gatewayRefusedOnly(jobs []signjob.Job) bool {
	for _, j := range jobs {
		// Fail closed (VB3b Z2): only the gateway's structured mark says nothing was claimed. Reason text is never trusted to release.
		if j.Status != signjob.StatusRejected || !j.NoClaim {
			return false
		}
	}
	return len(jobs) > 0
}

// signerRefused is the gateway's code for a refusal by the signer's other party (gateway.ReasonSignerRefused), after the gateway admitted the job.
const signerRefused = "signer_refused"
