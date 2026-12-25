package workflow

import (
	"context"
	"errors"
	"fmt"
	"time"

	"go.temporal.io/sdk/temporal"
	"go.temporal.io/sdk/workflow"

	"github.com/ws4charlie/quorum-vault/internal/chain"
	"github.com/ws4charlie/quorum-vault/internal/change"
	"github.com/ws4charlie/quorum-vault/internal/custody"
)

// PC1: the ParkedResolve workflow, a new workflow type (no released workflow changes). It runs one applied parked_release (cancel) of a parked owner:
// the owner's cancel on its existing cancel track, driven as cancelNonce drives it, then the owner's existing release (void, settle as failed, or the
// batch's cancel settle) only once our cancel settled. If a version of the owner's own send settles first, the owner settles as paid through its normal
// path and the hold is captured, never voided. It parks nothing: what would have parked the owner ends the resolution refused (the owner goes back to
// its parked reason with the refusal appended). The core's sweep (custody.RunParkedResolutions) starts it for every open resolution, so a worker that
// died after the apply, or in the middle, is picked up again; every step repeats safely.

// ParkedInput is the input of ParkedResolveWorkflow.
type ParkedInput struct {
	ChangeID string
	T        Timings
}

// ParkedResolveID is the workflow ID of a resolution.
func ParkedResolveID(changeID string) string { return "parked-resolve:" + changeID }

// StartParkedResolve starts the resolution's workflow, or finds it running (custody.ParkedResolveStarter).
func (o Orch) StartParkedResolve(ctx context.Context, changeID string) error {
	_, err := o.C.ExecuteWorkflow(ctx, o.opts(ParkedResolveID(changeID)), ParkedResolveWorkflow, ParkedInput{ChangeID: changeID, T: o.T})
	return err
}

var _ custody.ParkedResolveStarter = Orch{}.StartParkedResolve

// ParkedResolveWorkflow resolves one parked owner by its cancel (PC1).
func ParkedResolveWorkflow(ctx workflow.Context, in ParkedInput) error {
	ctx = withTimings(ctx, in.T)
	t, cid := in.T, in.ChangeID
	var st custody.ResolutionState
	if err := call(ctx, opts(ctx), &st, a.LoadResolution, cid); err != nil {
		return err
	}
	if !st.Open {
		return nil
	}
	end := func(status, result string) error {
		return call(ctx, opts(ctx), nil, a.EndResolution, cid, status, result)
	}
	if final, paid := ownerFinal(st.OwnerKind, st.OwnerStatus); final {
		// the release already ran (a restart after it, before the end): end as it ended. PC1-fix3: the owner's status does not say which transaction
		// settled it (on Bitcoin our cancel settles a sweep, a consolidation or a drain as "confirmed"), so ask the chain: our cancel, or a send version.
		var l OwnerLook
		if err := call(ctx, opts(ctx), &l, a.OwnerOutcome, OwnerArg{Kind: st.OwnerKind, ID: st.OwnerID, Part: st.Part}); err != nil {
			return err
		}
		switch l.State {
		case custody.AttemptCancelled:
			return end(custody.ResolutionSettled, "a cancel of the owner settled: "+l.Hash+" (the owner ended "+st.OwnerStatus+")")
		case custody.AttemptMined, custody.AttemptReverted:
			return end(custody.ResolutionSettledAsPaid, "a version of the owner's send settled: "+l.Hash+" (the owner ended "+st.OwnerStatus+")")
		}
		if paid {
			return end(custody.ResolutionSettledAsPaid, "the owner settled as paid ("+st.OwnerStatus+")")
		}
		return end(custody.ResolutionSettled, "the owner ended "+st.OwnerStatus)
	}
	if !st.Resolving {
		return end(custody.ResolutionRefused, "the owner's reason is no longer this resolution's")
	}
	o := OwnerArg{Kind: st.OwnerKind, ID: st.OwnerID, Part: st.Part}
	// PC1-fix1 item 3: nobody watched the owner's send while it was parked, so a version may have settled (or be mined below depth) by now. Before the
	// cancel is built and before any refused end, look: a settled send settles as paid; a mined one is waited for; a cancel of ours that settled is released.
	// PC1-fix2: a resolution waiting for the successor loops (every renewal and every look is history); after about 100 it continues as new, and the
	// new run starts with its one real try, which follows, waits for or renews the cancel exactly where this one left it.
	turns := 0
	turn := func() error {
		if turns++; turns >= maxResolveTurns {
			return workflow.NewContinueAsNewError(ctx, ParkedResolveWorkflow, in)
		}
		return nil
	}
	decided := func() (bool, error) {
		for {
			var l OwnerLook
			if err := call(ctx, opts(ctx), &l, a.OwnerOutcome, o); err != nil {
				return false, err
			}
			var r txResult
			switch l.State {
			case custody.AttemptMined:
				r = txResult{Kind: txMined, Hash: l.Hash}
			case custody.AttemptReverted:
				r = txResult{Kind: txReverted, Hash: l.Hash}
			case custody.AttemptCancelled:
				r = txResult{Kind: txCancelled, Hash: l.Hash}
			default:
				if l.Mined {
					if err := turn(); err != nil {
						return false, err
					}
					if err := workflow.Sleep(ctx, lookEvery(ctx)); err != nil {
						return false, err
					}
					continue
				}
				return false, nil
			}
			if err := releaseOwner(ctx, o, r, st.SettlesCancel, cid); err != nil {
				return false, err
			}
			if r.Kind == txCancelled {
				return true, end(custody.ResolutionSettled, "a cancel of the owner settled: "+r.Hash)
			}
			return true, end(custody.ResolutionSettledAsPaid, "a version of the owner's send settled: "+r.Hash)
		}
	}
	refused := func(why string) error {
		if done, err := decided(); done || err != nil {
			return err
		}
		return end(custody.ResolutionRefused, why)
	}
	if done, err := decided(); done || err != nil {
		return err
	}

	// PC2: an abandon. Its evidence is checked a third time right before the release (custody.ReleaseAbandon), which closes the reservation as used, ends
	// the owner, releases its holds and ends the resolution "abandoned" in one transaction. A chain that cannot answer, or a job still signing, waits; a
	// version of ours that settles meanwhile settles the owner (decided); S being ours where the settle path cannot see it ends refused, "ours: settle as".
	// GetVersion: this branch adds commands to ParkedResolve (released in PC1). No run before it can be an abandon (PC1's apply refused abandon), so
	// a replayed run without the marker never reaches here; it still ends refused rather than run commands its history does not have.
	if st.Action == change.ParkedActionAbandon {
		if workflow.GetVersion(ctx, "parked-abandon", workflow.DefaultVersion, 1) == workflow.DefaultVersion {
			return end(custody.ResolutionRefused, "abandon: this run predates the abandon release")
		}
		for {
			var out custody.AbandonOutcome
			if err := call(ctx, opts(ctx), &out, a.ReleaseAbandon, cid); err != nil {
				return err
			}
			switch out.Status {
			case "", custody.ResolutionAbandoned:
				return nil // released and ended in one transaction (or ended already)
			case custody.AbandonOurs:
				return refused(out.Why + ": settle it through the owner's normal path (runbook parked-resolution, \"ours\")")
			case custody.AbandonRefused:
				return refused("abandon evidence re-check failed: " + out.Why)
			}
			if err := turn(); err != nil { // wait: the node, the depth, or a job of ours still with the gateway
				return err
			}
			if err := workflow.Sleep(ctx, lookEvery(ctx)); err != nil {
				return err
			}
			if done, err := decided(); done || err != nil {
				return err
			}
		}
	}

	// A batch with nothing signed is discarded in one step, as CancelBatch does (every refused input read, the shared sibling wait).
	if o.Kind == custody.OwnerKindBatch {
		var ok bool
		if err := call(ctx, opts(ctx), &ok, a.DiscardBatch, o.ID, "cancelled by parked resolution "+cid, false); err != nil {
			return err
		}
		if ok {
			return end(custody.ResolutionSettled, "the unsigned batch was discarded; its members are back in the queue")
		}
	}

	// PC1-fix2: every start makes one real try. A cancel track with jobs goes through EnqueueResolutionCancel with first (follow / wait / case a / case b;
	// the old refusal is no bar: the operator fixed the cause and proposed again), never back through EnqueueCancel, whose cancelAttempt only knows the
	// ":a" attempts. An empty track (and Solana) takes EnqueueCancel as before.
	var rc custody.ResolutionCancel
	for { // the run's one real try: first stays true until the answer is not Wait (a Wait enqueued nothing, so the try has not happened yet; PC1-fix3a)
		if err := call(ctx, opts(ctx), &rc, a.EnqueueResolutionCancel, o, true); err != nil {
			return err
		}
		if rc.Final != "" {
			return refused("the gateway refused the cancel: " + rc.Final)
		}
		if !rc.Wait {
			break
		}
		if err := turn(); err != nil {
			return err
		}
		if err := workflow.Sleep(ctx, renewEvery(ctx)); err != nil {
			return err
		}
		if done, err := decided(); done || err != nil {
			return err
		}
	}
	if rc.NoTrack {
		var cj string
		if err := call(ctx, opts(ctx), &cj, a.EnqueueCancel, o); err != nil {
			if isType(err, errCannotBump) {
				// still cannot be built: the owner stays parked and a new change may be proposed once the cause is fixed
				return refused(custody.ParkedReasonCannotBuildCancel + appMessage(err))
			}
			return err
		}
		ow := custody.Owner{Kind: o.Kind, ID: o.ID, PartitionID: o.Part}
		rc = custody.ResolutionCancel{Job: cj, Track: string(custody.CancelTrack(ow)), Handed: cj == ""}
	}
	// drive is one cancel attempt to its end; "" (nothing to free: no cancel on this chain, or an EVM nonce handed to the drain) is the release check.
	drive := func(rc custody.ResolutionCancel) (txResult, bool, error) {
		if rc.Handed {
			var fr FreeResult
			if err := call(ctx, opts(ctx), &fr, a.NothingToFree, o); err != nil {
				return txResult{}, false, err
			}
			if !fr.Free {
				return txResult{}, true, refused("the chain has no cancel and something may still confirm: " + fr.Why)
			}
			return txResult{Kind: txCancelled}, false, nil
		}
		r, err := driveTx(ctx, t, o, custody.Track(rc.Track), rc.Job, false, false)
		if err != nil {
			var ae *temporal.ApplicationError
			if errors.As(err, &ae) && ae.NonRetryable() {
				// driveTx stopped where it would have parked the owner: the park was recorded on the resolution (custody.park)
				why := appMessage(err)
				var now custody.ResolutionState
				if lerr := call(ctx, opts(ctx), &now, a.LoadResolution, cid); lerr == nil && now.LastParkWhy != "" {
					why = now.LastParkWhy
				}
				return txResult{}, true, refused("the cancel stopped: " + why)
			}
			return txResult{}, false, err
		}
		return r, false, nil
	}
	r, ended, err := drive(rc)
	if ended || err != nil {
		return err
	}
	// the renewal loop: only the keyset lag past not_after, or signing failed twice, is renewed by itself (custody.RenewableCancelRefusal; every rejected
	// job's reason must be one); EnqueueResolutionCancel reads every job of every attempt and follows, waits, or enqueues the same payload again (case a:
	// a new intent; case b: the intent that holds the zone's claims). Every look first checks whether the owner's send or our cancel settled meanwhile.
	for r.Kind == txRefused && custody.RenewableCancelRefusal(r.Reason) {
		workflow.GetLogger(ctx).Warn("parked resolution: the cancel was refused, renewing", "change", cid, "reason", r.Reason)
		if err := turn(); err != nil {
			return err
		}
		if err := workflow.Sleep(ctx, renewEvery(ctx)); err != nil {
			return err
		}
		if done, err := decided(); done || err != nil {
			return err
		}
		if err := call(ctx, opts(ctx), &rc, a.EnqueueResolutionCancel, o, false); err != nil {
			return err
		}
		if rc.Wait {
			continue // a job is still with the gateway; r stays the refusal, so the loop looks again
		}
		if rc.Expired {
			// PC1-fix3a: the automatic renewal ends 72 h after the resolution started (custody.ResolutionRenewCap), so the one-open index does not block the
			// owner for ever; a new proposal starts a new 72 h with a real try. decided() first: a send that settled meanwhile settles as paid.
			if done, err := decided(); done || err != nil {
				return err
			}
			return end(custody.ResolutionExpired, "the successor was not active for 72 h: "+rc.Final)
		}
		if rc.Final != "" {
			return refused("the gateway refused the cancel: " + rc.Final)
		}
		if r, ended, err = drive(rc); ended || err != nil {
			return err
		}
	}
	if r.Kind == txRefused {
		return refused("the gateway refused the cancel: " + r.Reason)
	}
	if err := releaseOwner(ctx, o, r, st.SettlesCancel, cid); err != nil {
		return err
	}
	if r.Kind == txMined {
		return end(custody.ResolutionSettledAsPaid, "a version of the owner's send settled first: "+r.Hash)
	}
	return end(custody.ResolutionSettled, string(r.Kind)+" "+r.Hash)
}

// lookEvery is how often a resolution looks again at a send mined below depth.
func lookEvery(ctx workflow.Context) time.Duration {
	if _, _, _, _, short := act(ctx); short {
		return 2 * time.Second
	}
	return time.Minute
}

// maxResolveTurns is how many renewals and looks a ParkedResolve run makes before it continues as new (Temporal's history limit).
const maxResolveTurns = 100

// renewEvery is how long a resolution waits after a refusal before it looks at the cancel again (and renews it if nothing is in flight).
func renewEvery(ctx workflow.Context) time.Duration {
	if _, _, _, _, short := act(ctx); short {
		return 2 * time.Second
	}
	return 5 * time.Minute
}

// appMessage is an activity's or workflow's application error message without its wrapping (the activity, the event ids), else the error's text.
func appMessage(err error) string {
	var ae *temporal.ApplicationError
	if errors.As(err, &ae) {
		return ae.Message()
	}
	return err.Error()
}

// ownerFinal says whether an owner's status is final, and whether it is final as paid.
func ownerFinal(kind, status string) (final, paid bool) {
	switch status {
	case "confirmed":
		return true, true
	case "failed", custody.BatchDiscarded, custody.BatchCancelled, custody.BatchAbandoned:
		return true, false
	}
	return false, false
}

// releaseOwner is the owner's existing settle or release for what our cancel's drive ended in, as each owner's workflow does after cancelNonce
// (workflows.go): txMined/txReverted settle the owner as its own send did; txCancelled releases it (with the cancel's fee, and on Bitcoin the cancel's
// output through the chain Settler's claim rule).
func releaseOwner(ctx workflow.Context, o OwnerArg, r txResult, settles bool, cid string) error {
	id, h := o.ID, r.Hash
	reverted := r.Kind == txReverted
	why := "cancelled by parked resolution " + cid
	if r.Kind != txMined && r.Kind != txReverted && r.Kind != txCancelled {
		return fmt.Errorf("unexpected outcome %q", r.Kind)
	}
	cancelled := r.Kind == txCancelled
	switch o.Kind {
	case "withdrawal":
		switch {
		case r.Kind == txMined:
			return call(ctx, opts(ctx), nil, a.SettleWithdrawal, id, h)
		case reverted:
			return call(ctx, opts(ctx), nil, a.VoidWithdrawal, id, "transaction reverted", h)
		}
		return call(ctx, opts(ctx), nil, a.VoidWithdrawal, id, why, h)
	case "sweep":
		if cancelled && !(settles && h != "") {
			return call(ctx, opts(ctx), nil, a.FailSweep, id, why, h)
		}
		if err := call(ctx, opts(ctx), nil, a.SettleSweep, id, h, reverted); err != nil {
			return err
		}
		for i := 0; i < 600; i++ { // as SweepWorkflow: excess no deposit explains goes to suspense once the scan is past it
			var done bool
			if err := call(ctx, opts(ctx), &done, a.TrueUp, id); err != nil {
				return err
			}
			if done {
				return nil
			}
			if err := workflow.Sleep(ctx, 3*time.Second); err != nil {
				return err
			}
		}
		return errors.New("true-up did not finish: the deposit scan is not advancing")
	case custody.OwnerKindToCold:
		if !cancelled {
			return call(ctx, opts(ctx), nil, a.SettleColdMove, id, h, reverted)
		}
		if settles && h != "" {
			return call(ctx, opts(ctx), nil, a.SettleColdMove, id, h, true)
		}
		return call(ctx, opts(ctx), nil, a.FailColdMove, id, why, h)
	case custody.OwnerKindConsolidate:
		if !cancelled || (settles && h != "") {
			return call(ctx, opts(ctx), nil, a.SettleConsolidation, id, h)
		}
		return call(ctx, opts(ctx), nil, a.FailConsolidation, id, why)
	case custody.OwnerKindDrain:
		if !cancelled {
			return call(ctx, opts(ctx), nil, a.SettleDrain, id, h, reverted)
		}
		if settles && h != "" {
			return call(ctx, opts(ctx), nil, a.SettleDrain, id, h, false)
		}
		return call(ctx, opts(ctx), nil, a.FailDrain, id, why, h)
	case custody.OwnerKindRebalance:
		if !cancelled {
			return call(ctx, opts(ctx), nil, a.SettleRebalance, id, h, reverted)
		}
		return call(ctx, opts(ctx), nil, a.FailRebalance, id, why, h)
	case custody.OwnerKindBatch:
		if !cancelled {
			return call(ctx, opts(ctx), nil, a.SettleBatch, id, h)
		}
		if h != "" {
			return call(ctx, opts(ctx), nil, a.SettleBatchCancel, id, h) // every member back to approved with resend_of
		}
		var ok bool
		if err := call(ctx, opts(ctx), &ok, a.DiscardBatch, id, why, false); err != nil {
			return err
		}
		if !ok {
			return errors.New("the batch could not be discarded after a cancel with no transaction")
		}
		return nil
	}
	return fmt.Errorf("owner kind %q has no release", o.Kind)
}

// ---- activities ----

// LoadResolution reads a parked resolution and its owner.
func (a *Activities) LoadResolution(ctx context.Context, changeID string) (custody.ResolutionState, error) {
	st, err := a.D.Svc.GetResolution(ctx, changeID)
	_, st.SettlesCancel = a.D.Svc.Chain.(chain.Settler)
	return st, nonRetry(err)
}

// OwnerLook is the owner's own outcome now (PC1-fix1 item 3): the attempt state, the deciding hash, and whether an attempt is mined below the safe depth.
type OwnerLook struct {
	State string
	Hash  string
	Mined bool
}

// OwnerOutcome looks at the owner's attempts once (custody.AttemptState), without waiting.
func (a *Activities) OwnerOutcome(ctx context.Context, o OwnerArg) (OwnerLook, error) {
	n, err := a.D.Svc.AttemptState(ctx, o.owner())
	return OwnerLook{State: n.State, Hash: n.Hash, Mined: n.Mined}, err
}

// EnqueueResolutionCancel follows, waits for, or renews the owner's refused cancel under its resolution (PC1-fix1a).
func (a *Activities) EnqueueResolutionCancel(ctx context.Context, o OwnerArg, first bool) (custody.ResolutionCancel, error) {
	return a.D.Svc.EnqueueResolutionCancel(ctx, o.owner(), first)
}

// EndResolution ends a parked resolution (once).
func (a *Activities) EndResolution(ctx context.Context, changeID, status, result string) error {
	a.log().Info("parked resolution ended", "change", changeID, "status", status, "result", result)
	return nonRetry(a.D.Svc.EndResolution(ctx, changeID, status, result))
}

// ReleaseAbandon is the release of an applied abandon (PC2): custody.ReleaseAbandon. "ours" raises the ALERT here, once per try.
func (a *Activities) ReleaseAbandon(ctx context.Context, changeID string) (custody.AbandonOutcome, error) {
	out, err := a.D.Svc.ReleaseAbandon(ctx, changeID)
	if err == nil && out.Status == custody.AbandonOurs {
		a.log().Error("ALERT parked abandon: the spender is the owner's own transaction: settle it through the owner's normal path (runbook parked-resolution, 'ours: settle as')",
			"change", changeID, "tx", out.TxID, "detail", out.Why)
	}
	if err == nil && out.Status == custody.AbandonWait {
		a.log().Info("parked abandon waits", "change", changeID, "why", out.Why)
	}
	return out, nonRetry(err)
}
