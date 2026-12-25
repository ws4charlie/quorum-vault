package custody

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/ws4charlie/quorum-vault/internal/chain"
	"github.com/ws4charlie/quorum-vault/internal/change"
	"github.com/ws4charlie/quorum-vault/internal/outbox"
)

// PC2: abandon of a parked owner (design PC-parked-resolution R4-R7; Gate PC2-gate-step0). The proof is computed when the change is proposed and is part of
// what the approvers sign and the zone verifies; apply checks it again; ParkedResolve checks it a third time right before the release, which closes the
// owner's reservation as used (chain.AbandonProver), ends the owner, releases its holds and ends the resolution "abandoned", in one transaction. Any check
// failing ends the resolution refused. If S, or a transaction found, is one of the owner's own versions, the owner settles as it through the normal path,
// never by abandon; when that path cannot settle it (its attempt row was deleted; R and K' are no attempts), the resolution ends refused with
// "ours: settle as <txid>" and an ALERT (no new settle path).

// ErrParkedChainWait: the chain cannot answer the abandon now (the node; a bounded scan to resume): 503 at the route, a wait in the workflow.
var ErrParkedChainWait = errors.New("custody: the chain cannot answer now")

// ParkedAwaitingChain is the apply outcome while the re-check of an abandon's evidence waits for the chain (nothing changes).
const ParkedAwaitingChain = "awaiting_chain"

// AbandonMaxBlocks bounds one route call's Bitcoin scan (Gate item 8): without a hint, the route answers 503 with the last height reached.
const AbandonMaxBlocks = 144

// abandonReason says whether the parked reason is one an abandon resolves (R5's abandon column: rows 1-5 and batch-level parks of them).
func abandonReason(rest string) bool {
	for _, p := range []string{ParkedReasonReplacementRefused, ParkedReasonCannotBuildCancel, "refused, the chain has no cancel and is not clean",
		"the gateway refused to cancel the nonce", "nonce consumed by an unknown transaction"} {
		if strings.HasPrefix(rest, p) {
			return true
		}
	}
	return strings.Contains(rest, chain.ForeignSpend) || strings.Contains(rest, "books vs chain drift")
}

// abandonResolvable says whether the owner may be abandoned as it stands: nil, or an ErrNotPending that names why not.
func (s *Service) abandonResolvable(o parkedOwner) error {
	switch {
	case !o.open || ownerTerminal(o.kind, o.status):
		return fmt.Errorf("%w: %s %s is %s (it has ended)", ErrNotPending, o.kind, o.id, o.status)
	case !strings.HasPrefix(o.reason, ParkedPrefix):
		return fmt.Errorf("%w: %s %s is not parked", ErrNotPending, o.kind, o.id)
	case strings.HasPrefix(o.reason, ParkedResolvingPrefix):
		return fmt.Errorf("%w: %s %s is being resolved (%s)", ErrNotPending, o.kind, o.id, strings.TrimPrefix(o.reason, ParkedPrefix+" "))
	case o.queued:
		return fmt.Errorf("%w: not resolvable here: use reject (POST /v2/withdrawals/%s/rejections)", ErrNotPending, o.id)
	}
	if rest := strings.TrimSpace(strings.TrimPrefix(o.reason, ParkedPrefix)); !abandonReason(rest) {
		return fmt.Errorf("%w: not resolvable: %s", ErrNotPending, rest)
	}
	return nil
}

func (s *Service) abandonProver() (chain.AbandonProver, error) {
	p, ok := s.Chain.(chain.AbandonProver)
	if !ok {
		return nil, fmt.Errorf("%w: abandon: chain %s cannot prove an abandon", ErrNotPending, s.Cfg.Chain)
	}
	return p, nil
}

// abandonQuery reads the owner's versions (OwnerVersions: every job of every attempt on every track). A job still with the gateway makes it wait.
func (s *Service) abandonQuery(ctx context.Context, q querier, o parkedOwner) (chain.AbandonQuery, error) {
	ow := o.owner()
	as, err := s.OwnerVersions(ctx, q, ow)
	if err != nil {
		return chain.AbandonQuery{}, err
	}
	if id, live := OwnerVersionsLive(as); live {
		return chain.AbandonQuery{}, fmt.Errorf("%w: a job of ours is still with the gateway (%s): an abandon waits until every job is decided", chain.ErrAbandonWait, id)
	}
	cq := chain.AbandonQuery{OwnerKind: o.kind, OwnerID: o.id, PartitionID: o.part}
	send := string(OwnerTrack(ow)) + ":"
	for _, a := range as {
		v := chain.AbandonVersion{ID: a.ID, Track: a.Track, MayExist: a.MayExist}
		for _, j := range a.Jobs {
			v.Payloads = append(v.Payloads, j.Payload)
			v.Digests = append(v.Digests, j.Digest)
			if cq.IntentID == "" && strings.HasPrefix(j.ID, send) {
				cq.IntentID = j.IntentID
			}
		}
		cq.Versions = append(cq.Versions, v)
	}
	return cq, nil
}

// ownerOfJob is "<kind>:<id>" of the owner a sign job (or "btc_attempts:<kind>:<id>") belongs to, as far as its track says.
func ownerOfJob(job string) string {
	for _, p := range []string{"btc_attempts:", "sol_attempts:"} { // a recorded attempt of another owner: "<chain>_attempts:<kind>:<id>"
		if rest, ok := strings.CutPrefix(job, p); ok {
			return rest
		}
	}
	trim := func(s string) string {
		return attemptSuffix.ReplaceAllString(jobInputSuffix.ReplaceAllString(s, ""), "")
	}
	for _, p := range []struct{ prefix, kind string }{{"wd:", "withdrawal"}, {"tocold:", OwnerKindToCold}, {"rebal:", OwnerKindRebalance}, {"drain:", OwnerKindDrain},
		{"consol:", OwnerKindConsolidate}, {"batch:", OwnerKindBatch}, {"sweep:", "sweep"}} {
		if rest, ok := strings.CutPrefix(job, p.prefix); ok {
			return p.kind + ":" + trim(rest)
		}
	}
	for _, p := range []string{"cancel:", "cpfp:"} {
		if rest, ok := strings.CutPrefix(job, p); ok {
			return subTrackNum.ReplaceAllString(trim(rest), "")
		}
	}
	return trim(job) // a claim-release track, or a track this list does not know: still ours
}

func evidenceOf(p *change.ParkedProof, spenderJob string) chain.AbandonEvidence {
	return chain.AbandonEvidence{Spender: p.Spender, Block: p.Block, Height: p.Height, Consumed: p.Consumed, By: p.By, SpenderJob: spenderJob}
}

// abandonErr turns a chain answer into the route's error: a node or a bounded scan is 503 (ErrParkedChainWait); everything else is 409 with why.
func abandonErr(err error) error {
	var oe *chain.AbandonOursError
	var se *chain.AbandonScanError
	switch {
	case errors.As(err, &oe):
		return fmt.Errorf("%w: %s: the owner settles as its own transaction through its normal path, never by abandon", ErrNotPending, oe.Error())
	case errors.As(err, &se), errors.Is(err, chain.ErrNodeUnavailable):
		return fmt.Errorf("%w: %w", ErrParkedChainWait, err)
	case errors.Is(err, chain.ErrAbandonCancel):
		return fmt.Errorf("%w: not abandon: %v: propose a cancel", ErrNotPending, err)
	case errors.Is(err, chain.ErrAbandonWait):
		return fmt.Errorf("%w: not yet: %v", ErrNotPending, err)
	case errors.Is(err, chain.ErrAbandonRefused):
		return fmt.Errorf("%w: abandon refused: %v", ErrNotPending, err)
	}
	return err
}

// proposeAbandon computes the proof for the change payload (R4: when proposed). The hint (spender, block) and the resume height are the proposer's; they
// are checked by the same rules and never trusted alone.
func (s *Service) proposeAbandon(ctx context.Context, o parkedOwner, r ParkedReleaseRequest) (*change.ParkedProof, error) {
	pr, err := s.abandonProver()
	if err != nil {
		return nil, err
	}
	q, err := s.abandonQuery(ctx, s.Pool, o)
	if err != nil {
		return nil, abandonErr(err)
	}
	q.Spender, q.Block, q.From = strings.TrimSpace(r.Spender), strings.TrimSpace(r.Block), r.From
	if q.Spender == "" {
		q.MaxBlocks = AbandonMaxBlocks
	}
	e, err := pr.ProveAbandon(ctx, q)
	if err != nil {
		var oe *chain.AbandonOursError
		if errors.As(err, &oe) {
			slog.Error("ALERT parked abandon: the spender is the owner's own transaction: it settles through its normal path", "chain", s.Cfg.Chain,
				"owner", o.kind+" "+o.id, "tx", oe.TxID, "attempt", oe.Version)
		}
		alertUnprovable(err, s.Cfg.Chain+" "+o.kind+" "+o.id)
		return nil, abandonErr(err)
	}
	pf := &change.ParkedProof{Spender: e.Spender, Block: e.Block, Height: e.Height, Consumed: e.Consumed, By: e.By}
	if e.SpenderJob != "" {
		pf.SpenderOwner = ownerOfJob(e.SpenderJob)
	}
	return pf, nil
}

// recheckAbandon checks an abandon's evidence again with the owner's versions as they are now (apply, and the workflow before the release).
func (s *Service) recheckAbandon(ctx context.Context, q querier, o parkedOwner, p change.ParkedRelease) (chain.AbandonProver, chain.AbandonQuery, chain.AbandonEvidence, error) {
	pr, err := s.abandonProver()
	if err != nil {
		return nil, chain.AbandonQuery{}, chain.AbandonEvidence{}, err
	}
	cq, err := s.abandonQuery(ctx, q, o)
	if err != nil {
		return nil, cq, chain.AbandonEvidence{}, err
	}
	e := evidenceOf(p.Proof, p.Proof.SpenderOwner) // set exactly when S is another owner's (the chain compares that, not the job)
	if err := pr.RecheckAbandon(ctx, cq, e); err != nil {
		return nil, cq, e, err
	}
	return pr, cq, e, nil
}

// AbandonOutcome is what one try of an abandon's release did.
type AbandonOutcome struct {
	Status string // "abandoned" (released and ended), "wait", "refused", "ours"
	Why    string
	TxID   string // ours: the transaction of ours S is
}

// The outcomes of ReleaseAbandon besides ResolutionAbandoned.
const (
	AbandonWait    = "wait"
	AbandonRefused = "refused"
	AbandonOurs    = "ours"
)

// ReleaseAbandon is the release of an applied abandon (ParkedResolve's activity): the evidence checked a third time, the chain read for the reservation,
// then in one transaction: the reservation closed as used, the owner ended, its holds released, the resolution ended "abandoned". A repeat after it ended
// changes nothing.
func (s *Service) ReleaseAbandon(ctx context.Context, changeID string) (AbandonOutcome, error) {
	r, p, err := s.openAbandon(ctx, nil, changeID)
	if err != nil || r == "" {
		return AbandonOutcome{Status: r}, err
	}
	o, err := s.loadParkedOwner(ctx, s.Pool, p.OwnerKind, p.OwnerID, false)
	if err != nil {
		return AbandonOutcome{}, err
	}
	pr, cq, e, err := s.recheckAbandon(ctx, s.Pool, o, p)
	if out, done := abandonOutcomeOf(err); done {
		return out, nil
	} else if err != nil {
		return AbandonOutcome{}, err
	}
	plan, err := pr.PlanAbandonReservation(ctx, cq, e)
	if out, done := abandonOutcomeOf(err); done {
		return out, nil
	} else if err != nil {
		return AbandonOutcome{}, err
	}
	// B1 (a): a batch's members, each proven by PC0's chain for the cancelled batches it was resent from, before the transaction (chain calls)
	var members []string
	if o.kind == OwnerKindBatch {
		var out AbandonOutcome
		if members, out, err = s.abandonBatchMembers(ctx, o.id); err != nil || out.Status != "" {
			return out, err
		}
	}
	result := fmt.Sprintf("abandoned: %s consumed %s in block %s at height %d", p.Proof.Spender, p.Proof.Consumed, p.Proof.Block, p.Proof.Height)
	if p.Proof.SpenderOwner != "" {
		result += " (a transaction of our " + p.Proof.SpenderOwner + ")"
	} else {
		result += " (a transaction of no owner of ours; incident: " + p.Incident + ")"
	}
	var out AbandonOutcome
	err = InTx(ctx, s.Pool, func(tx pgx.Tx) error {
		st, _, err := s.openAbandon(ctx, tx, changeID)
		if err != nil || st == "" {
			out = AbandonOutcome{Status: st}
			return err
		}
		now, err := s.loadParkedOwner(ctx, tx, p.OwnerKind, p.OwnerID, true)
		if err != nil {
			return err
		}
		if now.reason != ParkedResolvingPrefix+changeID {
			out = AbandonOutcome{Status: AbandonRefused, Why: "the owner's reason is no longer this resolution's: " + now.reason}
			return nil
		}
		// the versions again under the owner's row lock: a job enqueued since the re-check waits, and so does any other change of the attempt set the plan
		// was made from (a job that became done, a new attempt): the next run proves again
		q2, err := s.abandonQuery(ctx, tx, now)
		if err != nil {
			if o2, done := abandonOutcomeOf(err); done {
				out = o2
				return nil
			}
			return err
		}
		if !sameVersions(q2.Versions, cq.Versions) {
			out = AbandonOutcome{Status: AbandonWait, Why: "the owner's versions changed since the re-check: proved again at the next run"}
			return nil
		}
		if err := pr.ApplyAbandonReservation(ctx, tx, cq, e, plan, changeID); err != nil {
			return err
		}
		why := "resolved by change " + changeID + ": " + result
		if err := s.abandonOwnerTx(ctx, tx, now, why, members); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE parked_resolutions SET status=$2, result=$3, updated_at=now(), ended_at=now() WHERE change_id=$1 AND status='open'`,
			changeID, ResolutionAbandoned, truncRunes(result, 1024)); err != nil {
			return err
		}
		out = AbandonOutcome{Status: ResolutionAbandoned, Why: result}
		return auditEvent(ctx, tx, p.OwnerID, "parked.resolution_ended", map[string]any{"chain": s.Cfg.Chain, "owner_kind": p.OwnerKind, "owner_id": p.OwnerID,
			"change": changeID, "status": ResolutionAbandoned, "result": result, "spender": p.Proof.Spender, "consumed": p.Proof.Consumed, "incident": p.Incident})
	})
	if err != nil {
		return AbandonOutcome{}, err
	}
	if out.Status == ResolutionAbandoned {
		slog.Info("parked abandon released: the owner ended, its holds released", "chain", s.Cfg.Chain, "owner", p.OwnerKind+" "+p.OwnerID, "change", changeID, "result", result)
	}
	return out, nil
}

// sameVersions says whether two reads of an owner's versions are the same attempt set (ids, tracks, whether a signature may exist, payloads, digests).
func sameVersions(a, b []chain.AbandonVersion) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		x, y := a[i], b[i]
		if x.ID != y.ID || x.Track != y.Track || x.MayExist != y.MayExist || len(x.Payloads) != len(y.Payloads) || len(x.Digests) != len(y.Digests) {
			return false
		}
		for j := range x.Payloads {
			if !bytes.Equal(x.Payloads[j], y.Payloads[j]) {
				return false
			}
		}
		for j := range x.Digests {
			if !bytes.Equal(x.Digests[j], y.Digests[j]) {
				return false
			}
		}
	}
	return true
}

// openAbandon reads an open abandon resolution and its change payload: "" when the resolution is no longer open (nothing to do).
func (s *Service) openAbandon(ctx context.Context, q pgx.Tx, changeID string) (string, change.ParkedRelease, error) {
	var p change.ParkedRelease
	var status, action string
	var payload []byte
	row := `SELECT r.status, r.action, c.payload FROM parked_resolutions r JOIN change_requests c ON c.id = r.change_id WHERE r.change_id = $1`
	var err error
	if q != nil {
		err = q.QueryRow(ctx, row+` FOR UPDATE OF r`, changeID).Scan(&status, &action, &payload)
	} else {
		err = s.Pool.QueryRow(ctx, row, changeID).Scan(&status, &action, &payload)
	}
	if isNoRows(err) {
		return "", p, fmt.Errorf("%w: parked resolution %s", ErrNotFound, changeID)
	}
	if err != nil {
		return "", p, err
	}
	if status != ResolutionOpen {
		return "", p, nil
	}
	if action != change.ParkedActionAbandon {
		return "", p, fmt.Errorf("%w: resolution %s is a %s, not an abandon", ErrInvalid, changeID, action)
	}
	if p, err = change.ParseParkedRelease(payload); err != nil {
		return "", p, fmt.Errorf("%w: change %s: payload: %v", ErrInvalid, changeID, err)
	}
	return "open", p, nil
}

// abandonOutcomeOf maps a chain answer to the release's outcome: wait (node, depth, a job still signing), refused, or ours.
func abandonOutcomeOf(err error) (AbandonOutcome, bool) {
	var oe *chain.AbandonOursError
	switch {
	case err == nil:
		return AbandonOutcome{}, false
	case errors.As(err, &oe):
		return AbandonOutcome{Status: AbandonOurs, TxID: oe.TxID, Why: oe.Error()}, true
	case errors.Is(err, chain.ErrNodeUnavailable), errors.Is(err, chain.ErrAbandonWait):
		return AbandonOutcome{Status: AbandonWait, Why: err.Error()}, true
	case errors.Is(err, chain.ErrAbandonRefused), errors.Is(err, chain.ErrAbandonCancel):
		alertUnprovable(err, "")
		return AbandonOutcome{Status: AbandonRefused, Why: err.Error()}, true
	}
	return AbandonOutcome{}, false
}

// abandonOwnerTx ends the owner of an applied abandon in the release's transaction (B3): a withdrawal's hold is voided (the money back to the customer's
// balance); a move ends failed, from planned, signing or broadcast. Only here, only with the applied abandon row: the Fail*BeforeBroadcast functions are
// unchanged. The reservation must already be closed (ApplyAbandonReservation, in the same transaction).
func (s *Service) abandonOwnerTx(ctx context.Context, tx pgx.Tx, o parkedOwner, why string, members []string) error {
	ow := o.owner()
	open, err := s.ReservationOpen(ctx, tx, ow)
	if err != nil {
		return err
	}
	if open {
		return fmt.Errorf("%w: %s %s still holds a reservation after the abandon closed it", ErrReservationOpen, o.kind, o.id)
	}
	switch o.kind {
	case "withdrawal":
		w, err := scanWd(tx.QueryRow(ctx, `SELECT `+wdCols+` FROM withdrawals WHERE id=$1 FOR UPDATE`, o.id))
		if err != nil {
			return err
		}
		if w.Status == WdFailed || w.Status == WdConfirmed {
			return fmt.Errorf("custody: withdrawal %s is already %s", o.id, w.Status)
		}
		if err := s.Led.Void(ctx, tx, "wd-hold:"+o.id, "wd-void:"+o.id); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE withdrawals SET status='failed', failure_reason=$2, hot_reserved=false, updated_at=now() WHERE id=$1`, o.id, why); err != nil {
			return err
		}
		return emit(ctx, tx, outbox.TopicWithdrawals, o.id, "withdrawal.failed", map[string]any{"customer": w.Customer, "reason": why, "abandoned": true})
	case OwnerKindBatch:
		return s.abandonBatchTx(ctx, tx, o, why, members)
	}
	table, col, _, _ := ownerTable(o.kind)
	var event, topic string
	switch o.kind {
	case "sweep":
		event, topic = "sweep.failed", outbox.TopicSweeps
	case OwnerKindToCold:
		event, topic = "cold_move.failed", outbox.TopicColdMoves
	case OwnerKindConsolidate:
		event, topic = "consolidation.failed", outbox.TopicColdMoves
	case OwnerKindDrain:
		event, topic = "drain.failed", outbox.TopicColdMoves
	case OwnerKindRebalance:
		event, topic = "rebalance.failed", outbox.TopicColdMoves
	default:
		return fmt.Errorf("%w: owner kind %q", ErrInvalid, o.kind)
	}
	tag, err := tx.Exec(ctx, `UPDATE `+table+` SET status='failed', `+col+`=$2, updated_at=now() WHERE id=$1 AND status IN ('planned','signing','broadcast')`, o.id, why)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return fmt.Errorf("custody: %s %s is not planned, signing or broadcast", o.kind, o.id)
	}
	if o.kind == OwnerKindDrain {
		var shard string
		var gen int
		if err := tx.QueryRow(ctx, `SELECT shard_id, from_generation FROM drain_moves WHERE id=$1`, o.id).Scan(&shard, &gen); err != nil {
			return err
		}
		if err := setDrainState(ctx, tx, shard, gen, "waiting", why, s.drainRetryAfter()); err != nil {
			return err
		}
	}
	return emit(ctx, tx, topic, o.id, event, map[string]any{"reason": why, "abandoned": true})
}

// abandonBatchMembers lists an abandoned batch's open members and checks, for each, that every cancelled batch it was resent from is gone on the
// chain (CheckResendVoid, PC0). A node that cannot answer waits; an unproven earlier batch refuses, naming the member and the batch. Never part of a batch.
func (s *Service) abandonBatchMembers(ctx context.Context, id string) ([]string, AbandonOutcome, error) {
	rows, err := s.Pool.Query(ctx, `SELECT id FROM withdrawals WHERE batch_id=$1 AND status NOT IN ('confirmed','failed') ORDER BY id`, id)
	if err != nil {
		return nil, AbandonOutcome{}, err
	}
	members, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, AbandonOutcome{}, err
	}
	for _, m := range members {
		err := s.CheckResendVoid(ctx, m)
		switch {
		case err == nil:
		case errors.Is(err, ErrResendNodeUnavailable):
			return nil, AbandonOutcome{Status: AbandonWait, Why: fmt.Sprintf("member %s of batch %s: %v", m, id, err)}, nil
		case errors.Is(err, ErrResendUnproven):
			return nil, AbandonOutcome{Status: AbandonRefused, Why: fmt.Sprintf("member %s of batch %s: an earlier batch it was resent from is not proven gone: %v", m, id, err)}, nil
		default:
			return nil, AbandonOutcome{}, err
		}
	}
	return members, AbandonOutcome{}, nil
}

// abandonBatchTx ends an abandoned batch (B1, option a): every open member voided (its hold back to the customer, failed, never resent; resend_of
// kept) and the batch row "abandoned", all in the release's transaction. The members must be exactly those checked before it.
func (s *Service) abandonBatchTx(ctx context.Context, tx pgx.Tx, o parkedOwner, why string, checked []string) error {
	rows, err := tx.Query(ctx, `SELECT id FROM withdrawals WHERE batch_id=$1 AND status NOT IN ('confirmed','failed') ORDER BY id FOR UPDATE`, o.id)
	if err != nil {
		return err
	}
	members, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	if !slices.Equal(members, checked) {
		return fmt.Errorf("custody: batch %s: its members changed since they were checked (%v, now %v)", o.id, checked, members)
	}
	for _, m := range members {
		var customer string
		if err := tx.QueryRow(ctx, `SELECT customer_id FROM withdrawals WHERE id=$1`, m).Scan(&customer); err != nil {
			return err
		}
		if err := s.Led.Void(ctx, tx, "wd-hold:"+m, "wd-void:"+m); err != nil {
			return fmt.Errorf("custody: batch %s member %s: %w", o.id, m, err)
		}
		mwhy := "batch " + o.id + " abandoned: " + why
		if _, err := tx.Exec(ctx, `UPDATE withdrawals SET status='failed', failure_reason=$2, hot_reserved=false, updated_at=now() WHERE id=$1`, m, truncRunes(mwhy, 1024)); err != nil {
			return err
		}
		if err := emit(ctx, tx, outbox.TopicWithdrawals, m, "withdrawal.failed", map[string]any{"customer": customer, "reason": mwhy, "abandoned": true, "batch": o.id}); err != nil {
			return err
		}
	}
	tag, err := tx.Exec(ctx, `UPDATE btc_batches SET status=$2, reason=$3, updated_at=now() WHERE id=$1 AND status IN ('sealed','signing','broadcast')`, o.id, BatchAbandoned, truncRunes(why, 1024))
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return fmt.Errorf("custody: batch %s is not sealed, signing or broadcast", o.id)
	}
	return emit(ctx, tx, outbox.TopicWithdrawals, o.id, "batch.abandoned", map[string]any{"members": members, "reason": why})
}

// recheckAbandonForApply checks an approved abandon's evidence again for the apply, once the zone verified it: wait (the chain cannot answer now: the
// apply changes nothing), why (refused: the apply cancels the change with it), or neither. A cancel, or a change not ready, is neither.
func (s *Service) recheckAbandonForApply(ctx context.Context, id string) (wait, why string, err error) {
	var status string
	var payload []byte
	var verdict bool
	err = s.Pool.QueryRow(ctx, `SELECT status, payload, zone_verdict_sig IS NOT NULL FROM change_requests WHERE id = $1 AND kind = $2`, id, change.KindParkedRelease).
		Scan(&status, &payload, &verdict)
	if isNoRows(err) {
		return "", "", nil // the transaction says why
	}
	if err != nil || status != ChangeApproved || !verdict {
		return "", "", err
	}
	p, perr := change.ParseParkedRelease(payload)
	if perr != nil || p.Action != change.ParkedActionAbandon || p.Chain != s.Cfg.Chain {
		return "", "", nil
	}
	o, err := s.loadParkedOwner(ctx, s.Pool, p.OwnerKind, p.OwnerID, false)
	if errors.Is(err, ErrNotFound) {
		return "", "", nil
	}
	if err != nil {
		return "", "", err
	}
	_, _, _, rerr := s.recheckAbandon(ctx, s.Pool, o, p)
	out, done := abandonOutcomeOf(rerr)
	switch {
	case !done && rerr != nil:
		return "", "", rerr
	case !done:
		return "", "", nil
	case out.Status == AbandonWait:
		return out.Why, "", nil
	case out.Status == AbandonOurs:
		s.alertAbandonOurs(p, id, out)
		return "", out.Why + ": the owner settles as its own transaction, never by abandon", nil
	}
	return "", "abandon evidence re-check failed: " + out.Why, nil
}

// alertAbandonOurs: S (or a transaction found) is the owner's own; the normal settle path must settle it (runbook: parked-resolution.md, "ours").
func (s *Service) alertAbandonOurs(p change.ParkedRelease, changeID string, out AbandonOutcome) {
	slog.Error("ALERT parked abandon: the spender is the owner's own transaction: settle it through the owner's normal path (runbook parked-resolution, 'ours: settle as')",
		"chain", s.Cfg.Chain, "owner", p.OwnerKind+" "+p.OwnerID, "change", changeID, "tx", out.TxID, "detail", out.Why)
}

// alertUnprovable raises the ALERT of Gate B4: the owner's value was moved by transactions that did not sign it. The abandon is refused (a proposal gets
// 409 and no change; an applied one ends refused), the owner stays parked with no product exit, and an operator checks who used the nonce authority
// (runbook parked-resolution, "not provable").
func alertUnprovable(err error, owner string) {
	var ue *chain.AbandonUnprovableError
	if errors.As(err, &ue) {
		slog.Error("ALERT parked abandon: not provable: the nonce value was moved by a transaction that did not sign it; the owner stays parked; check who used the nonce authority (runbook parked-resolution, 'not provable')",
			"owner", owner, "account", ue.Account, "value", ue.Value, "movers", strings.Join(ue.Movers, ","))
	}
}
