package custody

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ws4charlie/quorum-vault/internal/change"
)

// PC1 items 4–6 (core side): the route's proposal, the apply, the open resolutions sweep and the end of a resolution. The ParkedResolve workflow
// (internal/workflow/parked.go) drives the cancel between apply and end.

// ParkedResolvingPrefix is the reason of an owner while a resolution acts on it: still parked (every Open* query and every workflow leaves it alone), and
// no Park overwrites it (park records the reason on the open resolution instead).
const ParkedResolvingPrefix = ParkedPrefix + " resolving "

// The texts of the parked reasons PC1 may cancel (design R5, Revision 2 G3): the zone refused an anchor replacement (workflows.go, the keyset park), and
// a cancel that could not be built (cancelNonce's ErrCannotBump park), on the owner or on a whole batch (ParkBatch). Matched at the start of the text after
// "parked: ", so a refusal appended by an earlier resolution keeps the row.
const (
	ParkedReasonReplacementRefused = "the replacement of an input spent by a transaction we did not make was refused by the zone: "
	ParkedReasonCannotBuildCancel  = "a cancel is needed and cannot be built: "
)

// The outcomes of ApplyParkedRelease.
const (
	ParkedApplied        = "applied"
	ParkedAlready        = "already_applied"
	ParkedNotApproved    = "not_approved"
	ParkedOtherChain     = "other_chain"
	ParkedAwaitingZone   = "awaiting_zone"
	ParkedVerdictInvalid = "verdict_invalid"
	ParkedCancelled      = "cancelled"
)

// ErrParkedOff: the core's parked_resolution flag is off.
var ErrParkedOff = errors.New("custody: parked resolution is off on this core (parked_resolution)")

// ParkedReleaseRequest is a proposal of POST /v2/parked/{owner_kind}/{id}/{action}.
type ParkedReleaseRequest struct {
	OwnerKind, OwnerID, Action, Note, RequestedBy, IdempotencyKey string
	// PC2, abandon only: the incident (required when S is of no owner of ours), the proposer's hint of S and its block (checked by the same rules,
	// never trusted alone), and the height a bounded Bitcoin scan resumes from (Gate item 8).
	Incident, Spender, Block string
	From                     uint64
}

// parkedOwner is what the core reads of an owner for a resolution.
type parkedOwner struct {
	kind, id, chain, part, status, reason string
	open                                  bool // not in a final status
	queued                                bool // a withdrawal in the batch queue (a batch member)
}

// ownerTable is where an owner kind keeps its row: the table, its reason column and its open condition.
func ownerTable(kind string) (table, reasonCol, openCond string, ok bool) {
	sp, ok := ownerSpecs[kind]
	if !ok {
		return "", "", "", false
	}
	return sp.table, sp.reasonCol, "status NOT IN ('" + strings.Join(sp.terminal, "','") + "')", true
}

// ownerSpec: an owner kind's table, its reason and partition columns, and its terminal statuses (an owner in one has ended: nothing resolves it). The
// open condition of ownerTable is derived from terminal, so the core's check and the migration's parked_owner_reason (0065) name the same statuses.
type ownerSpec struct {
	table, reasonCol, partCol string
	terminal                  []string
}

var ownerSpecs = map[string]ownerSpec{
	"withdrawal":         {"withdrawals", "failure_reason", "partition_id", []string{"confirmed", "failed"}},
	OwnerKindBatch:       {"btc_batches", "reason", "partition_id", []string{"confirmed", "cancelled", "discarded", "abandoned"}},
	"sweep":              {"sweeps", "failure_reason", "to_partition_id", []string{"confirmed", "failed"}},
	OwnerKindToCold:      {"cold_moves", "failure_reason", "partition_id", []string{"confirmed", "failed"}},
	OwnerKindConsolidate: {"consolidations", "failure_reason", "partition_id", []string{"confirmed", "failed"}},
	OwnerKindDrain:       {"drain_moves", "failure_reason", "partition_id", []string{"confirmed", "failed"}},
	OwnerKindRebalance:   {"rebalance_moves", "failure_reason", "partition_id", []string{"confirmed", "failed"}},
}

// ownerTerminal says the owner's status is one its kind ends in.
func ownerTerminal(kind, status string) bool {
	return slices.Contains(ownerSpecs[kind].terminal, status)
}

// loadParkedOwner reads the owner (with its row lock when lock); ErrNotFound for an unknown kind, no such owner, or another chain's.
func (s *Service) loadParkedOwner(ctx context.Context, q interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, kind, id string, lock bool) (parkedOwner, error) {
	table, col, open, ok := ownerTable(kind)
	if !ok {
		return parkedOwner{}, fmt.Errorf("%w: owner kind %q (one of %s)", ErrNotFound, kind, strings.Join(change.ParkedOwnerKinds, ", "))
	}
	queued := "false"
	if kind == "withdrawal" {
		queued = "queued_at IS NOT NULL"
	}
	sql := `SELECT chain, ` + ownerSpecs[kind].partCol + `, status, COALESCE(` + col + `,''), (` + open + `), ` + queued + ` FROM ` + table + ` WHERE id=$1`
	if lock {
		sql += ` FOR UPDATE`
	}
	o := parkedOwner{kind: kind, id: id}
	err := q.QueryRow(ctx, sql, id).Scan(&o.chain, &o.part, &o.status, &o.reason, &o.open, &o.queued)
	if isNoRows(err) || (err == nil && o.chain != s.Cfg.Chain) {
		return parkedOwner{}, fmt.Errorf("%w: %s %s on chain %s", ErrNotFound, kind, id, s.Cfg.Chain)
	}
	return o, err
}

func (o parkedOwner) owner() Owner { return Owner{Kind: o.kind, ID: o.id, PartitionID: o.part} }

// cancelResolvable says whether PC1 may cancel the owner as it stands: nil, or an ErrNotPending that names why not.
func (s *Service) cancelResolvable(o parkedOwner) error {
	switch {
	case !o.open || ownerTerminal(o.kind, o.status):
		return fmt.Errorf("%w: %s %s is %s (it has ended)", ErrNotPending, o.kind, o.id, o.status)
	case !strings.HasPrefix(o.reason, ParkedPrefix):
		return fmt.Errorf("%w: %s %s is not parked", ErrNotPending, o.kind, o.id)
	case strings.HasPrefix(o.reason, ParkedResolvingPrefix):
		return fmt.Errorf("%w: %s %s is being resolved (%s)", ErrNotPending, o.kind, o.id, strings.TrimPrefix(o.reason, ParkedPrefix+" "))
	case o.queued:
		// a batch member (G3): its way out is the reject route, which checks the chain for a member resent from a cancelled batch (PC0)
		return fmt.Errorf("%w: not resolvable here: use reject (POST /v2/withdrawals/%s/rejections)", ErrNotPending, o.id)
	}
	rest := strings.TrimSpace(strings.TrimPrefix(o.reason, ParkedPrefix))
	switch {
	case strings.HasPrefix(rest, ParkedReasonReplacementRefused) && s.Cfg.Family == FamilyBTC:
		return nil
	case strings.HasPrefix(rest, ParkedReasonCannotBuildCancel):
		return nil
	}
	return fmt.Errorf("%w: not resolvable: %s", ErrNotPending, rest)
}

// RequestParkedRelease proposes a parked_release change for one parked owner of this core's chain (the route only proposes; nothing moves before people
// approve it, the zone verifies the approvals and the apply runs). Refused: the flag off (ErrParkedOff), an owner that is not
// parked, is being resolved, is a batch member (use reject), or is parked for a reason its action does not resolve ("not resolvable: <reason>"), and a second
// live proposal for the same owner. The same requester and Idempotency-Key with the same body return the stored change (created false).
func (s *Service) RequestParkedRelease(ctx context.Context, r ParkedReleaseRequest) (Change, bool, error) {
	if !s.Cfg.ParkedResolution {
		return Change{}, false, ErrParkedOff
	}
	if s.ChangeCfg.Org == "" {
		return Change{}, false, ErrChangesOff
	}
	if len(s.Cfg.WriteoffVerdictKeys) == 0 {
		return Change{}, false, ErrWriteoffNoVerdictKeys
	}
	switch r.Action {
	case change.ParkedActionCancel:
	case change.ParkedActionAbandon:
	default:
		return Change{}, false, &InvalidChange{"action", "must be " + change.ParkedActionCancel + " or " + change.ParkedActionAbandon}
	}
	if !slices.Contains(change.ParkedOwnerKinds, r.OwnerKind) {
		return Change{}, false, &InvalidChange{"owner_kind", "must be one of " + strings.Join(change.ParkedOwnerKinds, ", ")}
	}
	if r.Note = strings.TrimSpace(r.Note); r.Note == "" {
		return Change{}, false, &InvalidChange{"note", "is required (what was fixed, or the incident)"}
	}
	o, err := s.loadParkedOwner(ctx, s.Pool, r.OwnerKind, r.OwnerID, false)
	if err != nil {
		return Change{}, false, err
	}
	ow := o.owner()
	p := change.ParkedRelease{OwnerKind: o.kind, OwnerID: o.id, Chain: s.Cfg.Chain, Action: r.Action, Reason: o.reason,
		Tracks: []string{string(OwnerTrack(ow)), string(CancelTrack(ow))}, Note: r.Note, RequestedBy: r.RequestedBy}
	if r.Action == change.ParkedActionAbandon {
		// PC2 R4: the proof is computed now and is part of what the approvers sign and the zone verifies
		if err := s.abandonResolvable(o); err != nil {
			return Change{}, false, err
		}
		if p.Proof, err = s.proposeAbandon(ctx, o, r); err != nil {
			return Change{}, false, err
		}
		p.Incident = strings.TrimSpace(r.Incident)
	} else if err := s.cancelResolvable(o); err != nil {
		return Change{}, false, err
	}
	payload, err := json.Marshal(p)
	if err != nil {
		return Change{}, false, err
	}
	if _, err := change.ParseParkedRelease(payload); err != nil {
		return Change{}, false, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	return s.CreateChange(ctx, ChangeRequest{Kind: change.KindParkedRelease, Payload: payload, RequestedBy: r.RequestedBy, IdempotencyKey: r.IdempotencyKey, parked: true,
		// again under the owner's row lock, in the transaction that stores the change: two proposals for one owner cannot both pass
		Guard: func(ctx context.Context, tx pgx.Tx) error {
			var seen bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM change_requests WHERE requested_by = $1 AND idempotency_key = $2)`, r.RequestedBy, r.IdempotencyKey).Scan(&seen); err != nil || seen {
				return err
			}
			now, err := s.loadParkedOwner(ctx, tx, r.OwnerKind, r.OwnerID, true)
			if err != nil {
				return err
			}
			if now.reason != o.reason {
				return fmt.Errorf("%w: the owner's parked reason changed while the request was made; request again", ErrNotPending)
			}
			var live string
			err = tx.QueryRow(ctx, `SELECT id::text FROM change_requests WHERE kind = $1 AND payload->>'owner_kind' = $2 AND payload->>'owner_id' = $3
				AND (status = 'approved' OR (status = 'pending' AND expires_at > $4)) LIMIT 1`, change.KindParkedRelease, o.kind, o.id, s.Now()).Scan(&live)
			if err == nil {
				return fmt.Errorf("%w: a parked_release for %s %s is already awaiting approval or apply (change %s)", ErrNotPending, o.kind, o.id, live)
			}
			if !isNoRows(err) {
				return err
			}
			return nil
		}})
}

// ApplyParkedRelease applies an approved parked_release of this core's chain in one transaction, on the zone's word only (as ApplyBTCWriteoff): under the
// change's and the owner's row locks, the verdict must verify, the owner must still be parked with the snapshot and still be cancel-resolvable. Then the
// parked_resolutions row (its insert guard checks the rest), the owner's reason set to "parked: resolving <change>", the change applied, and the audit
// events. A zone refusal, no verdict by the end of the window, or a changed owner cancels the change (change.cancelled with the reason); no verdict yet
// changes nothing. The ParkedResolve workflow is started by the sweep (RunParkedResolutions), never here.
func (s *Service) ApplyParkedRelease(ctx context.Context, id string) (string, error) {
	var outcome, why string
	var p change.ParkedRelease
	// PC2 R5: an abandon's evidence is checked again against the chain before the transaction (no chain call under the locks); the transaction then
	// applies it only if the owner is still parked with the snapshot. A chain that cannot answer changes nothing (awaiting_chain).
	abWait, abWhy, err := s.recheckAbandonForApply(ctx, id)
	if err != nil {
		return "", err
	}
	err = InTx(ctx, s.Pool, func(tx pgx.Tx) error {
		outcome, why = "", ""
		c, err := s.lockChange(ctx, tx, id)
		if err != nil {
			return err
		}
		if c.Kind != change.KindParkedRelease {
			return fmt.Errorf("%w: change %s is not a %s change", ErrInvalid, id, change.KindParkedRelease)
		}
		switch c.Status {
		case ChangeApplied:
			outcome = ParkedAlready
			return nil
		case ChangeApproved:
		default:
			outcome = ParkedNotApproved
			return nil
		}
		reason := "parked_recheck_failed"
		if p, err = change.ParseParkedRelease(c.Payload); err != nil {
			why = "the payload does not read: " + err.Error()
		} else if p.Chain != s.Cfg.Chain {
			outcome = ParkedOtherChain
			return nil
		}
		if why == "" {
			v, err := readVerdict(ctx, tx, id)
			if err != nil {
				return err
			}
			d := s.zoneDecision(c, v, "parked")
			switch {
			case d.invalid:
				outcome, why = ParkedVerdictInvalid, d.why
				return nil
			case d.await:
				outcome = ParkedAwaitingZone
				return nil
			case d.why != "":
				reason, why = d.reason, d.why
			}
		}
		if why == "" && p.Action == change.ParkedActionAbandon {
			if abWait != "" {
				outcome = ParkedAwaitingChain
				return nil
			}
			why = abWhy
		}
		if why == "" {
			o, err := s.loadParkedOwner(ctx, tx, p.OwnerKind, p.OwnerID, true)
			switch {
			case errors.Is(err, ErrNotFound):
				why = err.Error()
			case err != nil:
				return err
			case o.reason != p.Reason:
				reason, why = "parked_snapshot_changed", "the owner's reason is no longer the one approved: "+o.reason
			case p.Action == change.ParkedActionAbandon:
				if rerr := s.abandonResolvable(o); rerr != nil {
					why = rerr.Error()
				}
			default:
				if rerr := s.cancelResolvable(o); rerr != nil {
					why = rerr.Error()
				}
			}
		}
		if why != "" {
			if _, err := tx.Exec(ctx, `UPDATE change_requests SET status = 'cancelled', updated_at = now() WHERE id = $1 AND status = 'approved'`, id); err != nil {
				return err
			}
			outcome = ParkedCancelled
			return auditEvent(ctx, tx, id, "change.cancelled", map[string]any{"actor": "system", "change": id, "change_id": id, "kind": c.Kind, "requested_by": c.RequestedBy,
				"reason": reason, "detail": why, "owner_kind": p.OwnerKind, "owner_id": p.OwnerID})
		}
		if _, err := s.recordResolution(ctx, tx, id); err != nil {
			return err
		}
		table, col, _, _ := ownerTable(p.OwnerKind)
		if _, err := tx.Exec(ctx, `UPDATE `+table+` SET `+col+`=$2, updated_at=now() WHERE id=$1`, p.OwnerID, ParkedResolvingPrefix+id); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE change_requests SET status = 'applied', updated_at = now() WHERE id = $1`, id); err != nil {
			return err
		}
		approvers := make([]string, 0, len(c.Approvals))
		for _, a := range c.Approvals {
			approvers = append(approvers, a.Actor)
		}
		if err := auditEvent(ctx, tx, p.OwnerID, "parked.resolution_started", map[string]any{"chain": p.Chain, "owner_kind": p.OwnerKind, "owner_id": p.OwnerID,
			"change": id, "action": p.Action, "reason": p.Reason, "note": p.Note, "requested_by": c.RequestedBy, "approvers": approvers}); err != nil {
			return err
		}
		outcome = ParkedApplied
		return auditEvent(ctx, tx, id, "change.applied", map[string]any{"actor": "system", "change": id, "kind": c.Kind})
	})
	if err != nil {
		return "", err
	}
	switch outcome {
	case ParkedApplied:
		slog.Info("parked release applied: the owner is resolving", "chain", p.Chain, "owner", p.OwnerKind+" "+p.OwnerID, "change", id, "action", p.Action)
	case ParkedCancelled:
		slog.Warn("parked release cancelled (zone refusal, no zone verdict by expiry, an invalid verdict at expiry, or the owner changed)", "chain", s.Cfg.Chain, "change", id,
			"owner", p.OwnerKind+" "+p.OwnerID, "reason", why)
	case ParkedVerdictInvalid:
		slog.Error("ALERT parked release: the zone verdict does not verify, nothing applied: a verdict was written without the zone's verdict key, or changed since",
			"chain", s.Cfg.Chain, "change", id, "error", why)
	}
	return outcome, nil
}

// ApplyApprovedParked applies every approved parked_release of this core's chain. It returns how many changed (applied or cancelled).
func (s *Service) ApplyApprovedParked(ctx context.Context) (int, error) {
	ids, err := s.idList(ctx, `SELECT id::text FROM change_requests WHERE kind = $1 AND status = 'approved' AND payload->>'chain' = $2 ORDER BY created_at, id`,
		change.KindParkedRelease, s.Cfg.Chain)
	if err != nil {
		return 0, err
	}
	n := 0
	var errs []error
	for _, id := range ids {
		out, err := s.ApplyParkedRelease(ctx, id)
		if err != nil {
			errs = append(errs, fmt.Errorf("change %s: %w", id, err))
			continue
		}
		if out == ParkedApplied || out == ParkedCancelled {
			n++
		}
	}
	return n, errors.Join(errs...)
}

// OpenResolutions lists the change ids of this chain's open parked resolutions, oldest first.
func (s *Service) OpenResolutions(ctx context.Context) ([]string, error) {
	return s.idList(ctx, `SELECT change_id::text FROM parked_resolutions WHERE chain = $1 AND status = 'open' ORDER BY created_at, change_id`, s.Cfg.Chain)
}

func (s *Service) idList(ctx context.Context, q string, args ...any) ([]string, error) {
	rows, err := s.Pool.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// ParkedResolveStarter starts (or finds running) the ParkedResolve workflow of an open resolution; repeating it changes nothing.
type ParkedResolveStarter func(ctx context.Context, changeID string) error

// parkedTick is one run of the resolution sweep: apply the approved parked releases, then make sure every open resolution has its workflow. A worker that
// died after the apply, or a workflow that stopped, is picked up here (Gate addition 2).
func (s *Service) parkedTick(ctx context.Context, start ParkedResolveStarter) error {
	var errs []error
	if !s.Cfg.ParkedResolution {
		// off: no apply; the open resolutions below still run
	} else if n, err := s.ApplyApprovedParked(ctx); err != nil {
		errs = append(errs, err)
	} else if n > 0 {
		slog.Info("parked resolutions: applied or cancelled approved parked releases", "chain", s.Cfg.Chain, "changed", n)
	}
	open, err := s.OpenResolutions(ctx)
	if err != nil {
		return errors.Join(append(errs, err)...)
	}
	for _, id := range open {
		if err := start(ctx, id); err != nil {
			errs = append(errs, fmt.Errorf("start ParkedResolve for change %s: %w", id, err))
		}
	}
	return errors.Join(errs...)
}

// ParkedSweepEvery is how often RunParkedResolutions runs.
const ParkedSweepEvery = 15 * time.Second

// RunParkedResolutions runs the resolution sweep every interval until ctx ends, whatever the parked_resolution flag says (off: no applies, the open resolutions still run).
func (s *Service) RunParkedResolutions(ctx context.Context, start ParkedResolveStarter, every time.Duration, log *slog.Logger) {
	// PC1-fix1 item 4: with the flag off nothing new is proposed or applied, but the open resolutions are still driven to their end (an owner left
	// "resolving" would be stranded: nothing else acts on it).
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		if err := s.parkedTick(ctx, start); err != nil && ctx.Err() == nil {
			log.Error("parked resolutions: a run failed; the next one tries again", "chain", s.Cfg.Chain, "error", err.Error())
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// ResolutionState is an open resolution as the workflow needs it.
type ResolutionState struct {
	Open          bool
	OwnerKind     string
	OwnerID       string
	Part          string
	Action        string
	OwnerStatus   string
	Resolving     bool // the owner's reason is still this resolution's
	LastParkWhy   string
	SettlesCancel bool
}

// GetResolution reads a resolution and its owner.
func (s *Service) GetResolution(ctx context.Context, changeID string) (ResolutionState, error) {
	var r ResolutionState
	var status string
	var result *string
	err := s.Pool.QueryRow(ctx, `SELECT owner_kind, owner_id, action, status, result FROM parked_resolutions WHERE change_id = $1`, changeID).
		Scan(&r.OwnerKind, &r.OwnerID, &r.Action, &status, &result)
	if isNoRows(err) {
		return r, fmt.Errorf("%w: parked resolution %s", ErrNotFound, changeID)
	}
	if err != nil {
		return r, err
	}
	r.Open = status == ResolutionOpen
	if result != nil {
		r.LastParkWhy = *result
	}
	o, err := s.loadParkedOwner(ctx, s.Pool, r.OwnerKind, r.OwnerID, false)
	if err != nil {
		return r, err
	}
	r.Part, r.OwnerStatus, r.Resolving = o.part, o.status, o.reason == ParkedResolvingPrefix+changeID
	return r, nil
}

// EndResolution ends an open resolution, once (a repeat changes nothing). status is settled, settled_as_paid, refused or expired. A refused or expired
// resolution puts the owner back to its snapshot reason with the refusal appended, so it stays parked and a new change may be proposed. A settled one
// leaves the owner as the release left it; a reason still "resolving" is replaced by a plain note.
func (s *Service) EndResolution(ctx context.Context, changeID, status, result string) error {
	switch status {
	case ResolutionSettled, ResolutionSettledAsPaid, ResolutionRefused, ResolutionExpired:
	default:
		return fmt.Errorf("%w: resolution status %q", ErrInvalid, status)
	}
	return InTx(ctx, s.Pool, func(tx pgx.Tx) error {
		var kind, id, reason, cur string
		if err := tx.QueryRow(ctx, `SELECT owner_kind, owner_id, reason, status FROM parked_resolutions WHERE change_id = $1 FOR UPDATE`, changeID).Scan(&kind, &id, &reason, &cur); err != nil {
			if isNoRows(err) {
				return fmt.Errorf("%w: parked resolution %s", ErrNotFound, changeID)
			}
			return err
		}
		if cur != ResolutionOpen {
			return nil
		}
		result = truncRunes(result, 1024)
		if _, err := tx.Exec(ctx, `UPDATE parked_resolutions SET status=$2, result=NULLIF($3,''), updated_at=now(), ended_at=now() WHERE change_id=$1`, changeID, status, result); err != nil {
			return err
		}
		table, col, _, _ := ownerTable(kind)
		next := "resolved by change " + changeID + ": " + status
		if status == ResolutionRefused || status == ResolutionExpired {
			next = truncRunes(reason+" [resolution "+changeID+" "+status+": "+result+"]", change.MaxParkedReason)
		}
		if _, err := tx.Exec(ctx, `UPDATE `+table+` SET `+col+`=$2, updated_at=now() WHERE id=$1 AND `+col+`=$3`, id, next, ParkedResolvingPrefix+changeID); err != nil {
			return err
		}
		return auditEvent(ctx, tx, id, "parked.resolution_ended", map[string]any{"chain": s.Cfg.Chain, "owner_kind": kind, "owner_id": id, "change": changeID,
			"status": status, "result": result})
	})
}

func truncRunes(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n])
}

// park writes the parked reason of an open owner, unless a resolution is acting on it ("parked: resolving <change>"): then the reason is not overwritten
// and is recorded on the open resolution instead (its result, read by ParkedResolve when the cancel it drives stops).
func (s *Service) park(ctx context.Context, kind, id, reason string) error {
	table, col, open, ok := ownerTable(kind)
	if !ok {
		return fmt.Errorf("%w: owner kind %q", ErrInvalid, kind)
	}
	tag, err := s.Pool.Exec(ctx, `UPDATE `+table+` SET `+col+`=$2, updated_at=now() WHERE id=$1 AND `+open+` AND COALESCE(`+col+`,'') NOT LIKE $3`,
		id, ParkedPrefix+" "+reason, ParkedResolvingPrefix+"%")
	if err != nil || tag.RowsAffected() > 0 {
		return err
	}
	tag, err = s.Pool.Exec(ctx, `UPDATE parked_resolutions SET result=$3, updated_at=now() WHERE owner_kind=$1 AND owner_id=$2 AND status='open'`, kind, id, truncRunes(reason, 1024))
	if err == nil && tag.RowsAffected() > 0 {
		slog.Warn("a park of an owner under resolution is recorded on the resolution, not on the owner", "owner", kind+" "+id, "reason", reason)
	}
	return err
}
