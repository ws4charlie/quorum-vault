package custody

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/ws4charlie/quorum-vault/internal/change"
)

// PC1: resolving a parked payment (design/PC-parked-resolution-design.md). A parked_release change (internal/change/parked.go) is proposed for one parked
// owner, approved by two people besides the requester, and verified by the signing zone at the signature level (gateway/parked.go), which signs its verdict
// under change.ParkedVerdictPrefix. The core then writes a parked_resolutions row bound to that verdict (migration 0065's insert guard checks the change,
// the payload and the owner's park; the core checks the signature, which the database cannot), and the ParkedResolve workflow cancels the owner and
// releases its holds only once that cancel settled.

// The states of a parked resolution (parked_resolutions.status).
const (
	ResolutionOpen          = "open"
	ResolutionSettled       = "settled"         // our cancel settled; the holds were released by the owner's normal cancel settle
	ResolutionSettledAsPaid = "settled_as_paid" // a version of the owner's own send settled first: it settled as paid, nothing voided
	ResolutionRefused       = "refused"         // the zone refused the cancel, or it could not be built: the owner stays parked
	ResolutionExpired       = "expired"
	ResolutionAbandoned     = "abandoned" // PC2: a named foreign S at depth consumed what every version needed; the owner ended, its holds released
)

// ErrParkedVerdict: the zone's verdict on a parked_release is missing, refused, or does not verify; nothing is applied on it.
var ErrParkedVerdict = errors.New("custody: the zone has not verified this parked release")

// ParkedResolution is a parked_resolutions row.
type ParkedResolution struct {
	ChangeID  string
	OwnerKind string
	OwnerID   string
	Chain     string
	Action    string
	Reason    string
	Tracks    []string
	Status    string
	Result    string
}

// recordResolution writes the parked_resolutions row of an approved parked_release in tx, on the zone's word only: its stored verdict, read under the change's
// row lock, must say verified and verify under a configured verdict key (checkVerdict, with the parked prefix and the action). The insert guard checks the
// rest (the change approved and marked in its window, the row equal to the payload, the owner still parked with the snapshot).
func (s *Service) recordResolution(ctx context.Context, tx pgx.Tx, id string) (ParkedResolution, error) {
	var r ParkedResolution
	if _, err := tx.Exec(ctx, `SELECT 1 FROM change_requests WHERE id = $1 FOR UPDATE`, id); err != nil {
		return r, err
	}
	c, err := scanChange(tx.QueryRow(ctx, `SELECT `+changeCols+` FROM change_requests WHERE id=$1`, id))
	if isNoRows(err) {
		return r, fmt.Errorf("%w: change %s", ErrNotFound, id)
	}
	if err != nil {
		return r, err
	}
	if c.Kind != change.KindParkedRelease {
		return r, fmt.Errorf("%w: change %s is not a %s change", ErrInvalid, id, change.KindParkedRelease)
	}
	v, err := readVerdict(ctx, tx, id)
	if err != nil {
		return r, err
	}
	if !v.present() || v.zoneAt == nil {
		return r, fmt.Errorf("%w: change %s has no verified zone verdict", ErrParkedVerdict, id)
	}
	if err := s.checkVerdict(c, v); err != nil {
		return r, fmt.Errorf("%w: change %s: %v", ErrParkedVerdict, id, err)
	}
	p, err := change.ParseParkedRelease(c.Payload)
	if err != nil {
		return r, fmt.Errorf("%w: change %s: payload: %v", ErrInvalid, id, err)
	}
	// PC1-fix0: only this core's chain, and an owner of that chain that has not ended (under its row lock): the insert guard says the same
	if p.Chain != s.Cfg.Chain {
		return r, fmt.Errorf("%w: change %s is for chain %s, this core is %s", ErrInvalid, id, p.Chain, s.Cfg.Chain)
	}
	o, err := s.loadParkedOwner(ctx, tx, p.OwnerKind, p.OwnerID, true)
	if err != nil {
		return r, err
	}
	if o.chain != p.Chain || !o.open || ownerTerminal(o.kind, o.status) {
		return r, fmt.Errorf("%w: %s %s is %s on chain %s: nothing to resolve", ErrNotPending, o.kind, o.id, o.status, o.chain)
	}
	r = ParkedResolution{ChangeID: id, OwnerKind: p.OwnerKind, OwnerID: p.OwnerID, Chain: p.Chain, Action: p.Action, Reason: p.Reason, Tracks: p.Tracks, Status: ResolutionOpen}
	_, err = tx.Exec(ctx, `INSERT INTO parked_resolutions (change_id, owner_kind, owner_id, chain, action, reason, tracks) VALUES ($1, $2, $3, $4, $5, $6, $7)`,
		id, r.OwnerKind, r.OwnerID, r.Chain, r.Action, r.Reason, r.Tracks)
	return r, err
}

// parkedVerdictCheck is Reconcile's check of the parked resolutions of this core's chain, on every run: each row's change is a parked_release (applied)
// whose payload says the row's owner, chain, action, reason and tracks, and whose zone verdict verifies; approved parked_release changes the zone has
// marked are checked for their verdict too. A failure is a real difference (red): a resolution not backed by the zone's word.
func (s *Service) parkedVerdictCheck(ctx context.Context, rep *Report) error {
	rows, err := s.Pool.Query(ctx, `SELECT change_id::text, owner_kind, owner_id, chain, action, reason, tracks FROM parked_resolutions WHERE chain = $1 ORDER BY created_at, change_id`, s.Cfg.Chain)
	if err != nil {
		return err
	}
	var rs []ParkedResolution
	for rows.Next() {
		var r ParkedResolution
		if err := rows.Scan(&r.ChangeID, &r.OwnerKind, &r.OwnerID, &r.Chain, &r.Action, &r.Reason, &r.Tracks); err != nil {
			rows.Close()
			return err
		}
		rs = append(rs, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	var bad []string
	for _, r := range rs {
		if why, err := s.checkResolutionRow(ctx, r); err != nil {
			return err
		} else if why != "" {
			bad = append(bad, r.OwnerKind+" "+r.OwnerID+" (change "+r.ChangeID+"): "+why)
		}
	}
	var marked []string
	mrows, err := s.Pool.Query(ctx, `SELECT id::text FROM change_requests WHERE kind = $1 AND payload->>'chain' = $2 AND status = 'approved'
		AND (zone_applied_at IS NOT NULL OR apply_error IS NOT NULL OR zone_verdict_sig IS NOT NULL) ORDER BY created_at, id`, change.KindParkedRelease, s.Cfg.Chain)
	if err != nil {
		return err
	}
	for mrows.Next() {
		var id string
		if err := mrows.Scan(&id); err != nil {
			mrows.Close()
			return err
		}
		marked = append(marked, id)
	}
	mrows.Close()
	if err := mrows.Err(); err != nil {
		return err
	}
	for _, id := range marked {
		c, err := s.GetChange(ctx, id)
		if err != nil {
			return err
		}
		v, err := readVerdict(ctx, s.Pool, id)
		if err != nil {
			return err
		}
		if verr := s.checkVerdict(c, v); verr != nil {
			bad = append(bad, "change "+id+" (approved): "+verr.Error())
		}
	}
	n := len(rs) + len(marked)
	ck := Check{Name: "parked_verdicts", Asset: s.Cfg.Native, Ledger: fmt.Sprint(n), Chain: fmt.Sprint(n - len(bad)), OK: len(bad) == 0,
		Detail: fmt.Sprintf("%d parked resolutions and %d marked changes: each resolution matches its change and every zone verdict verifies", len(rs), len(marked))}
	if len(bad) > 0 {
		ck.Detail = fmt.Sprintf("%d of %d parked resolutions or marked changes fail (a resolution not backed by its verified change, or a verdict written without the zone's key, changed since, or under a kid no longer configured): %s",
			len(bad), n, strings.Join(firstN(bad, 10), "; "))
	}
	rep.add(ck)
	return nil
}

// checkResolutionRow checks one parked_resolutions row against its change and the zone's verdict: the reason it fails, or "".
func (s *Service) checkResolutionRow(ctx context.Context, r ParkedResolution) (string, error) {
	c, err := s.GetChange(ctx, r.ChangeID)
	if errors.Is(err, ErrNotFound) {
		return "the change does not exist", nil
	}
	if err != nil {
		return "", err
	}
	if c.Kind != change.KindParkedRelease {
		return "the change is a " + c.Kind + " change", nil
	}
	if c.Status != ChangeApplied {
		return "the change is " + c.Status + ", not applied", nil
	}
	p, err := change.ParseParkedRelease(c.Payload)
	if err != nil {
		return "the change's payload: " + err.Error(), nil
	}
	if p.OwnerKind != r.OwnerKind || p.OwnerID != r.OwnerID || p.Chain != r.Chain || p.Action != r.Action || p.Reason != r.Reason || !slices.Equal(p.Tracks, r.Tracks) {
		return "the row does not say what its change says", nil
	}
	v, err := readVerdict(ctx, s.Pool, r.ChangeID)
	if err != nil {
		return "", err
	}
	if v.zoneAt == nil {
		return "the change has no verified zone verdict", nil
	}
	if err := s.checkVerdict(c, v); err != nil {
		return "the zone verdict: " + err.Error(), nil
	}
	if v.at.After(c.ExpiresAt) {
		return "the zone verified it after its approval window", nil
	}
	return "", nil
}
