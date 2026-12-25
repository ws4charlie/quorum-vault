package custody

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/ws4charlie/quorum-vault/internal/ceremony"
	"github.com/ws4charlie/quorum-vault/internal/change"
	"github.com/ws4charlie/quorum-vault/internal/shardrec"
	"github.com/ws4charlie/quorum-vault/internal/signjob"
)

// Change requests (migration 0044, internal/change): a proposal that other people approve with the same approval machinery as withdrawals. V6 stores the
// proposal and the approvals; nothing applies a change yet.
//
// What the core checks and what it does not. As for withdrawals, the core cannot verify an approval: approver keys live only in the signing zone, so the
// core checks the shape of an assertion, refuses the requester (ErrSelfApproval), refuses a late or settled change, and counts distinct approvers. The signing zone
// (the applier, from V9 on) verifies every approval over the change's hash against its own approver registry and refuses a requester again, because the requester
// is inside the signed bytes. "approved" here therefore means "enough approvals were recorded", never "verified".

var (
	// ErrChangeExpired is returned when a change is approved or rejected after its expiry.
	ErrChangeExpired = errors.New("custody: the change request has expired")
	// ErrChangeNotPending is returned for a change that is no longer awaiting approval.
	ErrChangeNotPending = errors.New("custody: the change request is no longer awaiting approval")
	// ErrChangeApproved is returned when a change that the operators have approved (or the zone has applied) is withdrawn: it can no longer be.
	ErrChangeApproved = errors.New("custody: the change request is already approved, so it can no longer be withdrawn")
	// ErrNotRequester is returned when someone other than the requester withdraws a change.
	ErrNotRequester = errors.New("custody: only the person who requested the change can withdraw it")
	// ErrGateChangeSuperseded is returned when a pending gate_setting change is approved while the gateway already reports its version, or a newer one, in force
	// (a setting applied outside the console after the change was proposed, as qv-approvers gate-apply does). The zone would refuse it as stale after the operators
	// signed it, so it is withdrawn instead (cancelled, audit change.cancelled with reason superseded) and takes no approval. Propose a new change.
	ErrGateChangeSuperseded = errors.New("custody: the signing zone already holds this gate setting version or a newer one, so the change was withdrawn; propose a new one")
)

// Change statuses as stored (change_requests.status). "expired" is also derived at read time (Change.EffectiveStatus).
const (
	ChangePending   = "pending"
	ChangeApproved  = "approved"
	ChangeApplied   = "applied"
	ChangeRejected  = "rejected"
	ChangeExpired   = "expired"
	ChangeCancelled = "cancelled"
)

// MaxRejectReason is the longest reason of a rejection, in characters.
const MaxRejectReason = 256

// DefaultChangeTTL is how long a change may be approved when no TTL is set.
const DefaultChangeTTL = 24 * time.Hour

// ChangeSettings is what the core is told about change requests.
type ChangeSettings struct {
	Org        string        // the org of this Vault (console.org): every change carries it
	Production bool          // the registry refuses dev-only kinds (noop)
	TTL        time.Duration // how long a change can be approved; whole seconds, at least one minute; 0: DefaultChangeTTL
	// GateSettingApprovals is how many approvals a gate_setting change needs before it is `approved`: the zone's min_operators (config operators.min_operators of
	// the gateway and the cosigners). They approve as zone OPERATORS, not as the approvers of withdrawals, so the withdrawal tiers do not apply. 0: 2. A change
	// approved with fewer than the zone's minimum would be refused by the zone for good, so this must not be lower than it.
	GateSettingApprovals int
	// DKG is the party admin set and the ceremony settings for dkg_authorization changes (dkgchange.go).
	DKG DKGSettings
}

// ChangeApproval is one approval of a change. Scheme is "ed25519" or "webauthn". The assertion is stored for the zone and never shown by the console.
type ChangeApproval struct {
	Actor     string                     `json:"actor"`
	At        time.Time                  `json:"at"`
	Scheme    string                     `json:"scheme"`
	Signature []byte                     `json:"signature,omitempty"`
	WebAuthn  *signjob.WebAuthnAssertion `json:"webauthn,omitempty"`
}

// Change is a row of change_requests.
type Change struct {
	ID          string
	Org         string
	Kind        string
	Payload     json.RawMessage
	Canonical   []byte
	Hash        [32]byte
	RequestedBy string
	Status      string // as stored
	CreatedAt   time.Time
	ExpiresAt   time.Time
	Approvals   []ChangeApproval
}

// EffectiveStatus is the status as the world sees it: a pending change at or past its expiry is "expired", whatever the row says (nothing needs to sweep).
func (c Change) EffectiveStatus(now time.Time) string {
	if c.Status == ChangePending && !now.Before(c.ExpiresAt) {
		return ChangeExpired
	}
	return c.Status
}

const changeCols = `id::text, org, kind, payload, canonical, hash, requested_by, status, created_at, expires_at, approvals`

func scanChange(row pgx.Row) (Change, error) {
	var c Change
	var h, ap []byte
	var p []byte
	if err := row.Scan(&c.ID, &c.Org, &c.Kind, &p, &c.Canonical, &h, &c.RequestedBy, &c.Status, &c.CreatedAt, &c.ExpiresAt, &ap); err != nil {
		return c, err
	}
	c.Payload = json.RawMessage(p)
	c.CreatedAt, c.ExpiresAt = c.CreatedAt.UTC(), c.ExpiresAt.UTC()
	if len(h) != 32 {
		return c, errors.New("custody: change hash is not 32 bytes")
	}
	copy(c.Hash[:], h)
	if err := json.Unmarshal(ap, &c.Approvals); err != nil {
		return c, err
	}
	return c, nil
}

// changeTTLFor is the approval window of a change of the kind.
func (s *Service) changeTTLFor(kind string) time.Duration {
	if kind == change.KindParkedRelease {
		return ParkedReleaseTTL
	}
	return s.changeTTL()
}

func (s *Service) changeTTL() time.Duration {
	if s.ChangeCfg.TTL >= time.Minute {
		return s.ChangeCfg.TTL.Truncate(time.Second)
	}
	return DefaultChangeTTL
}

// ChangeRegistry is the kinds this Vault allows.
func (s *Service) ChangeRegistry() change.Registry { return change.NewRegistry(s.ChangeCfg.Production) }

// ChangeApprovalsRequired is the quorum of a change: the strictest approval rule a withdrawal can face, that is the largest `approvals` of any tier of any
// asset in the configuration (Config.Required is per asset and amount; a change has neither). Two when no tier is configured.
func (s *Service) ChangeApprovalsRequired() int {
	n := 0
	if s != nil && s.Cfg != nil {
		for _, tiers := range s.Cfg.Tiers {
			for _, t := range tiers {
				n = max(n, t.Approvals)
			}
		}
	}
	if n < 1 {
		return 2
	}
	return n
}

// ChangeApprovalsRequiredFor is the quorum of a change of the kind: the zone operators' minimum for a gate_setting change, that plus the withdrawal approvers' quorum for a shard_activation, at least
// two for a btc_writeoff or a parked_release, else ChangeApprovalsRequired.
func (s *Service) ChangeApprovalsRequiredFor(kind string) int {
	if kind == "gate_setting" {
		return max(s.ChangeCfg.GateSettingApprovals, 2)
	}
	if kind == "shard_activation" { // the zone's operators AND the approvers of withdrawals: two quorums of two sets of people, so the change is approved only with both
		return max(s.ChangeCfg.GateSettingApprovals, 2) + s.ChangeApprovalsRequired()
	}
	if kind == ceremony.ChangeKind { // party admins' signatures, not people's approvals: admin_threshold of the parties
		return max(s.ChangeCfg.DKG.Threshold, 1)
	}
	if kind == change.KindBTCWriteoff || kind == change.KindParkedRelease { // a loss booked, or a hold released, by the core itself: never fewer than two people besides the requester
		return max(s.ChangeApprovalsRequired(), 2)
	}
	return s.ChangeApprovalsRequired()
}

// ChangeRequest is a proposal.
type ChangeRequest struct {
	Kind           string
	Payload        []byte // JSON
	RequestedBy    string // the token's sub
	IdempotencyKey string
	// Guard, when set, runs first in the transaction that stores the change; an error rolls everything back. A caller whose proposal depends on something that can
	// change under it (a flow that may be cancelled) takes its lock there, so the check and the insert are one atomic step.
	Guard func(ctx context.Context, tx pgx.Tx) error
	// writeoff is set only by RequestBTCWriteoff (unexported: no other package can set it). CreateChange refuses a btc_writeoff without it, so the kind's
	// payload is always the one the core built from the record, behind the write-off route's rule (admin, a person, step-up) and its guard; the generic
	// routes (POST /console/v1/changes) cannot propose one with a payload of their own.
	writeoff bool
	// parked is set only by the parked route's proposal (PC1, parked.go): the same rule for parked_release, whose payload is the core's snapshot of the
	// parked owner. A parked_release expires after ParkedReleaseTTL, whatever the configured change TTL.
	parked bool
}

// ParkedReleaseTTL is the approval window of a parked_release change.
const ParkedReleaseTTL = 24 * time.Hour

// InvalidChange is a refusal of a proposal that names the field at fault ("kind" or "payload"). It unwraps to ErrInvalid.
type InvalidChange struct{ Field, Msg string }

func (e *InvalidChange) Error() string { return "custody: invalid request: " + e.Field + ": " + e.Msg }
func (e *InvalidChange) Unwrap() error { return ErrInvalid }

// CreateChange stores a proposal. The same requester and key with the same kind and payload return the stored change (created false); another body under the same
// key is ErrIdempotencyConflict. The change, its canonical bytes and its audit event are written in one transaction.
func (s *Service) CreateChange(ctx context.Context, r ChangeRequest) (Change, bool, error) {
	if r.IdempotencyKey == "" || len(r.IdempotencyKey) > 128 {
		return Change{}, false, &InvalidChange{"Idempotency-Key", "an Idempotency-Key of 1 to 128 characters is required"}
	}
	if s.ChangeCfg.Org == "" {
		return Change{}, false, errors.New("custody: change requests have no org configured")
	}
	if _, err := s.ChangeRegistry().Lookup(r.Kind); err != nil {
		return Change{}, false, &InvalidChange{"kind", err.Error()}
	}
	if r.Kind == change.KindBTCWriteoff && !r.writeoff {
		return Change{}, false, &InvalidChange{"kind", change.KindBTCWriteoff + " is requested only through POST /v2/btc/writeoffs (the core builds its payload)"}
	}
	if r.Kind == change.KindParkedRelease && !r.parked {
		return Change{}, false, &InvalidChange{"kind", change.KindParkedRelease + " is requested only through POST /v2/parked/{owner_kind}/{id}/{action} (the core builds its payload)"}
	}
	if _, err := s.ChangeRegistry().Validate(r.Kind, r.Payload); err != nil {
		return Change{}, false, &InvalidChange{"payload", err.Error()}
	}
	pj, err := change.CanonicalJSON(r.Payload)
	if err != nil {
		return Change{}, false, &InvalidChange{"payload", err.Error()}
	}
	rh := sha256.Sum256(append([]byte(r.Kind+"\x00"), pj...))
	var out Change
	created := false
	err = InTx(ctx, s.Pool, func(tx pgx.Tx) error {
		created = false
		if r.Guard != nil {
			if err := r.Guard(ctx, tx); err != nil {
				return err
			}
		}
		if r.Kind == shardrec.ChangeKind {
			// V14c: a shard record the core would refuse at registration is refused here, before the zone sees it (it would take a version and an index there for good). The check and the insert are
			// one step under the registry's lock: two proposals for the same DKG result or the same index cannot both pass (the second finds the first's committed change). A repeat of a request the
			// core already stored (same requester and key) is the idempotent answer, not checked again against its own earlier self.
			if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('qv-shard-registry'))`); err != nil {
				return err
			}
			var seen bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM change_requests WHERE requested_by = $1 AND idempotency_key = $2)`, r.RequestedBy, r.IdempotencyKey).Scan(&seen); err != nil {
				return err
			}
			if !seen {
				if err := s.checkShardProposalQ(ctx, tx, pj); err != nil {
					if errors.Is(err, ErrShardRefused) {
						return &InvalidChange{"payload", strings.TrimPrefix(err.Error(), ErrShardRefused.Error()+": ")}
					}
					return err
				}
			}
		}
		now := s.Now().UTC().Truncate(time.Second)
		h := change.Header{ID: uuid.NewString(), Org: s.ChangeCfg.Org, Kind: r.Kind, RequestedBy: r.RequestedBy, CreatedAt: now, ExpiresAt: now.Add(s.changeTTLFor(r.Kind))}
		canon, err := change.Canonical(h, pj)
		if err != nil {
			return err
		}
		hash := change.Hash(canon)
		// through change_propose (migration 0046), which inserts only a pending change whose row says what its canonical bytes say
		var inserted bool
		if err := tx.QueryRow(ctx, `SELECT change_propose($1::uuid, $2, $3, $4::jsonb, $5, $6, $7, $8, $9, $10, $11)`,
			h.ID, h.Org, h.Kind, string(pj), canon, hash[:], h.RequestedBy, h.CreatedAt, h.ExpiresAt, r.IdempotencyKey, rh[:]).Scan(&inserted); err != nil {
			return err
		}
		if !inserted { // the key was used before: the same request again, or another
			var prev []byte
			if err := tx.QueryRow(ctx, `SELECT request_hash FROM change_requests WHERE requested_by=$1 AND idempotency_key=$2`, r.RequestedBy, r.IdempotencyKey).Scan(&prev); err != nil {
				return err
			}
			if !bytes.Equal(prev, rh[:]) {
				return ErrIdempotencyConflict
			}
			out, err = scanChange(tx.QueryRow(ctx, `SELECT `+changeCols+` FROM change_requests WHERE requested_by=$1 AND idempotency_key=$2`, r.RequestedBy, r.IdempotencyKey))
			return err
		}
		created = true
		out, err = scanChange(tx.QueryRow(ctx, `SELECT `+changeCols+` FROM change_requests WHERE id=$1`, h.ID))
		if err != nil {
			return err
		}
		return auditEvent(ctx, tx, h.ID, "change.requested", map[string]any{"actor": r.RequestedBy, "change": h.ID, "kind": r.Kind, "org": h.Org,
			"hash": hex.EncodeToString(hash[:]), "expires_at": h.ExpiresAt.Unix()})
	})
	return out, created && err == nil, err
}

// GetChange reads one change. An id that is not a UUID is not found.
func (s *Service) GetChange(ctx context.Context, id string) (Change, error) {
	if _, err := uuid.Parse(id); err != nil {
		return Change{}, fmt.Errorf("%w: change %s", ErrNotFound, id)
	}
	c, err := scanChange(s.Pool.QueryRow(ctx, `SELECT `+changeCols+` FROM change_requests WHERE id=$1`, id))
	if isNoRows(err) {
		return c, fmt.Errorf("%w: change %s", ErrNotFound, id)
	}
	return c, err
}

// AddChangeApproval records an approval of a change (an Ed25519 signature or a WebAuthn assertion over its hash; the shape only, see above). Order of refusals:
// the requester (ErrSelfApproval), a change past its expiry (ErrChangeExpired; the row is marked expired and the audit event written), a settled change (ErrChangeNotPending). At the quorum the status becomes approved. It returns the change as stored.
func (s *Service) AddChangeApproval(ctx context.Context, id string, ap ChangeApproval) (Change, error) {
	if !ValidID(ap.Actor) {
		return Change{}, fmt.Errorf("%w: need an actor", ErrInvalid)
	}
	switch {
	case ap.WebAuthn != nil && len(ap.Signature) == 0:
		if err := checkAssertionShape(*ap.WebAuthn); err != nil {
			return Change{}, err
		}
		ap.Scheme = "webauthn"
	case ap.WebAuthn == nil && len(ap.Signature) == ed25519.SignatureSize:
		ap.Scheme = "ed25519"
	default:
		return Change{}, fmt.Errorf("%w: give exactly one of an Ed25519 signature of %d bytes or a WebAuthn assertion", ErrInvalid, ed25519.SignatureSize)
	}
	var out Change
	var late, superseded bool
	err := InTx(ctx, s.Pool, func(tx pgx.Tx) error {
		late, superseded = false, false
		c, err := s.lockChange(ctx, tx, id)
		if err != nil {
			return err
		}
		out = c
		if c.Kind == ceremony.ChangeKind {
			return fmt.Errorf("%w: a dkg_authorization change is approved by the party admins' signatures (POST /v2/changes/{id}/party-signatures), not by people's approvals", ErrInvalid)
		}
		if ap.Actor == c.RequestedBy {
			return ErrSelfApproval
		}
		if late, err = s.expireIfLate(ctx, tx, &c); err != nil || late {
			out = c
			return err
		}
		// a gate_setting change the zone has already passed is withdrawn here, before one more operator signs it: committed, then refused (as a late change is)
		if superseded, err = s.withdrawSupersededGateChange(ctx, tx, &c); err != nil || superseded {
			out = c
			return err
		}
		if c.Status == ChangeRejected || c.Status == ChangeCancelled { // a settled change takes no approval, not even a repeat of an earlier one
			return ErrChangeNotPending
		}
		replaced := false
		for i, a := range c.Approvals {
			if a.Actor == ap.Actor {
				if c.Status != ChangePending {
					return nil // after quorum a repeat changes nothing
				}
				// While pending an approver may replace their own approval (a bad first assertion must not poison the count): one entry per approver, same place.
				ap.At = s.Now().UTC().Truncate(time.Second)
				c.Approvals[i] = ap
				replaced = true
			}
		}
		if replaced {
			b, err := json.Marshal(c.Approvals)
			if err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `UPDATE change_requests SET approvals=$2::jsonb, updated_at=now() WHERE id=$1`, id, string(b)); err != nil {
				return err
			}
			out = c
			return auditEvent(ctx, tx, id, "change.approval_replaced", map[string]any{"actor": ap.Actor, "change": id, "scheme": ap.Scheme, "approvals": len(c.Approvals)})
		}
		if c.Status != ChangePending {
			return ErrChangeNotPending
		}
		ap.At = s.Now().UTC().Truncate(time.Second)
		c.Approvals = append(c.Approvals, ap)
		if len(c.Approvals) >= s.ChangeApprovalsRequiredFor(c.Kind) {
			c.Status = ChangeApproved
		}
		b, err := json.Marshal(c.Approvals)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE change_requests SET approvals=$2::jsonb, status=$3, updated_at=now() WHERE id=$1`, id, string(b), c.Status); err != nil {
			return err
		}
		out = c
		if err := auditEvent(ctx, tx, id, "change.approval", map[string]any{"actor": ap.Actor, "change": id, "scheme": ap.Scheme, "approvals": len(c.Approvals)}); err != nil {
			return err
		}
		if c.Status == ChangeApproved {
			return auditEvent(ctx, tx, id, "change.approved", map[string]any{"actor": ap.Actor, "change": id, "approvals": len(c.Approvals), "hash": hex.EncodeToString(c.Hash[:])})
		}
		return nil
	})
	if err == nil && late {
		return out, ErrChangeExpired
	}
	if err == nil && superseded {
		return out, ErrGateChangeSuperseded
	}
	return out, err
}

// RejectChange records that actor rejected a pending change, and why. The change moves to rejected for good.
func (s *Service) RejectChange(ctx context.Context, id, actor, reason string) (Change, error) {
	if !ValidID(actor) {
		return Change{}, fmt.Errorf("%w: need an actor", ErrInvalid)
	}
	if utf8.RuneCountInString(reason) > MaxRejectReason {
		return Change{}, fmt.Errorf("%w: reason is longer than %d characters", ErrInvalid, MaxRejectReason)
	}
	var out Change
	var late bool
	err := InTx(ctx, s.Pool, func(tx pgx.Tx) error {
		late = false
		c, err := s.lockChange(ctx, tx, id)
		if err != nil {
			return err
		}
		out = c
		if late, err = s.expireIfLate(ctx, tx, &c); err != nil || late {
			out = c
			return err
		}
		if c.Status != ChangePending {
			return ErrChangeNotPending
		}
		if _, err := tx.Exec(ctx, `UPDATE change_requests SET status='rejected', updated_at=now() WHERE id=$1`, id); err != nil {
			return err
		}
		c.Status = ChangeRejected
		out = c
		return auditEvent(ctx, tx, id, "change.rejected", map[string]any{"actor": actor, "change": id, "reason": reason})
	})
	if err == nil && late {
		return out, ErrChangeExpired
	}
	return out, err
}

func (s *Service) lockChange(ctx context.Context, tx pgx.Tx, id string) (Change, error) {
	if _, err := uuid.Parse(id); err != nil {
		return Change{}, fmt.Errorf("%w: change %s", ErrNotFound, id)
	}
	c, err := scanChange(tx.QueryRow(ctx, `SELECT `+changeCols+` FROM change_requests WHERE id=$1 FOR UPDATE`, id))
	if isNoRows(err) {
		return c, fmt.Errorf("%w: change %s", ErrNotFound, id)
	}
	return c, err
}

// expireIfLate marks a pending change that is past its expiry as expired, with its audit event, in the caller's transaction, and says so.
func (s *Service) expireIfLate(ctx context.Context, tx pgx.Tx, c *Change) (bool, error) {
	if c.EffectiveStatus(s.Now()) != ChangeExpired {
		return false, nil
	}
	if c.Status == ChangePending {
		if _, err := tx.Exec(ctx, `UPDATE change_requests SET status='expired', updated_at=now() WHERE id=$1 AND status='pending'`, c.ID); err != nil {
			return false, err
		}
		c.Status = ChangeExpired
		if err := auditEvent(ctx, tx, c.ID, "change.expired", map[string]any{"actor": "system", "change": c.ID}); err != nil {
			return false, err
		}
	}
	return true, nil
}

// cancelChangeIn withdraws a pending change in the caller's transaction: pending -> cancelled with its audit event (change.cancelled: change_id, flow_id when a
// flow withdraws it, requested_by, the actor). A pending change past its expiry becomes expired instead (as every other move does) and is left so. An approved or
// applied change is ErrChangeApproved (the operators' approvals exist, and the zone may be applying it); a rejected, expired or cancelled one is left as it is.
// It reports whether this call cancelled it, and whether the change was late (so it was marked expired here).
func (s *Service) cancelChangeIn(ctx context.Context, tx pgx.Tx, id, actor, flowID string) (did, late bool, err error) {
	c, err := s.lockChange(ctx, tx, id)
	if err != nil {
		return false, false, err
	}
	if late, err := s.expireIfLate(ctx, tx, &c); err != nil || late {
		return false, late, err
	}
	switch c.Status {
	case ChangePending:
	case ChangeApproved, ChangeApplied:
		return false, false, ErrChangeApproved
	default:
		return false, false, nil
	}
	if _, err := tx.Exec(ctx, `UPDATE change_requests SET status='cancelled', updated_at=now() WHERE id=$1 AND status='pending'`, id); err != nil {
		return false, false, err
	}
	ev := map[string]any{"actor": actor, "change": id, "change_id": id, "requested_by": c.RequestedBy}
	if flowID != "" {
		ev["flow_id"] = flowID
	}
	return true, false, auditEvent(ctx, tx, id, "change.cancelled", ev)
}

// WithdrawFlowChange is what cancelling a flow does to the change the flow proposed (found by the flow's key, requestedBy and key as the flow made them): in the
// flow's cancel transaction tx, a pending change is cancelled (see cancelChangeIn); no change yet (the flow had not proposed) is nothing to do.
func (s *Service) WithdrawFlowChange(ctx context.Context, tx pgx.Tx, requestedBy, key, flowID, actor string) error {
	var id string
	err := tx.QueryRow(ctx, `SELECT id::text FROM change_requests WHERE requested_by=$1 AND idempotency_key=$2`, requestedBy, key).Scan(&id)
	if isNoRows(err) {
		return nil
	}
	if err != nil {
		return err
	}
	_, _, err = s.cancelChangeIn(ctx, tx, id, actor, flowID)
	return err
}

// CancelChange withdraws a pending change at its requester's request (POST /console/v1/changes/{id}/cancel): anyone else is ErrNotRequester, a change that is
// not pending is ErrChangeNotPending (an approved one ErrChangeApproved). The change is returned as it is after the call.
func (s *Service) CancelChange(ctx context.Context, id, actor string) (Change, error) {
	if !ValidID(actor) {
		return Change{}, fmt.Errorf("%w: need an actor", ErrInvalid)
	}
	var out Change
	var notPending bool
	err := InTx(ctx, s.Pool, func(tx pgx.Tx) error {
		notPending = false
		c, err := s.lockChange(ctx, tx, id)
		if err != nil {
			return err
		}
		out = c
		if c.RequestedBy != actor {
			return ErrNotRequester
		}
		did, late, err := s.cancelChangeIn(ctx, tx, id, actor, "")
		if err != nil {
			return err
		}
		if late { // marked expired (with its audit event) in this transaction: commit that, then refuse
			out.Status = ChangeExpired
			notPending = true
			return nil
		}
		if !did {
			notPending = true
			return nil
		}
		out.Status = ChangeCancelled
		return nil
	})
	if err == nil && notPending {
		return out, ErrChangeNotPending
	}
	return out, err
}
