package custody

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ws4charlie/quorum-vault/internal/ceremony"
)

// dkg_authorization changes (V13a). The core stores the party admins' signatures and counts them; it never contacts a party. See internal/ceremony.

// DKGSettings is what the core is told about the party admins and the ceremony.
type DKGSettings struct {
	// AdminKeys is the admin set the parties are configured with (their admin_keys), 32-byte Ed25519 public keys. Empty: the feature is off. The core's copy is for the people's sake
	// (it refuses a signature of an unknown key at once and counts M); the runner and the parties each check against their own configuration.
	AdminKeys [][]byte
	Threshold int    // admin_threshold: how many distinct admin keys must sign
	Domain    string // admin_domain, signed into every request
	// MaxWindow is the longest request window the core makes (the parties refuse a longer one: admin_max_validity_seconds, default 1 hour).
	MaxWindow time.Duration
	// Identities maps an admin key (hex) to the person it belongs to (the token sub), so a requester cannot sign their own request. Admin keys are bare public keys: a key that
	// is not listed here belongs to nobody the core knows, and then requester exclusion cannot apply to it (the parties do not exclude the requester either).
	Identities map[string]string
}

// Enabled reports whether the feature is configured.
func (d DKGSettings) Enabled() bool { return len(d.AdminKeys) > 0 && d.Threshold >= 1 }

// ErrDKGWindow is a signature that came after the request's own validity window: the parties would refuse the file.
var ErrDKGWindow = errors.New("custody: the request window of this change has passed: make a new change")

// ErrDKGOff is the answer when no admin set is configured.
var ErrDKGOff = errors.New("custody: party-admin signatures are not configured on this core")

// AddPartySignature records one party admin's Ed25519 signature over the request message of a dkg_authorization change. The core checks what it can for the people's sake (the kind, the
// change still pending, the request window, a configured key, the signature itself, duplicates, the requester) and is otherwise untrusted: the runner verifies everything again and
// the parties decide. When M distinct configured keys have signed the change is `approved`. A key that already signed is not counted twice (the call answers as if it were new).
func (s *Service) AddPartySignature(ctx context.Context, id string, pub, sig []byte) (Change, error) {
	d := s.ChangeCfg.DKG
	if !d.Enabled() {
		return Change{}, ErrDKGOff
	}
	if len(pub) != ed25519.PublicKeySize || len(sig) != ed25519.SignatureSize {
		return Change{}, fmt.Errorf("%w: admin_pubkey is %d bytes and signature %d bytes of hex", ErrInvalid, ed25519.PublicKeySize, ed25519.SignatureSize)
	}
	known := false
	for _, k := range d.AdminKeys {
		known = known || string(k) == string(pub)
	}
	if !known {
		return Change{}, fmt.Errorf("%w: %x... is not one of the configured party admin keys", ErrInvalid, pub[:4])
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
		if c.Kind != ceremony.ChangeKind {
			return fmt.Errorf("%w: change %s is not a dkg_authorization change", ErrInvalid, id)
		}
		if who := d.Identities[hex.EncodeToString(pub)]; who != "" && who == c.RequestedBy {
			return ErrSelfApproval
		}
		if late, err = s.expireIfLate(ctx, tx, &c); err != nil || late {
			out = c
			return err
		}
		if c.Status != ChangePending {
			return ErrChangeNotPending
		}
		p, err := ceremony.ParsePayload(c.Payload)
		if err != nil {
			return err
		}
		if s.Now().Unix() > p.ExpiresUnix {
			return ErrDKGWindow
		}
		msg, err := ceremony.Message(p)
		if err != nil {
			return err
		}
		if !ed25519.Verify(pub, msg, sig) {
			return fmt.Errorf("%w: the signature does not verify for the request of this change (sign the bytes `qv-party-admin sign` signs for it)", ErrInvalid)
		}
		actor := ceremony.ActorPrefix + hex.EncodeToString(pub)
		for _, a := range c.Approvals {
			if a.Actor == actor {
				return nil // counted once
			}
		}
		c.Approvals = append(c.Approvals, ChangeApproval{Actor: actor, Scheme: ceremony.SchemeParty, Signature: sig, At: s.Now().UTC().Truncate(time.Second)})
		n := len(ceremony.SignaturesOf(mustJSON(c.Approvals)))
		if n >= s.ChangeApprovalsRequiredFor(c.Kind) {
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
		if err := auditEvent(ctx, tx, id, "change.party_signature", map[string]any{"actor": actor, "change": id, "signatures": n, "required": s.ChangeApprovalsRequiredFor(c.Kind)}); err != nil {
			return err
		}
		if c.Status == ChangeApproved {
			return auditEvent(ctx, tx, id, "change.approved", map[string]any{"actor": actor, "change": id, "approvals": n, "hash": hex.EncodeToString(c.Hash[:])})
		}
		return nil
	})
	if err == nil && late {
		return out, ErrChangeExpired
	}
	return out, err
}

func mustJSON(v any) []byte { b, _ := json.Marshal(v); return b }

// DKGOutcome is what the ceremony runner recorded for a change.
type DKGOutcome struct {
	Status      string
	AppliedAt   *time.Time
	Result      json.RawMessage // the public result: keyset, public key, generation, addresses
	Error       string          // the runner's refusal or the ceremony's failure
	ExpiresUnix int64           // the end of the request window
}

// DKGOutcomeOf reads the runner's marker of a dkg_authorization change (the worker's flow polls it).
func (s *Service) DKGOutcomeOf(ctx context.Context, id string) (DKGOutcome, error) {
	var o DKGOutcome
	var res []byte
	var apErr *string
	var exp *int64
	err := s.Pool.QueryRow(ctx, `SELECT status, zone_applied_at, zone_result, apply_error, (payload ->> 'expires_unix')::bigint FROM change_requests WHERE id = $1 AND kind = 'dkg_authorization'`, id).
		Scan(&o.Status, &o.AppliedAt, &res, &apErr, &exp)
	if isNoRows(err) {
		return o, fmt.Errorf("%w: dkg change %s", ErrNotFound, id)
	}
	if err != nil {
		return o, err
	}
	o.Result = res
	if apErr != nil {
		o.Error = *apErr
	}
	if exp != nil {
		o.ExpiresUnix = *exp
	}
	return o, nil
}

// MarkDKGChangeApplied moves an approved dkg_authorization change to `applied` once the runner has marked it (the database refuses it before: only the runner's marker, which
// carries the result the parties made, allows it). It writes the business-side audit event once. ErrNotYet when the runner has not marked it.
func (s *Service) MarkDKGChangeApplied(ctx context.Context, id string) error {
	return InTx(ctx, s.Pool, func(tx pgx.Tx) error {
		c, err := s.lockChange(ctx, tx, id)
		if err != nil {
			return err
		}
		if c.Kind != ceremony.ChangeKind {
			return fmt.Errorf("%w: change %s is not a dkg_authorization change", ErrInvalid, id)
		}
		if c.Status == ChangeApplied {
			return nil
		}
		var marked bool
		if err := tx.QueryRow(ctx, `SELECT zone_applied_at IS NOT NULL AND zone_result IS NOT NULL FROM change_requests WHERE id = $1`, id).Scan(&marked); err != nil {
			return err
		}
		if c.Status != ChangeApproved || !marked {
			return ErrNotYet
		}
		if _, err := tx.Exec(ctx, `UPDATE change_requests SET status = 'applied', updated_at = now() WHERE id = $1`, id); err != nil {
			return err
		}
		return auditOnce(ctx, tx, id, id, "console.change.applied", map[string]any{"actor": "system", "change": id, "kind": c.Kind, "hash": hex.EncodeToString(c.Hash[:])})
	})
}

// ---- the route ----

type partySignatureBody struct {
	AdminPubkey string `json:"admin_pubkey"` // hex, 32 bytes
	Signature   string `json:"signature"`    // hex, 64 bytes: what `qv-party-admin sign` produced for the request of this change
}

// changePartySignature is POST /v2/changes/{id}/party-signatures: an operator uploads a party admin's signature (made offline). The caller needs no key: the signature is
// the admin's, and the core only stores it.
func (a *API) changePartySignature(w http.ResponseWriter, r *http.Request) {
	if !a.changeOrgOK(w, r) {
		return
	}
	var body partySignatureBody
	if err := decode(r, &body); err != nil {
		a.failChange(w, err)
		return
	}
	pub, e1 := hex.DecodeString(body.AdminPubkey)
	sig, e2 := hex.DecodeString(body.Signature)
	if e1 != nil || e2 != nil {
		a.failChange(w, fmt.Errorf("%w: admin_pubkey and signature must be hex", ErrInvalid))
		return
	}
	c, err := a.svc.AddPartySignature(r.Context(), r.PathValue("id"), pub, sig)
	switch {
	case errors.Is(err, ErrDKGOff):
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "party_signatures_off", "message": "party-admin signatures are not configured on this core"})
		return
	case errors.Is(err, ErrDKGWindow):
		writeJSON(w, http.StatusConflict, map[string]string{"error": "request_window_passed", "message": err.Error()})
		return
	case err != nil:
		a.failChange(w, err)
		return
	}
	n := len(ceremony.SignaturesOf(mustJSON(c.Approvals)))
	writeJSON(w, http.StatusOK, map[string]any{"change": c.ID, "status": c.EffectiveStatus(a.svc.Now()), "signatures": n, "signatures_required": a.svc.ChangeApprovalsRequiredFor(c.Kind)})
}

// changePartyRequest is GET /v2/changes/{id}/party-request: the unsigned v2 request file of a dkg_authorization change, the file `qv-party-admin request` would have written. The
// admins sign it offline (`qv-party-admin sign -key admin.key -in req.json`) and upload their signatures (POST .../party-signatures). It holds no secret.
func (a *API) changePartyRequest(w http.ResponseWriter, r *http.Request) {
	if !a.changeOrgOK(w, r) {
		return
	}
	c, err := a.svc.GetChange(r.Context(), r.PathValue("id"))
	if err != nil {
		a.failChange(w, err)
		return
	}
	if c.Kind != ceremony.ChangeKind {
		a.failChange(w, fmt.Errorf("%w: change %s is not a dkg_authorization change", ErrInvalid, c.ID))
		return
	}
	p, err := ceremony.ParsePayload(c.Payload)
	if err != nil {
		a.failChange(w, err)
		return
	}
	req, err := ceremony.RequestOf(p)
	if err != nil {
		a.failChange(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(req.JSON())
}
