package custody

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/ws4charlie/quorum-vault/internal/chain"
	"github.com/ws4charlie/quorum-vault/internal/chain/btc"
	"github.com/ws4charlie/quorum-vault/internal/change"
	"github.com/ws4charlie/quorum-vault/internal/signjob"
)

// The release of outputs held as claimed by an anchored intent whose send settled (VB3b C3, docs/runbooks/btc-anchor-rule.md): an admin asks for the
// intent's release cancel (btc.BuildClaimRelease), the signing zone signs it and releases the intent's other claims as it does, and the core, once the
// signature is recorded, makes the held outputs available. The cancel is never broadcast: it spends the anchor the settled send spent.

type btcClaimReleaser interface {
	BuildClaimRelease(ctx context.Context, tx pgx.Tx, intentID string) (btc.ClaimRelease, error)
	ReleaseClaimed(ctx context.Context, tx pgx.Tx, intentID string) ([]string, error)
}

// btcAbandonReleaser builds the release cancel of an intent whose owner was abandoned (PC2 option C).
type btcAbandonReleaser interface {
	BuildAbandonRelease(ctx context.Context, tx pgx.Tx, intentID, ownerKind string, version []byte, consumed string) (btc.ClaimRelease, error)
}

// ClaimReleaseTrack is the track of an intent's release cancel. Its jobs are "<track>:a<n>": a refused or failed one is followed by the next. The zone
// intent's ID is the track, the same for every job, so a retry is the same cancel to the zone.
func ClaimReleaseTrack(intentID string) Track { return Track("claim-release:" + intentID) }

// ClaimRelease is the state of an intent's release: "pending" (the cancel is waiting for its signature: ask again), "released" (the outputs are
// available), or "refused" (the zone refused the last cancel: Reason says why; asking again builds the next).
type ClaimRelease struct {
	Intent   string   `json:"intent"`
	State    string   `json:"state"`
	Job      string   `json:"job,omitempty"`
	Outputs  []string `json:"outputs,omitempty"`
	Reason   string   `json:"reason,omitempty"`
	Released bool     `json:"-"`
}

// ReleaseBTCClaim asks for, follows, and finishes the release of the outputs held as claimed by the intent. The first call builds and enqueues the
// release cancel; a call after its signature is recorded makes the held outputs available. Each step is audited.
func (s *Service) ReleaseBTCClaim(ctx context.Context, intentID, actor, reason string) (ClaimRelease, error) {
	cr, ok := s.Chain.(btcClaimReleaser)
	if !ok {
		return ClaimRelease{}, fmt.Errorf("%w: chain %s holds no claimed outputs", ErrInvalid, s.Cfg.Chain)
	}
	if strings.TrimSpace(intentID) == "" || strings.TrimSpace(reason) == "" {
		return ClaimRelease{}, fmt.Errorf("%w: an intent and a reason are required", ErrInvalid)
	}
	t := ClaimReleaseTrack(intentID)
	out := ClaimRelease{Intent: intentID}
	// PC2 option C: S checked at depth on the node before the transaction (no row lock held during the node call); confirmed inside it
	checked, err := s.abandonReleaseCheck(ctx, s.Pool, intentID)
	if err != nil {
		return ClaimRelease{}, err
	}
	err = InTx(ctx, s.Pool, func(tx pgx.Tx) error {
		out = ClaimRelease{Intent: intentID}
		last, n, err := lastTrackJob(ctx, tx, t)
		if err != nil {
			return err
		}
		if last != nil {
			out.Job = last.ID
			switch last.Status {
			case signjob.StatusDone:
				// Signed: the zone released the intent's claims (the gateway as it stored this signature, each cosigner as it admitted the cancel).
				// PC2 option C: for an abandoned owner's intent, S is checked at depth again before anything becomes available.
				if err := s.abandonReleaseConfirm(ctx, tx, intentID, checked); err != nil {
					return err
				}
				if out.Outputs, err = cr.ReleaseClaimed(ctx, tx, intentID); err != nil {
					return err
				}
				out.State = "released"
				if len(out.Outputs) == 0 {
					return nil // released before
				}
				out.Released = true
				var zi signjob.Intent
				if err := json.Unmarshal(last.Intent, &zi); err != nil {
					return err
				}
				version := "release"
				if zi.ID != string(t) {
					version = "cancel_subset"
				}
				return auditEvent(ctx, tx, intentID, "btc_claims.released", map[string]any{"chain": s.Cfg.Chain, "by": actor, "reason": reason, "job": last.ID, "outputs": out.Outputs,
					"zone_intent": zi.ID, "version": version, "claims_released": out.Outputs})
			case signjob.StatusRejected, signjob.StatusFailed:
				// The next attempt is built below.
			default:
				out.State = "pending"
				return nil
			}
		}
		rel, err := cr.BuildClaimRelease(ctx, tx, intentID)
		if errors.Is(err, btc.ErrNoSettledVersion) {
			// PC2 option C: no version settled, but the intent's owner was abandoned: S consumed the anchor at depth (checked again here)
			if ab, ok, aerr := s.abandonedOwnerOfIntent(ctx, tx, intentID); aerr != nil {
				return aerr
			} else if ok {
				if err := s.abandonReleaseConfirm(ctx, tx, intentID, checked); err != nil {
					return err
				}
				ar, can := s.Chain.(btcAbandonReleaser)
				if !can {
					return fmt.Errorf("%w: chain %s cannot release an abandoned intent's claims", ErrInvalid, s.Cfg.Chain)
				}
				rel, err = ar.BuildAbandonRelease(ctx, tx, intentID, ab.kind, ab.version, ab.p.Proof.Consumed)
			}
		}
		switch {
		case errors.Is(err, btc.ErrNoSettledVersion):
			return fmt.Errorf("%w: intent %s has no settled anchored send: a release cancel is only for an intent whose payment settled", ErrNotPending, intentID)
		case errors.Is(err, btc.ErrNotDeepEnough):
			return fmt.Errorf("%w: intent %s: %v; ask again later", ErrNotPending, intentID, err)
		case errors.Is(err, btc.ErrNothingHeld):
			if last != nil {
				out.State, out.Reason = "refused", last.RejectReason
				return nil
			}
			return fmt.Errorf("%w: no output is held as claimed by intent %s", ErrNotFound, intentID)
		case err != nil:
			return err
		}
		zi := signjob.Intent{Kind: "cancel", ID: string(t), PartitionID: rel.PartitionID, Chain: s.Cfg.Chain, Asset: s.Cfg.Native, To: rel.To, Amount: "0"}
		version := "release"
		if rel.CancelVersion {
			// VB3b Z3: a cancel K of the intent holds its anchor in the zone. The release is a further version of K's own intent (the same intent,
			// so the same hash) spending the anchor alone; when it is signed the zone releases K's other claims as well as the intent's.
			k, err := cancelIntentOf(ctx, tx, Owner{Kind: rel.OwnerKind, ID: intentID})
			if err != nil {
				return err
			}
			if k.To != rel.To || k.PartitionID != rel.PartitionID {
				return fmt.Errorf("custody: intent %s: its cancel %s pays %s of %s, the release would pay %s of %s", intentID, k.ID, k.To, k.PartitionID, rel.To, rel.PartitionID)
			}
			zi, version = k, "cancel_subset"
		}
		ib, err := json.Marshal(zi)
		if err != nil {
			return err
		}
		id := string(t) + ":a" + strconv.Itoa(n+1) // the first is t.FirstJob()
		if err := EnqueueUnsigned(ctx, tx, id, rel.PartitionID, rel.Unsigned, ib, nil); err != nil {
			return err
		}
		out.State, out.Job, out.Outputs = "pending", id, rel.Held
		if last != nil {
			out.Reason = "the last cancel " + last.ID + " was " + last.Status + ": " + last.RejectReason
		}
		return auditEvent(ctx, tx, intentID, "btc_claims.release_requested", map[string]any{"chain": s.Cfg.Chain, "by": actor, "reason": reason, "job": id, "held": rel.Held,
			"zone_intent": zi.ID, "version": version, "txid": rel.TxID})
	})
	if err == nil && out.Released {
		slog.Info("btc claimed outputs released", "chain", s.Cfg.Chain, "intent", intentID, "outputs", out.Outputs, "by", actor)
	}
	return out, err
}

// cancelIntentOf is the zone intent of the owner's newest cancel job (its cancel track): the intent a further version of that cancel must carry.
func cancelIntentOf(ctx context.Context, tx pgx.Tx, o Owner) (signjob.Intent, error) {
	var raw []byte
	err := tx.QueryRow(ctx, `SELECT intent FROM sign_jobs WHERE starts_with(id, $1) ORDER BY created_at DESC, id DESC LIMIT 1`, string(CancelTrack(o))+":").Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return signjob.Intent{}, fmt.Errorf("custody: %s %s has a cancel attempt and no cancel sign job", o.Kind, o.ID)
	}
	if err != nil {
		return signjob.Intent{}, err
	}
	var i signjob.Intent
	return i, json.Unmarshal(raw, &i)
}

// lastTrackJob is the newest first job of an attempt of the track ("<track>:a<n>", not its other inputs' jobs), and n.
func lastTrackJob(ctx context.Context, tx pgx.Tx, t Track) (*signjob.Job, int, error) {
	rows, err := tx.Query(ctx, `SELECT id FROM sign_jobs WHERE starts_with(id, $1)`, string(t)+":a")
	if err != nil {
		return nil, 0, err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, 0, err
	}
	best, n := "", 0
	for _, id := range ids {
		k, err := strconv.Atoi(strings.TrimPrefix(id, string(t)+":a"))
		if err != nil || k <= n {
			continue // another input's job ("<attempt>.<i>"), or an older attempt
		}
		best, n = id, k
	}
	if best == "" {
		return nil, 0, nil
	}
	j, err := signjob.Get(ctx, tx, best)
	if err != nil {
		return nil, 0, err
	}
	return &j, n, nil
}

// abandoned is an ended abandon of the owner of an intent (PC2 option C).
type abandoned struct {
	kind, id, change string
	p                change.ParkedRelease
	version          []byte // one of the owner's anchored versions of the intent (a send-track job's payload)
}

// abandonedOwnerOfIntent finds the ended ("abandoned") resolution of the owner whose send track signed the intent.
func (s *Service) abandonedOwnerOfIntent(ctx context.Context, tx dbQuerier, intentID string) (abandoned, bool, error) {
	rows, err := tx.Query(ctx, `SELECT r.change_id::text, c.payload FROM parked_resolutions r JOIN change_requests c ON c.id = r.change_id
		WHERE r.chain = $1 AND r.status = 'abandoned' ORDER BY r.ended_at DESC`, s.Cfg.Chain)
	if err != nil {
		return abandoned{}, false, err
	}
	type row struct {
		id      string
		payload []byte
	}
	var rs []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.id, &r.payload); err != nil {
			rows.Close()
			return abandoned{}, false, err
		}
		rs = append(rs, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return abandoned{}, false, err
	}
	for _, r := range rs {
		p, err := change.ParseParkedRelease(r.payload)
		if err != nil || p.Action != change.ParkedActionAbandon || p.Proof == nil {
			continue
		}
		var v []byte
		err = tx.QueryRow(ctx, `SELECT payload FROM sign_jobs WHERE starts_with(id, $1) AND intent->>'ID' = $2 ORDER BY created_at LIMIT 1`,
			string(OwnerTrack(Owner{Kind: p.OwnerKind, ID: p.OwnerID}))+":", intentID).Scan(&v)
		if isNoRows(err) {
			continue
		}
		if err != nil {
			return abandoned{}, false, err
		}
		return abandoned{kind: p.OwnerKind, id: p.OwnerID, change: r.id, p: p, version: v}, true, nil
	}
	return abandoned{}, false, nil
}

// dbQuerier reads in a transaction or in the pool.
type dbQuerier interface {
	querier
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// abandonConcern is the abandoned owner of the intent when the release is concerned by an abandon (its owner was abandoned and no version of it
// settled); false otherwise. Database reads only.
func (s *Service) abandonConcern(ctx context.Context, q dbQuerier, intentID string) (abandoned, bool, error) {
	ab, ok, err := s.abandonedOwnerOfIntent(ctx, q, intentID)
	if err != nil || !ok {
		return abandoned{}, false, err
	}
	var settled bool
	if err := q.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM btc_attempts WHERE chain=$1 AND owner_kind=$2 AND owner_id=$3 AND settled_at IS NOT NULL)`,
		s.Cfg.Chain, ab.kind, ab.id).Scan(&settled); err != nil || settled {
		return abandoned{}, false, err
	}
	return ab, true, nil
}

// abandonReleaseCheck: when the intent's owner was abandoned and no version of it settled, S must still be the consumer at depth (B5: at the build of
// R/K' and again at ReleaseClaimed). Any failure refuses (a node that cannot answer: ask again later). An intent with a settled send is not concerned.
// It reads the node, so it runs BEFORE the release's database transaction (PC2-fix1b P3-6: no row lock is held during a node call); it returns the
// change of the abandon it checked ("" when not concerned), which abandonReleaseConfirm compares inside the transaction.
func (s *Service) abandonReleaseCheck(ctx context.Context, q dbQuerier, intentID string) (string, error) {
	ab, ok, err := s.abandonConcern(ctx, q, intentID)
	if err != nil || !ok {
		return "", err
	}
	o, err := s.loadParkedOwner(ctx, q, ab.kind, ab.id, false)
	if err != nil {
		return "", err
	}
	if _, _, _, err := s.recheckAbandon(ctx, q, o, ab.p); err != nil {
		var se *chain.AbandonOursError
		switch {
		case errors.As(err, &se):
			return "", fmt.Errorf("%w: intent %s: %v: the owner settles as its own transaction", ErrNotPending, intentID, err)
		case errors.Is(err, chain.ErrNodeUnavailable), errors.Is(err, chain.ErrAbandonWait):
			return "", fmt.Errorf("%w: intent %s: the abandon's S cannot be checked now (%v); ask again later", ErrNotPending, intentID, err)
		}
		return "", fmt.Errorf("%w: intent %s: the abandon's evidence no longer holds (%v): nothing is released", ErrNotPending, intentID, err)
	}
	return ab.change, nil
}

// abandonReleaseConfirm, inside the release's transaction: the abandon that concerns the intent is still the one checked before it (database reads only).
func (s *Service) abandonReleaseConfirm(ctx context.Context, tx pgx.Tx, intentID, checked string) error {
	ab, ok, err := s.abandonConcern(ctx, tx, intentID)
	if err != nil {
		return err
	}
	now := ""
	if ok {
		now = ab.change
	}
	if now != checked {
		return fmt.Errorf("%w: intent %s: the abandon that concerns it changed while S was checked (%q, now %q); ask again", ErrNotPending, intentID, checked, now)
	}
	return nil
}
