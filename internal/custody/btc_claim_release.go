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

	"github.com/ws4charlie/quorum-vault/internal/chain/btc"
	"github.com/ws4charlie/quorum-vault/internal/signjob"
)

// The release of outputs held as claimed by an anchored intent whose send settled (VB3b C3, docs/runbooks/btc-anchor-rule.md): an admin asks for the
// intent's release cancel (btc.BuildClaimRelease), the signing zone signs it and releases the intent's other claims as it does, and the core, once the
// signature is recorded, makes the held outputs available. The cancel is never broadcast: it spends the anchor the settled send spent.

type btcClaimReleaser interface {
	BuildClaimRelease(ctx context.Context, tx pgx.Tx, intentID string) (btc.ClaimRelease, error)
	ReleaseClaimed(ctx context.Context, tx pgx.Tx, intentID string) ([]string, error)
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
	err := InTx(ctx, s.Pool, func(tx pgx.Tx) error {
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
