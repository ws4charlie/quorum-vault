package custody

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ws4charlie/quorum-vault/internal/signjob"
)

// PC1-fix1a: the renewal of a refused cancel under a parked resolution. Only ParkedResolve calls it; EnqueueCancel and cancelAttempt (and so every released
// workflow) are unchanged.
//
// A renewal never builds a new transaction: it enqueues the SAME payload again, job by job, under a new attempt of its own sub-track of the owner's cancel
// track ("<cancel track>:n<k>:a1", so driveTx's retry ":a2" and replacements ":r<n>" of the renewal stay inside it). No new digest, no higher fee per
// renewal (each raise would climb to the fee cap and end in ErrCannotBump); the normal bump of the cancel track raises the fee once it is signed. No
// btc_attempts row is added: the row the first build wrote has the same txid.
//
// Which intent the renewal carries is read from every job of every attempt of the cancel track:
//   - case b: an attempt with any job past the gateway (signer_refused, failed, or done) holds the zone's claims under its intent. The renewal carries that
//     attempt's intent bytes unchanged. For the gateway the digest is already reserved for that intent: the replay returns the prior reservation, which has
//     no signature, and after SignTimeout it is touched and signed again (no fee check, not counted again). The cosigner that refused recorded nothing, so
//     for it this is the intent as new; it still holds the claims of the owner's send, or none, so strictCancel (or CosignerFreeCancel) passes.
//   - case a: no job of any attempt got past the gateway. Nothing is reserved for the old intent, and a new intent is the only one the gateway takes (a
//     known intent keeps its hash). The renewal carries the newest attempt's intent with ID = the new attempt and NotAfter = now + CancelWindow.
//
// When (PC1-fix2): every start of ParkedResolve makes one real try (first), whatever the old refusal was; within a run the loop renews by itself only the
// keyset lag past not_after and signing that failed twice, every rejected job's reason being one (RenewableCancelRefusal). On EVM the drain hand-over
// (handOverUnsigned, handedOverBefore) is checked before every renewal.
//
// A cancel's not_after is read only by keysetLag (the successor not active in this guard yet), so there is no dead end after it: once the successor is
// active in the gateway and every cosigner, an expired intent is still admitted; while it is not, an expired one is refused at once and can be renewed
// again.
//
// Safety: every version of the payment and every cancel spends the anchor (for a non-anchored owner, the same inputs), so at most one of them confirms,
// whatever was signed. The renewal does not rely on "no signature exists".

// ResolutionCancel is what EnqueueResolutionCancel decided.
type ResolutionCancel struct {
	Job     string // the attempt to drive (with driveTx on Track); empty when Wait or Final
	Track   string
	Case    string // "follow", "a" or "b"
	Wait    bool   // a job of the cancel track is still with the gateway: look again later, renew nothing
	Final   string // the refusal cannot be renewed: why
	NoTrack bool   // first try only: the cancel track has no job yet (or the chain is Solana): use EnqueueCancel
	Handed  bool   // EVM: the nonce was handed over to the drain (or was before): nothing to free, as EnqueueCancel answers ""
	Expired bool   // the automatic renewal is over (ResolutionRenewCap after the resolution started); Final is the last refusal
}

// ResolutionRenewCap is how long after a resolution started its automatic renewals (the lag, signing failed twice) go on (PC1-fix3a). Then it ends
// expired: the open resolution would otherwise block the owner (one open resolution per owner) for ever. The start's one real try is always allowed, and
// a new proposal starts a new cap.
const ResolutionRenewCap = 72 * time.Hour

// Renewal cases.
const (
	RenewFollow = "follow"
	RenewA      = "a"
	RenewB      = "b"
)

var (
	jobInputSuffix = regexp.MustCompile(`\.[0-9]+$`)
	attemptSuffix  = regexp.MustCompile(`:[ar][0-9]+$`)
	subTrackNum    = regexp.MustCompile(`:n([0-9]+):[ar][0-9]+$`)
)

// RenewableCancelRefusal says whether the resolution renews a refused cancel by itself (PC1-fix2): only the keyset lag (keysetLag: a compromised
// generation's successor not active in some guard yet, past the intent's not_after; the only expiry a cancel gets) and signing that failed twice clear by
// waiting. Every other refusal, keyset_state ones included ("claimed by a drain", "retired", "no successor named", the shape), would be refused again: the
// resolution ends refused, the operator fixes the cause and proposes again, and that start makes a real new try (EnqueueResolutionCancel with first).
func RenewableCancelRefusal(reason string) bool {
	return strings.Contains(reason, "and the intent has expired") || strings.HasPrefix(reason, "signing failed twice")
}

type renewAttempt struct {
	id, track                string
	n                        int // jobs
	done, inflight, rejected int
	failed, pastGateway      int
	why                      string   // the first refusal (or failure) reason
	whys                     []string // every refusal and failure reason
}

// EnqueueResolutionCancel follows, waits for, or renews the owner's cancel under a parked resolution (see above). first is the start of a ParkedResolve
// run (PC1-fix2): one real try whatever the old refusal was (the operator fixed the cause and proposed again), so a cancel track never reaches a dead end;
// without first (the renewal loop) only a refusal every rejected job of which is the lag (RenewableCancelRefusal) is renewed.
func (s *Service) EnqueueResolutionCancel(ctx context.Context, o Owner, first bool) (ResolutionCancel, error) {
	var out ResolutionCancel
	err := InTx(ctx, s.Pool, func(tx pgx.Tx) error {
		var err error
		out, err = s.resolutionCancelTx(ctx, tx, o, first)
		return err
	})
	return out, err
}

func (s *Service) resolutionCancelTx(ctx context.Context, tx pgx.Tx, o Owner, first bool) (ResolutionCancel, error) {
	t := CancelTrack(o)
	rows, err := tx.Query(ctx, `SELECT id, status, COALESCE(reject_reason, '') FROM sign_jobs WHERE starts_with(id, $1) ORDER BY created_at, id FOR UPDATE`, string(t)+":")
	if err != nil {
		return ResolutionCancel{}, err
	}
	var order []string
	byID := map[string]*renewAttempt{}
	maxSub := 1
	for rows.Next() {
		var id, st, why string
		if err := rows.Scan(&id, &st, &why); err != nil {
			rows.Close()
			return ResolutionCancel{}, err
		}
		aid := jobInputSuffix.ReplaceAllString(id, "")
		a := byID[aid]
		if a == nil {
			a = &renewAttempt{id: aid, track: attemptSuffix.ReplaceAllString(aid, "")}
			byID[aid] = a
			order = append(order, aid)
			if m := subTrackNum.FindStringSubmatch(aid); m != nil {
				if k, _ := strconv.Atoi(m[1]); k > maxSub {
					maxSub = k
				}
			}
		}
		a.n++
		switch {
		case st == signjob.StatusDone:
			a.done++
			a.pastGateway++
		case st == signjob.StatusFailed:
			a.failed++
			a.pastGateway++ // the gateway reserved it and keeps the reservation
		case st == signjob.StatusRejected:
			a.rejected++
			if strings.HasPrefix(why, "signer_refused") {
				a.pastGateway++
			}
		default: // pending, signing
			a.inflight++
		}
		if st == signjob.StatusRejected || st == signjob.StatusFailed {
			if a.why == "" {
				a.why = why
			}
			if st == signjob.StatusFailed {
				why = "signing failed twice: " + why // a failure counts as the lag once today's retry is exhausted (only then is it renewed)
			}
			a.whys = append(a.whys, why)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return ResolutionCancel{}, err
	}
	if len(order) == 0 {
		if first {
			return ResolutionCancel{NoTrack: true}, nil
		}
		return ResolutionCancel{}, fmt.Errorf("custody: %s %s has no cancel attempt to renew", o.Kind, o.ID)
	}
	if first && s.Cfg.Family == FamilySOL {
		return ResolutionCancel{NoTrack: true}, nil // Solana: EnqueueCancel's own rules, as before (its cancels are never renewed)
	}
	// an attempt with ALL inputs signed is followed, never renewed
	for i := len(order) - 1; i >= 0; i-- {
		if a := byID[order[i]]; a.done == a.n {
			return ResolutionCancel{Job: a.id, Track: a.track, Case: RenewFollow}, nil
		}
	}
	// the newest attempt that a retry did not supersede (":a1" failed, ":a2" is its copy)
	var newest *renewAttempt
	for i := len(order) - 1; i >= 0; i-- {
		a := byID[order[i]]
		if strings.HasSuffix(a.id, ":a1") && byID[strings.TrimSuffix(a.id, ":a1")+":a2"] != nil {
			continue
		}
		newest = a
		break
	}
	switch {
	case newest.inflight > 0 && newest.rejected == 0:
		return ResolutionCancel{Job: newest.id, Track: newest.track, Case: RenewFollow}, nil // still being signed: follow it
	case newest.failed > 0 && newest.rejected == 0 && newest.inflight == 0 && strings.HasSuffix(newest.id, ":a1"):
		return ResolutionCancel{Job: newest.id, Track: newest.track, Case: RenewFollow}, nil // today's retry of a failed job (driveTx) comes first
	}
	for _, id := range order {
		if byID[id].inflight > 0 {
			return ResolutionCancel{Wait: true}, nil // a job is still with the gateway: nothing is renewed until every job is decided
		}
	}
	if s.Cfg.Family == FamilySOL {
		return ResolutionCancel{Final: "a Solana cancel is not renewed (its nonce account rules): " + newest.why}, nil
	}
	// EVM: a nonce whose attempts can no longer be signed is handed over to the drain (or was before): nothing to free, as EnqueueCancel answers. Checked
	// before every renewal, so a cancel is never asked for a nonce the drain owns ("claimed by a drain").
	if s.evmFamily() {
		if ok, err := s.handOverUnsigned(ctx, tx, o); err != nil || ok {
			return ResolutionCancel{Handed: ok}, err
		}
		if ok, err := s.handedOverBefore(ctx, tx, o); err != nil || ok {
			return ResolutionCancel{Handed: ok}, err
		}
	}
	// within a run (not its first try) only the lag is renewed, every refused job's reason being it; checked after the hand-over (PC1-fix3), so a nonce
	// the drain took ends "nothing to free", not refused
	if !first {
		for _, why := range newest.whys {
			if !RenewableCancelRefusal(why) {
				return ResolutionCancel{Final: why}, nil
			}
		}
	}

	// the cap on the automatic renewal, checked where a renewal would be enqueued, in this transaction: never while a job is with the gateway, and never
	// for a fully signed attempt (both followed above)
	if !first {
		var started time.Time
		err := tx.QueryRow(ctx, `SELECT created_at FROM parked_resolutions WHERE chain = $1 AND owner_kind = $2 AND owner_id = $3 AND status = 'open'`,
			s.Cfg.Chain, o.Kind, o.ID).Scan(&started)
		if err != nil && !isNoRows(err) {
			return ResolutionCancel{}, err
		}
		if err == nil && s.Now().Sub(started) >= ResolutionRenewCap {
			return ResolutionCancel{Expired: true, Final: newest.why}, nil
		}
	}
	var src *renewAttempt
	for _, id := range order {
		if byID[id].pastGateway > 0 {
			src = byID[id]
			break
		}
	}
	c := RenewB
	if src == nil {
		src, c = newest, RenewA
	}
	jobs, err := jobGroup(ctx, tx, src.id)
	if err != nil {
		return ResolutionCancel{}, err
	}
	sub := Track(string(t) + ":n" + strconv.Itoa(maxSub+1))
	id := sub.FirstJob()
	intent := jobs[0].Intent
	if c == RenewA {
		var in signjob.Intent
		if err := json.Unmarshal(intent, &in); err != nil {
			return ResolutionCancel{}, err
		}
		in.ID, in.NotAfter = id, s.Now().Add(CancelWindow).Unix()
		if intent, err = json.Marshal(in); err != nil {
			return ResolutionCancel{}, err
		}
	}
	for i, j := range jobs {
		j.ID, j.Intent = JobAt(id, i), intent
		if err := signjob.Enqueue(ctx, tx, j); err != nil {
			return ResolutionCancel{}, err
		}
	}
	return ResolutionCancel{Job: id, Track: string(sub), Case: c}, nil
}
