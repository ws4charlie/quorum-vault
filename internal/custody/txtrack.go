package custody

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ws4charlie/quorum-vault/internal/chain"
	"github.com/ws4charlie/quorum-vault/internal/signjob"
)

// Owner is the business object a transaction belongs to: a withdrawal or a
// sweep. The chain cell keys what it reserves for the owner (EVM: a nonce) by (Kind, ID).
type Owner struct {
	Kind        string // "withdrawal" | "sweep" | "to-cold" | "rebalance" | "consolidate"
	ID          string
	PartitionID string // partition whose key signs
}

// Track is the sign jobs of one purpose for an owner. The first attempt of a
// track is "<prefix>:a1"; a retry of a failed attempt is "<prefix>:a2"; fee-bumped
// replacements are "<prefix>:r1", "<prefix>:r2", ...
//
// An attempt is one transaction and has one sign job per signature it needs. The
// ID of an attempt is the ID of its first job, and the ID of input i > 0 is
// "<attempt>.<i>". A transaction with one signature (every EVM transaction)
// has the job IDs it always had.
type Track string

// JobAt is the ID of the sign job of input i of the attempt with ID attempt.
func JobAt(attempt string, i int) string {
	if i == 0 {
		return attempt
	}
	return attempt + "." + strconv.Itoa(i)
}

// OwnerTrack is the track of the owner's own transaction.
func OwnerTrack(o Owner) Track {
	switch o.Kind {
	case "withdrawal":
		return Track("wd:" + o.ID)
	case OwnerKindToCold:
		return Track("tocold:" + o.ID)
	case OwnerKindRebalance:
		return Track("rebal:" + o.ID)
	case OwnerKindDrain:
		return Track("drain:" + o.ID)
	case OwnerKindConsolidate:
		return Track("consol:" + o.ID)
	case OwnerKindBatch:
		return Track("batch:" + o.ID)
	}
	return Track("sweep:" + o.ID)
}

// CancelTrack is the track of the cancel that frees the owner's nonce.
func CancelTrack(o Owner) Track { return Track("cancel:" + o.Kind + ":" + o.ID) }

// CPFPTrack is the track of the CPFP child that pulls the owner's stuck send in. Its sign jobs are "<track>:r<n>", the n-th child or bump of the child;
// the intent's ID is the track itself, so every bump of the child is the same intent for the signing zone.
func CPFPTrack(o Owner) Track { return Track("cpfp:" + o.Kind + ":" + o.ID) }

// FirstJob is the ID of the track's first job.
func (t Track) FirstJob() string { return string(t) + ":a1" }

// Retry is the ID of the second attempt (same digest, after a failed job).
func (t Track) Retry() string { return string(t) + ":a2" }

// Replacement is the ID of the n-th fee-bumped replacement.
func (t Track) Replacement(n int) string { return string(t) + ":r" + strconv.Itoa(n) }

// Job states as the workflows see them.
const (
	JobPending  = "pending" // pending or signing in the queue
	JobDone     = signjob.StatusDone
	JobRejected = signjob.StatusRejected
	JobFailed   = signjob.StatusFailed
)

// jobGroup reads every sign job of an attempt, input 0 first. The jobs of one attempt are enqueued in one
// transaction, so the group is complete as soon as the first job exists.
func jobGroup(ctx context.Context, q signjob.Querier, attempt string) ([]signjob.Job, error) {
	first, err := signjob.Get(ctx, q, attempt)
	if err != nil {
		return nil, err
	}
	out := []signjob.Job{first}
	for i := 1; ; i++ {
		j, err := signjob.Get(ctx, q, JobAt(attempt, i))
		if errors.Is(err, signjob.ErrNotFound) {
			return out, nil
		}
		if err != nil {
			return nil, err
		}
		out = append(out, j)
	}
}

// JobStatus reads an attempt: the state of all its sign jobs together. A refusal of any job refuses the attempt, at
// once, whatever the others do. Otherwise it is pending until every job is done, and failed if one failed (the
// signatures of the others stay valid, and a retry asks for them again).
func (s *Service) JobStatus(ctx context.Context, attempt string) (status, reason string, err error) {
	jobs, err := jobGroup(ctx, s.Pool, attempt)
	if err != nil {
		return "", "", err
	}
	return groupStatus(jobs)
}

func groupStatus(jobs []signjob.Job) (status, reason string, err error) {
	pending, failed, failedReason := false, false, ""
	for _, j := range jobs {
		switch j.Status {
		case signjob.StatusRejected:
			return signjob.StatusRejected, j.RejectReason, nil
		case signjob.StatusFailed:
			if !failed {
				failed, failedReason = true, j.RejectReason
			}
		case signjob.StatusDone:
		default:
			pending = true
		}
	}
	switch {
	case pending:
		return JobPending, "", nil
	case failed:
		return signjob.StatusFailed, failedReason, nil
	}
	return signjob.StatusDone, "", nil
}

// JobExists reports whether the job row exists.
func (s *Service) JobExists(ctx context.Context, jobID string) (bool, error) {
	var ok bool
	err := s.Pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM sign_jobs WHERE id=$1)`, jobID).Scan(&ok)
	return ok, err
}

func unsignedOf(j signjob.Job) chain.UnsignedTx {
	return chain.UnsignedTx{Chain: j.Chain, Digest: j.Digest, Payload: j.Payload, KeyRef: chain.KeyRef{PartitionID: j.PartitionID, Path: j.KeyRef}}
}

// EnqueueUnsigned enqueues one sign job per input of u, as attempt's input jobs (see JobAt), with the intent and
// approvals the gateway checks. Every job carries the intent's partition, and the key of its own input in KeyRef.
// All of them go in the caller's transaction, so the attempt exists whole or not at all.
func EnqueueUnsigned(ctx context.Context, tx pgx.Tx, attempt, partitionID string, u chain.UnsignedTx, intent []byte, approvals []signjob.Approval) error {
	for i, in := range u.Inputs() {
		if err := signjob.Enqueue(ctx, tx, signjob.Job{ID: JobAt(attempt, i), PartitionID: partitionID, KeyRef: in.KeyRef.Path, Chain: u.Chain,
			Intent: intent, Digest: in.Digest, Payload: u.Payload, Approvals: approvals}); err != nil {
			return err
		}
	}
	return nil
}

// SubmitJob assembles a done attempt's signatures into a transaction and broadcasts
// it. Rebroadcasting a transaction the node already knows is not an error, so
// this is safe to repeat after a crash. It returns "" and sends nothing when the
// owner's attempts are already decided.
func (s *Service) SubmitJob(ctx context.Context, attempt string, o Owner) (string, error) {
	jobs, err := jobGroup(ctx, s.Pool, attempt)
	if err != nil {
		return "", err
	}
	sigs := make([]chain.Signature, len(jobs))
	for i, j := range jobs {
		if j.Status != signjob.StatusDone {
			return "", fmt.Errorf("custody: job %s is %s, not done", j.ID, j.Status)
		}
		sigs[i] = chain.Signature{Bytes: j.Signature}
	}
	// A restarted workflow may submit an old attempt whose transaction was replaced
	// and the replacement mined: sending it would fail for ever (EVM: "nonce too
	// low"). If the outcome is already decided, send nothing; the wait loop reports it.
	// On a chain whose consumed owner is replaced under the anchor rule (chain.InputReplacer, Bitcoin), consumed is not decided: that replacement is
	// sent in that state, and an old attempt that spends a gone input is refused by the node as inputs spent, which sends nothing either.
	n, err := s.AttemptState(ctx, o)
	if err != nil {
		return "", err
	}
	_, replaces := s.Chain.(chain.InputReplacer)
	switch {
	case n.State == AttemptMined, n.State == AttemptReverted, n.State == AttemptCancelled, n.State == AttemptConsumed && !replaces:
		return "", nil
	}
	u := unsignedOf(jobs[0])
	for _, j := range jobs[1:] {
		u.More = append(u.More, chain.SigInput{Digest: j.Digest, KeyRef: chain.KeyRef{PartitionID: j.PartitionID, Path: j.KeyRef}})
	}
	st, err := s.Chain.Assemble(u, sigs)
	if err != nil {
		return "", fmt.Errorf("custody: assemble %s: %w", attempt, err)
	}
	h, err := s.Chain.Broadcast(ctx, st)
	// A refusal that is the node's own judgement never makes the activity retry for ever. Inputs missing or spent go to the outcome check (who spent
	// them?); a stuck attempt is waited on and bumped. Either way nothing was sent, so there is no hash to record.
	if errors.Is(err, chain.ErrInputsSpent) || errors.Is(err, chain.ErrBroadcastStuck) {
		return "", nil
	}
	return h, err
}

// RequeueJob enqueues the attempt newID as an exact copy (intent, digest, payload,
// approvals) of a failed attempt, job by job. The gateway keeps its reservation for each digest,
// so every copy gets the same signature, not a second one: signatures already made come back as replays.
func (s *Service) RequeueJob(ctx context.Context, failedID, newID string) error {
	return InTx(ctx, s.Pool, func(tx pgx.Tx) error {
		jobs, err := jobGroup(ctx, tx, failedID)
		if err != nil {
			return err
		}
		for i, j := range jobs {
			j.ID = JobAt(newID, i)
			if err := signjob.Enqueue(ctx, tx, j); err != nil {
				return err
			}
			// A restarted workflow (an operator cleared a parked row after fixing the cause, e.g. unfreezing a keyset) meets a
			// retry job that already exists and already failed. Failed means the signer had an operational problem, not that
			// the request was refused, and the gateway keeps its reservation for the digest, so signing it again can only give
			// the same signature. Without this the second failure would be final and the row would park again at once.
			if _, err := tx.Exec(ctx, `UPDATE sign_jobs SET status='pending', locked_by=NULL, locked_at=NULL, updated_at=now() WHERE id=$1 AND status='failed'`, j.ID); err != nil {
				return err
			}
		}
		return nil
	})
}

// EnqueueReplacement builds a fee-bumped replacement of the owner's pending
// transaction (EVM: at the same nonce) and enqueues it as the track's n-th
// replacement, with the intent and approvals of the track's first job. It does
// nothing if that attempt already exists (a repeat after a crash).
func (s *Service) EnqueueReplacement(ctx context.Context, o Owner, t Track, n int) (string, error) {
	id := t.Replacement(n)
	err := InTx(ctx, s.Pool, func(tx pgx.Tx) error {
		var have bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM sign_jobs WHERE id=$1)`, id).Scan(&have); err != nil {
			return err
		}
		if have {
			return nil
		}
		first, err := signjob.Get(ctx, tx, t.FirstJob())
		if err != nil {
			return err
		}
		u, err := s.Chain.BuildReplacement(ctx, tx, o.Kind, o.ID)
		if err != nil {
			return err
		}
		// The adapter names the first partition that shares the hot address; the
		// intent (what approvers signed) names the owner's own partition.
		return EnqueueUnsigned(ctx, tx, id, first.PartitionID, u, first.Intent, first.Approvals)
	})
	return id, err
}

// EnqueueCancel builds a cancel (EVM: a zero-value self-send at the owner's nonce)
// and enqueues it as the first attempt of the cancel track. Repeating it returns
// the same job. A chain without cancel (chain.ErrNotSupported) has nothing to free
// after a refusal: it returns "" and the caller goes on.
func (s *Service) EnqueueCancel(ctx context.Context, o Owner) (string, error) {
	// Solana: the attempt's other jobs may still be in the gateway's hands; what the refusal left behind is judged when none is (refused_sol.go).
	if err := s.settleSolJobs(ctx, o); err != nil {
		return "", err
	}
	// Bitcoin: the same, but never decided before the sibling jobs are (btcSiblingWait): a retryable error instead.
	wait := btcSiblingWait
	if dl, ok := ctx.Deadline(); ok {
		wait = min(wait, time.Until(dl)/2)
	}
	deadline := time.Now().Add(wait)
	for {
		id, err := s.enqueueCancel(ctx, o)
		left := time.Until(deadline)
		if !errors.Is(err, ErrSiblingSigning) {
			return id, err
		}
		if left <= 0 {
			return "", err
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(min(btcSiblingStep, left)):
		}
	}
}

// ErrSiblingSigning (Bitcoin) is EnqueueCancel's answer while another job of the refused attempt is still in the gateway's hands and nothing says a
// signature or a claim exists: an attempt of several inputs is one sign job per input (JobAt: a1 is input 0, a1.1 input 1), and the gateway leaves a
// job it retries (OutcomeRetry) in signing until its lease ends (2 minutes). Deciding then would build a cancel of coins nobody claimed, which the
// zone refuses (strictCancel), and the owner would park. It is retryable: the activity runs again (its retry policy is unbounded), and once the
// sibling is decided the ordinary rules apply (release when every job is rejected without a claim, a cancel when a signature may exist).
var ErrSiblingSigning = errors.New("custody: another job of the refused attempt is still being decided by the gateway")

const (
	btcSiblingWait = 20 * time.Second
	btcSiblingStep = 500 * time.Millisecond
)

// btcSiblingSigning is the one rule, for every caller that decides a refused Bitcoin attempt (EnqueueCancel, RebuildWithdrawalJob, DiscardBatch of a
// refusal, ReleaseIfUnsigned for NothingToFree): true while the owner's track has a job in signing, none done or failed (a signature may exist), and
// none refused by a cosigner (signer_refused: the gateway reserved and holds a claim, so a cancel is valid). The caller then returns ErrSiblingSigning
// and decides nothing. The rows are locked. A wait longer than btcSiblingAlertAfter, counted from the refusal (the refused job's updated_at; the signing
// job's locked_at moves at every lease a retrying gateway takes), gives an ALERT once per owner and process.
func (s *Service) btcSiblingSigning(ctx context.Context, tx pgx.Tx, o Owner) (bool, error) {
	if s.Cfg.Family != FamilyBTC {
		return false, nil
	}
	rows, err := tx.Query(ctx, `SELECT id, status, COALESCE(reject_reason, ''), EXTRACT(EPOCH FROM (now() - updated_at)) FROM sign_jobs WHERE starts_with(id, $1) ORDER BY id FOR UPDATE`,
		string(OwnerTrack(o))+":")
	if err != nil {
		return false, err
	}
	defer rows.Close()
	signing, decided := "", false
	var refusedFor float64
	for rows.Next() {
		var id, st, why string
		var age float64
		if err := rows.Scan(&id, &st, &why, &age); err != nil {
			return false, err
		}
		switch {
		case st == signjob.StatusSigning:
			signing = id
		case st == signjob.StatusDone, st == signjob.StatusFailed:
			decided = true
		case st == signjob.StatusRejected && strings.HasPrefix(why, "signer_refused"):
			decided = true
		case st == signjob.StatusRejected:
			refusedFor = max(refusedFor, age)
		}
	}
	if err := rows.Err(); err != nil {
		return false, err
	}
	waiting := signing != "" && !decided
	if waiting && time.Duration(refusedFor*float64(time.Second)) >= btcSiblingAlertAfter {
		if _, seen := s.siblingAlerted.LoadOrStore(string(OwnerTrack(o)), true); !seen {
			slog.Error("ALERT: a refused Bitcoin attempt waits for another input's sign job that is still with the gateway; nothing is cancelled or released until it is decided. Likely: the gateway is down, or a party's zone chain check node is down in enforce (docs/runbooks/btc-zone-chain-check.md)",
				"owner", o.Kind+" "+o.ID, "signing_job", signing, "refused_for", time.Duration(refusedFor*float64(time.Second)).Round(time.Second).String())
		}
	}
	return waiting, nil
}

// btcSiblingAlertAfter is how long after the refusal a sibling still signing gives the ALERT: above one gateway lease (2 minutes).
const btcSiblingAlertAfter = 5 * time.Minute

func (s *Service) enqueueCancel(ctx context.Context, o Owner) (string, error) {
	t := CancelTrack(o)
	id := t.FirstJob()
	handed := false
	err := InTx(ctx, s.Pool, func(tx pgx.Tx) error {
		var have bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM sign_jobs WHERE id=$1)`, id).Scan(&have); err != nil {
			return err
		}
		if have {
			// EVM: the cancel's job may have been refused only because its deadline passed before the zone could sign it (the successor was not active
			// in some guard in time). Then, and only then, a new attempt is enqueued (renewCancel); otherwise the latest attempt is the one to follow.
			latest, renew, err := s.cancelAttempt(ctx, tx, o, t)
			if err != nil {
				return err
			}
			if renew && !s.evmFamily() {
				// Bitcoin: only the cancel of coins a refused payment left claimed under a compromised generation is renewed (the same guarded rule as
				// EVM). The latest attempt is always the one to follow, whatever state the claim check is in now (a retry after a lost reply).
				if held, err := s.btcClaimHeld(ctx, tx, o); err != nil {
					return err
				} else if !held {
					renew = false
				}
			}
			if !renew {
				id = latest
				return nil
			}
			id = latest
			// falls through to build the renewal under the new id
		}
		// EVM, a compromised generation: its cancel would be refused like everything but its drain. Without a signature there is nothing to cancel:
		// the nonce becomes a hole that the next drain move fills (drain_inflight.go).
		if s.evmFamily() {
			if ok, err := s.handOverUnsigned(ctx, tx, o); err != nil {
				return err
			} else if ok {
				handed = true
				return nil
			}
			if ok, err := s.handedOverBefore(ctx, tx, o); err != nil {
				return err
			} else if ok {
				handed = true
				return nil
			}
		}
		// A chain whose attempts can be released (Bitcoin) needs a cancel only when a signature may exist. If none can, the caller releases
		// the reservation instead (ReleaseIfUnsigned), which is what "nothing to free" means there.
		claimHeld := false
		if _, ok := s.Chain.(chain.Releaser); ok {
			if waiting, err := s.btcSiblingSigning(ctx, tx, o); err != nil {
				return err
			} else if waiting {
				return ErrSiblingSigning
			}
			_, may, err := jobStates(ctx, tx, o)
			if err != nil {
				return err
			}
			if !may {
				// Solana: a refusal by a cosigner after the gateway reserved leaves a claim on the nonce account: it is cancelled, not released.
				if may, err = s.solClaimedRefusal(ctx, tx, o); err != nil {
					return err
				}
				if !may {
					// Bitcoin, a compromised generation, refused by a cosigner after the gateway claimed the coins: no signature, but the claim stays and
					// only the cancel frees it (btc_claim.go).
					if claimHeld, err = s.btcClaimHeld(ctx, tx, o); err != nil {
						return err
					}
					if !claimHeld {
						return chain.ErrNotSupported
					}
				}
			}
		}
		u, err := s.Chain.BuildCancel(ctx, tx, o.Kind, o.ID)
		if err != nil {
			return err
		}
		res, err := s.Chain.Reservation(ctx, tx, o.Kind, o.ID)
		if err != nil {
			return err
		}
		if !res.Open {
			return fmt.Errorf("custody: nothing reserved for %s %s to cancel", o.Kind, o.ID)
		}
		intent := signjob.Intent{Kind: "cancel", ID: string(t), PartitionID: o.PartitionID, Chain: s.Cfg.Chain,
			Asset: s.Cfg.Native, To: res.Account, Amount: "0"}
		if claimHeld {
			intent.NotAfter = s.Now().Add(CancelWindow).Unix()
			if id != t.FirstJob() {
				intent.ID = id
			}
		}
		if s.evmFamily() {
			// The zone waits for a compromised generation's successor to be active only until the intent's not_after (a cancel signed after the mark needs the
			// drain to be possible: gateway keysets.go, compromisedCancel). A day is longer than any pause of an emergency run (CancelWindow); a cancel refused because even that passed is renewed (cancelAttempt).
			intent.NotAfter = s.Now().Add(CancelWindow).Unix()
			if id != t.FirstJob() {
				intent.ID = id // a renewal is a new intent for the zone: the refused one was never reserved, so nothing of it exists there
			}
		}
		ib, err := json.Marshal(intent)
		if err != nil {
			return err
		}
		return EnqueueUnsigned(ctx, tx, id, o.PartitionID, u, ib, nil)
	})
	if errors.Is(err, chain.ErrNotSupported) || (err == nil && handed) {
		return "", nil
	}
	return id, err
}

// EnqueueCPFP builds the owner's CPFP child (n = 1) or the n-th bump of it, and enqueues it as the n-th job of the CPFP track. The intent is a cpfp of the
// owner's own partition with no approval: the signing zone checks that the child spends the change of a send it signed, to the same shard, within its
// package fee caps. It does nothing if that job already exists (a repeat after a crash). A chain without CPFP returns "" and no error.
func (s *Service) EnqueueCPFP(ctx context.Context, o Owner, n int) (string, error) {
	b, ok := s.Chain.(chain.CPFPBuilder)
	if !ok {
		return "", nil
	}
	t := CPFPTrack(o)
	id := t.Replacement(n)
	err := InTx(ctx, s.Pool, func(tx pgx.Tx) error {
		var have bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM sign_jobs WHERE id=$1)`, id).Scan(&have); err != nil {
			return err
		}
		if have {
			return nil
		}
		u, err := b.BuildCPFP(ctx, tx, o.Kind, o.ID)
		if err != nil {
			return err
		}
		res, err := s.Chain.Reservation(ctx, tx, o.Kind, o.ID)
		if err != nil {
			return err
		}
		intent := signjob.Intent{Kind: "cpfp", ID: string(t), PartitionID: o.PartitionID, Chain: s.Cfg.Chain, Asset: s.Cfg.Native, To: res.Account, Amount: "0"}
		ib, err := json.Marshal(intent)
		if err != nil {
			return err
		}
		return EnqueueUnsigned(ctx, tx, id, o.PartitionID, u, ib, nil)
	})
	if errors.Is(err, chain.ErrNotSupported) {
		return "", nil
	}
	return id, err
}

// Attempt states, as the workflows see them. The values are recorded in workflow histories: never change them.
const (
	AttemptNone      = "none"      // nothing was ever broadcast for the owner
	AttemptPending   = "pending"   // at least one attempt may still confirm
	AttemptMined     = "mined"     // the owner's own transaction confirmed and succeeded
	AttemptReverted  = "reverted"  // the owner's own transaction confirmed and failed (it paid its fee)
	AttemptCancelled = "cancelled" // a cancel confirmed: what the owner reserved is free and its own transaction never will
	AttemptConsumed  = "consumed"  // what the owner reserved was used by something we did not make, and no attempt of ours confirmed
)

// AttemptOutcome is the combined state of every attempt of an owner.
type AttemptOutcome struct {
	// Mined: pending, but an attempt is in a block below the safe depth (chain.Outcome.Mined; the parked resolution only).
	Mined bool
	State string
	Hash  string // the attempt that decided it (mined, reverted, cancelled)
	Kind  string
	// Detail says what was consumed, for the alert (consumed only).
	Detail string
	// FeeRefusals and Refusal come from the chain cell (chain.Outcome) for a pending owner: replacements the node refused as too cheap, which do not
	// count as replacements, and the last refusal that a higher fee does not cure.
	FeeRefusals int
	Refusal     string
	// Child: a CPFP child of the owner's newest send was broadcast and is not decided; the send is pulled in by it, not replaced.
	Child bool
	// ResentAt and Forgotten: when the node last took an attempt sent again after it had forgotten every one, and that it knows none of them now
	// (chain.Outcome).
	ResentAt  time.Time
	Forgotten bool
}

// AttemptState looks at all attempts through the chain cell (chain.Adapter.Outcome) and names the result as the
// workflows know it. A confirmed attempt decides it, and which one it was matters: the withdrawal itself, or the cancel.
func (s *Service) AttemptState(ctx context.Context, o Owner) (AttemptOutcome, error) {
	oc, err := s.Chain.Outcome(ctx, o.Kind, o.ID)
	if err != nil {
		return AttemptOutcome{}, err
	}
	switch oc.State {
	case chain.OutcomeConsumed:
		return AttemptOutcome{State: AttemptConsumed, Detail: oc.Detail}, nil
	case chain.OutcomeConfirmed:
		switch {
		case oc.Kind == chain.AttemptCancel:
			return AttemptOutcome{State: AttemptCancelled, Hash: oc.Hash, Kind: "cancel"}, nil
		case oc.Failed:
			return AttemptOutcome{State: AttemptReverted, Hash: oc.Hash, Kind: "send"}, nil
		}
		return AttemptOutcome{State: AttemptMined, Hash: oc.Hash, Kind: "send"}, nil
	}
	if oc.Attempts == 0 {
		return AttemptOutcome{State: AttemptNone}, nil
	}
	return AttemptOutcome{State: AttemptPending, FeeRefusals: oc.FeeRefusals, Refusal: oc.Refusal, Child: oc.Child, ResentAt: oc.ResentAt, Forgotten: oc.Forgotten, Mined: oc.Mined}, nil
}

// ReservationOpen reports whether the owner still holds something on the chain side that is not final. While it
// does, some signature for it may yet be broadcast by someone, so the owner's funds must not be released.
func (s *Service) ReservationOpen(ctx context.Context, q chain.Querier, o Owner) (bool, error) {
	r, err := s.Chain.Reservation(ctx, q, o.Kind, o.ID)
	return r.Open, err
}

// WaitJob polls a job until it is no longer pending or max elapses, and returns
// its state. It is the body of the workflows' polling activity.
func (s *Service) WaitJob(ctx context.Context, jobID string, max time.Duration, beat func()) (status, reason string, err error) {
	deadline := time.Now().Add(max)
	for {
		status, reason, err = s.JobStatus(ctx, jobID)
		if err != nil || status != JobPending || time.Now().After(deadline) {
			return status, reason, err
		}
		if beat != nil {
			beat()
		}
		select {
		case <-ctx.Done():
			return "", "", ctx.Err()
		case <-time.After(300 * time.Millisecond):
		}
	}
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// jobStates reads the jobs of every attempt of an owner (its track), locking them: the IDs of the pending ones, and whether a signature may exist, which
// is when any job is being signed, is done or failed (the gateway keeps its reservation for a failed one).
func jobStates(ctx context.Context, tx pgx.Tx, o Owner) (pending []string, mayExist bool, err error) {
	return trackJobStates(ctx, tx, OwnerTrack(o))
}

// trackJobStates is jobStates for any track (the owner's own, or its cancel track).
func trackJobStates(ctx context.Context, tx pgx.Tx, t Track) (pending []string, mayExist bool, err error) {
	rows, err := tx.Query(ctx, `SELECT id, status FROM sign_jobs WHERE starts_with(id, $1) FOR UPDATE`, string(t)+":")
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	for rows.Next() {
		var id, st string
		if err := rows.Scan(&id, &st); err != nil {
			return nil, false, err
		}
		switch st {
		case signjob.StatusPending:
			pending = append(pending, id)
		case signjob.StatusRejected:
		default: // signing, done, failed
			mayExist = true
		}
	}
	return pending, mayExist, rows.Err()
}

// ReleaseIfUnsigned gives back what an owner reserved when its attempt was refused and no signature of it can exist, so the money may be
// released. Bitcoin: while another input's job is still signing it returns ErrSiblingSigning (btcSiblingSigning). Jobs still pending are marked rejected in the same transaction, so no gateway claims one afterwards. Without a Releaser (EVM), or
// with a signature that may exist (then a cancel is needed, see EnqueueCancel), it does nothing and reports false. It also reports false when the
// cell kept the reservation (Bitcoin: the chain no longer has one of the outputs): nothing was given back.
func (s *Service) ReleaseIfUnsigned(ctx context.Context, o Owner) (bool, error) {
	if _, ok := s.Chain.(chain.Releaser); !ok {
		return false, nil
	}
	released := false
	err := InTx(ctx, s.Pool, func(tx pgx.Tx) error {
		// Bitcoin: decided only once every input's job is (btcSiblingSigning): a sibling the gateway took after EnqueueCancel said "nothing to free"
		// makes this a retry, not a reservation left open and a parked owner.
		if waiting, err := s.btcSiblingSigning(ctx, tx, o); err != nil {
			return err
		} else if waiting {
			return ErrSiblingSigning
		}
		var err error
		released, err = s.releaseIfUnsignedTx(ctx, tx, o)
		return err
	})
	return released, err
}

// releaseIfUnsignedTx is ReleaseIfUnsigned inside the caller's transaction (a batch discards its members in the same one).
func (s *Service) releaseIfUnsignedTx(ctx context.Context, tx pgx.Tx, o Owner) (bool, error) {
	rel, ok := s.Chain.(chain.Releaser)
	if !ok {
		return false, nil
	}
	pending, may, err := jobStates(ctx, tx, o)
	if err != nil || may {
		return false, err
	}
	if claimed, err := s.solClaimedRefusal(ctx, tx, o); err != nil || claimed {
		return false, err
	}
	if held, err := s.btcClaimHeld(ctx, tx, o); err != nil || held {
		return false, err // the zone holds a claim on the coins: they are not released, the cancel frees them
	}
	for _, id := range pending {
		if _, err := tx.Exec(ctx, `UPDATE sign_jobs SET status='rejected', reject_reason='sibling_refused: another job of the attempt was refused', updated_at=now() WHERE id=$1 AND status='pending'`, id); err != nil {
			return false, err
		}
	}
	// The cell may keep the reservation (Bitcoin: the chain lost one of the outputs): then nothing was given back, and the result says so. The
	// callers keep the owner held (NothingToFree finds the reservation open; a batch is not discarded and goes the cancel way).
	return rel.ReleaseUnsigned(ctx, tx, o.Kind, o.ID)
}

// CancelWindow is how long the zone may wait for a compromised generation's successor to be active before it refuses the cancel as expired.
const CancelWindow = 24 * time.Hour

// cancelAttempt looks at the attempts of the owner's cancel track. It returns the job to follow, and whether a renewal must be built: true only when every job of
// both the owner's track and the cancel track is rejected and the latest cancel job was rejected because its deadline had passed BEFORE anything was reserved
// (an expiry reason that does not come from a cosigner's refusal after the gateway reserved). The same rule as everywhere in this change: while any job may
// be signed, or the gateway may hold a claim for the intent, no second cancel is made. The renewal's job id is the next "aN" of the track after a2 (a2 is the
// retry of a failed job), and its intent id is the job's.
func (s *Service) cancelAttempt(ctx context.Context, tx pgx.Tx, o Owner, t Track) (string, bool, error) {
	rows, err := tx.Query(ctx, `SELECT id, status, COALESCE(reject_reason, '') FROM sign_jobs WHERE starts_with(id, $1) ORDER BY created_at, id FOR UPDATE`, string(t)+":")
	if err != nil {
		return "", false, err
	}
	var latest, latestStatus, latestWhy string
	attempts := 0
	allRejected := true
	for rows.Next() {
		var id, st, why string
		if err := rows.Scan(&id, &st, &why); err != nil {
			rows.Close()
			return "", false, err
		}
		if st != signjob.StatusRejected {
			allRejected = false // any job of the track (a replacement included) that is not rejected may be signed
		}
		if strings.HasPrefix(strings.TrimPrefix(id, string(t)+":"), "a") { // the attempts, not their replacements
			attempts++
			latest, latestStatus, latestWhy = id, st, why
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return "", false, err
	}
	if latest == "" {
		return t.FirstJob(), false, nil
	}
	expired := strings.Contains(latestWhy, "intent has expired") || strings.HasPrefix(latestWhy, "intent_expired")
	if latestStatus != signjob.StatusRejected || !allRejected || !expired || strings.HasPrefix(latestWhy, "signer_refused") {
		return latest, false, nil
	}
	// the owner's own transfer must be unsignable too
	if _, may, err := jobStates(ctx, tx, o); err != nil || may {
		return latest, false, err
	}
	return string(t) + ":a" + strconv.Itoa(attempts+2), true, nil
}
