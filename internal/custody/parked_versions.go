package custody

import (
	"context"
	"encoding/json"
	"sort"
	"strings"

	"github.com/jackc/pgx/v5"
)

// PC2: "this owner's versions and cancels", one shared reading for every abandon check (the proof, its re-checks, the release). An abandon rests on a named
// foreign S that consumed what every version needed; a version left out of this list could still pay beside it. The sign_jobs payloads are the durable
// record: btc_attempts rows are deleted in five places (chain/btc tx.go, anchor.go, undo.go; custody withdrawals.go), so the jobs are read, every job of
// every attempt, on every track that can carry a version of the owner's money:
//   - the send track (OwnerTrack): :a1, the retry :a2, the replacements :r<n>, one job per input (".<i>");
//   - the cancel track (CancelTrack): :a1, its bumps, today's renewals :a3 and up (cancelAttempt), and PC1-fix1a's sub-tracks :n<k>:a1, :n<k>:a2, :n<k>:r<n>;
//   - the CPFP track (CPFPTrack): a child spends a version's output, not its inputs, but it is a transaction of ours;
//   - the claim-release track of every intent of the owner (ClaimReleaseTrack): R and K' spend the anchor too (the PC2 note). It is keyed by the intent, so the
//     intents come from the send and cancel jobs.
// A batch's send track is "batch:<id>". BatchGone (chain/btc) keeps its own send-track reading on purpose (Gate, B1): with the cancel track counted there, the
// buried cancel itself would be "a version in the chain".

// OwnerJob is one sign job of a version.
type OwnerJob struct {
	ID, Status, RejectReason string
	Digest                   []byte
	Payload                  json.RawMessage
	IntentID                 string
}

// OwnerAttempt is one transaction of the owner: the jobs of one attempt id (its inputs).
type OwnerAttempt struct {
	ID, Track string
	Jobs      []OwnerJob
	Live      bool // a job is pending or signing: an abandon waits (the shared sibling rule)
	MayExist  bool // a job may carry a signature (done, failed, signer_refused): a version that may exist, which S must be shown to have consumed
}

// mayExistJob: a signature may exist for the job. done carries one; a failed job may have been signed by a party that never answered; a cosigner refusal
// after the gateway reserved the digest (signer_refused) holds a claim and the gateway may have signed.
func mayExistJob(j OwnerJob) bool {
	return j.Status == "done" || j.Status == "failed" || (j.Status == "rejected" && strings.HasPrefix(j.RejectReason, "signer_refused"))
}

// ownerTrackPrefixes are the track prefixes (with the trailing ':') of the owner's own tracks, before the claim-release tracks of its intents.
func ownerTrackPrefixes(o Owner) []string {
	return []string{string(OwnerTrack(o)) + ":", string(CancelTrack(o)) + ":", string(CPFPTrack(o)) + ":"}
}

// OwnerVersions reads every job of every attempt on every track of the owner (above), grouped by attempt, in job id order.
func (s *Service) OwnerVersions(ctx context.Context, q querier, o Owner) ([]OwnerAttempt, error) {
	jobs, err := readJobs(ctx, q, ownerTrackPrefixes(o))
	if err != nil {
		return nil, err
	}
	var intents []string
	seen := map[string]bool{}
	for _, j := range jobs {
		if j.IntentID != "" && !seen[j.IntentID] && !strings.HasPrefix(j.ID, string(CPFPTrack(o))+":") {
			seen[j.IntentID] = true
			intents = append(intents, j.IntentID)
		}
	}
	if len(intents) > 0 {
		var pre []string
		for _, id := range intents {
			pre = append(pre, string(ClaimReleaseTrack(id))+":")
		}
		more, err := readJobs(ctx, q, pre)
		if err != nil {
			return nil, err
		}
		jobs = append(jobs, more...)
	}
	return groupAttempts(jobs), nil
}

func readJobs(ctx context.Context, q querier, prefixes []string) ([]OwnerJob, error) {
	rows, err := q.Query(ctx, `SELECT id, status, COALESCE(reject_reason, ''), digest, payload, COALESCE(intent->>'ID', '') FROM sign_jobs
		WHERE EXISTS (SELECT 1 FROM unnest($1::text[]) p WHERE starts_with(id, p)) ORDER BY id`, prefixes)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (OwnerJob, error) {
		var j OwnerJob
		err := r.Scan(&j.ID, &j.Status, &j.RejectReason, &j.Digest, &j.Payload, &j.IntentID)
		return j, err
	})
}

// groupAttempts groups jobs by attempt (the job id without its ".<i>" input suffix) and judges each attempt by all its jobs (Gate: if any job of an attempt
// may exist, the attempt is a version).
func groupAttempts(jobs []OwnerJob) []OwnerAttempt {
	by := map[string]*OwnerAttempt{}
	var order []string
	for _, j := range jobs {
		id := jobInputSuffix.ReplaceAllString(j.ID, "")
		a := by[id]
		if a == nil {
			a = &OwnerAttempt{ID: id, Track: attemptSuffix.ReplaceAllString(id, "")}
			by[id] = a
			order = append(order, id)
		}
		a.Jobs = append(a.Jobs, j)
		switch {
		case j.Status == "pending" || j.Status == "signing":
			a.Live = true
		case mayExistJob(j):
			a.MayExist = true
		}
	}
	sort.Strings(order)
	out := make([]OwnerAttempt, 0, len(order))
	for _, id := range order {
		out = append(out, *by[id])
	}
	return out
}

// OwnerVersionsLive says whether any job of the owner is still with the gateway (pending or signing): an abandon waits, as every sibling rule does.
func OwnerVersionsLive(as []OwnerAttempt) (string, bool) {
	for _, a := range as {
		if a.Live {
			return a.ID, true
		}
	}
	return "", false
}
