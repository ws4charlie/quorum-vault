package btc

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
)

// The one rule for an output an anchored owner reserved once one of its transactions settled (VB3b-fix2): available, or held as claimed by the
// intent (OwnerKindClaimed/<intent>). settleLeftovers and the restore of a quarantined output (ResolveQuarantined) both decide by it.
//
//   - A release of the intent is signed (a job on its claim-release track is done: the plain release cancel, Z1, or a version of its cancel spending
//     the anchor alone, Z3): the zone released every claim of the intent and of its cancel but the anchor → available.
//   - The zone ran Z1 (a cancel version of the owner is fully signed, or a cancel of the owner settled) and no cancel version spends the output →
//     available (Z1 released the intent's claims; only a cancel's own claims stay).
//   - Otherwise (a cancel version spends it, signed or not, or nothing is known to be signed) → held as claimed: the zone may hold it.
//
// Cancel versions come from the owner's attempts and from the sign jobs of its cancel track, which are never deleted (a cancel the node refused loses
// its attempt; the zone keeps what its signature took: VB3b-fix2 P2-1).

// The track prefixes of the core's sign jobs (custody.CancelTrack, custody.ClaimReleaseTrack; a test pins them equal).
func cancelJobPrefix(ownerKind, ownerID string) string {
	return "cancel:" + ownerKind + ":" + ownerID + ":"
}
func releaseJobPrefix(intentID string) string { return "claim-release:" + intentID + ":" }

type claimRule struct {
	released      bool            // Z1 ran: a cancel version is fully signed, or a cancel of the owner settled
	releaseSigned bool            // a release of the intent is signed
	cancelSpends  map[string]bool // what any cancel version spends, signed or not
	versions      int             // cancel versions known (attempts or jobs, refused ones included)
}

// available reports whether the outpoint goes back to the pool under the rule.
func (r claimRule) available(op string) bool {
	return r.releaseSigned || (r.released && !r.cancelSpends[op])
}

func (a *Adapter) claimRuleOf(ctx context.Context, tx pgx.Tx, ownerKind, ownerID string) (claimRule, error) {
	r := claimRule{cancelSpends: map[string]bool{}}
	rows, err := tx.Query(ctx, `SELECT payload FROM btc_attempts WHERE chain=$1 AND owner_kind=$2 AND owner_id=$3 AND kind='cancel'
		UNION SELECT payload FROM sign_jobs WHERE chain=$1 AND starts_with(id, $4) AND payload IS NOT NULL`, a.cfg.Chain, ownerKind, ownerID, cancelJobPrefix(ownerKind, ownerID))
	if err != nil {
		return r, err
	}
	payloads, err := pgx.CollectRows(rows, pgx.RowTo[[]byte])
	if err != nil {
		return r, err
	}
	seen := map[string]bool{}
	for _, raw := range payloads {
		p, err := DecodePayload(raw)
		if err != nil {
			return r, err
		}
		built, err := BuildUnsigned(p, a.acct)
		if err != nil {
			return r, err
		}
		if seen[built.TxID] { // the same version as an attempt and as jobs (the payload bytes may differ)
			continue
		}
		seen[built.TxID] = true
		r.versions++
		for _, in := range p.Inputs {
			r.cancelSpends[fmt.Sprintf("%s:%d", in.TxID, in.Vout)] = true
		}
		if !r.released {
			var done int
			if err := tx.QueryRow(ctx, `SELECT count(DISTINCT digest) FROM sign_jobs WHERE chain=$1 AND status='done' AND digest = ANY($2)`, a.cfg.Chain, built.Digests).Scan(&done); err != nil {
				return r, err
			}
			r.released = done >= len(built.Digests)
		}
	}
	if !r.released {
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM btc_attempts WHERE chain=$1 AND owner_kind=$2 AND owner_id=$3 AND kind='cancel' AND settled_at IS NOT NULL)`,
			a.cfg.Chain, ownerKind, ownerID).Scan(&r.released); err != nil {
			return r, err
		}
	}
	err = tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM sign_jobs WHERE chain=$1 AND starts_with(id, $2) AND status='done')`, a.cfg.Chain, releaseJobPrefix(ownerID)).Scan(&r.releaseSigned)
	return r, err
}

// cancelShard is the shard a cancel of the owner pays (buildCancel) and so the release cancel (BuildClaimRelease): the partition of the anchor's row,
// under the anchor's generation; for a sweep of a deposit-only cell, which recorded the output without a partition, the sink shard (VB3b-fix2: one
// choice for both, so the release pays what the cancel pays).
func (a *Adapter) cancelShard(ctx context.Context, tx pgx.Tx, ownerKind string, anchor PayloadInput) (shard, error) {
	var part string
	if err := tx.QueryRow(ctx, `SELECT partition_id FROM btc_utxos WHERE chain=$1 AND txid=$2 AND vout=$3`, a.cfg.Chain, anchor.TxID, anchor.Vout).Scan(&part); err != nil {
		return shard{}, fmt.Errorf("btc: partition of the attempt's inputs: %w", err)
	}
	inGen := int(genOf(anchor.Gen))
	sh, err := a.shardOfGen(part, inGen)
	if err != nil && ownerKind == "sweep" && len(a.shards) > 0 {
		sh, err = a.shardOfGen(a.sinkPartition(), inGen) // a deposit-only cell recorded the output without a partition: the sweep pays the sink shard
	}
	return sh, err
}

// newestSpender is the owner of the newest attempt that spends the outpoint, or "" (VB3b-fix2 P3: a newer owner decides, anchored or not).
func (a *Adapter) newestSpender(ctx context.Context, tx pgx.Tx, txid string, vout uint32) (kind, id string, anchored bool, err error) {
	err = tx.QueryRow(ctx, `SELECT t.owner_kind, t.owner_id, EXISTS (SELECT 1 FROM btc_attempts x WHERE x.chain=$1 AND x.owner_kind=t.owner_kind AND x.owner_id=t.owner_id AND (x.payload->>'anchor_rule')::boolean)
		FROM btc_attempts t, jsonb_array_elements(t.payload->'inputs') i
		WHERE t.chain=$1 AND i->>'txid' = $2 AND (i->>'vout')::bigint = $3 ORDER BY t.created_at DESC LIMIT 1`, a.cfg.Chain, txid, int64(vout)).Scan(&kind, &id, &anchored)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", false, nil
	}
	return kind, id, anchored, err
}
