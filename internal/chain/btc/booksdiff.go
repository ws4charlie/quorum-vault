package btc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/ws4charlie/quorum-vault/internal/chain"
)

// Books vs chain drift (VB2). An output the books hold and the chain does not is quarantined: status StatusQuarantined, owner kind
// OwnerKindQuarantine, owner id the diff record (btc_books_chain_diffs) that says what was seen, where, and how it was resolved. No builder selects
// it (they all read status 'available'), and its value stays booked until an operator resolves it.
const (
	StatusQuarantined   = "quarantined"
	OwnerKindQuarantine = "quarantine"
)

// The sources of a diff record.
const (
	diffSourcePresign   = "presign"
	diffSourceReconcile = "reconcile"
	diffSourceReorg     = "reorg"
)

// attemptSpends says whether a signed transaction of ours (an attempt with its signed bytes: it was given to the node) has the output among its inputs.
// A built attempt the zone never signed cannot have spent it.
func (a *Adapter) attemptSpends(ctx context.Context, txid string, vout uint32) (bool, error) {
	probe, _ := json.Marshal([]map[string]any{{"txid": txid, "vout": vout}})
	var ok bool
	err := a.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM btc_attempts WHERE chain=$1 AND raw IS NOT NULL AND payload->'inputs' @> $2::jsonb)`, a.cfg.Chain, string(probe)).Scan(&ok)
	return ok, err
}

// sighting is what is written to a diff record.
type sighting struct {
	kind, source, detail string
	foundBy, heldFor     string // "" when not known
}

// openDiff returns the open diff record of the output (observed or quarantined), creating it, and makes it quarantined when quarantine is set. It
// runs in tx, which holds the row lock of the output.
func (a *Adapter) openDiff(ctx context.Context, tx pgx.Tx, outpoint string, s sighting, quarantine bool) (string, error) {
	var id string
	err := tx.QueryRow(ctx, `SELECT id FROM btc_books_chain_diffs WHERE chain=$1 AND outpoint=$2 AND status IN ('observed','quarantined') FOR UPDATE`, a.cfg.Chain, outpoint).Scan(&id)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		id = "bcd-" + uuid.NewString()
		status := "observed"
		if quarantine {
			status = "quarantined"
		}
		_, err = tx.Exec(ctx, `INSERT INTO btc_books_chain_diffs (id, chain, outpoint, kind, source, status, detail, found_by, held_for_resend, quarantined_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7,NULLIF($8,''),NULLIF($9,''), CASE WHEN $10 THEN now() END)`,
			id, a.cfg.Chain, outpoint, s.kind, s.source, status, s.detail, s.foundBy, s.heldFor, quarantine)
		return id, err
	case err != nil:
		return "", err
	}
	_, err = tx.Exec(ctx, `UPDATE btc_books_chain_diffs SET last_seen_at=now(), found_by=COALESCE(found_by, NULLIF($2,'')), held_for_resend=COALESCE(held_for_resend, NULLIF($3,'')),
		status = CASE WHEN $4 THEN 'quarantined' ELSE status END, quarantined_at = CASE WHEN $4 THEN COALESCE(quarantined_at, now()) ELSE quarantined_at END
		WHERE id=$1`, id, s.foundBy, s.heldFor, quarantine)
	return id, err
}

// quarantineRow sets the row quarantined under the diff record id.
func (a *Adapter) quarantineRow(ctx context.Context, tx pgx.Tx, txid string, vout int, id string) error {
	_, err := tx.Exec(ctx, `UPDATE btc_utxos SET status=$4, owner_kind=$5, owner_id=$6, updated_at=now() WHERE chain=$1 AND txid=$2 AND vout=$3`,
		a.cfg.Chain, txid, vout, StatusQuarantined, OwnerKindQuarantine, id)
	return err
}

// QuarantineInput quarantines an input the pre-sign check of a build found missing or spent (chain.InputChecker), with a diff record (source
// presign, kind presign_<missing|spent>, found by the owner, and the cancelled batch it was held for if it was). It takes the output when it is:
//   - available;
//   - reserved by that same owner (a rebuild's step that rolled back gave it back to the owner's refused, never signed attempt; the chain does not
//     have it, so no attempt that spends it can be valid);
//   - held for a resend (ownerKindResend: the output of a confirmed cancel of a batch, which the members' new batch must spend; the chain does not
//     have it, so no resend can be valid; the batch builder then takes that batch's members out: chain.ErrResendHoldGone).
//
// An output already quarantined is reported as held. An output another owner holds is left alone, and holder names that owner.
func (a *Adapter) QuarantineInput(ctx context.Context, tx pgx.Tx, in chain.MissingInput, ownerKind, ownerID string) (bool, string, error) {
	txid, vout, ok := splitOutpoint(in.Outpoint)
	if !ok {
		return false, "", fmt.Errorf("btc: bad outpoint %q", in.Outpoint)
	}
	var status, okind, oid string
	err := tx.QueryRow(ctx, `SELECT status, COALESCE(owner_kind,''), COALESCE(owner_id,'') FROM btc_utxos WHERE chain=$1 AND txid=$2 AND vout=$3 FOR UPDATE`,
		a.cfg.Chain, txid, vout).Scan(&status, &okind, &oid)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, "no books row", nil
	}
	if err != nil {
		return false, "", err
	}
	heldFor := ""
	switch {
	case status == StatusQuarantined:
		return true, "", nil
	case status == "reserved" && okind == OwnerKindClaimed && strings.HasPrefix(oid, legacyDriftPrefix):
		return true, "", nil // quarantined by a worker of the version before (a rolling deploy): Reconcile moves it over (adoptLegacyDrift)
	case status == "available":
	case status == "reserved" && okind == ownerKind && oid == ownerID:
	case status == "reserved" && okind == ownerKindResend:
		heldFor = oid
	case status == "reserved":
		return false, okind + "/" + oid, nil
	default:
		return false, status, nil
	}
	id, err := a.openDiff(ctx, tx, in.Outpoint, sighting{kind: "presign_" + in.Why, source: diffSourcePresign,
		detail: fmt.Sprintf("the pre-sign check of %s %s found the input %s", ownerKind, ownerID, in.Why), foundBy: ownerKind + " " + ownerID, heldFor: heldFor}, true)
	if err != nil {
		return false, "", err
	}
	return true, "", a.quarantineRow(ctx, tx, txid, vout, id)
}

// RecordReconcileDiffs records the differences of one consistent Reconcile read as the next run of the chain (chain.BooksChainDiffer):
//   - a DiffRowGone on an available row is observed; seen again by the very next run (and the row still available), it is quarantined once its streak
//     is old enough: begun at least o.MinGap ago, or at a lower chain height than this read's. Two runs, not one: a row is gone from the chain for a
//     moment between a transaction of ours confirming and Settle recording it; and not two reads back to back;
//   - more candidates than o.MaxQuarantine in one run: none is quarantined (they are returned as Capped; their streaks go on). A node restored from
//     an old snapshot reads every newer output as gone, and that is not a theft to act on output by output;
//   - a DiffRowGone on a quarantined row updates its record (the books still disagree until an operator resolves it);
//   - a reserved row is never quarantined here: it belongs to a live workflow (the pre-sign check and the workflow's own outcome handle it);
//   - an observation the run does not see again is cleared, so a row back on chain, or settled, starts over.
func (a *Adapter) RecordReconcileDiffs(ctx context.Context, tx pgx.Tx, diffs []chain.OutputDiff, o chain.RecordOpts) (chain.RecordResult, error) {
	var res chain.RecordResult
	if err := tx.QueryRow(ctx, `INSERT INTO btc_reconcile_runs (chain, run) VALUES ($1, 1) ON CONFLICT (chain) DO UPDATE SET run = btc_reconcile_runs.run + 1 RETURNING run`,
		a.cfg.Chain).Scan(&res.Run); err != nil {
		return res, err
	}
	if err := a.adoptLegacyDrift(ctx, tx); err != nil {
		return res, err
	}
	run, height := res.Run, int64(o.Height)
	type candidate struct {
		id, op, txid string
		vout         int
	}
	var due []candidate
	for _, d := range diffs {
		if d.Kind != chain.DiffRowGone || (d.Status != "available" && d.Status != StatusQuarantined) {
			continue
		}
		txid, vout, ok := splitOutpoint(d.Output)
		if !ok {
			continue
		}
		var status string
		err := tx.QueryRow(ctx, `SELECT status FROM btc_utxos WHERE chain=$1 AND txid=$2 AND vout=$3 FOR UPDATE`, a.cfg.Chain, txid, vout).Scan(&status)
		if errors.Is(err, pgx.ErrNoRows) {
			continue
		}
		if err != nil {
			return res, err
		}
		if status != d.Status { // the row changed since the read (Settle, a build): this run says nothing about it
			continue
		}
		var id string
		var last *int64
		var old bool
		err = tx.QueryRow(ctx, `SELECT id, last_seen_run, COALESCE(now() - streak_since >= $3::interval OR $4 > streak_height, false)
			FROM btc_books_chain_diffs WHERE chain=$1 AND outpoint=$2 AND status IN ('observed','quarantined') FOR UPDATE`,
			a.cfg.Chain, d.Output, o.MinGap, height).Scan(&id, &last, &old)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return res, err
		}
		if status == StatusQuarantined {
			if id != "" {
				if _, err := tx.Exec(ctx, `UPDATE btc_books_chain_diffs SET last_seen_run=$2, last_seen_at=now(), first_seen_run=COALESCE(first_seen_run, $2) WHERE id=$1`, id, run); err != nil {
					return res, err
				}
			}
			continue
		}
		if id == "" {
			if _, err := tx.Exec(ctx, `INSERT INTO btc_books_chain_diffs (id, chain, outpoint, kind, source, status, detail, first_seen_run, last_seen_run, streak_since, streak_height)
				VALUES ($1,$2,$3,$4,$5,'observed',$6,$7,$7,now(),$8)`, "bcd-"+uuid.NewString(), a.cfg.Chain, d.Output, d.Kind, diffSourceReconcile, d.Detail, run, height); err != nil {
				return res, err
			}
			continue
		}
		if last == nil || *last != run-1 { // not seen by the run before: the streak starts again
			if _, err := tx.Exec(ctx, `UPDATE btc_books_chain_diffs SET first_seen_run=$2, last_seen_run=$2, last_seen_at=now(), streak_since=now(), streak_height=$3 WHERE id=$1`,
				id, run, height); err != nil {
				return res, err
			}
			continue
		}
		if _, err := tx.Exec(ctx, `UPDATE btc_books_chain_diffs SET last_seen_run=$2, last_seen_at=now() WHERE id=$1`, id, run); err != nil {
			return res, err
		}
		if old {
			due = append(due, candidate{id, d.Output, txid, vout})
		}
	}
	if len(due) > o.MaxQuarantine {
		for _, c := range due {
			res.Capped = append(res.Capped, c.op)
		}
		due = nil
	}
	for _, c := range due {
		if _, err := tx.Exec(ctx, `UPDATE btc_books_chain_diffs SET status='quarantined', quarantined_at=now() WHERE id=$1`, c.id); err != nil {
			return res, err
		}
		if err := a.quarantineRow(ctx, tx, c.txid, c.vout, c.id); err != nil {
			return res, err
		}
		res.Quarantined = append(res.Quarantined, c.op)
	}
	if _, err := tx.Exec(ctx, `UPDATE btc_books_chain_diffs SET status='cleared', last_seen_at=now() WHERE chain=$1 AND status='observed' AND (last_seen_run IS NULL OR last_seen_run < $2)`,
		a.cfg.Chain, run); err != nil {
		return res, err
	}
	return res, nil
}

// OutputOnChain says whether the chain has the output unspent in a block (chain.BooksChainDiffer): gettxout with the mempool included, so an
// output a mempool transaction spends reads as not there, and at least one confirmation, so an output only in the mempool (which may never confirm)
// reads as not there either.
func (a *Adapter) OutputOnChain(ctx context.Context, outpoint string) (bool, error) {
	txid, vout, ok := splitOutpoint(outpoint)
	if !ok {
		return false, fmt.Errorf("btc: bad outpoint %q", outpoint)
	}
	var raw json.RawMessage
	if err := a.rpc.Call(ctx, &raw, "gettxout", txid, vout, true); err != nil {
		return false, fmt.Errorf("btc: gettxout %s: %w", outpoint, err)
	}
	if string(raw) == "null" || len(raw) == 0 {
		return false, nil
	}
	var o struct {
		Confirmations int64 `json:"confirmations"`
	}
	if err := json.Unmarshal(raw, &o); err != nil {
		return false, fmt.Errorf("btc: gettxout %s: %w", outpoint, err)
	}
	return o.Confirmations >= 1, nil
}

// ResolveQuarantined closes the diff record of a quarantined output (chain.BooksChainDiffer):
//   - spent: the row is marked spent (its value leaves the output table; the ledger is the operator's to adjust, see the runbook);
//   - restored (the caller checked that the chain has the output): the row is available again, or held again for the cancelled batch it was held for
//     (its parked members, resumed, are paid with it).
//
// A second resolve the same way changes nothing; any other state of the row is ErrNotQuarantined.
func (a *Adapter) ResolveQuarantined(ctx context.Context, tx pgx.Tx, outpoint, action, by, reason string, onChain bool) (chain.Resolution, error) {
	txid, vout, ok := splitOutpoint(outpoint)
	if !ok {
		return chain.Resolution{}, fmt.Errorf("btc: bad outpoint %q", outpoint)
	}
	if action != chain.ResolveSpent && action != chain.ResolveRestore {
		return chain.Resolution{}, fmt.Errorf("btc: unknown resolution %q", action)
	}
	var status, okind, oid string
	err := tx.QueryRow(ctx, `SELECT status, COALESCE(owner_kind,''), COALESCE(owner_id,'') FROM btc_utxos WHERE chain=$1 AND txid=$2 AND vout=$3 FOR UPDATE`,
		a.cfg.Chain, txid, vout).Scan(&status, &okind, &oid)
	if errors.Is(err, pgx.ErrNoRows) {
		return chain.Resolution{}, chain.ErrNoSuchOutput
	}
	if err != nil {
		return chain.Resolution{}, err
	}
	before := status + " " + okind + "/" + oid
	if status != StatusQuarantined {
		// Repeated: the last record of the output was resolved this way, and the row is where that left it.
		var id, res string
		err := tx.QueryRow(ctx, `SELECT id, COALESCE(resolution,'') FROM btc_books_chain_diffs WHERE chain=$1 AND outpoint=$2 AND status='resolved' ORDER BY resolved_at DESC LIMIT 1`,
			a.cfg.Chain, outpoint).Scan(&id, &res)
		if err == nil && res == action && (action != chain.ResolveSpent || status == "spent") {
			return chain.Resolution{Record: id, Before: before, After: before}, nil
		}
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return chain.Resolution{}, err
		}
		return chain.Resolution{}, fmt.Errorf("%w: %s is %s", chain.ErrNotQuarantined, outpoint, before)
	}
	if action == chain.ResolveRestore && !onChain {
		return chain.Resolution{}, chain.ErrNotOnChain
	}
	var heldFor string
	if err := tx.QueryRow(ctx, `SELECT COALESCE(held_for_resend,'') FROM btc_books_chain_diffs WHERE id=$1 FOR UPDATE`, oid).Scan(&heldFor); err != nil {
		return chain.Resolution{}, fmt.Errorf("btc: the diff record %s of %s: %w", oid, outpoint, err)
	}
	// VB3b-fix1a row 4, fix2: an output an attempt of an anchored owner spends (the newest attempt that spends it decides: a newer owner without the
	// anchor rule gives it back as before) may still be claimed in the zone. Its owner open: it goes back to the owner, whose settle decides. Its
	// owner settled: the one rule of settleLeftovers (claimRule) decides, available or held as claimed by the intent.
	var claimedBy, backTo string
	if action == chain.ResolveRestore && heldFor == "" {
		kind, id, anchored, err := a.newestSpender(ctx, tx, txid, uint32(vout))
		if err != nil {
			return chain.Resolution{}, err
		}
		if anchored {
			var settled bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM btc_attempts WHERE chain=$1 AND owner_kind=$2 AND owner_id=$3 AND settled_at IS NOT NULL)`, a.cfg.Chain, kind, id).Scan(&settled); err != nil {
				return chain.Resolution{}, err
			}
			if !settled {
				backTo = kind + "/" + id
				_, err = tx.Exec(ctx, `UPDATE btc_utxos SET status='reserved', owner_kind=$4, owner_id=$5, updated_at=now() WHERE chain=$1 AND txid=$2 AND vout=$3`, a.cfg.Chain, txid, vout, kind, id)
				if err != nil {
					return chain.Resolution{}, err
				}
			} else if r, err := a.claimRuleOf(ctx, tx, kind, id); err != nil {
				return chain.Resolution{}, err
			} else if !r.available(outpoint) {
				claimedBy = id
				a.alertHeld(r, kind, id, "restore", []string{outpoint})
			}
		}
	}
	var after string
	switch {
	case action == chain.ResolveSpent:
		_, err = tx.Exec(ctx, `UPDATE btc_utxos SET status='spent', updated_at=now() WHERE chain=$1 AND txid=$2 AND vout=$3`, a.cfg.Chain, txid, vout)
		after = "spent " + okind + "/" + oid
	case backTo != "":
		after = "reserved " + backTo
	case heldFor != "":
		_, err = tx.Exec(ctx, `UPDATE btc_utxos SET status='reserved', owner_kind=$4, owner_id=$5, updated_at=now() WHERE chain=$1 AND txid=$2 AND vout=$3`,
			a.cfg.Chain, txid, vout, ownerKindResend, heldFor)
		after = "reserved " + ownerKindResend + "/" + heldFor
	case claimedBy != "":
		_, err = tx.Exec(ctx, `UPDATE btc_utxos SET status='reserved', owner_kind=$4, owner_id=$5, updated_at=now() WHERE chain=$1 AND txid=$2 AND vout=$3`,
			a.cfg.Chain, txid, vout, OwnerKindClaimed, claimedBy)
		after = "reserved " + OwnerKindClaimed + "/" + claimedBy
	default:
		_, err = tx.Exec(ctx, `UPDATE btc_utxos SET status='available', owner_kind=NULL, owner_id=NULL, updated_at=now() WHERE chain=$1 AND txid=$2 AND vout=$3`, a.cfg.Chain, txid, vout)
		after = "available /"
	}
	if err != nil {
		return chain.Resolution{}, err
	}
	if _, err := tx.Exec(ctx, `UPDATE btc_books_chain_diffs SET status='resolved', resolution=$2, resolved_by=$3, reason=$4, resolved_at=now() WHERE id=$1`,
		oid, action, by, reason); err != nil {
		return chain.Resolution{}, err
	}
	return chain.Resolution{Record: oid, Before: before, After: after, Changed: true}, nil
}

// QuarantinedUnder counts the quarantined outputs of the partition's shard under generation gen and their value.
func (a *Adapter) QuarantinedUnder(ctx context.Context, partitionID string, gen int) (int, uint64, error) {
	sh, err := a.shardOfGen(partitionID, gen)
	if err != nil {
		return 0, 0, err
	}
	var n int
	var sats int64
	err = a.pool.QueryRow(ctx, `SELECT count(*), COALESCE(SUM(value),0) FROM btc_utxos WHERE chain=$1 AND partition_id=$2 AND path=$3 AND status=$4`,
		a.cfg.Chain, partitionID, sh.keyPath(), StatusQuarantined).Scan(&n, &sats)
	return n, uint64(sats), err
}

var _ chain.BooksChainDiffer = (*Adapter)(nil)

// legacyDriftPrefix is the owner id prefix under OwnerKindClaimed of an output quarantined by the version before VB2: "drift:<why>:<owner_kind>
// <owner_id>[; held for resend of <batch>]".
const legacyDriftPrefix = "drift:"

// adoptLegacyDrift moves every output the version before VB2 quarantined (reserved, claimed, owner id drift:...) onto the quarantined status with a
// diff record: the data step of migrations/0058, run again by each Reconcile run, because during a rolling deploy a worker of the old version may still
// quarantine that way after the migration ran. Until then the new code takes such a row as quarantined (QuarantineInput holds it).
//   - An output with an open record (Reconcile observed it first) is adopted under that record, which becomes quarantined.
//   - Otherwise a new record is made. Its id includes the row's updated_at, so an output quarantined again by an old worker after its first record was
//     resolved gets a record of its own and is adopted too (an id made of the output and the owner id alone would conflict with the resolved one).
func (a *Adapter) adoptLegacyDrift(ctx context.Context, tx pgx.Tx) error {
	_, err := tx.Exec(ctx, `WITH moved AS (
		SELECT chain, txid, vout, txid || ':' || vout AS outpoint, owner_id, updated_at,
			'bcd-' || md5(chain || ':' || txid || ':' || vout || ':vb1:' || owner_id || ':' || (extract(epoch FROM updated_at) * 1000000)::bigint) AS id,
			NULLIF(split_part(owner_id, '; held for resend of ', 2), '') AS held
		FROM btc_utxos WHERE chain=$1 AND status='reserved' AND owner_kind=$2 AND owner_id LIKE $3 || '%' FOR UPDATE),
	open AS (
		UPDATE btc_books_chain_diffs d SET status='quarantined', quarantined_at=COALESCE(d.quarantined_at, m.updated_at),
			held_for_resend=COALESCE(d.held_for_resend, m.held), detail=d.detail || '; moved from the VB1 drift claim: ' || m.owner_id
		FROM moved m WHERE d.chain=m.chain AND d.outpoint=m.outpoint AND d.status IN ('observed','quarantined')
		RETURNING d.id, d.outpoint),
	rec AS (
		INSERT INTO btc_books_chain_diffs (id, chain, outpoint, kind, source, status, detail, found_by, held_for_resend, first_seen_at, last_seen_at, quarantined_at)
		SELECT id, chain, outpoint, 'presign_' || split_part(owner_id, ':', 2), 'migration', 'quarantined', 'moved from the VB1 drift claim: ' || owner_id,
			split_part(substr(owner_id, length('drift:' || split_part(owner_id, ':', 2) || ':') + 1), '; held for resend of ', 1),
			held, updated_at, updated_at, updated_at
		FROM moved WHERE outpoint NOT IN (SELECT outpoint FROM open) ON CONFLICT DO NOTHING RETURNING id, outpoint),
	adopted AS (SELECT id, outpoint FROM open UNION ALL SELECT id, outpoint FROM rec)
	UPDATE btc_utxos u SET status=$4, owner_kind=$5, owner_id=ad.id, updated_at=now() FROM moved m JOIN adopted ad ON ad.outpoint=m.outpoint
	WHERE u.chain=m.chain AND u.txid=m.txid AND u.vout=m.vout`,
		a.cfg.Chain, OwnerKindClaimed, legacyDriftPrefix, StatusQuarantined, OwnerKindQuarantine)
	return err
}
