package btc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/ws4charlie/quorum-vault/internal/chain"
)

// The release cancel (VB3b C3). An anchored intent whose send settled may leave outputs the core holds as claimed by the intent (Settle, C1): the zone
// may still hold them for an unsigned or replaced version, and it never learns the send confirmed. Its claims are freed only by a signed cancel of the
// intent (VB3b Z1: the zone releases the intent's other claims when the cancel is signed). The release cancel is that cancel: it spends the intent's
// anchor alone, which the settled send already spent, so it can never confirm and the core never broadcasts it. Once its signature is recorded the core
// makes the held outputs available (ReleaseClaimed).

// ErrNoSettledVersion: the intent has no settled anchored send, so a release cancel would not be safe (a version of it may still confirm).
var ErrNoSettledVersion = errors.New("btc: the intent has no settled anchored send")

// ErrNotDeepEnough: the intent's settled send is not yet as deep as the scanner's safe depth (Config.Confirmations): a reorganization could still take
// it out, and a version of the intent the release lets the zone forget could then confirm in its place.
var ErrNotDeepEnough = errors.New("btc: the intent's settled send is not at the safe depth yet")


// ErrNothingHeld: no output is held as claimed by the intent.
var ErrNothingHeld = errors.New("btc: no output is held as claimed by the intent")

// ClaimRelease is a built release cancel.
type ClaimRelease struct {
	Unsigned    chain.UnsignedTx
	PartitionID string
	To          string   // the shard the cancel pays (its own, under the anchor's generation)
	Held        []string // the outputs held as claimed by the intent, "<txid>:<vout>"
	TxID        string   // the release cancel's txid (never broadcast: the core recognises it on chain, ReleaseTxIDs)
	// OwnerKind is the owner kind of the intent's attempts. CancelVersion: the intent has a cancel version, signed or not, which holds the anchor in
	// the zone (the gateway takes it at its decision); the release is then a further version of that cancel's own intent (VB3b Z3), not a new cancel.
	OwnerKind     string
	CancelVersion bool
}

// BuildClaimRelease builds the release cancel of the intent: input 0 of its settled anchored send (the anchor) alone, back to the shard it came from,
// at the lowest fee the caps allow. Nothing is recorded in the attempts: it is never broadcast and never settles.
func (a *Adapter) BuildClaimRelease(ctx context.Context, tx pgx.Tx, intentID string) (ClaimRelease, error) {
	if err := a.refreshCaps(ctx); err != nil {
		return ClaimRelease{}, err
	}
	var raw []byte
	var height *int64
	var ownerKind string
	err := tx.QueryRow(ctx, `SELECT payload, settled_height, owner_kind FROM btc_attempts WHERE chain=$1 AND owner_id=$2 AND kind='send' AND settled_at IS NOT NULL AND (payload->>'anchor_rule')::boolean
		ORDER BY settled_at DESC, txid LIMIT 1`, a.cfg.Chain, intentID).Scan(&raw, &height, &ownerKind)
	if errors.Is(err, pgx.ErrNoRows) {
		return ClaimRelease{}, ErrNoSettledVersion
	}
	if err != nil {
		return ClaimRelease{}, err
	}
	// VB3b-fix0 3: only once the settled send is at the scanner's safe depth (a settle recorded without its height, before VB5, is not accepted).
	tip, err := a.rpc.BlockCount(ctx)
	if err != nil {
		return ClaimRelease{}, err
	}
	if height == nil || *height < 0 || tip+1 < *height+int64(a.cfg.Confirmations) {
		h := int64(-1)
		if height != nil {
			h = *height
		}
		return ClaimRelease{}, fmt.Errorf("%w: settled at height %d, the tip is %d, the safe depth %d", ErrNotDeepEnough, h, tip, a.cfg.Confirmations)
	}
	held, err := a.heldBy(ctx, tx, intentID, false)
	if err != nil {
		return ClaimRelease{}, err
	}
	if len(held) == 0 {
		return ClaimRelease{}, ErrNothingHeld
	}
	// A cancel version of the intent, signed or not (the gateway takes the anchor for it at its decision): a new cancel of the intent spending the
	// anchor would be refused there (the anchor is consumed by that cancel), so the caller enqueues this one under that cancel's own intent.
	_, spends, err := a.cancelInputs(ctx, tx, ownerKind, intentID)
	if err != nil {
		return ClaimRelease{}, err
	}
	p, err := DecodePayload(raw)
	if err != nil {
		return ClaimRelease{}, err
	}
	anchor := p.Inputs[0]
	var part string
	if err := tx.QueryRow(ctx, `SELECT partition_id FROM btc_utxos WHERE chain=$1 AND txid=$2 AND vout=$3`, a.cfg.Chain, anchor.TxID, anchor.Vout).Scan(&part); err != nil {
		return ClaimRelease{}, fmt.Errorf("btc: partition of the anchor %s:%d: %w", anchor.TxID, anchor.Vout, err)
	}
	sh, err := a.shardOfGen(part, int(genOf(anchor.Gen)))
	if err != nil {
		return ClaimRelease{}, err
	}
	vs := vsize(1, sh.script)
	fee := min(vs, a.feeCap(vs)) // 1 sat/vB: it is never relayed
	if anchor.Value < fee+DustLimit(KindP2WPKH) {
		return ClaimRelease{}, fmt.Errorf("btc: the anchor holds %d sats, too little for a cancel", anchor.Value)
	}
	c := Payload{Version: PayloadVersion, Inputs: []PayloadInput{anchor}, Outputs: []PayloadOutput{{Address: sh.address, Value: anchor.Value - fee}}, FeeCapsSeq: a.capsSeq()}
	built, err := BuildUnsigned(c, a.acct)
	if err != nil {
		return ClaimRelease{}, err
	}
	cr, err := json.Marshal(c)
	if err != nil {
		return ClaimRelease{}, err
	}
	return ClaimRelease{Unsigned: unsignedOf(a.cfg.Chain, built, cr, sh.partition, c), PartitionID: sh.partition, To: sh.address, Held: held, TxID: built.TxID,
		OwnerKind: ownerKind, CancelVersion: len(spends) > 0}, nil
}

// ReleaseClaimed makes the outputs held as claimed by the intent available, and returns them. Call it only once the intent's release cancel (or any
// cancel of it) is signed: the zone has released them then.
func (a *Adapter) ReleaseClaimed(ctx context.Context, tx pgx.Tx, intentID string) ([]string, error) {
	return a.heldBy(ctx, tx, intentID, true)
}

func (a *Adapter) heldBy(ctx context.Context, tx pgx.Tx, intentID string, release bool) ([]string, error) {
	q := `SELECT txid || ':' || vout FROM btc_utxos WHERE chain=$1 AND owner_kind=$2 AND owner_id=$3 AND status='reserved' ORDER BY txid, vout FOR UPDATE`
	if release {
		q = `UPDATE btc_utxos SET status='available', owner_kind=NULL, owner_id=NULL, updated_at=now() WHERE chain=$1 AND owner_kind=$2 AND owner_id=$3 AND status='reserved'
			RETURNING txid || ':' || vout`
	}
	rows, err := tx.Query(ctx, q, a.cfg.Chain, OwnerKindClaimed, intentID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}
