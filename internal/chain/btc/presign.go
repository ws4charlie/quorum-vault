package btc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/ws4charlie/quorum-vault/internal/chain"
)

// OwnerIDDrift is the prefix of the owner id of an output quarantined because the chain does not have it (books vs chain drift): the rest says why
// and whose build found it, "drift:<missing|spent>:<owner_kind> <owner_id>". The output is reserved under OwnerKindClaimed, which keeps it out of
// every selection until a person looks (VB2 gives it its own status). A resend's held output adds resendSuffix and the batch it was held for.
const OwnerIDDrift = "drift:"

// resendSuffix follows the drift owner id of a quarantined resend-held output, before the batch it was held for.
const resendSuffix = "; held for resend of "

// rpcNoSuchTx is the node's code for "No such mempool or blockchain transaction".
const rpcNoSuchTx = -5

// MissingInputs looks at every input of u with gettxout, the mempool included: null means the chain does not have the output any more. The node
// keeps every transaction (-txindex), so getrawtransaction tells whether the transaction that made it is known (then the output was spent) or not
// (missing). Any error of the node is returned as it is: the caller signs nothing and does not quarantine.
func (a *Adapter) MissingInputs(ctx context.Context, u chain.UnsignedTx) ([]chain.MissingInput, error) {
	p, err := DecodePayload(u.Payload)
	if err != nil {
		return nil, err
	}
	var out []chain.MissingInput
	for _, in := range p.Inputs {
		var o json.RawMessage
		if err := a.rpc.Call(ctx, &o, "gettxout", in.TxID, in.Vout, true); err != nil {
			return nil, fmt.Errorf("btc: gettxout %s:%d: %w", in.TxID, in.Vout, err)
		}
		if string(o) != "null" && len(o) != 0 {
			continue
		}
		why := "spent"
		var raw json.RawMessage
		if err := a.rpc.Call(ctx, &raw, "getrawtransaction", in.TxID, false); err != nil {
			var re *RPCError
			if !errors.As(err, &re) || re.Code != rpcNoSuchTx {
				return nil, fmt.Errorf("btc: getrawtransaction %s: %w", in.TxID, err)
			}
			why = "missing"
		}
		out = append(out, chain.MissingInput{Outpoint: fmt.Sprintf("%s:%d", in.TxID, in.Vout), Why: why})
	}
	return out, nil
}

// QuarantineInput reserves the output under OwnerKindClaimed with owner id OwnerIDDrift+"<why>:<owner_kind> <owner_id>", when it is:
//   - available;
//   - reserved by that same owner (a rebuild's step that rolled back gave it back to the owner's refused, never signed attempt; the chain does not
//     have it, so no attempt that spends it can be valid);
//   - held for a resend (ownerKindResend: the output of a confirmed cancel of a batch, which the members' new batch must spend; the chain does not
//     have it, so no resend can be valid; the batch builder then leaves that batch's members out: limit in BuildBatch).
//
// An output another owner holds is left alone, and holder names that owner.
func (a *Adapter) QuarantineInput(ctx context.Context, tx pgx.Tx, in chain.MissingInput, ownerKind, ownerID string) (bool, string, error) {
	txid, vout, ok := splitOutpoint(in.Outpoint)
	if !ok {
		return false, "", fmt.Errorf("btc: bad outpoint %q", in.Outpoint)
	}
	// A resend's held output keeps the batch it was held for in its owner id ("; held for resend of <batch>"), so the batch builder can name it when
	// it parks that batch's members (driftOfResend).
	tag, err := tx.Exec(ctx, `UPDATE btc_utxos SET status='reserved', owner_kind=$4, updated_at=now(),
		owner_id = $5 || CASE WHEN status='reserved' AND owner_kind=$8 THEN $9 || owner_id ELSE '' END
		WHERE chain=$1 AND txid=$2 AND vout=$3
		AND (status='available' OR (status='reserved' AND ((owner_kind=$6 AND owner_id=$7) OR owner_kind=$8)))`,
		a.cfg.Chain, txid, vout, OwnerKindClaimed, OwnerIDDrift+in.Why+":"+ownerKind+" "+ownerID, ownerKind, ownerID, ownerKindResend, resendSuffix)
	if err != nil {
		return false, "", err
	}
	if tag.RowsAffected() == 1 {
		return true, "", nil
	}
	var holder string
	err = tx.QueryRow(ctx, `SELECT CASE WHEN status='reserved' THEN COALESCE(owner_kind,'') || '/' || COALESCE(owner_id,'') ELSE status END
		FROM btc_utxos WHERE chain=$1 AND txid=$2 AND vout=$3`, a.cfg.Chain, txid, vout).Scan(&holder)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, "no books row", nil
	}
	return false, holder, err
}

var _ chain.InputChecker = (*Adapter)(nil)
