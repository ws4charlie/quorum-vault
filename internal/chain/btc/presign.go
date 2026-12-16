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
// every selection until a person looks (VB2 gives it its own status).
const OwnerIDDrift = "drift:"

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

// QuarantineInput reserves the output under OwnerKindClaimed with owner id OwnerIDDrift+"<why>:<owner_kind> <owner_id>", when it is available or
// reserved by that same owner (a rebuild's step that rolled back gave it back to the owner's refused, never signed attempt; the chain does not
// have it, so no attempt that spends it can be valid). An output another owner holds is left alone.
func (a *Adapter) QuarantineInput(ctx context.Context, tx pgx.Tx, in chain.MissingInput, ownerKind, ownerID string) (bool, error) {
	txid, vout, ok := splitOutpoint(in.Outpoint)
	if !ok {
		return false, fmt.Errorf("btc: bad outpoint %q", in.Outpoint)
	}
	tag, err := tx.Exec(ctx, `UPDATE btc_utxos SET status='reserved', owner_kind=$4, owner_id=$5, updated_at=now() WHERE chain=$1 AND txid=$2 AND vout=$3
		AND (status='available' OR (status='reserved' AND owner_kind=$6 AND owner_id=$7))`,
		a.cfg.Chain, txid, vout, OwnerKindClaimed, OwnerIDDrift+in.Why+":"+ownerKind+" "+ownerID, ownerKind, ownerID)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

var _ chain.InputChecker = (*Adapter)(nil)
