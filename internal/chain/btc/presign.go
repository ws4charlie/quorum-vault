package btc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/ws4charlie/quorum-vault/internal/chain"
)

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

var _ chain.InputChecker = (*Adapter)(nil)
