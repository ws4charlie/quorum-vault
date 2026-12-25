package chaincheck

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/ws4charlie/quorum-vault/internal/chain/btc"
)

// Reason is the outcome class of one check. The values are metric labels and log fields: a small fixed set.
type Reason string

const (
	// ResultOK: the output exists unspent in a block with the pinned value and script and enough confirmations.
	ResultOK Reason = "ok"
	// ResultExempt: the caller's own signed CPFP parent (its change is not in a block yet); not asked of the node.
	ResultExempt Reason = "exempt"
	// Missing: the node has no unspent output there in a block (gettxout answered null): never created, already spent, or only in the mempool.
	Missing Reason = "missing"
	// ValueMismatch: the output's value is not the pinned value.
	ValueMismatch Reason = "value_mismatch"
	// ScriptMismatch: the output's script is not the script of the pinned key path.
	ScriptMismatch Reason = "script_mismatch"
	// TooFewConfirmations: fewer than anchor_min_conf (the anchor) or input_min_conf (any other input) confirmations.
	TooFewConfirmations Reason = "too_few_confirmations"
	// ChainUnavailable: the node is down, timed out, answered an error or is in initial block download. Retryable.
	ChainUnavailable Reason = "chain_unavailable"
	// ChainRecheck: the decider found an input to be a first claim under the guard's lock that was held when the check ran, so it has no answer for it
	// (gateway chaincheck_hook.go). Enforce retries; observe signs and counts it.
	ChainRecheck Reason = "chain_recheck"
)

// Results is every outcome, in the order the metrics list them.
var Results = []Reason{ResultOK, ResultExempt, Missing, ValueMismatch, ScriptMismatch, TooFewConfirmations, ChainUnavailable, ChainRecheck}

// Lagging reports whether r is an answer a node behind the chain gives for a good coin (missing, too_few_confirmations): a retry within lag_grace.
func Lagging(r Reason) bool { return r == Missing || r == TooFewConfirmations }

// Mismatches are the outcomes that say the pin and the chain disagree. value_mismatch and script_mismatch are final at once; missing and
// too_few_confirmations become final once lag_grace has passed for the outpoint (before that they are a retry, and not counted here).
var Mismatches = []Reason{Missing, ValueMismatch, ScriptMismatch, TooFewConfirmations}

// Input is one outpoint a signing would claim, with what the job pins for it.
type Input struct {
	Txid string
	Vout uint32
	// ValueSats is the pinned value.
	ValueSats uint64
	// Script is the scriptPubKey of the pinned key path (KeyPathScript).
	Script []byte
	// Anchor marks the anchor input: it needs anchor_min_conf confirmations instead of input_min_conf.
	Anchor bool
	// OwnSignedParent marks the change of the caller's own signed CPFP parent (signed_parents): exempt, since it is not in a block yet and the zone
	// itself signed the transaction that creates it.
	OwnSignedParent bool
}

// Outpoint is txid:vout.
func (in Input) Outpoint() string { return fmt.Sprintf("%s:%d", in.Txid, in.Vout) }

// Params are the confirmation floors and the network the node must be on.
type Params struct {
	AnchorMinConf int64  // N
	InputMinConf  int64  // M
	Network       string // getblockchaininfo's chain the node must report ("": not compared)
}

// ParamsOf takes the floors and the network from a config.
func ParamsOf(c Config) Params {
	return Params{AnchorMinConf: c.AnchorMinConf, InputMinConf: c.InputMinConf, Network: c.Network}
}

// Exempt is what Check returns for the caller's own signed CPFP parent: not asked of the node and not a pass (ReasonOf gives ResultExempt). A caller
// that reads any non-nil result as "not ok" refuses it, never signs it as checked.
var Exempt = errors.New("zone chain check: exempt (the caller's own signed CPFP parent; not asked of the node)")

// Error is a check that did not pass.
type Error struct {
	Reason   Reason
	Outpoint string
	Detail   string
	cause    error
}

// Unwrap is the node's own error behind a ChainUnavailable (a NetworkError, a timeout), when there is one.
func (e *Error) Unwrap() error { return e.cause }

func (e *Error) Error() string {
	return fmt.Sprintf("zone chain check %s: %s: %s", e.Outpoint, e.Reason, e.Detail)
}

// Retryable says whether the same check may pass later without anything changing in the job: only a node that could not answer.
func (e *Error) Retryable() bool { return e.Reason == ChainUnavailable }

// ReasonOf is the outcome class of a Check result: ResultOK for nil, ResultExempt for Exempt, the Error's reason otherwise.
func ReasonOf(err error) Reason {
	if err == nil {
		return ResultOK
	}
	if err == Exempt {
		return ResultExempt
	}
	if e, ok := err.(*Error); ok {
		return e.Reason
	}
	return ChainUnavailable
}

// Check asks node about one input. It returns nil when the input passes, Exempt for the caller's own signed parent, and an *Error with the reason
// otherwise. The node is down, slow, in initial block download or on another network: ChainUnavailable, never a pass.
func Check(ctx context.Context, node Node, p Params, in Input) error {
	if in.OwnSignedParent {
		return Exempt
	}
	if err := staticCheck(in); err != nil {
		return err
	}
	if err := Ready(ctx, node, p.Network); err != nil {
		return &Error{Reason: ChainUnavailable, Outpoint: in.Outpoint(), Detail: err.Error(), cause: err}
	}
	return checkOut(ctx, node, p, in)
}

// staticCheck is what can be judged without the node.
func staticCheck(in Input) error {
	if b, err := hex.DecodeString(in.Txid); err != nil || len(b) != 32 {
		return &Error{Reason: Missing, Outpoint: in.Outpoint(), Detail: "the txid is not 32 bytes of hex"}
	}
	if len(in.Script) == 0 {
		return &Error{Reason: ScriptMismatch, Outpoint: in.Outpoint(), Detail: "no pinned script"}
	}
	return nil
}

// NetworkError is a node on another network than the zone's: chain_unavailable, with its own log text.
type NetworkError struct{ Node, Zone string }

func (e *NetworkError) Error() string {
	return fmt.Sprintf("node on network %s, zone on %s", e.Node, e.Zone)
}

// IsWrongNetwork reports whether err (or an *Error's detail source) is a NetworkError.
func IsWrongNetwork(err error) bool {
	var ne *NetworkError
	return errors.As(err, &ne)
}

// Ready asks getblockchaininfo whether the node can answer for the zone: an error when it is down, slow, in initial block download or on another
// network than network ("": not compared).
func Ready(ctx context.Context, node Node, network string) error {
	ci, err := node.ChainInfo(ctx)
	if err != nil {
		return err
	}
	if network != "" && ci.Chain != network {
		return &NetworkError{Node: ci.Chain, Zone: network}
	}
	if ci.InitialBlockDownload {
		return fmt.Errorf("the node is in initial block download (blocks %d, headers %d)", ci.Blocks, ci.Headers)
	}
	return nil
}

// checkOut is the gettxout part of Check, for a node Ready answered for.
func checkOut(ctx context.Context, node Node, p Params, in Input) error {
	fail := func(r Reason, format string, a ...any) error {
		return &Error{Reason: r, Outpoint: in.Outpoint(), Detail: fmt.Sprintf(format, a...)}
	}
	out, err := node.TxOut(ctx, in.Txid, in.Vout)
	if err != nil {
		return &Error{Reason: ChainUnavailable, Outpoint: in.Outpoint(), Detail: err.Error(), cause: err}
	}
	if out == nil {
		return fail(Missing, "no unspent output in a block")
	}
	if out.ValueSats != in.ValueSats {
		return fail(ValueMismatch, "chain %d sats, pinned %d", out.ValueSats, in.ValueSats)
	}
	if !bytes.Equal(out.Script, in.Script) {
		return fail(ScriptMismatch, "chain %x, pinned %x", out.Script, in.Script)
	}
	need, what := p.InputMinConf, "input_min_conf"
	if in.Anchor {
		need, what = p.AnchorMinConf, "anchor_min_conf"
	}
	if out.Confirmations < need {
		return fail(TooFewConfirmations, "%d confirmations, %s %d", out.Confirmations, what, need)
	}
	return nil
}

// KeyPathScript is the scriptPubKey of the account key at path under generation gen (1: the configured key): what an input of that key path pays.
func KeyPathScript(acct *btc.Account, gen uint32, path []uint32) ([]byte, error) {
	addr, err := acct.AddressAt(gen, path)
	if err != nil {
		return nil, err
	}
	return btc.OutputScript(addr, acct.Params)
}

// InputsOf is the inputs of a sign job's payload as the check takes them: the pinned value and the script of each input's key path (under its
// generation), input 0 the anchor when the payload asks for the anchor rule, and ownParent (may be nil) marking the outpoints of the caller's own
// signed CPFP parents. A generation above 1 needs acct's generation loader.
func InputsOf(p btc.Payload, acct *btc.Account, ownParent func(txid string, vout uint32) bool) ([]Input, error) {
	out := make([]Input, 0, len(p.Inputs))
	for i, pi := range p.Inputs {
		gen := pi.Gen
		if gen == 0 {
			gen = 1
		}
		script, err := KeyPathScript(acct, gen, pi.Path)
		if err != nil {
			return nil, fmt.Errorf("zone chain check: input %d (%s:%d): %w", i, pi.TxID, pi.Vout, err)
		}
		out = append(out, Input{Txid: pi.TxID, Vout: pi.Vout, ValueSats: pi.Value, Script: script, Anchor: p.AnchorRule && i == 0,
			OwnSignedParent: ownParent != nil && ownParent(pi.TxID, pi.Vout)})
	}
	return out, nil
}
