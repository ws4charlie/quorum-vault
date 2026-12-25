package chain

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
)

// PC2: abandon of a parked payment owner. An abandon gives a customer money back (or frees what a move held), so it rests on POSITIVE evidence (R1): a named
// transaction S, at the chain's safe depth on its best chain, that consumed what every version of the owner needed (Bitcoin: an input common to every
// version; EVM: the nonce; Solana: the nonce account's stored value). It never rests on "our transaction was not found".

// AbandonVersion is one attempt of the owner (custody.OwnerVersions): every job of it, on every track.
type AbandonVersion struct {
	ID       string   // the attempt id (its first job's id)
	Track    string   // its track; a CPFP child ("cpfp:") pays a fee from a version's output and is no version of the payment, but it is ours
	Payloads [][]byte // the payloads of its jobs
	Digests  [][]byte // the digests of its jobs
	MayExist bool     // a signature may exist (done, failed, signer_refused): S must be shown to have consumed what it needs
}

// AbandonQuery is what a proof is about.
type AbandonQuery struct {
	OwnerKind, OwnerID, PartitionID string
	IntentID                        string           // the owner's send intent (Bitcoin: the coins it leaves held are claimed under it)
	Versions                        []AbandonVersion // every attempt of the owner; the caller has already waited for live ones
	// a hint from the proposer, checked by exactly the same rules as a search; never evidence by itself
	Spender, Block string
	From           uint64 // Bitcoin: resume the scan at this height (a skipped S gives "not found", which refuses: never evidence)
	MaxBlocks      int    // Bitcoin: the most blocks one call scans (0: no bound)
}

// AbandonEvidence is the named S. It is what the approvers sign (change.ParkedProof).
type AbandonEvidence struct {
	Spender  string
	Block    string
	Height   uint64
	Consumed string
	By       string // EVM: "authorization" when an EIP-7702 authorization of the sender used the nonce
	// SpenderJob is a sign job of ANOTHER owner of ours whose transaction is S (no incident needed); "" when S is of no owner of ours
	SpenderJob string
}

// AbandonInput is what the release does with one input of the owner's versions (Bitcoin).
type AbandonInput struct {
	Outpoint string
	Action   string // AbandonSpentForeign, AbandonSpentOurs or AbandonClaimed
	Spender  string // the transaction that spent it (for the two spent actions)
}

// The actions on an input after an abandon (Gate, B2).
const (
	AbandonSpentForeign = "spent_foreign" // spent at depth by a transaction of no owner of ours: spent, with a books-vs-chain record (VW1 writes it off)
	AbandonSpentOurs    = "spent_ours"    // spent at depth by a transaction of another owner of ours: spent, no loss
	AbandonClaimed      = "claimed"       // unspent: held as claimed/<intent> (option C, or a write-off, frees it)
)

// AbandonPlan is the release's chain reading, made before its transaction (a node is never asked inside one): per input on Bitcoin, nothing on the
// account chains (their allocation is marked abandoned).
type AbandonPlan struct {
	Inputs []AbandonInput
}

// AbandonProver is a chain that can prove an abandon.
//   - ProveAbandon names S (the route, when the change is proposed).
//   - RecheckAbandon checks the evidence again: S is still in the best chain in the same block at depth, it still consumes what every version needs, no
//     version of ours is in the chain, and S is still of another owner of ours exactly when e.SpenderJob is set (apply, and the workflow before the release).
//   - PlanAbandonReservation reads the chain for the release; ApplyAbandonReservation writes it in the release's transaction: the owner's reservation is
//     closed as used (Bitcoin per input; EVM and Solana: the allocation abandoned, so the nonce or value is never handed out again).
//
// AbandonByAuthorization is AbandonEvidence.By when an EIP-7702 authorization of the sender used the nonce (change.ParkedProofByAuthorization).
const AbandonByAuthorization = "authorization"

// Errors: ErrNodeUnavailable (wait; 503 at the route), ErrAbandonWait (wait: S below depth, a bounded scan to resume), ErrAbandonRefused (final),
// ErrAbandonCancel (final for an abandon: cancel instead), *AbandonOursError (S, or a transaction found, is a version of this owner: settle as it).
type AbandonProver interface {
	ProveAbandon(ctx context.Context, q AbandonQuery) (AbandonEvidence, error)
	RecheckAbandon(ctx context.Context, q AbandonQuery, e AbandonEvidence) error
	PlanAbandonReservation(ctx context.Context, q AbandonQuery, e AbandonEvidence) (AbandonPlan, error)
	ApplyAbandonReservation(ctx context.Context, tx pgx.Tx, q AbandonQuery, e AbandonEvidence, p AbandonPlan, changeID string) error
}

var (
	// ErrAbandonWait: the evidence is not there yet (S below depth; a bounded scan to resume); ask again later.
	ErrAbandonWait = errors.New("chain: the abandon waits")
	// ErrAbandonRefused: the chain does not prove the abandon; final for this proposal.
	ErrAbandonRefused = errors.New("chain: the abandon is refused")
	// ErrAbandonCancel: what every version needs is unspent on the chain: the owner is cancelled, not abandoned.
	ErrAbandonCancel = errors.New("chain: what every version needs is unspent: cancel, not abandon")
)

// AbandonScanError is a bounded Bitcoin scan that stopped before the tip: call again from Reached+1 (the route answers 503 with it).
type AbandonScanError struct {
	From, Reached uint64
}

func (e *AbandonScanError) Error() string {
	return fmt.Sprintf("the scan reached height %d without finding S (from %d): ask again with from=%d", e.Reached, e.From, e.Reached+1)
}

func (e *AbandonScanError) Unwrap() error { return ErrAbandonWait }

// AbandonOursError: S, or a transaction found while proving, is a version of this owner. The owner settles as it through the normal path, never by abandon.
// AbandonUnprovableError (Gate B4, Solana): the value every version needs was advanced or withdrawn by transactions that did not sign it (an ordinary
// advance or withdraw of the nonce account, top level or inner), with no durable-nonce transaction on the value. Which value such a transaction consumed
// cannot be read from it, so the abandon is refused with this reason (never "cannot answer"); the owner stays parked with no product exit, and an
// operator checks who used the nonce authority.
type AbandonUnprovableError struct {
	Account, Value string
	Movers         []string
}

func (e *AbandonUnprovableError) Error() string {
	return fmt.Sprintf("not provable: the value %s of %s was advanced or withdrawn by %s, which did not sign it, and no durable-nonce transaction on it exists: which value that consumed cannot be proven; the owner stays parked: check who used the nonce authority",
		e.Value, e.Account, strings.Join(e.Movers, ", "))
}

func (e *AbandonUnprovableError) Unwrap() error { return ErrAbandonRefused }

type AbandonOursError struct {
	TxID    string
	Version string // the attempt id
}

func (e *AbandonOursError) Error() string {
	return fmt.Sprintf("ours: settle as %s (attempt %s)", e.TxID, e.Version)
}
