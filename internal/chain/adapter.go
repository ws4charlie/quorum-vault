// Package chain defines the chain-neutral interface every chain cell
// implements (EVM, BTC, Solana). Frozen after P0; changes go through the lead.
// The demo's Ethereum signing helpers live in internal/chain/eth and are unrelated.
package chain

import (
	"context"
	"errors"
	"math/big"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ws4charlie/quorum-vault/internal/coldsign"
	"github.com/ws4charlie/quorum-vault/internal/signjob"
)

// ErrNotSupported is returned by BuildReplacement and BuildCancel on chains without them.
var ErrNotSupported = errors.New("chain: operation not supported")

// Adapter is one chain cell: address derivation, deposit scanning, and
// building, assembling, broadcasting and tracking transactions. It never signs;
// signatures come back through the sign-job path.
type Adapter interface {
	Chain() string
	DeriveDepositAddress(ctx context.Context, customerID string, index uint64) (DepositAddress, error)
	// Scan returns deposits observed from fromHeight up to the chain's safe head.
	Scan(ctx context.Context, fromHeight uint64) (ScanResult, error)
	// BuildWithdrawal and BuildSweep run inside the caller's transaction, so
	// resources they reserve (EVM nonces, BTC UTXOs) commit or roll back with
	// the withdrawal or sweep row.
	BuildWithdrawal(ctx context.Context, tx pgx.Tx, w WithdrawalIntent) (UnsignedTx, error)
	BuildSweep(ctx context.Context, tx pgx.Tx, s SweepIntent) (UnsignedTx, error)
	// BuildReplacement builds a fee-bumped replacement of a stuck transaction
	// owned by (ownerKind, ownerID). Chains without replacement return ErrNotSupported.
	BuildReplacement(ctx context.Context, tx pgx.Tx, ownerKind, ownerID string) (UnsignedTx, error)
	// BuildCancel builds a transaction that frees what was reserved for
	// (ownerKind, ownerID) when its job was refused (EVM: the nonce, so later
	// transactions of the same sender can proceed). It is optional: a chain
	// that has nothing to free after a refusal returns ErrNotSupported, and the
	// workflows then go on without a cancel.
	BuildCancel(ctx context.Context, tx pgx.Tx, ownerKind, ownerID string) (UnsignedTx, error)
	// Assemble joins the payload of u with one signature per input of u, in the
	// order of u.Inputs().
	Assemble(u UnsignedTx, sigs []Signature) (SignedTx, error)
	Broadcast(ctx context.Context, s SignedTx) (txHash string, err error)
	Status(ctx context.Context, txHash string) (TxStatus, error)
	EstimateSweepFee(ctx context.Context, s SweepIntent) (*big.Int, error)
	// TxFee is the fee a mined transaction paid, in the chain's native base
	// units (EVM: gas used x effective gas price). A reverted transaction paid
	// it too. Errors if the transaction has no receipt yet.
	TxFee(ctx context.Context, txHash string) (*big.Int, error)
	// MovedAssets lists what a mined sweep transaction actually moved out of
	// deposit addresses, as reported by the chain itself (EVM: Forwarder Swept
	// events from known forwarders; one entry per address and asset). A sweep
	// can move more than it expected (a deposit landed meanwhile, or ETH rides
	// along with a token sweep), so accounting uses this, not the intent.
	MovedAssets(ctx context.Context, txHash string) ([]MovedAsset, error)
	// Outcome decides what became of every attempt (the original transaction,
	// its fee-bumped replacements and any cancel) that was ever broadcast for
	// the owner. Any attempt may be the one that confirms, so it looks at all.
	Outcome(ctx context.Context, ownerKind, ownerID string) (Outcome, error)
	// Reservation reports what the owner's transaction still holds on the chain
	// side (EVM: a nonce). While Open is true some signature for it may yet be
	// broadcast, so the owner's funds must not be released.
	Reservation(ctx context.Context, q Querier, ownerKind, ownerID string) (Reservation, error)
}

// Querier is the read side of a database handle (a pgx.Tx or a pool).
type Querier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// Attempt kinds of Outcome.Kind.
const (
	AttemptSend   = "send"   // the owner's own transaction or a fee-bumped replacement of it
	AttemptCancel = "cancel" // a transaction that frees what the owner reserved
)

// OutcomeState says whether the attempts of an owner are decided.
type OutcomeState string

const (
	// OutcomeOpen: nothing is decided; some attempt may still confirm (or none was ever broadcast).
	OutcomeOpen OutcomeState = "open"
	// OutcomeConfirmed: one attempt confirmed. Hash and Kind say which; Failed says it ran and failed.
	OutcomeConfirmed OutcomeState = "confirmed"
	// OutcomeConsumed: what the owner reserved was used by a transaction this system did not make, and none of the owner's attempts confirmed.
	OutcomeConsumed OutcomeState = "consumed"
)

// Outcome is the combined state of an owner's attempts.
type Outcome struct {
	State    OutcomeState
	Hash     string // the attempt that decided it (OutcomeConfirmed)
	Kind     string // AttemptSend or AttemptCancel, of that attempt
	Failed   bool   // the deciding attempt confirmed but failed (EVM: reverted); it still paid its fee
	Attempts int    // how many attempts were ever broadcast
	Detail   string // for OutcomeConsumed: what was used, for the operator's alert (Bitcoin: ForeignSpend and the input)
	// FeeRefusals counts the replacements the node refused for a fee that was too low (Bitcoin). They were never in the mempool, so they do not count
	// against the limit on replacements; the next fee is raised above the highest of them.
	FeeRefusals int
	// Child says a CPFP child of the owner's newest send was broadcast and is not decided (Bitcoin). The send is then pulled in by the child, not replaced:
	// the workflow raises the child's fee instead of the send's. Absent (false) in histories recorded before.
	Child bool
	// Refusal is the node's last refusal of an attempt for a reason a higher fee does not cure (Bitcoin), or "". The fee is not raised for it: an
	// operator looks.
	Refusal string
	// ResentAt: when the node last took one of the owner's attempts sent again after it had forgotten all of them (a restart with an empty mempool, an
	// eviction), from the database, so every later call reports it too (Bitcoin; zero if never). Forgotten: the node knows none of them now (none was
	// due to be sent again, or the node refused what was). Either way the node has not had the transaction for a while, so it is not "stuck" in it: the
	// workflow gives it the stuck time again, once, before a bump, so that a forgotten transaction comes back as it was instead of a bump taking its
	// place at a higher fee. Absent (zero) in histories recorded before.
	ResentAt  time.Time
	Forgotten bool
	// Mined: an attempt is in a block, below the safe depth (Bitcoin; false elsewhere). Read only by the parked resolution (PC1-fix1), which waits on
	// such an owner instead of refusing; released workflows do not see it (NonceResult has no such field).
	Mined bool
}

// Reservation is what an owner's transaction holds on the chain side.
type Reservation struct {
	Open bool
	// Account is the sender the reservation belongs to (EVM: the hot address whose nonce it is).
	Account string
	// Detail describes the reservation for an alert.
	Detail string
}

// MovedAsset is an amount a sweep moved out of one deposit address.
type MovedAsset struct {
	Address string
	Asset   string   // configured symbol, e.g. "ETH", "USDT"
	Amount  *big.Int // base units, > 0
}

// DepositAddress kinds, matching deposit_addresses.kind.
const (
	KindForwarder = "forwarder"
	KindXpub      = "xpub"
	KindEd25519   = "ed25519"
)

// DepositAddress is a per-customer deposit address.
type DepositAddress struct {
	Chain           string
	Address         string
	Kind            string
	DerivationIndex uint64
	Asset           string // empty = any asset on the chain
}

// ObservedDeposit is one incoming transfer seen on chain.
type ObservedDeposit struct {
	Chain       string
	Asset       string
	Address     string
	Amount      *big.Int // base units
	BlockHeight uint64
	TxHash      string
	// DedupKey is unique per transfer: chain:tx_hash:log_index (EVM),
	// chain:txid:vout (BTC), chain:sig:ix:inner_ix (Solana).
	DedupKey string
}

// ScanResult is what Scan found, plus the highest height that is safe to
// resume from (past the confirmation or finality depth).
type ScanResult struct {
	Deposits []ObservedDeposit
	// SafeHeadHeight is the highest height this result covers: the caller continues at SafeHeadHeight+1.
	SafeHeadHeight uint64
	// Blocks lists the blocks this result read, for chains that detect reorgs by comparing hashes (Bitcoin). The caller
	// stores them in the same transaction as the deposits and the cursor, and gives the last one back as the check of
	// the next scan (see ScanCheck).
	Blocks []ScannedBlock
	// Deferred are deposits seen in a block that is final but whose funds are not yet spendable (a Bitcoin coinbase
	// output). The caller stores them and credits each when its ReleaseAt is covered by a later scan.
	Deferred []DeferredDeposit
	// Funding lists payments to the cell's own hot addresses that did not come from a transaction of ours (operator funding). The
	// caller records each in the same transaction (FundingRecorder) and books it as operator funding.
	Funding []FundingOutput
}

// FundingOutput is an output paying one of the cell's hot addresses, seen at safe depth.
type FundingOutput struct {
	Chain       string
	Asset       string
	PartitionID string // the hot partition whose address was paid
	Address     string
	TxHash      string
	Vout        uint32
	Amount      *big.Int
	BlockHeight uint64
	// Cold: the output pays a cold address (PartitionID is then the first hot partition of its pool, whose cold account the books use).
	Cold bool
}

// FundingRecorder is implemented by a chain cell that keeps its own outputs (Bitcoin's UTXO table). RecordFunding stores the output once
// and reports whether it was new: only a new one is booked, so a rescan books nothing twice.
type FundingRecorder interface {
	RecordFunding(ctx context.Context, tx pgx.Tx, f FundingOutput) (inserted bool, err error)
}

// DepositRecorder is implemented by a chain cell that keeps its own outputs and must know the credited outputs of deposit addresses (Bitcoin:
// they are what a sweep spends). It is called in the transaction that credits the deposit, once per credited deposit, never for suspense.
type DepositRecorder interface {
	RecordDeposit(ctx context.Context, tx pgx.Tx, d ObservedDeposit) error
}

// SweepCandidate is what one deposit address could send in one sweep right now: the amount is exactly what the sweep would move.
type SweepCandidate struct {
	Address string
	Asset   string
	Amount  *big.Int
}

// SweepSource is implemented by a chain cell that knows which funds of a deposit address a sweep can take (Bitcoin: its available outputs,
// up to the input cap, leaving out any that cost more to spend than they carry). A chain without it is planned from the credited deposits.
type SweepSource interface {
	SweepCandidates(ctx context.Context) ([]SweepCandidate, error)
}

// MoveCapacity is implemented by a chain cell where one transaction can spend only so many inputs (Bitcoin): MaxMove is the most one hot-to-cold
// move from the partition can carry now, from the outputs that are available (a reserved output is not counted), after the fee. The planner caps
// a move at it, so a shard of many small outputs is emptied in rounds instead of waiting for a move that cannot be built.
type MoveCapacity interface {
	MaxMove(ctx context.Context, partitionID string) (*big.Int, error)
}

// Consolidation is what a consolidation of a hot shard would do now, or why it waits.
type Consolidation struct {
	// Amount is the sum of the outputs it would spend (the signing zone requires the intent's amount to be exactly that sum). Zero when Wait is set
	// or nothing is worth merging.
	Amount *big.Int
	Inputs int
	// Wait is why nothing runs although the shard holds many outputs ("" when it can go): the fee rate is above the consolidation ceiling.
	Wait string
}

// ConsolidateIntent asks for the merge of a hot partition's small outputs into one output back to its shard.
type ConsolidateIntent struct {
	ID          string // consolidation ID (idempotency)
	PartitionID string
	Amount      *big.Int // the sum of the inputs
}

// Consolidator is implemented by a chain cell whose hot shard can fill with many small outputs (Bitcoin). PlanConsolidation says what a consolidation
// of the partition would take now: nothing when the shard holds no more outputs than the configured threshold, or fewer than two are worth spending at
// the current rate, or the rate is above the ceiling (then Wait says so). BuildConsolidation runs in the caller's transaction: it reserves the
// partition's smallest worthwhile outputs until they add up to exactly the intent's amount, and pays them, less the fee, to the shard in one output.
// When they do not add up (the set changed since the plan) it returns ErrNotEnoughOutputs and reserves nothing.
type Consolidator interface {
	PlanConsolidation(ctx context.Context, partitionID string) (Consolidation, error)
	BuildConsolidation(ctx context.Context, tx pgx.Tx, c ConsolidateIntent) (UnsignedTx, error)
}

// OutputDiff is one disagreement between a chain cell's own output table and the chain.
type OutputDiff struct {
	Address string
	Output  string // txid:vout
	Detail  string
	Kind    string // one of the Diff* kinds
	Status  string // the row's status in the table, for a row the chain does not have ("" for an output the table does not hold)
}

// The kinds of OutputDiff (the label of qv_btc_books_chain_diffs).
const (
	// DiffRowGone: a row of the table the chain does not have unspent, and no transaction of ours (no attempt) spends it: spent by a transaction this
	// system did not make, or never there. The only kind Reconcile quarantines, and only on an available row seen in two runs in a row.
	DiffRowGone = "row_gone_no_attempt"
	// DiffRowGoneOwnAttempt: a row the chain does not have unspent that an attempt of ours spends, which has not confirmed (or is not known to).
	DiffRowGoneOwnAttempt = "row_gone_own_attempt"
	// DiffValue: the row and the chain disagree on the value.
	DiffValue = "value_mismatch"
	// DiffHotNotInBooks: an unspent output on a hot address that the table does not hold.
	DiffHotNotInBooks = "hot_output_not_in_books"
	// DiffDepositUnexplained: an unspent output on a deposit address that no deposit of ours explains.
	DiffDepositUnexplained = "deposit_output_unexplained"
	// DiffQuarantinedOnChain: a quarantined row whose output the chain has unspent (a pre-sign check against a node that was behind, a reorg that
	// brought it back): an operator verifies and restores it.
	DiffQuarantinedOnChain = "quarantined_on_chain"
)

// DiffKinds is every kind, in the order the metric lists them.
var DiffKinds = []string{DiffRowGone, DiffRowGoneOwnAttempt, DiffValue, DiffHotNotInBooks, DiffDepositUnexplained, DiffQuarantinedOnChain}

// ChainView is what the chain says, put in the terms of the books at this moment, for a chain cell that keeps its own outputs (Bitcoin). The
// books and the chain differ by things the cell can name from its own records of the transactions it sent; the view leaves those out of the
// chain side and lists them, so that what is left is a real difference.
type ChainView struct {
	Height uint64 // the tip the UTXO set was read at
	// Balance of each address as the books should see it: unspent outputs that are in the output table, or that nothing explains away. Left out:
	// outputs of our own transactions that are not settled yet, and outputs of others younger than the credit depth (not credited yet).
	Balance map[string]*big.Int
	// SpentInFlight is, per address, the value of table rows that a confirmed transaction of ours has already spent but the books have not settled.
	SpentInFlight map[string]*big.Int
	// Unsettled counts the outputs left out of Balance for those reasons.
	Unsettled int
	// Diffs are the disagreements nothing explains.
	Diffs []OutputDiff
}

// ChainViewer is implemented by a chain cell that can produce a ChainView for a set of addresses. The read is of the node's UTXO set at its tip and
// keeps the node busy: callers batch and run it on their own cadence, never on a request path.
type ChainViewer interface {
	ChainView(ctx context.Context, addrs []string) (ChainView, error)
}

// RefillBuild asks a chain cell for the request of a refill: Need is what the hot partition should receive.
type RefillBuild struct {
	ID          string
	PartitionID string
	Need        *big.Int
	Revision    int
}

// ColdMover is implemented by a chain cell that can build the cold-to-cold request of a key replacement (Bitcoin): every available output of the retiring cold
// address of the pool (at most max_inputs) into ONE output at the pool's new cold address, no change, the fee taken from the total. It reserves nothing; the
// signed file is adopted with ColdRefiller.AdoptRefill, and the move is broadcast, tracked and settled as a refill is. ColdRetiringAvailable is what the
// available outputs of the retiring address hold (zero: nothing left to move).
type ColdMover interface {
	BuildColdMove(ctx context.Context, id string, revision int, pool string) (coldsign.BTCRequest, error)
	ColdRetiringAvailable(ctx context.Context, pool string) (old string, sats *big.Int, err error)
}

// ColdRefiller is implemented by a chain cell that builds refill requests from its own outputs (Bitcoin). BuildRefill picks the cold address's oldest
// available outputs (at most max_inputs) and returns the request; it reserves nothing, so a request that is never signed leaves nothing behind. The
// payment may be less than Need when the inputs a transaction can carry are fewer than the need: the caller books what the request pays. AdoptRefill
// runs in the transaction that imports the signed file: it checks the request's inputs are still available cold outputs, reserves them and records
// the transaction as an attempt of the refill, so that broadcast, outcome and settlement are the ordinary attempt code.
type ColdRefiller interface {
	BuildRefill(ctx context.Context, b RefillBuild) (coldsign.BTCRequest, error)
	AdoptRefill(ctx context.Context, tx pgx.Tx, id string, req coldsign.BTCRequest, raw []byte) error
	ColdAvailable(ctx context.Context, coldAddress string) (*big.Int, error)
	// ReplaceRefill builds the next revision of a request: the same inputs, the same payment, a higher fee taken from the change (the rule of a withdrawal's
	// bump, under the core's caps), so that the offline signer accepts it as a replacement of what it may already have signed. Every input must still be an
	// available cold output, or one reserved by this refill. Without a change output, or when the change would fall to dust, it returns ErrCannotBump.
	ReplaceRefill(ctx context.Context, prev coldsign.BTCRequest, id string, revision int) (coldsign.BTCRequest, error)
	// UnsentAttempt is the signed transaction of the refill that was imported and not broadcast yet (a replacement), if any; DropUnsentAttempt forgets it
	// (the node would not take it; the earlier attempt may still confirm).
	UnsentAttempt(ctx context.Context, id string) (raw []byte, ok bool, err error)
	DropUnsentAttempt(ctx context.Context, id string) error
}

// Settler is implemented by a chain cell that must update its own books when a transaction of an owner settles, in the settlement's database
// transaction (Bitcoin: its inputs become spent and its change becomes an available output).
//
// PrepareSettle reads from the node, before the settlement's database transaction opens, what Settle records (the block of each transaction it books),
// so no node call is made while that transaction holds its row locks. Settle makes no node call.
type Settler interface {
	PrepareSettle(ctx context.Context, ownerKind, ownerID, txHash string) (SettleFacts, error)
	Settle(ctx context.Context, tx pgx.Tx, ownerKind, ownerID, txHash string, f SettleFacts) error
}

// BlockRef names a block by height and hash.
type BlockRef struct {
	Height uint64 `json:"height"`
	Hash   string `json:"hash"`
}

// SettleFacts is what PrepareSettle read from the node for one settlement.
type SettleFacts struct {
	// Blocks: the block of each transaction Settle books, by txid. A transaction not in a block yet has the node's tip height and no hash.
	Blocks map[string]BlockRef
	// Child (Bitcoin): the CPFP child of the settled transaction that confirmed at the spend depth, "" if none. Settle books its output instead of
	// the change it spent.
	Child string
}

// ReorgRoller is implemented by a chain cell that can undo what its books took from blocks the chain no longer has (Bitcoin; docs/runbooks/btc-deep-reorg.md).
// The node is read by ForkPoint and ReorgSettles, before the rollback's database transaction; the rest works in it and makes no node call.
type ReorgRoller interface {
	// ForkPoint walks the scanned blocks down from the highest, comparing each with the node's block at that height, to the highest one both have.
	// ErrForkTooDeep: no match within maxDepth blocks of the highest scanned block. ErrNodeNotReady: the node is in initial block download, has
	// headers it has not got the blocks of, or its tip is below the highest scanned block (a node restored from a snapshot, or resyncing).
	ForkPoint(ctx context.Context, maxDepth int) (ForkPoint, error)
	// ReorgSettles lists the settled transactions of ours whose recorded block the chain no longer has (by hash; by height alone for a row that has
	// no hash), each with where the node has it now. It looks above min(fork, node tip - maxDepth), not only above the scan's fork: a settle at the
	// spend depth can be orphaned by a reorganization shallower than the scan depth, which never halts the scanner.
	ReorgSettles(ctx context.Context, fp ForkPoint, maxDepth int) ([]ReorgSettle, error)
	// RollbackSettles undoes, in tx, what Settle booked for each orphaned settle (its outputs, its inputs, its block) and marks it re-confirming; a
	// settle the node has in a block of the new chain only moves to that block. Each row is checked again under its lock: one that is no longer
	// settled in the block the plan saw is skipped (Action skipped).
	RollbackSettles(ctx context.Context, tx pgx.Tx, rollbackID string, settles []ReorgSettle) ([]SettleRollback, error)
	// DropOutput removes, in tx, an output recorded from an orphaned block (a deposit or a funding) if it is available or quarantined (closing its diff
	// record as rolled_back): DropRemoved (DropMissing when there is no row). One reserved or spent by an owner in reDriven ("<kind>/<id>": an owner
	// whose settle this rollback re-drives) stays (DropKept): that transaction spends it again, or turns out double spent. Any other stays as it is
	// (DropFlagged: the money may be gone; a person looks). holder is the row's status and owner.
	DropOutput(ctx context.Context, tx pgx.Tx, txid string, vout uint32, rollbackID string, reDriven map[string]bool) (action, holder string, err error)
	// FundingsAbove lists the outputs recorded as funding (from outside, not a deposit) from blocks above the fork.
	FundingsAbove(ctx context.Context, tx pgx.Tx, fork uint64) ([]FundingRef, error)
	// Reconfirming lists the attempts a rollback marked re-confirming, oldest block first.
	Reconfirming(ctx context.Context) ([]ReorgAttempt, error)
	// Reconfirm looks at one on the node: confirmed at the spend depth (the caller settles it again), pending (sent again if the node forgot it),
	// replaced (another attempt of the same owner that spends the same inputs, a fee bump or a cancel, is in the new chain at the spend depth: the
	// caller settles that one), obsolete (the owner's own CPFP child of a replaced send), or double spent (an input of it is spent by another
	// transaction, or comes from a transaction of ours that will never confirm and it is not that: the caller raises a loss incident).
	Reconfirm(ctx context.Context, a ReorgAttempt) (Reconfirmation, error)
	// MarkDoubleSpent records, in tx, that the attempt can no longer confirm, and quarantines its outputs still in the books (as MarkReplaced does).
	// It returns the outpoints it quarantined.
	MarkDoubleSpent(ctx context.Context, tx pgx.Tx, a ReorgAttempt) ([]string, error)
	// MarkReplaced records, in tx, that the attempt was replaced by the owner's attempt replacement (of kind replacementKind), which the caller settled
	// in the same tx. The replaced attempt's outputs still in the books (kept for a spender the rollback re-drove) can never exist: they are
	// quarantined. A replacement that is a cancel paid its output back to us in place of the payment: that output is quarantined until a person
	// decides. It returns the outpoints it quarantined.
	MarkReplaced(ctx context.Context, tx pgx.Tx, a ReorgAttempt, replacement, replacementKind string) ([]string, error)
	// MarkObsolete records, in tx, that the attempt (the owner's own CPFP child of a replaced send) can never confirm, and quarantines its outputs
	// still in the books. It returns the outpoints it quarantined.
	MarkObsolete(ctx context.Context, tx pgx.Tx, a ReorgAttempt) ([]string, error)
	// MarkReconfirmAlerted records that the "still not re-confirmed" ALERT was given for the attempt; true the first time.
	MarkReconfirmAlerted(ctx context.Context, a ReorgAttempt) (bool, error)
}

// ErrForkTooDeep is returned by ForkPoint when no scanned block within the cap matches the node.
var ErrForkTooDeep = errors.New("chain: the fork point is deeper than the rollback may go")

// ErrNodeNotReady is returned by ForkPoint when the node cannot be trusted to show the chain (behind the books, or still syncing).
var ErrNodeNotReady = errors.New("chain: the node is behind or still syncing")

// ForkPoint is where the books and the node agree again.
type ForkPoint struct {
	Fork    uint64 `json:"fork_height"` // the highest scanned block the node still has (blocks above it are orphaned)
	Top     uint64 `json:"top_height"`  // the highest scanned block
	Hash    string `json:"fork_hash"`
	NodeTip uint64 `json:"node_tip"`
	Scanned bool   `json:"scanned"` // false: nothing was scanned yet (Fork is the cursor's block below)
}

// ReorgSettle is a settled transaction of ours in a block the chain no longer has.
type ReorgSettle struct {
	OwnerKind      string    `json:"owner_kind"`
	OwnerID        string    `json:"owner_id"`
	TxID           string    `json:"txid"`
	Height         uint64    `json:"height"`
	Hash           string    `json:"hash,omitempty"`
	HeightFallback bool      `json:"height_fallback,omitempty"` // settled before the hash was recorded: orphaned by height alone
	Now            *BlockRef `json:"now,omitempty"`             // where the node has it now (nil: in no block)
}

// SettleRollback is what RollbackSettles did with one settle.
type SettleRollback struct {
	ReorgSettle
	Action         string   `json:"action"`                    // rolled_back, moved (the node has it in a block of the new chain), or skipped
	Detail         string   `json:"detail,omitempty"`          // why it was skipped
	OutputsRemoved []string `json:"outputs_removed,omitempty"` // available or quarantined outputs Settle had recorded
	OutputsKept    []string `json:"outputs_kept,omitempty"`    // reserved or spent by an attempt this rollback re-drives: it spends them again
	OutputsFlagged []string `json:"outputs_flagged,omitempty"` // reserved or spent by something else: a person looks
	InputsReserved []string `json:"inputs_reserved,omitempty"` // back to reserved for the owner
	InputsFlagged  []string `json:"inputs_flagged,omitempty"`  // not spent by this owner any more: a person looks
	RecordsClosed  []string `json:"records_closed,omitempty"`  // diff records closed as rolled_back
}

// FundingRef is an output recorded as funding from an orphaned block.
type FundingRef struct {
	TxID   string `json:"txid"`
	Vout   uint32 `json:"vout"`
	Value  int64  `json:"value"`
	Cold   bool   `json:"cold"`
	Height uint64 `json:"height"`
}

// ReorgAttempt is an attempt a rollback marked re-confirming.
type ReorgAttempt struct {
	OwnerKind, OwnerID, TxID string
	ReorgedAt                time.Time // when the rollback marked it
	Alerted                  bool      // the "still not re-confirmed" ALERT was given
}

// Reconfirmation is what Reconfirm found.
type Reconfirmation struct {
	State  ReconfirmState
	Detail string
	// Replaced: the owner's attempt in the new chain, its kind (send, cancel, cpfp), and its fee minus this attempt's (the ledger booked this one's).
	Replacement     string
	ReplacementKind string
	FeeDelta        int64
}

// What DropOutput did.
const (
	DropRemoved = "removed"
	DropMissing = "missing"
	DropKept    = "kept"
	DropFlagged = "flagged"
)

// ReconfirmState is what Reconfirm found.
type ReconfirmState string

const (
	ReconfirmConfirmed   ReconfirmState = "confirmed"
	ReconfirmPending     ReconfirmState = "pending"
	ReconfirmDoubleSpent ReconfirmState = "double_spent"
	ReconfirmReplaced    ReconfirmState = "replaced"
	ReconfirmObsolete    ReconfirmState = "obsolete"
)

// InputChecker is implemented by a chain cell whose transactions spend outputs the books select (Bitcoin). Before an attempt is signed the core
// asks which of its inputs the chain no longer has (books vs chain drift: missing, or spent by a transaction the books do not know), takes those out
// of selection and builds again, so a transaction that cannot be valid is never signed.
type InputChecker interface {
	// MissingInputs looks at every input of u on chain (the mempool included). An error means it could not look: nothing is to be signed.
	MissingInputs(ctx context.Context, u UnsignedTx) ([]MissingInput, error)
	// QuarantineInput takes the input out of selection until a person looks, with the reason and the owner whose build found it: an output that is
	// available, reserved by that owner, or held for a resend (a resend must spend it, and the chain does not have it). It reports whether it
	// changed the row; when it did not, holder says who has the output ("<owner_kind>/<owner_id>", or its status).
	QuarantineInput(ctx context.Context, tx pgx.Tx, in MissingInput, ownerKind, ownerID string) (held bool, holder string, err error)
}

// InputReplacer is implemented by a chain cell whose intents can be anchored (Bitcoin, VB3: the zone's anchor rule). When the outcome of an owner is
// consumed (an input of its newest attempt was spent by a transaction this system did not make), ReplaceGoneInputs builds, in tx, a replacement under
// the same intent: the anchor stays input 0, every gone non-anchor input is quarantined (books vs chain drift), free outputs take their place, and the
// fee is higher than every earlier attempt's. Every good input is kept.
//
// It returns ErrNotAnchored when the owner's attempt was not built under the anchor rule, its kind takes no anchor, or the owner is on its cancel
// track: the caller parks as before. It returns a *GoneNotReplacedError (drift) when inputs are gone and the anchor is unspent but the owner is not
// rebuilt (a sweep, a consolidation, a drain: their amount is the sum of their inputs; or a resend batch's cancel output, which is never swapped), or
// when a resend batch's anchor is gone because a reorganization took its cancel out. It returns an *AnchorSpentError when the anchor itself was spent:
// a real foreign spend, which no replacement can survive. Gone lists what was quarantined.
//
// DropUnsentReplacement undoes such a replacement that the signing zone did not sign: the owner's newest send, never broadcast and not its first,
// is deleted (the gone inputs it quarantined stay quarantined). With release (the gateway refused it before claiming anything) the outputs no
// remaining attempt spends are available again; otherwise they stay reserved for the owner, as the zone may hold them claimed, until the owner
// settles. Then the owner's newest send is the one the zone signed, and a cancel built from it spends only what the zone holds for the intent. It
// reports whether it dropped one.
type InputReplacer interface {
	ReplaceGoneInputs(ctx context.Context, tx pgx.Tx, ownerKind, ownerID string) (u UnsignedTx, gone []MissingInput, err error)
	DropUnsentReplacement(ctx context.Context, tx pgx.Tx, ownerKind, ownerID string, release bool) (bool, error)
}

// ErrNotAnchored: the owner cannot be replaced under the anchor rule (see InputReplacer).
var ErrNotAnchored = errors.New("chain: not an anchored attempt")

// ErrNothingGone: every input of the owner's newest attempt is still on chain: there is nothing to replace (the caller looks again).
var ErrNothingGone = errors.New("chain: no input of the attempt is gone")

// GoneNotReplacedError: inputs of an anchored owner other than the anchor are gone and the anchor is unspent (books vs chain drift), but the owner is
// not rebuilt around them: its kind's amount is the sum of its inputs (a sweep, a consolidation, a drain), or a gone input is the output of a cancel this
// system signed (in a batch it keeps the batch from paying its members a second time). Nothing was quarantined or built: the caller parks, as drift.
//
// Anchor: the gone input is the anchor itself, and it is not a foreign spend either (a resend batch's anchor is its cancel's output, and a
// reorganization took the cancel out): still drift, for an operator.
type GoneNotReplacedError struct {
	Gone   []MissingInput
	Why    string
	Anchor bool
	// Cancel (VB3b S1): the gone inputs are quarantined and the owner is to be cancelled without them (a sweep, a consolidation or a drain, whose
	// amount is the sum of its inputs: the cancel spends the anchor and the good inputs back to the shard, and the planner starts a new intent).
	Cancel bool
}

// Summary is what is gone and why it is not replaced, for an ALERT or a park reason.
func (e *GoneNotReplacedError) Summary() string {
	var ops []string
	for _, m := range e.Gone {
		ops = append(ops, m.Outpoint+" ("+m.Why+")")
	}
	if e.Anchor {
		return strings.Join(ops, ", ") + " gone, the anchor: " + e.Why
	}
	return strings.Join(ops, ", ") + " gone, the anchor unspent; not replaced: " + e.Why
}

func (e *GoneNotReplacedError) Error() string { return "chain: " + e.Summary() }

// AnchorSpentError: the anchor of an anchored owner was spent by a transaction this system did not make.
type AnchorSpentError struct{ Outpoint string }

func (e *AnchorSpentError) Error() string {
	return "chain: the anchor " + e.Outpoint + " was spent by a transaction this system did not make"
}

// BooksChainDiffer is implemented by a chain cell that keeps its own outputs and can quarantine those the chain does not have (Bitcoin): Reconcile
// records what it saw and quarantines a row gone in two runs in a row, and an operator resolves a quarantined output.
type BooksChainDiffer interface {
	// RecordReconcileDiffs records the differences of one consistent Reconcile read, in tx, as the next run (RecordOpts: the read's chain height,
	// the minimum age of a streak, the cap on quarantines per run).
	RecordReconcileDiffs(ctx context.Context, tx pgx.Tx, diffs []OutputDiff, o RecordOpts) (RecordResult, error)
	// SettledHeight is the highest block of a settled transaction of ours (0: none): the books hold its outputs, so a node below it is behind the books.
	SettledHeight(ctx context.Context) (uint64, error)
	// OutputOnChain says whether the chain has the output unspent (the mempool included).
	OutputOnChain(ctx context.Context, outpoint string) (bool, error)
	// ResolveQuarantined closes the diff record of a quarantined output, in tx: ResolveSpent marks it spent; ResolveRestore gives it back (onChain
	// must be true: the caller looked first). Repeating a resolve that was made changes nothing (Changed false).
	ResolveQuarantined(ctx context.Context, tx pgx.Tx, outpoint, action, by, reason string, onChain bool) (Resolution, error)
}

// RecordOpts are the limits of one RecordReconcileDiffs.
type RecordOpts struct {
	Height        uint64        // the chain height of the read
	MinGap        time.Duration // a streak quarantines only once it is this old, or the chain height advanced since it began
	MaxQuarantine int           // more candidates than this in one run: none is quarantined (Capped lists them)
}

// RecordResult is what one RecordReconcileDiffs did.
type RecordResult struct {
	Run         int64
	Quarantined []string // outputs quarantined by this run
	Capped      []string // outputs that would have been, had there not been more than MaxQuarantine of them
}

// The actions of ResolveQuarantined.
const (
	ResolveSpent   = "spent"
	ResolveRestore = "restored"
)

// Resolution is what a resolve did.
type Resolution struct {
	Record  string // the diff record
	Before  string // the row before ("<status> <owner_kind>/<owner_id>")
	After   string // the row after
	Changed bool   // false: it was resolved so already
}

// ErrNotQuarantined: the output is not quarantined, and no resolve of it the same way was made.
var ErrNotQuarantined = errors.New("the output is not quarantined")

// ErrNoSuchOutput: the books hold no such output.
var ErrNoSuchOutput = errors.New("the books hold no such output")

// ErrNotOnChain: a restore was asked for an output the chain does not have.
var ErrNotOnChain = errors.New("the chain does not have the output unspent: it cannot be restored")

// ForeignSpend begins the Detail of a consumed Bitcoin owner, "<ForeignSpend>: <txid>:<vout>": the input it names was spent by a transaction this
// system did not make. The workflow's ALERT and park reason use it as it is, in place of the nonce wording of the account chains.
const ForeignSpend = "an input was spent by a transaction this system did not make"

// MissingInput is an input the chain does not have. Why is "missing" (the chain does not know the transaction that made it) or "spent" (a
// transaction spent it, in a block or in the mempool).
type MissingInput struct {
	Outpoint string // "<txid>:<vout>"
	Why      string
}

// Releaser is implemented by a chain cell whose reservation can be given back when the owner's attempt was refused and nothing was signed
// (Bitcoin: reserved outputs become available again). The caller has already checked that no signature can exist. released is false when the cell
// kept the reservation (Bitcoin: the chain no longer has one of the outputs): nothing was given back, and the owner is not free.
type Releaser interface {
	ReleaseUnsigned(ctx context.Context, tx pgx.Tx, ownerKind, ownerID string) (released bool, err error)
}

// AddressNormalizer is implemented by a cell that validates withdrawal destinations for its network and returns the canonical form.
// Without it the service validates the destination as an EVM address.
type AddressNormalizer interface {
	NormalizeAddress(address string) (string, error)
}

// Errors a chain cell gives for the ways sending or replacing a transaction can fail, so the workflows can tell them apart instead of retrying
// for ever.
var (
	// ErrBroadcastStuck: the node refused the transaction for a reason a higher fee or time may cure (fee below the relay or mempool minimum, the
	// replacement rules, a conflict with a pending transaction of ours). The attempt is stuck, not failed: the workflow keeps waiting and bumps.
	ErrBroadcastStuck = errors.New("chain: the node refused the transaction for now")
	// ErrFeeTooLow: the refusal is about the fee (below the relay or mempool minimum, or below what the replacement rules require). It is always
	// wrapped with ErrBroadcastStuck. A fee refusal raises the next fee; any other ErrBroadcastStuck does not.
	ErrFeeTooLow = errors.New("chain: the fee is too low for the node")
	// ErrInputsSpent: an input of the transaction is missing or already spent. It goes to the outcome check, which tells whether one of our own
	// attempts spent it or something else did.
	ErrInputsSpent = errors.New("chain: an input of the transaction is missing or spent")
	// ErrCannotBump: no replacement or cancel can be built (no change to pay more from, change that would fall to dust, a fee ceiling). The
	// workflow raises an ALERT and keeps waiting.
	// ErrSweepFeePolicy: the fee rate does not allow this sweep now (above the sweep ceiling for a routine one, above the cap for any). Not
	// retryable: the sweep ends and the planner decides again later.
	ErrSweepFeePolicy = errors.New("chain: the fee rate does not allow this sweep now")
	ErrCannotBump     = errors.New("chain: the transaction cannot be bumped")
)

// BatchGoneProver is implemented by a chain whose batch is cancelled by a transaction that spends the batch's inputs (Bitcoin). BatchGone returns nil
// only when cancelTx, the batch's settled cancel, is in the best chain now at the crediting depth (Confirmations, not the spend depth), and spends at
// least one input of every version of the batch (every send attempt and every sign job of the batch's send track, signed or not): then no version can
// have paid. Otherwise ErrBatchMayHavePaid with why (a version the chain has is named by its txid); a node that cannot answer gives ErrNodeUnavailable.
type BatchGoneProver interface {
	BatchGone(ctx context.Context, batchID, cancelTx string) error
}

var (
	// ErrBatchMayHavePaid: the chain does not prove that no version of a cancelled batch paid (BatchGoneProver).
	ErrBatchMayHavePaid = errors.New("chain: a version of the cancelled batch may have paid")
	// ErrNodeUnavailable: the node could not answer a question about the chain; ask again later.
	ErrNodeUnavailable = errors.New("chain: the node cannot answer now")
)

// ErrNotEnoughOutputs is returned by BuildWithdrawal when the partition's available outputs cannot pay the amount and the fee now. It is
// retryable: outputs may free up or arrive, so the withdrawal waits.
var ErrNotEnoughOutputs = errors.New("chain: not enough available outputs")

// ErrFeeReserve marks (next to ErrNotEnoughOutputs, which a builder wraps with it) the case where the available outputs do cover the payment and today's fee but not the headroom a
// later fee bump needs (Bitcoin: the fee cap for the final size plus dust, kept in change). It is retryable like its parent: the withdrawal waits,
// and the alert says how much more would release it.
var ErrFeeReserve = errors.New("chain: the available outputs cannot also keep the fee-bump reserve")

// ScannedBlock is the height and hash of a block a scan read.
type ScannedBlock struct {
	Height uint64
	Hash   string
}

// DeferredDeposit is a deposit that is credited only once the scan has covered height ReleaseAt.
type DeferredDeposit struct {
	Deposit   ObservedDeposit
	ReleaseAt uint64
}

// ErrReorgTooDeep is returned by Scan when the chain no longer contains a block the scanner already read and credited
// from: a reorganization deeper than the safe depth. Credits are never reversed automatically; the caller stops scanning
// and an operator decides.
var ErrReorgTooDeep = errors.New("chain: reorganization deeper than the safe depth")

// WithdrawalIntent asks for a transfer out of a partition's wallet.
type WithdrawalIntent struct {
	// OwnerKind names the owner of the nonce this transfer takes: "withdrawal" (the default when empty), "to-cold" for a
	// hot-to-cold move or "rebalance" for a move between hot shards (EVM only). The kind decides how the transaction is found again for replacement and cancel.
	OwnerKind   string
	ID          string // withdrawal ID (idempotency)
	PartitionID string
	Asset       string
	To          string
	Amount      *big.Int
}

// SweepIntent asks for a transfer from a deposit address into a partition.
type SweepIntent struct {
	ID          string // sweep ID (idempotency)
	Asset       string
	From        string
	ToPartition string
	Amount      *big.Int
	// Legs, on a chain that sweeps several deposit addresses in one transaction (Solana), lists every address with its amount; From is the first
	// and Amount the total. Empty: the sweep is the one address From.
	Legs []SweepLeg
}

// SweepLeg is one deposit address of a batched sweep.
type SweepLeg struct {
	From   string
	Amount *big.Int
	// Close asks to close the address's token account after the transfer, rent to the hot shard (the planner decided the address is quiet).
	Close bool
}

// KeyRef names the key that must sign: the partition and, where the chain
// needs it, the derivation path or child index.
type KeyRef struct {
	PartitionID string
	Path        string
}

// SigInput is one digest to sign and the key that signs it.
type SigInput struct {
	Digest []byte
	KeyRef KeyRef
}

// UnsignedTx is a built transaction waiting for signatures. It needs one
// signature per input: Digest and KeyRef are the first input, More the others
// (Bitcoin: one per spent output, often under different keys; EVM: always
// just the first). All inputs share Payload, which Assemble consumes and which
// is opaque and chain-specific. Each input becomes one sign job.
type UnsignedTx struct {
	Chain   string
	Digest  []byte // what the signer signs, for the first input
	Payload []byte
	KeyRef  KeyRef // the key that signs the first input
	More    []SigInput
}

// Inputs lists every input to sign, first one first.
func (u UnsignedTx) Inputs() []SigInput {
	out := make([]SigInput, 0, 1+len(u.More))
	out = append(out, SigInput{Digest: u.Digest, KeyRef: u.KeyRef})
	return append(out, u.More...)
}

// Input is input i seen as a transaction of its own (what one sign job carries, and what TxVerifier checks).
func (u UnsignedTx) Input(i int) UnsignedTx {
	in := u.Inputs()[i]
	return UnsignedTx{Chain: u.Chain, Digest: in.Digest, Payload: u.Payload, KeyRef: in.KeyRef}
}

// Signature is a raw signature over one input's digest.
type Signature struct {
	Bytes []byte
}

// SignedTx is a transaction ready to broadcast.
type SignedTx struct {
	Chain string
	Raw   []byte
}

// TxStatus is a transaction's state on chain.
type TxStatus string

const (
	TxPending   TxStatus = "pending"
	TxConfirmed TxStatus = "confirmed"
	TxFailed    TxStatus = "failed"
	TxDropped   TxStatus = "dropped"
)

// TxVerifier checks one input of a built transaction offline (u is one sign
// job: Digest and KeyRef of that input, the shared Payload). It recomputes the
// digest from Payload, compares it to u.Digest, decodes Payload, and returns an error
// unless destination, asset and amount match the intent. The signing gateway
// runs it in the signing zone, with no chain access.
type TxVerifier interface {
	Verify(u UnsignedTx, i signjob.Intent) error
}

// AssetView is what a chain cell without historical balances (Solana) can say about deposit addresses now: each address's balance per asset at
// finalized commitment, and which addresses have finalized activity the scan has not covered yet.
type AssetView struct {
	// Slot is the finalized height the balances were read at or after.
	Slot uint64
	// Balance maps asset -> address -> balance in base units. An asset with no account yet has balance 0.
	Balance map[string]map[string]*big.Int
	// Pending lists the addresses whose newest finalized activity is at or above the scan cursor: the books have not seen it yet, so a difference
	// for that address is not a difference.
	Pending []string
}

// AssetViewer is implemented by a chain cell that reads balances at the node's current finalized state, with no history (Solana). The balances
// are read first and the activity after, so activity between the two reads makes an address Pending instead of a false difference.
type AssetViewer interface {
	AssetView(ctx context.Context, addrs []string, scanCursor uint64) (AssetView, error)
}
