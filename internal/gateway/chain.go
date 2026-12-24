package gateway

import (
	"bytes"
	"crypto/ecdsa"
	"encoding/json"
	"fmt"
	"math/big"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/crypto"

	"github.com/ws4charlie/quorum-vault/internal/chain"
	"github.com/ws4charlie/quorum-vault/internal/chain/evm"
	"github.com/ws4charlie/quorum-vault/internal/signjob"
)

// TxInfo is what the replay guard and the policy need from a built transaction,
// as the chain codec reads it from the payload.
type TxInfo struct {
	// Sender is the account the transaction belongs to; OwnsSender and CheckSigner judge it.
	Sender string
	// Destination is who the transaction pays, read from the transaction itself (the recipient of an ERC-20 transfer, not the
	// token contract). Empty when the chain codec cannot say. Compare it after Canonical.
	Destination string
	// AnchorRule: the transaction asks for the anchor rule (Bitcoin, VB3): Claims[0] is the intent's anchor. See Decider.replay.
	AnchorRule bool
	// Claims names what the transaction consumes, so that no two intents can both confirm
	// (EVM: one claim, the sender's nonce; Bitcoin, later: one claim per spent output). A claim is
	// an opaque string, compared for equality.
	Claims []string
	// Pins has one opaque string per claim, or none. The guard refuses a claim that exists when it is named again with
	// another pin, in every path and for every intent (Bitcoin: the value of the input; EVM: no pins).
	Pins []string
	// Identity names the transaction all signatures of one attempt belong to (Bitcoin: the txid, which does not commit to input
	// values). The guard refuses an identity that was signed under another payload. Empty: the chain has none (EVM).
	Identity string
	// SignerKey is the public key (compressed, 33 bytes) that must sign this job, when the codec knows it from the payload and its
	// own config (Bitcoin: the derived key of the input the job's digest names). CheckSigner compares it.
	SignerKey []byte
	// Fees are the fee components of the transaction (EVM: fee cap, tip; Bitcoin: the absolute fee). A replacement
	// of a signed transaction must satisfy FeesRaised against them.
	Fees []*big.Int
	// Parent is set when the transaction has a change output to its own shard that a child could spend (Bitcoin). The guard records it, when the
	// intent is a kind that keeps a change (a withdrawal, a hot-to-cold move, a batch), so that a CPFP child can be judged against what the zone itself
	// signed. Nil: nothing to record.
	Parent *ParentFacts
	// Gen and DestGen (Bitcoin) are the generation of the account key the inputs are under and the generation of the partition's hot shard the first
	// output pays (0: it pays no hot shard of the partition). DepositGens (Solana) is the generation of each deposit key a sweep spends.
	Gen, DestGen uint32
	DepositGens  []uint32
	// EVM only: what the transaction itself says (from the payload the digest was verified against), for the rule of a compromised generation's cancel.
	To      string
	Value   *big.Int
	DataLen int
	// Payment is set for a payment authorization (EVM kind eip3009: an x402 payment the facilitator will submit): what the zone decoded from the
	// typed data it is about to sign. This is what a credential is compared with (PaymentRule); nothing beside the payload is trusted.
	Payment *PaymentFacts
}

// PaymentFacts is a payment as the zone itself decoded it from the payload of a job, in the terms of a payment credential (docs/gate-credential.md):
// chain as a CAIP-2 name, asset as the token contract address, payee and amount exactly as the signed bytes say.
type PaymentFacts struct {
	Chain       string   // "eip155:<chain id>"
	Asset       string   // the token contract address (EIP-55)
	Payee       string   // the recipient, canonical form of the chain's family
	Amount      *big.Int // base units
	ValidAfter  uint64   // seconds since the epoch; the authorization is usable when ValidAfter < t < ValidBefore
	ValidBefore uint64
	// Nonce names the authorization at the token ("0x" and 64 hex digits). It is also the claim the replay guard holds, so it is signed once.
	Nonce string
	// Payer is the hot wallet address that pays (the key that signs).
	Payer string
	// ChainName and AssetSymbol are this zone's names for Chain and Asset (config keys).
	ChainName   string
	AssetSymbol string
}

// ParentFacts is what the guard remembers about a signed transaction's change: its size and fee, and which output is the change and what it holds.
type ParentFacts struct {
	VSize       uint64
	Fee         uint64
	ChangeVout  uint32
	ChangeValue uint64
}

// ParentRecord is a ParentFacts as read back from the guard, with the partition and intent the transaction was signed for. TxID is the transaction.
type ParentRecord struct {
	ParentFacts
	TxID        string
	PartitionID string
	IntentID    string
}

// ChainCodec is the per-chain part of the gateway: offline verification, the
// guard's view of a payload, and which senders the gateway owns. The guard's rules for
// claims and fees are generic; what a claim is and what raising fees means is decided here.
type ChainCodec interface {
	chain.TxVerifier
	// Decode reads the claims, sender, destination and fees from the payload of one job (u: its digest, key reference and the
	// shared payload). It is called only after Verify accepted u.
	Decode(u chain.UnsignedTx) (TxInfo, error)
	// OwnsSender reports whether sender is a hot address the gateway signs for.
	OwnsSender(sender string) bool
	// CheckSigner reports whether pub is the key of info.Sender.
	CheckSigner(info TxInfo, pub *ecdsa.PublicKey) error
	// Canonical returns the canonical form of an address (EVM: checksum case; case never matters).
	// Destinations are compared as canonical strings, so a policy list works for any chain.
	Canonical(address string) (string, error)
	// FeesRaised reports whether next may replace a transaction signed with prev: no component lower, at least one higher.
	FeesRaised(prev, next []*big.Int) bool
}

// FirstSendChecker is an optional codec rule for the first transaction of an intent (the intent is not known to the replay guard yet), on top of
// Verify. Bitcoin uses it for the fee-bump reserve: the first send of a withdrawal must keep enough change to be bumped to the zone's own fee cap.
// Replacements and cancels of a known intent are not checked again.
type FirstSendChecker interface {
	CheckFirstSend(u chain.UnsignedTx, i signjob.Intent) error
}

// BatchPayment is one payment of a batch as the verified transaction says it: the canonical destination and the amount in base units.
type BatchPayment struct {
	Destination string
	Amount      *big.Int
}

// BatchCodec is implemented by codecs of chains whose transactions can pay several withdrawals at once (Bitcoin). VerifyBatch checks that the
// transaction pays exactly the members of the batch, in order, and nothing else, within the zone's own ceilings, and returns the payments as the
// transaction says them (the destination policy reads them from here, not from the intents). A codec without it refuses batch jobs.
type BatchCodec interface {
	VerifyBatch(u chain.UnsignedTx, b signjob.Batch) ([]BatchPayment, error)
}

// Chain families the gateway knows. A configured family it does not know refuses to start.
const (
	FamilyEVM = "evm"
	FamilyBTC = "btc"
	FamilySOL = "sol"
)

func familyOf(f string) (string, error) {
	switch f {
	case "", FamilyEVM:
		return FamilyEVM, nil
	case FamilyBTC:
		return FamilyBTC, nil
	case FamilySOL:
		return FamilySOL, nil
	}
	return "", fmt.Errorf("unknown chain family %q (known: %s, %s, %s)", f, FamilyEVM, FamilyBTC, FamilySOL)
}

// NewCodec is the one place a family picks its codec. qv-gateway and qv-cosigner reach it through NewCodecs.
func NewCodec(cc *ChainConfig) (ChainCodec, error) {
	switch cc.Family {
	case "", FamilyEVM:
		return NewEVMCodec(cc.EVM)
	case FamilyBTC:
		return NewBTCCodec(cc.BTC)
	case FamilySOL:
		return NewSOLCodec(cc.SOL)
	}
	return nil, fmt.Errorf("gateway: chain %q: unknown chain family %q", cc.Name, cc.Family)
}

// StrictCancelCodec is implemented by codecs for chains where a cancel can only free what was claimed (Bitcoin: it spends the very inputs of a
// signed attempt back to a hot shard, so every one of its claims must already exist, with the same pin, under one signed intent of its partition,
// and be all of that intent's claims). EVM does not have it: a cancel may free a reserved nonce that nothing was ever signed at.
type StrictCancelCodec interface {
	StrictCancel() bool
}

// CPFPCodec is implemented by codecs of chains where a child can pull a stuck transaction in (Bitcoin). CheckCPFP judges a child against the guard's own
// records of the transactions it signed (parents, by the transaction identity of each input): the child must spend exactly the change of one of them
// and stay within the zone's package caps. The guard has no chain to ask; what it signed is the whole truth about the parent.
type CPFPCodec interface {
	CheckCPFP(u chain.UnsignedTx, i signjob.Intent, parents map[string]ParentRecord) error
}

// KeyPathCodec is implemented by codecs whose jobs name the key to sign with by a derivation path in KeyRef (Bitcoin). The gateway asks a
// signer.Deriver for that key before it decides.
type KeyPathCodec interface {
	KeyPath(keyRef string) ([]uint32, error)
}

// EVMCodec is the ChainCodec of one EVM chain.
type EVMCodec struct {
	*evm.Verifier
	hot map[common.Address]bool
}

// NewEVMCodec builds the codec from the signing-zone chain config.
func NewEVMCodec(cfg evm.Config) (*EVMCodec, error) {
	v, err := evm.NewVerifier(cfg)
	if err != nil {
		return nil, err
	}
	hot := map[common.Address]bool{}
	for _, a := range cfg.HotAddresses {
		hot[a] = true
	}
	return &EVMCodec{Verifier: v, hot: hot}, nil
}

var _ IntentDecoder = (*EVMCodec)(nil)

// DecodeFor implements IntentDecoder: the payload of an eip3009 job is typed data, every other EVM kind's is a transaction.
func (c *EVMCodec) DecodeFor(u chain.UnsignedTx, i signjob.Intent) (TxInfo, error) {
	if i.Kind != evm.KindEIP3009 {
		return c.Decode(u)
	}
	a, err := c.Verifier.DecodeAuthorization(u.Payload)
	if err != nil {
		return TxInfo{}, err
	}
	return TxInfo{Sender: a.From.Hex(), Destination: a.To.Hex(), Claims: []string{a.Claim()}, To: a.Token.Hex(), Value: new(big.Int).Set(a.Value),
		Payment: &PaymentFacts{Chain: fmt.Sprintf("eip155:%d", a.ChainID), Asset: a.Token.Hex(), Payee: a.To.Hex(), Amount: new(big.Int).Set(a.Value),
			ValidAfter: a.ValidAfter, ValidBefore: a.ValidBefore, Nonce: fmt.Sprintf("0x%x", a.Nonce), Payer: a.From.Hex(), ChainName: a.Chain, AssetSymbol: a.Asset}}, nil
}

// Decode implements ChainCodec for the evm.Payload JSON.
func (c *EVMCodec) Decode(u chain.UnsignedTx) (TxInfo, error) {
	payload := u.Payload
	var p evm.Payload
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return TxInfo{}, fmt.Errorf("gateway: decode evm payload: %w", err)
	}
	tip, ok1 := new(big.Int).SetString(p.Tip, 10)
	feeCap, ok2 := new(big.Int).SetString(p.FeeCap, 10)
	if !ok1 || !ok2 || !common.IsHexAddress(p.From) {
		return TxInfo{}, fmt.Errorf("gateway: decode evm payload: bad fee or sender")
	}
	dest, err := c.Verifier.Recipient(payload)
	if err != nil {
		return TxInfo{}, fmt.Errorf("gateway: decode evm payload: %w", err)
	}
	sender := common.HexToAddress(p.From).Hex()
	value, ok3 := new(big.Int).SetString(p.Value, 10)
	if !ok3 {
		return TxInfo{}, fmt.Errorf("gateway: decode evm payload: bad value")
	}
	data, err := hexutil.Decode(p.Data)
	if err != nil && p.Data != "" && p.Data != "0x" {
		return TxInfo{}, fmt.Errorf("gateway: decode evm payload: bad data")
	}
	return TxInfo{Sender: sender, Destination: dest.Hex(), Claims: []string{fmt.Sprintf("%s#%d", sender, p.Nonce)},
		Fees: []*big.Int{feeCap, tip}, To: common.HexToAddress(p.To).Hex(), Value: value, DataLen: len(data)}, nil
}

// Canonical implements ChainCodec: the EIP-55 checksum form.
func (c *EVMCodec) Canonical(address string) (string, error) {
	if !common.IsHexAddress(address) {
		return "", fmt.Errorf("%q is not an address", address)
	}
	return common.HexToAddress(address).Hex(), nil
}

// FeesRaised implements ChainCodec for [fee cap, tip]: neither drops and at least one rises.
func (c *EVMCodec) FeesRaised(prev, next []*big.Int) bool {
	if len(prev) != len(next) {
		return false
	}
	raised := false
	for i := range prev {
		switch next[i].Cmp(prev[i]) {
		case -1:
			return false
		case 1:
			raised = true
		}
	}
	return raised
}

// OwnsSender implements ChainCodec.
func (c *EVMCodec) OwnsSender(sender string) bool {
	return common.IsHexAddress(sender) && c.hot[common.HexToAddress(sender)]
}

// CheckSigner implements ChainCodec: the signing key must be the sender's.
func (c *EVMCodec) CheckSigner(info TxInfo, pub *ecdsa.PublicKey) error {
	if pub == nil {
		return fmt.Errorf("no public key")
	}
	if got := crypto.PubkeyToAddress(*pub).Hex(); got != info.Sender {
		return fmt.Errorf("signer key address %s is not the sender %s", got, info.Sender)
	}
	return nil
}
