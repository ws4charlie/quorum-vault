package gateway

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"

	"github.com/ws4charlie/quorum-vault/internal/audit"
	"github.com/ws4charlie/quorum-vault/internal/change"
	"github.com/ws4charlie/quorum-vault/internal/domain"
	"github.com/ws4charlie/quorum-vault/internal/partition"
	"github.com/ws4charlie/quorum-vault/internal/signjob"
)

// Shard records (V14a). A hot shard (a hot partition with its own key) used to be static configuration of the zone: `signers` and the chain's `hot_addresses`, applied with a restart. A
// SHARD RECORD adds one at run time: the console's change request of kind shard_activation, in the bytes the approvers signed, with the operators' approvals, applied by the gateway and
// by every cosigner on its own, exactly as a gate_setting change is (gate_envelope.go). The zone's shards are then CONFIG UNION APPLIED RECORDS:
//
//   - a record only ADDS: it can never replace, change or remove a partition, signer or hot address the config has (nor one an earlier record added); a record that conflicts with the
//     config is refused with an ALERT, and a config that later gains a partition a record holds ignores the record from then on (the fold skips it, with an ALERT at the next apply);
//   - every checker verifies the bytes, the operators AND the approvers (two separate quorums of two separate sets of people: a shard is a new hot address a rebalance may pay with no
//     approval of its own, so the approvers of withdrawals must agree to it too; the requester never counts, and one person counts once), that the address is the one the public key
//     derives, and the shape of every partition, itself;
//   - a keyset id or public key is held by ONE shard, in config or in a record, on any chain: a key has one role;
//   - a record applies within its approval window at EVERY checker (a checker that was down past the window does not take it: the operators propose again);
//   - the records are one sequence of their own (StreamShards: version 1, 2, 3 ... with no gap), re-verified at every read of the guard database;
//   - the signer entry of each partition is the CONFIG's own template (the coordinators, certificates and pins of an existing shard of the same asset) with the record's keyset and key,
//     so a record never names a party endpoint.

// ChangeKindShardActivation is the kind of the console's change request that carries a shard record.
const ChangeKindShardActivation = "shard_activation"

// The uses of a shard (the segregation of V10). The zone enforces it for the partitions a record adds (shardUseRule in decider.go): a `gate` shard signs only payments of a Gate-governed wallet and
// never a Vault withdrawal; a `withdrawals` shard is no Gate wallet's. The core's own choice of a shard (V14b) is the first line; the zone does not trust it.
const (
	ShardUseWithdrawals = "withdrawals"
	ShardUseGate        = "gate"
)

// Audit events of the shard records.
const (
	EventShardActivated      = "shard.activated"
	EventShardRefused        = "shard.activation_refused"
	maxShardPartitions       = 16
	shardSchemeECDSA2of3     = "ecdsa-2of3"
	maxShardRecords          = 4096
	shardEnvelopeMaxJSONSize = 64 << 10
)

// Refusals. They follow the Gate setting's: Refused is final for the envelope; Stale and Gap say where it stands in the sequence; ConfigDependent is this checker's own configuration
// (it has no template for the asset, no such chain) and is waited out, not dropped.
var (
	ErrShardRefused         = errors.New("gateway: shard record refused")
	ErrShardStale           = errors.New("gateway: shard record is not newer than the zone's shards")
	ErrShardGap             = errors.New("gateway: shard record is ahead of the zone's shards: an earlier version is missing")
	ErrShardConfigDependent = errors.New("gateway: shard record depends on this checker's configuration")
	// ErrShardApproversLagging: a forwarded record falls short of the approver quorum only because an approver it names is not (yet) in THIS checker's approver log (an enrolment that has not
	// reached it). Not final: the checker waits with an ALERT, as a withdrawal waits for a lagging approver (lagRetry).
	ErrShardApproversLagging = errors.New("gateway: shard record names an approver this checker's approver log does not hold yet")
	// ErrShardKeysetMismatch is the keyset check failing (the parties do not report the keyset with that key). The gateway refuses; the cosigners, which do not ask the parties, never raise it.
	ErrShardKeysetMismatch = errors.New("gateway: the parties do not report this keyset with this public key")
)

// ShardDef is the shard a record adds.
type ShardDef struct {
	Chain      string   `json:"chain"`
	Use        string   `json:"use"` // withdrawals | gate
	Index      int      `json:"index"`
	KeysetID   string   `json:"keyset_id"`
	Scheme     string   `json:"scheme"`     // ecdsa-2of3
	PublicKey  string   `json:"public_key"` // 65-byte uncompressed secp256k1, hex
	Address    string   `json:"address"`    // 0x, derived from the public key
	Partitions []string `json:"partitions"` // one hot partition per asset, all with shard Index
}

// ShardPayload is the payload of a shard_activation change.
type ShardPayload struct {
	Version int64    `json:"version"`
	Shard   ShardDef `json:"shard"`
}

var reShardKeyset = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// RegisterShardChangeKind adds the kind to the change registry (called with RegisterChangeKinds).
func registerShardKind() {
	change.Register(change.Kind{Name: ChangeKindShardActivation, Validate: ValidateShardPayload, Summarize: SummarizeShardPayload})
}

// ValidateShardPayload is the check that needs no configuration: exactly {"version","shard"}, the shape of every field, the public key a point of secp256k1, the address the one it derives,
// every partition a hot omnibus partition of the chain with the shard's index.
func ValidateShardPayload(payload []byte) error {
	var p ShardPayload
	if err := strictJSON(payload, &p); err != nil {
		return fmt.Errorf("payload: %v", err)
	}
	if p.Version < 1 {
		return errors.New("version is at least 1")
	}
	d := p.Shard
	switch {
	case d.Chain == "" || len(d.Chain) > 64:
		return errors.New("shard.chain is required")
	case d.Use != ShardUseWithdrawals && d.Use != ShardUseGate:
		return fmt.Errorf("shard.use is %s or %s", ShardUseWithdrawals, ShardUseGate)
	case d.Index < 1 || d.Index > 1<<20:
		return errors.New("shard.index is at least 1 (shard 0 is configuration)")
	case !reShardKeyset.MatchString(d.KeysetID):
		return errors.New("shard.keyset_id is 1-64 of [A-Za-z0-9._-]")
	case d.Scheme != shardSchemeECDSA2of3:
		return fmt.Errorf("shard.scheme is %s: the only scheme of an EVM hot shard", shardSchemeECDSA2of3)
	}
	pub, err := hex.DecodeString(d.PublicKey)
	if err != nil || len(pub) != 65 {
		return errors.New("shard.public_key is a 65-byte uncompressed secp256k1 key in hex")
	}
	k, err := crypto.UnmarshalPubkey(pub)
	if err != nil {
		return errors.New("shard.public_key is not a point of secp256k1")
	}
	if !common.IsHexAddress(d.Address) || !strings.EqualFold(crypto.PubkeyToAddress(*k).Hex(), d.Address) {
		return errors.New("shard.address is not the address the public key derives")
	}
	if len(d.Partitions) < 1 || len(d.Partitions) > maxShardPartitions {
		return fmt.Errorf("shard.partitions has 1 to %d entries", maxShardPartitions)
	}
	seen := map[string]bool{}
	for _, id := range d.Partitions {
		pk, err := partition.Parse(id)
		if err != nil || pk.String() != id {
			return fmt.Errorf("partition %q is not a partition id", id)
		}
		if pk.Tier != partition.TierHot || pk.Pool != partition.PoolOmnibus || pk.Shard != d.Index || pk.Chain != d.Chain {
			return fmt.Errorf("partition %q is not a hot omnibus partition of chain %s with shard index %d", id, d.Chain, d.Index)
		}
		if seen[pk.Asset] {
			return fmt.Errorf("two partitions of asset %s", pk.Asset)
		}
		seen[pk.Asset] = true
	}
	return nil
}

// SummarizeShardPayload puts a valid payload into words.
func SummarizeShardPayload(payload []byte) change.Summary {
	var p ShardPayload
	if strictJSON(payload, &p) != nil {
		return change.Summary{Text: "Shard activation (unreadable)", Fields: map[string]string{}}
	}
	d := p.Shard
	parts := slices.Clone(d.Partitions)
	sort.Strings(parts)
	return change.Summary{Text: fmt.Sprintf("Activate hot shard %d of %s for %s: address %s, keyset %s (shard record %d)", d.Index, d.Chain, d.Use, d.Address, d.KeysetID, p.Version),
		Fields: map[string]string{"version": fmt.Sprint(p.Version), "chain": d.Chain, "use": d.Use, "index": fmt.Sprint(d.Index), "keyset_id": d.KeysetID, "address": d.Address, "partitions": strings.Join(parts, ",")}}
}

// ShardRow is one stored record: the envelope (the bytes and approvals), with the version it was stored under (ordering only: the zone reads the bytes).
type ShardRow struct {
	Version  int64
	Envelope GateEnvelope
	// What the checker recorded when it APPLIED the record: when, the approver quorum it required, and the approver log's sequence it judged by. The fold judges a stored record by these (the
	// rule that held at apply time), never by today's approvers or tiers: disabling an approver, or raising a tier, must not make a live shard vanish.
	AppliedAt   time.Time
	Quorum      int
	ApproverSeq int64
}

func (c *Config) openShardEnvelope(env GateEnvelope) (ShardPayload, change.Fields, error) {
	var zero ShardPayload
	if c.ChangeOrg == "" {
		return zero, change.Fields{}, fmt.Errorf("%w: the zone's config has no change_org: change envelopes are off", ErrShardConfigDependent)
	}
	f, err := change.Parse(env.Canonical)
	if err != nil {
		return zero, f, err
	}
	if f.Kind != ChangeKindShardActivation {
		return zero, f, fmt.Errorf("the change is of kind %q, not %s", f.Kind, ChangeKindShardActivation)
	}
	if f.Org != c.ChangeOrg {
		return zero, f, fmt.Errorf("the change is of org %q, not this zone's", f.Org)
	}
	if err := ValidIdentity(f.RequestedBy); err != nil {
		return zero, f, fmt.Errorf("requested_by: %w", err)
	}
	if !f.ExpiresAt.After(f.CreatedAt) {
		return zero, f, errors.New("the change expires before it was created")
	}
	if f.ExpiresAt.Sub(f.CreatedAt) > MaxChangeWindow {
		return zero, f, fmt.Errorf("the approval window is longer than %s", MaxChangeWindow)
	}
	if err := ValidateShardPayload(f.Payload); err != nil {
		return zero, f, err
	}
	var p ShardPayload
	if err := strictJSON(f.Payload, &p); err != nil {
		return zero, f, err
	}
	return p, f, nil
}

// shardApproverQuorum is how many approvers a shard record on the chain needs: the strictest approval a withdrawal on the chain can face (the largest `approvals` of any tier of any asset),
// at least one. The same rule the core uses for a change request's quorum.
func (c *Config) shardApproverQuorum(chain string) int {
	n := 1
	if cc := c.Chains[chain]; cc != nil {
		for _, a := range cc.Assets {
			for _, t := range a.Tiers {
				n = max(n, t.Approvals)
			}
		}
	}
	return n
}

// How a record's approvers are judged.
type approverMode int

const (
	approversNew       approverMode = iota // a NEW record at the gateway: the approvers enabled NOW, the quorum required NOW
	approversForwarded                     // a record the gateway already applied, at a cosigner: any approver this checker knows (enabled or not, revoked since too); a missing one is lag
	approversStored                        // a stored row read back by the fold: the approvers of the log as it stood at the row's apply, the quorum stored with it
)

// verifyShardEnvelope counts the two quorums of a record over the bytes' hash. The operators of the zone (Operators, VerifyHash, the requester never counts) and the approvers of its
// withdrawals (the ApproverSet given: the same identities and the same verifier as a withdrawal's approvals, the requester excluded). The two sets are separate people: an identity that is an
// operator counts as an operator only, never also as an approver. A record signed by operators alone, or by approvers alone, does not verify. mode says which approvers count and which quorum
// (see approverMode); storedQuorum is the quorum of an approversStored row. It returns the quorum it required.
func (c *Config) verifyShardEnvelope(env GateEnvelope, p ShardPayload, f change.Fields, aps *ApproverSet, mode approverMode, storedQuorum int) (ops, approvers []string, quorum int, err error) {
	if c.Operators == nil {
		return nil, nil, 0, errors.New("the zone's config has no operators section: a shard cannot be approved")
	}
	if aps == nil {
		return nil, nil, 0, errors.New("the zone has no approvers: a shard cannot be approved")
	}
	hash := sha256.Sum256(env.Canonical)
	var sigs []OperatorSignature
	for _, a := range env.Approvals {
		for _, name := range c.Operators.namesByIdentity(a.Actor) {
			s := OperatorSignature{Operator: name, WebAuthn: a.WebAuthn}
			if len(a.Signature) > 0 {
				s.Signature = hex.EncodeToString(a.Signature)
			}
			sigs = append(sigs, s)
		}
	}
	ops, err = c.Operators.VerifyHash(hash[:], sigs, VerifyOptions{RequestedBy: f.RequestedBy, Stream: StreamShards, Seq: p.Version})
	if err != nil {
		return nil, nil, 0, fmt.Errorf("operators: %w", err)
	}
	isOperator := map[string]bool{}
	for _, n := range ops {
		isOperator[strings.ToLower(c.Operators.identityOf(n))] = true
	}
	known := func(actor string) bool { // an approver this checker's log holds (any state), by identity
		for _, ap := range aps.Approvers {
			if strings.EqualFold(ap.Identity, actor) {
				return true
			}
		}
		for _, ap := range aps.Former {
			if strings.EqualFold(ap.Identity, actor) {
				return true
			}
		}
		return false
	}
	seen := map[string]bool{}
	lagging := false
	for _, a := range env.Approvals {
		if a.Actor == "" {
			continue
		}
		cands := map[string]Approver{}
		for n, ap := range aps.Approvers {
			if strings.EqualFold(ap.Identity, a.Actor) && (ap.Enabled || mode == approversForwarded) {
				cands[n] = ap
			}
		}
		if mode == approversForwarded {
			for n, ap := range aps.Former {
				if strings.EqualFold(ap.Identity, a.Actor) {
					cands[n] = ap
				}
			}
			if len(cands) == 0 && !isOperator[strings.ToLower(a.Actor)] && !known(a.Actor) && len(c.Operators.namesByIdentity(a.Actor)) == 0 {
				lagging = true // an actor this checker has never heard of: an enrolment may still be on its way
			}
		}
		for n, ap := range cands {
			if !approvalHolds(ap, hash[:], signjob.Approval{Actor: n, Signature: a.Signature, WebAuthn: (*signjob.WebAuthnAssertion)(a.WebAuthn)}) {
				continue
			}
			id := strings.ToLower(ap.Identity)
			if strings.EqualFold(ap.Identity, f.RequestedBy) {
				return nil, nil, 0, fmt.Errorf("approver %q is the requester of this change (identity %q) and may not sign it", n, ap.Identity)
			}
			if isOperator[id] || seen[id] {
				continue // one person counts once, and an operator does not also count as an approver
			}
			seen[id] = true
			approvers = append(approvers, n)
		}
	}
	sort.Strings(approvers)
	quorum = c.shardApproverQuorum(p.Shard.Chain)
	if mode == approversStored {
		quorum = max(storedQuorum, 1)
	}
	if len(approvers) < quorum {
		err := fmt.Errorf("%d valid approvals of distinct approvers (not operators), %d needed: a shard record needs the approvers of withdrawals as well as the operators", len(approvers), quorum)
		if lagging {
			return nil, nil, 0, fmt.Errorf("%w: %v", ErrShardApproversLagging, err)
		}
		return nil, nil, 0, err
	}
	return ops, approvers, quorum, nil
}

// ShardRecord is an applied record as the fold keeps it.
type ShardRecord struct {
	Version   int64
	Def       ShardDef
	Operators []string
	Approvers []string
	Hash      string // hex SHA-256 of the change's bytes
	ChangeID  string
}

// ShardSet is the fold of the stored records: the verified records in order, the version reached, and what was ignored.
type ShardSet struct {
	Version   int64
	Records   []ShardRecord
	Ignored   int      // rows that do not verify, are not the next version, or conflict with the config
	Conflicts []string // why verified rows were skipped (for the ALERT)
	Chain     string   // the chain hash of the newest record: sha256(previous chain hash || the hash of the change's bytes), from the empty string (the core recomputes it: shard_chain_hash)
	partIdx   map[string]int
}

func (s *ShardSet) clone() *ShardSet {
	c := &ShardSet{Version: s.Version, Records: slices.Clone(s.Records), Ignored: s.Ignored, Conflicts: slices.Clone(s.Conflicts), Chain: s.Chain, partIdx: map[string]int{}}
	for k, v := range s.partIdx {
		c.partIdx[k] = v
	}
	return c
}

// checkShard is what makes a verified record fit THIS zone: the chain is an EVM chain of the config; every partition's asset is one of its assets; the shard index is held by no config shard (any
// asset) and no earlier record; no partition, address (hot, cold, factory, sweep destination) or keyset id / public key is already used by the config or an earlier record, on any chain; and a
// gateway's config has a signer template for every asset (a cosigner's config has no signers at all).
func (c *Config) checkShard(def ShardDef, set *ShardSet, kv *KeysetView) error {
	cc := c.Chains[def.Chain]
	if cc == nil || cc.Family != FamilyEVM {
		return fmt.Errorf("%w: chain %q is not an EVM chain of this zone's config", ErrShardConfigDependent, def.Chain)
	}
	addr := common.HexToAddress(def.Address)
	for _, a := range cc.EVM.HotAddresses {
		if a == addr {
			return fmt.Errorf("%w: the address %s is already a hot address of the config", ErrShardRefused, def.Address)
		}
	}
	// the address is no other address the config names for another role: the deposit factory, the sweep destination, a cold address
	if addr == cc.EVM.Factory || addr == cc.EVM.SweepDestination {
		return fmt.Errorf("%w: the address %s is the chain's factory or sweep destination", ErrShardRefused, def.Address)
	}
	for _, a := range cc.EVM.ColdAddresses {
		if a == addr {
			return fmt.Errorf("%w: the address %s is a cold address of the config", ErrShardRefused, def.Address)
		}
	}
	// ONE KEYSET, ONE ROLE: the keyset id and the public key are held by no signer of the config (any chain) and no earlier record (any chain)
	for id, sf := range c.Signers {
		if sf.KeysetID == def.KeysetID || (sf.PublicKey != "" && strings.EqualFold(sf.PublicKey, def.PublicKey)) {
			return fmt.Errorf("%w: the keyset %s or its public key is already the config's signer of %s: a key has one role", ErrShardRefused, def.KeysetID, id)
		}
	}
	// the keyset log's generations (any state: candidates, active, draining, retired): the address and the public key of any of them is that shard's, never a new shard's
	if kv != nil {
		for sid, gens := range kv.gens {
			for gen, e := range gens {
				if strings.EqualFold(e.Address, def.Address) || (e.PublicKey != "" && strings.EqualFold(e.PublicKey, def.PublicKey)) {
					return fmt.Errorf("%w: the address or key is generation %d of shard %s in the keyset log: a key has one role", ErrShardRefused, gen, sid)
				}
			}
		}
	}
	for _, r := range set.Records {
		if r.Def.KeysetID == def.KeysetID || strings.EqualFold(r.Def.PublicKey, def.PublicKey) {
			return fmt.Errorf("%w: the keyset %s or its public key is already shard record %d's: a key has one role", ErrShardRefused, def.KeysetID, r.Version)
		}
		if r.Def.Chain == def.Chain && r.Def.Index == def.Index {
			return fmt.Errorf("%w: shard index %d of chain %s is already shard record %d's", ErrShardRefused, def.Index, def.Chain, r.Version)
		}
	}
	for _, id := range def.Partitions {
		pk, _ := partition.Parse(id)
		// an index (a ShardID: entity, chain, pool, shard) the config holds for ANY asset is the config's: a record never gives it a second key
		for held := range cc.EVM.HotAddresses {
			if k, err := partition.Parse(held); err == nil && k.ShardID() == pk.ShardID() {
				return fmt.Errorf("%w: shard %s is held by the config (partition %s): a record never gives it another asset or key", ErrShardRefused, pk.ShardID(), held)
			}
		}
		if _, ok := cc.Assets[pk.Asset]; !ok {
			return fmt.Errorf("%w: %w: asset %s is not an asset of chain %s", ErrShardConfigDependent, errShardTemplate, pk.Asset, def.Chain)
		}
		if _, ok := cc.EVM.HotAddresses[id]; ok {
			return fmt.Errorf("%w: partition %s is a hot partition of the config: a record never overrides the config", ErrShardRefused, id)
		}
		if _, ok := c.Signers[id]; ok {
			return fmt.Errorf("%w: partition %s has a signer in the config: a record never overrides the config", ErrShardRefused, id)
		}
		if v, ok := set.partIdx[id]; ok {
			return fmt.Errorf("%w: partition %s is already held by shard record %d", ErrShardRefused, id, v)
		}
		// a cosigner's config holds no signer entries at all (it has the zone's rules, not the parties): it needs the hot address, not a template
		if _, ok := c.shardTemplate(def.Chain, pk); !ok && len(c.Signers) > 0 {
			return fmt.Errorf("%w: %w: the config has no 2-of-3 signer of asset %s to take the parties from", ErrShardConfigDependent, errShardTemplate, pk.Asset)
		}
	}
	for _, r := range set.Records {
		if strings.EqualFold(r.Def.Address, def.Address) {
			return fmt.Errorf("%w: the address %s belongs to shard record %d", ErrShardRefused, def.Address, r.Version)
		}
	}
	return nil
}

var errShardTemplate = errors.New("no signer template")

// checkEffective is what a record must pass before it is stored: the configuration it would make (the fold with the record added) must build, so that one bad record can never leave the zone
// unable to reload. The chains' codecs build and no shard has two hot addresses. Nothing is changed.
func (c *Config) checkEffective(set *ShardSet, p ShardPayload) error {
	next := set.clone()
	next.Records = append(next.Records, ShardRecord{Version: p.Version, Def: p.Shard})
	next.Version = p.Version
	for _, id := range p.Shard.Partitions {
		next.partIdx[id] = int(p.Version)
	}
	eff, err := c.WithShards(next)
	if err != nil {
		return fmt.Errorf("%w: the configuration with this record does not build: %v", ErrShardRefused, err)
	}
	if _, err := NewCodecs(eff); err != nil {
		return fmt.Errorf("%w: the configuration with this record does not build: %v", ErrShardRefused, err)
	}
	for name, cc := range eff.Chains {
		if cc.Family != FamilyEVM {
			continue
		}
		if err := checkShardAddresses(name, cc.EVM.HotAddresses); err != nil {
			return fmt.Errorf("%w: %v", ErrShardRefused, err)
		}
	}
	return nil
}

// shardTemplate is the config signer a record's partition copies the parties from: the signer of the same entity, chain, asset, hot omnibus partition with the lowest shard index that is a
// 2-of-3 ECDSA mpc signer with coordinators.
func (c *Config) shardTemplate(chain string, pk partition.Key) (SignerFile, bool) {
	best, bestIdx, found := SignerFile{}, 0, false
	for id, sf := range c.Signers {
		k, err := partition.Parse(id)
		if err != nil || k.Entity != pk.Entity || k.Chain != chain || k.Asset != pk.Asset || k.Tier != partition.TierHot || k.Pool != partition.PoolOmnibus {
			continue
		}
		if sf.Backend != "mpc" || sf.Scheme != shardSchemeECDSA2of3 || len(sf.Coordinators) == 0 {
			continue
		}
		if !found || k.Shard < bestIdx {
			best, bestIdx, found = sf, k.Shard, true
		}
	}
	return best, found
}

// resolveShardRow is what the fold does with a stored row: the payload its bytes say, verified by the rule that held when it was applied: the operators (with their retirement bounds), the
// approvers of the log as it stood at the row's apply (arows up to the stored sequence) and the quorum stored with the row, and the apply time inside the record's window.
func (c *Config) resolveShardRow(r ShardRow, arows []ApproverChange) (ShardPayload, []string, []string, change.Fields, error) {
	p, f, err := c.openShardEnvelope(r.Envelope)
	if err != nil {
		return p, nil, nil, f, err
	}
	if p.Version != r.Version {
		return p, nil, nil, f, fmt.Errorf("the row says version %d, the bytes say %d", r.Version, p.Version)
	}
	if r.AppliedAt.IsZero() || r.AppliedAt.After(f.ExpiresAt) || r.AppliedAt.Add(c.Operators.MaxAgeOrDefault()).Before(f.CreatedAt) {
		return p, nil, nil, f, fmt.Errorf("the row says it was applied at %s, outside the record's window %s to %s", r.AppliedAt.UTC().Format(time.RFC3339), f.CreatedAt.UTC().Format(time.RFC3339), f.ExpiresAt.UTC().Format(time.RFC3339))
	}
	aps := c.foldApproversAt(arows, r.ApproverSeq)
	ops, apprs, _, err := c.verifyShardEnvelope(r.Envelope, p, f, aps, approversStored, r.Quorum)
	return p, ops, apprs, f, err
}

// foldApproversAt is the approver set as it stood after the log's change number seq (the rows above it are not applied): the set a record applied at that sequence was judged by.
func (c *Config) foldApproversAt(rows []ApproverChange, seq int64) *ApproverSet {
	s := c.StaticApprovers()
	for _, r := range rows {
		if r.Seq > seq {
			continue
		}
		if _, err := c.Operators.verify(r); err != nil || r.Seq <= s.Seq {
			s.Ignored++
			continue
		}
		if err := s.apply(c, r, false); err != nil {
			s.Ignored++
		}
	}
	return s
}

// FoldShards folds the stored records, in version order, into the zone's ShardSet. A row is skipped (counted) when it does not verify, is not exactly the next version, or does not fit the
// config. It never fails: the zone keeps working with the config's shards and the records that do verify. arows is the approver log and kv the keyset log of the same guard.
func (c *Config) FoldShards(rows []ShardRow, arows []ApproverChange, kv *KeysetView) *ShardSet {
	set := &ShardSet{partIdx: map[string]int{}}
	for _, r := range rows {
		p, ops, apprs, f, err := c.resolveShardRow(r, arows)
		if err != nil || p.Version != set.Version+1 {
			set.Ignored++
			continue
		}
		if err := c.checkShard(p.Shard, set, kv); err != nil {
			set.Ignored++
			set.Conflicts = append(set.Conflicts, fmt.Sprintf("record %d: %v", p.Version, err))
			continue
		}
		hash := sha256.Sum256(r.Envelope.Canonical)
		prev, _ := hex.DecodeString(set.Chain)
		chain := sha256.Sum256(append(prev, hash[:]...))
		set.Chain = hex.EncodeToString(chain[:])
		set.Records = append(set.Records, ShardRecord{Version: p.Version, Def: p.Shard, Operators: slices.Clone(ops), Approvers: slices.Clone(apprs), Hash: hex.EncodeToString(hash[:]), ChangeID: f.ID})
		set.Version = p.Version
		for _, id := range p.Shard.Partitions {
			set.partIdx[id] = int(p.Version)
		}
	}
	return set
}

// WithShards returns the zone's configuration with the applied records added: a copy (the base config is never changed) in which each record's hot address and signer entry are present.
// The signer entry of a partition is the template's (the config's own parties) with the record's keyset and key.
func (c *Config) WithShards(set *ShardSet) (*Config, error) {
	if set == nil || len(set.Records) == 0 {
		return c, nil
	}
	out := *c
	out.Chains = make(map[string]*ChainConfig, len(c.Chains))
	for n, cc := range c.Chains {
		out.Chains[n] = cc
	}
	out.ShardUse = map[string]string{}
	out.Signers = make(map[string]SignerFile, len(c.Signers)+len(set.Records))
	for k, v := range c.Signers {
		out.Signers[k] = v
	}
	cloned := map[string]bool{}
	for _, r := range set.Records {
		cc := out.Chains[r.Def.Chain]
		if cc == nil {
			return nil, fmt.Errorf("shard record %d: no chain %q", r.Version, r.Def.Chain)
		}
		if !cloned[r.Def.Chain] {
			cp := *cc
			hot := make(map[string]common.Address, len(cc.EVM.HotAddresses)+len(set.Records))
			for k, v := range cc.EVM.HotAddresses {
				hot[k] = v
			}
			cp.EVM.HotAddresses = hot
			out.Chains[r.Def.Chain], cloned[r.Def.Chain] = &cp, true
			cc = &cp
		}
		for _, id := range r.Def.Partitions {
			pk, _ := partition.Parse(id)
			tpl, ok := c.shardTemplate(r.Def.Chain, pk)
			if !ok && len(c.Signers) == 0 { // a cosigner's config: the hot address only
				cc.EVM.HotAddresses[id] = common.HexToAddress(r.Def.Address)
				continue
			}
			if !ok {
				return nil, fmt.Errorf("shard record %d: no signer template for %s", r.Version, id)
			}
			sf := tpl
			sf.Coordinators = slices.Clone(tpl.Coordinators)
			sf.KeysetID, sf.PublicKey, sf.KeyID = r.Def.KeysetID, r.Def.PublicKey, ""
			out.Signers[id] = sf
			cc.EVM.HotAddresses[id] = common.HexToAddress(r.Def.Address)
		}
	}
	for _, r := range set.Records {
		for _, id := range r.Def.Partitions {
			out.ShardUse[id] = r.Def.Use
		}
	}
	return &out, nil
}

// ShardPartitions are the partition ids the records add (the signers a live zone opens when it takes a new record).
func (s *ShardSet) ShardPartitions() []string {
	var out []string
	for id := range s.partIdx {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// ---- storage and apply ----

func loadShardRows(ctx context.Context, q queryer) ([]ShardRow, error) {
	rows, err := q.Query(ctx, `SELECT version, envelope, applied_at, coalesce(quorum, 0), coalesce(approver_seq, 0) FROM shard_changes ORDER BY version, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ShardRow
	for rows.Next() {
		var r ShardRow
		var env []byte
		if err := rows.Scan(&r.Version, &env, &r.AppliedAt, &r.Quorum, &r.ApproverSeq); err != nil {
			return nil, err
		}
		if len(env) > shardEnvelopeMaxJSONSize*4 || json.Unmarshal(env, &r.Envelope) != nil {
			r.Envelope = GateEnvelope{} // verifies nothing: counted as ignored
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// KeysetChecker asks the parties whether a keyset exists with this public key (the gateway reaches party A; a cosigner does not ask: its own party and cosigner already refuse any signature
// whose address is not a hot address the cosigner holds). nil: no check.
type KeysetChecker func(ctx context.Context, def ShardDef) error

// foldCurrent loads the three logs of the guard (shard records, approvers, keysets) and folds the records against them.
func (g *Guard) foldCurrent(ctx context.Context, q queryer, base *Config) (*ShardSet, []ApproverChange, *KeysetView, error) {
	rows, err := loadShardRows(ctx, q)
	if err != nil {
		return nil, nil, nil, err
	}
	arows, err := loadApproverRows(ctx, q)
	if err != nil {
		return nil, nil, nil, err
	}
	kv, err := g.EffectiveKeysets(ctx, base)
	if err != nil {
		return nil, nil, nil, err
	}
	return base.FoldShards(rows, arows, kv), arows, kv, nil
}

// EffectiveShards loads and folds the guard's records and returns the zone's configuration with them added.
func (g *Guard) EffectiveShards(ctx context.Context, base *Config) (*Config, *ShardSet, error) {
	set, _, _, err := g.foldCurrent(ctx, g.pool, base)
	if err != nil {
		return nil, nil, err
	}
	eff, err := base.WithShards(set)
	return eff, set, err
}

// ApplyShardEnvelope is the gateway's first apply of a shard record: the checks of every read plus the approval window, the next version, the fit with the config and, with check, the
// parties' report of the keyset. ApplyForwardedShardEnvelope is a cosigner's (no window, no parties). Both record the row and the audit event in one transaction; the same envelope twice is
// not an error.
func (g *Guard) ApplyShardEnvelope(ctx context.Context, cfg *Config, env GateEnvelope, now time.Time, actor string, check KeysetChecker) error {
	return g.applyShardEnvelope(ctx, cfg, env, now, actor, true, check)
}

// ApplyForwardedShardEnvelope: see ApplyShardEnvelope.
func (g *Guard) ApplyForwardedShardEnvelope(ctx context.Context, cfg *Config, env GateEnvelope, now time.Time, actor string) error {
	return g.applyShardEnvelope(ctx, cfg, env, now, actor, false, nil)
}

func (g *Guard) applyShardEnvelope(ctx context.Context, cfg *Config, env GateEnvelope, now time.Time, actor string, first bool, check KeysetChecker) error {
	refuse := func(err error) error {
		if errors.Is(err, ErrShardConfigDependent) || errors.Is(err, ErrShardRefused) || errors.Is(err, ErrShardKeysetMismatch) || errors.Is(err, ErrShardApproversLagging) {
			return err
		}
		return fmt.Errorf("%w: %w", ErrShardRefused, err)
	}
	p, f, err := cfg.openShardEnvelope(env)
	if err != nil {
		return refuse(err)
	}
	aps, err := g.EffectiveApprovers(ctx, cfg)
	if err != nil {
		return err
	}
	mode := approversNew
	if !first {
		mode = approversForwarded // the gateway applied it: any approver this checker knows counts, and one it does not know yet is lag, not a refusal
	}
	ops, apprs, quorum, err := cfg.verifyShardEnvelope(env, p, f, aps, mode, 0)
	if err != nil {
		return refuse(err)
	}
	hash := sha256.Sum256(env.Canonical)
	hashHex := hex.EncodeToString(hash[:])
	// What an already stored record needs is decided first: the same envelope again is not an error, whatever the clock says.
	if cur, _, _, err := g.foldCurrent(ctx, g.pool, cfg); err != nil {
		return err
	} else {
		for _, r := range cur.Records {
			if r.Version == p.Version && r.Hash == hashHex {
				return nil // already applied
			}
		}
	}
	// A record applies within its approval window at EVERY checker, not only at the gateway: a message from the topic that the gateway refused, or one replayed long after, is not taken. A checker that was
	// down for the whole window does not take the record; the operators propose it again (docs/runbooks/shard-records.md).
	if now.After(f.ExpiresAt) {
		return refuse(fmt.Errorf("the approval window ended at %s", f.ExpiresAt.Format(time.RFC3339)))
	}
	if f.CreatedAt.After(now.Add(cfg.Operators.MaxAgeOrDefault())) {
		return refuse(errors.New("the change is dated in the future"))
	}
	// The parties are asked before the transaction and the advisory lock, so a slow or absent party holds nothing (the guard database's lock, a connection). A party that cannot be asked is a plain
	// (transient) error: the record waits, the caller says so and tries again.
	if first && check != nil {
		if err := check(ctx, p.Shard); err != nil {
			return err
		}
	}
	tx, err := g.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(context.WithoutCancel(ctx))
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('qv-shard-records'))`); err != nil {
		return err
	}
	cur, _, kv, err := g.foldCurrent(ctx, tx, cfg)
	if err != nil {
		return err
	}
	for _, r := range cur.Records {
		if r.Version == p.Version && r.Hash == hashHex {
			return nil // applied by a concurrent apply
		}
	}
	if p.Version <= cur.Version {
		return fmt.Errorf("%w: %w: record %d, the zone holds %d", ErrShardRefused, ErrShardStale, p.Version, cur.Version)
	}
	if p.Version != cur.Version+1 {
		return fmt.Errorf("%w: record %d, the zone holds %d", ErrShardGap, p.Version, cur.Version) // not final: an earlier record may still come
	}
	if err := cfg.checkShard(p.Shard, cur, kv); err != nil {
		return refuse(err)
	}
	if err := cfg.checkEffective(cur, p); err != nil {
		return refuse(err)
	}
	envJSON, _ := json.Marshal(env)
	// applied_at, the quorum required and the approver log's sequence judged by: what the fold holds the stored record to, whatever the approvers and tiers become
	if _, err := tx.Exec(ctx, `INSERT INTO shard_changes (version, envelope, applied_at, quorum, approver_seq) VALUES ($1, $2, $3, $4, $5)`, p.Version, envJSON, now.UTC(), quorum, aps.Seq); err != nil {
		return err
	}
	parts := slices.Clone(p.Shard.Partitions)
	sort.Strings(parts)
	pj, _ := json.Marshal(map[string]any{"version": p.Version, "chain": p.Shard.Chain, "use": p.Shard.Use, "index": p.Shard.Index, "keyset_id": p.Shard.KeysetID, "address": p.Shard.Address,
		"partitions": parts, "operators": ops, "approvers": apprs, "approver_quorum": quorum, "approver_seq": aps.Seq, "signers": cfg.Operators.signers(ops), "change_id": f.ID, "requested_by": f.RequestedBy, "change_hash": hashHex})
	if _, err := audit.AppendTx(ctx, tx, domain.AuditEvent{Actor: actor, Type: EventShardActivated, Payload: pj}, ""); err != nil {
		return fmt.Errorf("gateway: audit %s: %w", EventShardActivated, err)
	}
	return tx.Commit(ctx)
}

// RecordShardRefusal writes the zone's audit event of a refused shard record.
func (g *Guard) RecordShardRefusal(ctx context.Context, actor, changeID, reason string) error {
	tx, err := g.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(context.WithoutCancel(ctx))
	pj, _ := json.Marshal(map[string]any{"change_id": changeID, "reason": reason})
	if _, err := audit.AppendTx(ctx, tx, domain.AuditEvent{Actor: actor, Type: EventShardRefused, Payload: pj}, ""); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// ShardVersion is the version of the shard records this guard HOLDS (stored and verified), as folded against cfg. It is not what a checker enforces: the live view reports that (Gateway.LiveShards,
// Cosigner.LiveShards), which stays behind when a reload failed.
func (g *Guard) ShardVersion(ctx context.Context, cfg *Config) (int64, error) {
	_, set, err := g.EffectiveShards(ctx, cfg)
	if err != nil && set == nil {
		return 0, err
	}
	return set.Version, nil
}

// ShardHead is the version and the CHAIN hash of the newest record: what a checker reports. The chain hash covers every record up to that version, so the core can tell which records a checker
// holds from the one value, and a split (two different records at a version) shows.
func (s *ShardSet) ShardHead() (int64, string) {
	return s.Version, s.Chain
}
