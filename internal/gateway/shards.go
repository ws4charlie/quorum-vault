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
)

// Shard records (V14a). A hot shard (a hot partition with its own key) used to be static configuration of the zone: `signers` and the chain's `hot_addresses`, applied with a restart. A
// SHARD RECORD adds one at run time: the console's change request of kind shard_activation, in the bytes the approvers signed, with the operators' approvals, applied by the gateway and
// by every cosigner on its own, exactly as a gate_setting change is (gate_envelope.go). The zone's shards are then CONFIG UNION APPLIED RECORDS:
//
//   - a record only ADDS: it can never replace, change or remove a partition, signer or hot address the config has (nor one an earlier record added); a record that conflicts with the
//     config is refused with an ALERT, and a config that later gains a partition a record holds ignores the record from then on (the fold skips it, with an ALERT at the next apply);
//   - every checker verifies the bytes, the operators (the requester never counts), that the address is the one the public key derives, and the shape of every partition, itself;
//   - the records are one sequence of their own (StreamShards: version 1, 2, 3 ... with no gap), re-verified at every read of the guard database;
//   - the signer entry of each partition is the CONFIG's own template (the coordinators, certificates and pins of an existing shard of the same asset) with the record's keyset and key,
//     so a record never names a party endpoint.

// ChangeKindShardActivation is the kind of the console's change request that carries a shard record.
const ChangeKindShardActivation = "shard_activation"

// The uses of a shard (the segregation of V10: a gate shard is never used for Vault's own withdrawals; enforced by the core).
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

// verifyShardEnvelope counts the operators whose approvals verify over the bytes' hash; the requester never counts.
func (c *Config) verifyShardEnvelope(env GateEnvelope, p ShardPayload, f change.Fields) ([]string, error) {
	if c.Operators == nil {
		return nil, errors.New("the zone's config has no operators section: a shard cannot be approved")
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
	return c.Operators.VerifyHash(hash[:], sigs, VerifyOptions{RequestedBy: f.RequestedBy, Stream: StreamShards, Seq: p.Version})
}

// ShardRecord is an applied record as the fold keeps it.
type ShardRecord struct {
	Version   int64
	Def       ShardDef
	Operators []string
	Hash      string // hex SHA-256 of the change's bytes
	ChangeID  string
}

// ShardSet is the fold of the stored records: the verified records in order, the version reached, and what was ignored.
type ShardSet struct {
	Version   int64
	Records   []ShardRecord
	Ignored   int      // rows that do not verify, are not the next version, or conflict with the config
	Conflicts []string // why verified rows were skipped (for the ALERT)
	partIdx   map[string]int
}

func (s *ShardSet) clone() *ShardSet {
	c := &ShardSet{Version: s.Version, Records: slices.Clone(s.Records), Ignored: s.Ignored, Conflicts: slices.Clone(s.Conflicts), partIdx: map[string]int{}}
	for k, v := range s.partIdx {
		c.partIdx[k] = v
	}
	return c
}

// check is what makes a verified record fit THIS zone: the chain is an EVM chain of the config; every partition's asset is one of its assets; none of the partitions, the address or
// (for the signer) the keyset is already held by the config or an earlier record; the config has a signer template for every asset.
func (c *Config) checkShard(def ShardDef, set *ShardSet) error {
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
	for _, id := range def.Partitions {
		pk, _ := partition.Parse(id)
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
		if _, ok := c.shardTemplate(def.Chain, pk); !ok {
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

// resolveShardRow is what the fold does with a stored row: the payload its bytes say, verified. A row whose bytes do not parse, whose operators do not verify or whose version is not the
// row's is an error.
func (c *Config) resolveShardRow(r ShardRow) (ShardPayload, []string, change.Fields, error) {
	p, f, err := c.openShardEnvelope(r.Envelope)
	if err != nil {
		return p, nil, f, err
	}
	if p.Version != r.Version {
		return p, nil, f, fmt.Errorf("the row says version %d, the bytes say %d", r.Version, p.Version)
	}
	ops, err := c.verifyShardEnvelope(r.Envelope, p, f)
	return p, ops, f, err
}

// FoldShards folds the stored records, in version order, into the zone's ShardSet. A row is skipped (counted) when it does not verify, is not exactly the next version, or does not fit the
// config. It never fails: the zone keeps working with the config's shards and the records that do verify.
func (c *Config) FoldShards(rows []ShardRow) *ShardSet {
	set := &ShardSet{partIdx: map[string]int{}}
	for _, r := range rows {
		p, ops, f, err := c.resolveShardRow(r)
		if err != nil || p.Version != set.Version+1 {
			set.Ignored++
			continue
		}
		if err := c.checkShard(p.Shard, set); err != nil {
			set.Ignored++
			set.Conflicts = append(set.Conflicts, fmt.Sprintf("record %d: %v", p.Version, err))
			continue
		}
		hash := sha256.Sum256(r.Envelope.Canonical)
		set.Records = append(set.Records, ShardRecord{Version: p.Version, Def: p.Shard, Operators: slices.Clone(ops), Hash: hex.EncodeToString(hash[:]), ChangeID: f.ID})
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
	rows, err := q.Query(ctx, `SELECT version, envelope FROM shard_changes ORDER BY version, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ShardRow
	for rows.Next() {
		var r ShardRow
		var env []byte
		if err := rows.Scan(&r.Version, &env); err != nil {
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
type KeysetChecker func(ctx context.Context, keysetID, publicKeyHex string) error

// EffectiveShards loads and folds the guard's records and returns the zone's configuration with them added.
func (g *Guard) EffectiveShards(ctx context.Context, base *Config) (*Config, *ShardSet, error) {
	rows, err := loadShardRows(ctx, g.pool)
	if err != nil {
		return nil, nil, err
	}
	set := base.FoldShards(rows)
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
		if errors.Is(err, ErrShardConfigDependent) || errors.Is(err, ErrShardRefused) || errors.Is(err, ErrShardKeysetMismatch) {
			return err
		}
		return fmt.Errorf("%w: %w", ErrShardRefused, err)
	}
	p, f, err := cfg.openShardEnvelope(env)
	if err != nil {
		return refuse(err)
	}
	ops, err := cfg.verifyShardEnvelope(env, p, f)
	if err != nil {
		return refuse(err)
	}
	tx, err := g.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(context.WithoutCancel(ctx))
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('qv-shard-records'))`); err != nil {
		return err
	}
	rows, err := loadShardRows(ctx, tx)
	if err != nil {
		return err
	}
	cur := cfg.FoldShards(rows)
	hash := sha256.Sum256(env.Canonical)
	for _, r := range cur.Records {
		if r.Version == p.Version && r.Hash == hex.EncodeToString(hash[:]) {
			return nil // already applied
		}
	}
	if first {
		if now.After(f.ExpiresAt) {
			return refuse(fmt.Errorf("the approval window ended at %s", f.ExpiresAt.Format(time.RFC3339)))
		}
		if f.CreatedAt.After(now.Add(cfg.Operators.MaxAgeOrDefault())) {
			return refuse(errors.New("the change is dated in the future"))
		}
	}
	if p.Version <= cur.Version {
		return fmt.Errorf("%w: %w: record %d, the zone holds %d", ErrShardRefused, ErrShardStale, p.Version, cur.Version)
	}
	if p.Version != cur.Version+1 {
		return fmt.Errorf("%w: %w: record %d, the zone holds %d", ErrShardRefused, ErrShardGap, p.Version, cur.Version)
	}
	if err := cfg.checkShard(p.Shard, cur); err != nil {
		return refuse(err)
	}
	if check != nil {
		if err := check(ctx, p.Shard.KeysetID, p.Shard.PublicKey); err != nil {
			if errors.Is(err, ErrShardKeysetMismatch) {
				return err
			}
			return err // the parties could not be asked: transient
		}
	}
	envJSON, _ := json.Marshal(env)
	if _, err := tx.Exec(ctx, `INSERT INTO shard_changes (version, envelope) VALUES ($1, $2)`, p.Version, envJSON); err != nil {
		return err
	}
	parts := slices.Clone(p.Shard.Partitions)
	sort.Strings(parts)
	pj, _ := json.Marshal(map[string]any{"version": p.Version, "chain": p.Shard.Chain, "use": p.Shard.Use, "index": p.Shard.Index, "keyset_id": p.Shard.KeysetID, "address": p.Shard.Address,
		"partitions": parts, "operators": ops, "signers": cfg.Operators.signers(ops), "change_id": f.ID, "requested_by": f.RequestedBy, "change_hash": hex.EncodeToString(hash[:])})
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

// ShardVersion is the version of the shard records this guard holds, as folded against cfg: what the zone status reports.
func (g *Guard) ShardVersion(ctx context.Context, cfg *Config) (int64, error) {
	rows, err := loadShardRows(ctx, g.pool)
	if err != nil {
		return 0, err
	}
	return cfg.FoldShards(rows).Version, nil
}
