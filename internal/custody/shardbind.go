package custody

import (
	"context"
	"crypto/ecdsa"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strconv"
	"strings"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/ws4charlie/quorum-vault/internal/ceremony"
	"github.com/ws4charlie/quorum-vault/internal/partition"
	"github.com/ws4charlie/quorum-vault/internal/shardrec"
)

// V14c: what the core demands of a shard record BEFORE the zone sees it and again when it registers it. One function (checkShardDef) holds the checks that need the core's configuration and books,
// so a proposal the core would refuse later is refused at propose time and no zone version and no shard index is spent on it (the zone applies a record it cannot be told is useless: the index
// is then taken there and a core that refuses it can never number past it).

// ErrShardRefused is a shard record the core refuses; the message says why.
var ErrShardRefused = errors.New("custody: the core refuses this shard record")

func shardRefusal(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrShardRefused, fmt.Sprintf(format, a...))
}

// errShardWaiting marks a refusal that is not for good: the record may pass later (the DKG change is not marked applied yet). It is still ErrShardRefused for a proposal, and never recorded as a
// permanent refusal at registration.
var errShardWaiting = errors.New("custody: not yet")

func shardWait(format string, a ...any) error {
	return fmt.Errorf("%w: %w: %s", ErrShardRefused, errShardWaiting, fmt.Sprintf(format, a...))
}

// permanentShardRefusal says whether the core's refusal of an applied record is for good: its own checks said no and nothing that can change says otherwise.
func permanentShardRefusal(err error) bool {
	return errors.Is(err, ErrShardRefused) && !errors.Is(err, errShardWaiting)
}

// checkShardDef is the check of a record's definition against this core: its chain and family, the next index, the full asset list, an address that is new, an index the books do not
// hold, and a DKG result that made the key and feeds no other shard. except is the change being registered ("" when proposing): a registered shard of that change is not another's.
func (s *Service) checkShardDef(ctx context.Context, q kq, d shardrec.ShardDef, except string) error {
	c := s.Cfg
	if c == nil || c.reg == nil {
		return shardRefusal("this core has no shard registry")
	}
	if c.Family != "" && c.Family != FamilyEVM {
		return shardRefusal("chain_not_supported: shard records are EVM only")
	}
	if d.Chain != c.Chain {
		return shardRefusal("the shard is of chain %q, this core serves %q", d.Chain, c.Chain)
	}
	// The registry is read from the database, through q (under the registry's lock when a refusal is to be recorded), never from the in-memory Config: a Config that a failed SyncShards left
	// behind must not turn a good record into a permanent refusal.
	regRows, err := s.loadRegShards(ctx, q)
	if err != nil {
		return err
	}
	want := len(c.HotShards)
	sort.Slice(regRows, func(i, j int) bool { return regRows[i].Index < regRows[j].Index })
	for _, r := range regRows {
		if r.Index == want {
			want++
		}
	}
	if d.Index != want {
		return shardRefusal("the shard has index %d, the next shard of this core is %d", d.Index, want)
	}
	expect := map[string]bool{}
	for _, sym := range c.AssetList {
		expect[c.PartitionKey(sym, d.Index).String()] = true
	}
	if len(d.Partitions) != len(expect) {
		return shardRefusal("the record has %d partitions, this core has %d assets on %s: a record covers every asset of the chain or none", len(d.Partitions), len(expect), c.Chain)
	}
	for _, p := range d.Partitions {
		if !expect[p] {
			return shardRefusal("partition %q is not this core's partition of an asset of this chain at index %d", p, d.Index)
		}
	}
	if err := s.addressIsNewQ(ctx, q, common.HexToAddress(d.Address)); err != nil {
		if errors.Is(err, ErrInvalid) { // decided: the address is one the core uses. Anything else (a reset connection, a timeout) is not a refusal of the record
			return shardRefusal("%v", err)
		}
		return err
	}
	// the books: the keyset registry already holds another address for this shard (a shard an earlier run added and a later configuration lost): registering would fail for good
	var held string
	if err := q.QueryRow(ctx, `SELECT coalesce(max(address), '') FROM keysets WHERE shard_id = $1`, c.PartitionKey(c.Native, d.Index).ShardID()).Scan(&held); err != nil {
		return err
	}
	if held != "" && !strings.EqualFold(held, common.HexToAddress(d.Address).Hex()) {
		return shardRefusal("the core's books already hold shard %d at %s (it is in the keyset registry but in neither the configuration nor the shard registry): bring the configuration level first", d.Index, held)
	}
	if err := s.checkShardDKG(ctx, q, d); err != nil {
		return err
	}
	return s.dkgResultFreeQ(ctx, q, d.DKGChangeID, except)
}

// samePublicKey compares two secp256k1 public keys in hex, compressed or not.
func samePublicKey(a, b string) bool {
	pa, pb := parsePub(a), parsePub(b)
	return pa != nil && pb != nil && pa.X.Cmp(pb.X) == 0 && pa.Y.Cmp(pb.Y) == 0
}

func parsePub(h string) *ecdsa.PublicKey {
	b, err := hex.DecodeString(h)
	if err != nil {
		return nil
	}
	var k *ecdsa.PublicKey
	if len(b) == 65 {
		k, err = crypto.UnmarshalPubkey(b)
	} else {
		k, err = crypto.DecompressPubkey(b)
	}
	if err != nil {
		return nil
	}
	return k
}

// checkShardDKG binds the record's key to a DKG result the core itself holds: the dkg_authorization change named by dkg_change_id is of this org, applied (the ceremony runner marked it and the flow
// or an operator moved it to applied), and its zone_result (written only by the runner) carries the record's keyset id, scheme and public key, and passes ceremony.VerifyResult (the address re-derived,
// party A's own report).
func (s *Service) checkShardDKG(ctx context.Context, q kq, d shardrec.ShardDef) error {
	if d.DKGChangeID == "" {
		return shardRefusal("the record has no dkg_change_id: its key must come from a DKG authorization of this Vault")
	}
	if _, err := uuid.Parse(d.DKGChangeID); err != nil {
		return shardRefusal("dkg_change_id is not an id")
	}
	var org, status string
	var zr []byte
	var marked bool
	err := q.QueryRow(ctx, `SELECT org, status, zone_result::text, zone_applied_at IS NOT NULL AND apply_error IS NULL FROM change_requests WHERE id = $1::uuid AND kind = $2`,
		d.DKGChangeID, ceremony.ChangeKind).Scan(&org, &status, &zr, &marked)
	if isNoRows(err) {
		return shardRefusal("dkg_change_id %s is no dkg_authorization change", d.DKGChangeID)
	}
	if err != nil {
		return err
	}
	if org != s.Org() {
		return shardRefusal("the DKG change is of another org")
	}
	if status != ChangeApplied || !marked || len(zr) == 0 {
		return shardWait("the DKG change %s is not applied: the ceremony runner has not reported a result for it", d.DKGChangeID)
	}
	var res ceremony.Result
	if err := json.Unmarshal(zr, &res); err != nil {
		return shardRefusal("the DKG change's result is unreadable")
	}
	if res.KeysetID != d.KeysetID || res.Scheme != d.Scheme || (res.Health != nil && res.Health.Scheme != d.Scheme) || !samePublicKey(res.PublicKey, d.PublicKey) {
		return shardRefusal("the record's keyset id, scheme or public key is not the result of DKG change %s", d.DKGChangeID)
	}
	if err := ceremony.VerifyResult(res); err != nil {
		return shardRefusal("the DKG result does not check out: %v", err)
	}
	if a := res.Addresses["evm"]; !strings.EqualFold(a, d.Address) {
		return shardRefusal("the record's address is not the DKG result's")
	}
	return nil
}

// dkgResultFree: a DKG result feeds at most one shard. A registered shard of another change that names it, or (when proposing: live) another shard_activation change that names it and is still
// pending, approved or applied, makes it used. except is the change that may name it (the one being registered; "" when proposing).
func (s *Service) dkgResultFree(ctx context.Context, dkgID, except string) error {
	return s.dkgResultFreeQ(ctx, s.Pool, dkgID, except)
}

// dkgResultFreeQ is dkgResultFree on q: a transaction that holds the registry lock reads through itself, never through the pool (every other proposal holds a pool connection while it waits for the lock).
func (s *Service) dkgResultFreeQ(ctx context.Context, q kq, dkgID, except string) error {
	if except == "" {
		except = uuid.Nil.String()
	}
	var other string
	err := q.QueryRow(ctx, `SELECT coalesce(min(x.id), '') FROM (
		SELECT s.change_id::text AS id FROM shards s JOIN change_requests c ON c.id = s.change_id WHERE c.payload -> 'shard' ->> 'dkg_change_id' = $1 AND s.change_id <> $2::uuid
		UNION ALL
		SELECT id::text FROM change_requests WHERE kind = $3 AND id <> $2::uuid AND payload -> 'shard' ->> 'dkg_change_id' = $1
		  AND apply_error IS NULL AND (status = 'applied' OR (status IN ('pending', 'approved') AND expires_at > now()))
		  AND $4::boolean) x`, dkgID, except, shardrec.ChangeKind, except == uuid.Nil.String()).Scan(&other)
	if err != nil {
		return err
	}
	if other != "" {
		return shardRefusal("DKG change %s already feeds shard change %s: a DKG result feeds one shard", dkgID, other)
	}
	return nil
}

// CheckShardProposal is the propose-time check of a shard_activation payload: the checks verifyShardChange makes when it registers, so a record the core would refuse is refused before the
// zone sees it and spends a version and an index. The structure (no configuration needed) is shardrec.Validate's, already done by the kind registry.
func (s *Service) CheckShardProposal(ctx context.Context, payload []byte) error {
	return s.checkShardProposalQ(ctx, s.Pool, payload)
}

// checkShardProposalQ is CheckShardProposal reading through q (the proposal's own transaction, which holds the registry lock).
func (s *Service) checkShardProposalQ(ctx context.Context, q kq, payload []byte) error {
	var p shardrec.ShardPayload
	if err := json.Unmarshal(payload, &p); err != nil {
		return shardRefusal("payload: %v", err)
	}
	return s.checkShardDef(ctx, q, p.Shard, "")
}

// NextShardVersion is the version a new shard_activation change should carry (one above what the zone's gateway reports).
func (s *Service) NextShardVersion(ctx context.Context) (int64, error) {
	var v int64
	err := s.Pool.QueryRow(ctx, `SELECT shard_next_version()`).Scan(&v)
	return v, err
}

// ShardProgress is where a shard_activation change stands in the zone.
type ShardProgress struct {
	Status     string
	ApplyError *string // the zone refused it, and why (never retried)
	HandedOver bool    // the gateway applied it and forwarded it to the cosigners
	InForce    bool    // shard_change_in_force: the gateway, its replicas and both cosigners report it
}

// ShardProgressOf reads where a shard_activation change stands.
func (s *Service) ShardProgressOf(ctx context.Context, id string) (ShardProgress, error) {
	var p ShardProgress
	if _, err := uuid.Parse(id); err != nil {
		return p, fmt.Errorf("%w: change %s", ErrNotFound, id)
	}
	err := s.Pool.QueryRow(ctx, `SELECT status, apply_error, zone_applied_at IS NOT NULL, COALESCE(shard_change_in_force(id), false) FROM change_requests WHERE id = $1 AND kind = $2`,
		id, shardrec.ChangeKind).Scan(&p.Status, &p.ApplyError, &p.HandedOver, &p.InForce)
	if isNoRows(err) {
		return p, fmt.Errorf("%w: change %s", ErrNotFound, id)
	}
	return p, err
}

// RegisteredShard is a row of the shard registry as a flow reads it.
type RegisteredShard struct {
	Index      int
	Use        string
	Address    string
	KeysetID   string
	Partitions []string
}

// RegisteredShardOf reads the registry row of a shard_activation change (ok false while the core has not registered it).
func (s *Service) RegisteredShardOf(ctx context.Context, q kq, changeID string) (RegisteredShard, bool, error) {
	var r RegisteredShard
	err := q.QueryRow(ctx, `SELECT idx, use, address, keyset_id, partitions FROM shards WHERE org = $1 AND change_id = $2::uuid`, s.Org(), changeID).Scan(&r.Index, &r.Use, &r.Address, &r.KeysetID, &r.Partitions)
	if isNoRows(err) {
		return r, false, nil
	}
	return r, err == nil, err
}

// CheckShardBooks is the core's start-up check of its books against its shards (the configuration's and the registry's): a hot shard the keyset registry holds that the core does not have (the
// configuration lost it, or ends before it), or has at another address, is named in one plain ALERT with the index and both addresses. Such a shard cannot be registered again, and a record for
// its index is refused at propose time. It returns the number of alerts.
func (s *Service) CheckShardBooks(ctx context.Context, log *slog.Logger) (int, error) {
	c := s.Cfg
	if s.Pool == nil || c == nil || (c.Family != "" && c.Family != FamilyEVM) {
		return 0, nil
	}
	rows, err := s.Pool.Query(ctx, `SELECT shard_id, address FROM keysets WHERE generation = 1 AND shard_id LIKE $1 ORDER BY shard_id`, c.Entity+"/"+c.Chain+"/"+partition.PoolOmnibus+"/%")
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var id, addr string
		if err := rows.Scan(&id, &addr); err != nil {
			return n, err
		}
		sid, err := partition.ParseShardID(id)
		if err != nil {
			continue
		}
		idx := sid.Shard()
		have := ""
		switch {
		case idx < len(c.HotShards):
			have = c.HotShards[idx].Hex()
		default:
			if r, ok := c.regShardAt(idx); ok {
				have = r.Address.Hex()
			}
		}
		if have != "" && strings.EqualFold(have, addr) {
			continue
		}
		n++
		if log == nil {
			continue
		}
		if have == "" {
			log.Error("ALERT the core's books hold a hot shard that its configuration and shard registry do not have: add it back to the configuration, or no record can use this index",
				"shard_index", idx, "books_address", addr, "core_address", "none (the core has "+strconv.Itoa(c.shardCount())+" shards)")
		} else {
			log.Error("ALERT the core's books hold a hot shard at another address than the core's own",
				"shard_index", idx, "books_address", addr, "core_address", have)
		}
	}
	return n, rows.Err()
}

// MarkShardChangeApplied moves an approved shard_activation change to applied and writes the audit event, in one transaction. The database refuses it unless the zone reports the record at every
// checker (shard_change_in_force); ErrNotYet says so without an error of the database's.
func (s *Service) MarkShardChangeApplied(ctx context.Context, id string) error {
	return InTx(ctx, s.Pool, func(tx pgx.Tx) error {
		c, err := s.lockChange(ctx, tx, id)
		if err != nil {
			return err
		}
		if c.Kind != shardrec.ChangeKind {
			return fmt.Errorf("%w: change %s is not a shard_activation change", ErrInvalid, id)
		}
		if c.Status == ChangeApplied {
			return nil
		}
		var inForce, handed bool
		if err := tx.QueryRow(ctx, `SELECT COALESCE(shard_change_in_force($1), false), zone_applied_at IS NOT NULL FROM change_requests WHERE id = $1`, id).Scan(&inForce, &handed); err != nil {
			return err
		}
		if c.Status != ChangeApproved || !inForce || !handed {
			return ErrNotYet
		}
		if _, err := tx.Exec(ctx, `UPDATE change_requests SET status = 'applied', updated_at = now() WHERE id = $1`, id); err != nil {
			return err
		}
		return auditOnce(ctx, tx, id, id, "console.change.applied", map[string]any{"actor": "system", "change": id, "kind": c.Kind, "hash": fmt.Sprintf("%x", c.Hash[:])})
	})
}

// ShardRefusal is the core's permanent refusal of an applied shard record.
type ShardRefusal struct {
	Source string // "core": its checks refused the record; "hook": the shard is registered and what hangs on it was refused
	Reason string
}

// recordShardRefusal writes the refusal (only the core can: the table grants the worker SELECT). A refusal is written once; the first reason stays.
func (s *Service) recordShardRefusal(ctx context.Context, q interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}, changeID, source, reason string) error {
	_, err := q.Exec(ctx, `INSERT INTO shard_refusals (change_id, org, source, reason) VALUES ($1::uuid, $2, $3, $4) ON CONFLICT (change_id) DO NOTHING`, changeID, s.Org(), source, reason)
	return err
}

// ShardRefusalOf reads the core's refusal of a shard change, if it recorded one. A flow's registry step fails from it.
func ShardRefusalOf(ctx context.Context, q kq, changeID string) (ShardRefusal, bool, error) {
	var r ShardRefusal
	err := q.QueryRow(ctx, `SELECT source, reason FROM shard_refusals WHERE change_id = $1::uuid`, changeID).Scan(&r.Source, &r.Reason)
	if isNoRows(err) {
		return r, false, nil
	}
	return r, err == nil, err
}
