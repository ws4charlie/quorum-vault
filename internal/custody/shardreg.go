package custody

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/jackc/pgx/v5"

	"github.com/ws4charlie/quorum-vault/internal/change"
	"github.com/ws4charlie/quorum-vault/internal/ledger"
	"github.com/ws4charlie/quorum-vault/internal/partition"
	"github.com/ws4charlie/quorum-vault/internal/shardrec"
)

// The core's registry of hot shards the signing zone added by a signed record (V14b; migration 0052). The shards of this core are the configuration's (HotShards: shard i is HotShards[i]) PLUS
// the registry's, which continue the numbering: shard len(HotShards), len(HotShards)+1, ... with no gap. The registry's rows are written only by the core (RegisterShards), only for a
// shard_activation change that the zone reports in force at the gateway, both cosigners and every live gateway replica (shard_change_in_force: the chain hash the core recomputes), and only after the core
// checked the change's bytes itself. Every process (the core, the worker) reads the table (SyncShards) into its Config, so the shard count and the address of a shard answer for the registry's too.
// EVM only: another chain family never takes a registry shard (V14c, other chains: chain_not_supported).

// RegShard is a registered shard.
type RegShard struct {
	Index      int
	Version    int64
	Use        string // shardrec.UseWithdrawals | shardrec.UseGate
	KeysetID   string
	PublicKey  string
	Address    common.Address
	Partitions []string
	ChangeID   string
}

// shardReg holds the registry's shards of a Config: replaced as a whole, read without a lock (a Config is shared by every goroutine of a process).
type shardReg struct{ rows atomic.Pointer[[]RegShard] }

func (c *Config) regShards() []RegShard {
	if c == nil || c.reg == nil {
		return nil
	}
	if p := c.reg.rows.Load(); p != nil {
		return *p
	}
	return nil
}

// regShardAt is the registry shard with this index, if any.
func (c *Config) regShardAt(idx int) (RegShard, bool) {
	for _, r := range c.regShards() {
		if r.Index == idx {
			return r, true
		}
	}
	return RegShard{}, false
}

// setRegShards installs the registry's shards: those that continue the configuration's numbering without a gap, on an EVM chain. It returns the rows it dropped (a gap, another family), for the
// caller's ALERT. A Config made without a registry (a test's literal) takes none.
func (c *Config) setRegShards(rows []RegShard) (dropped []RegShard) {
	if c.reg == nil {
		return rows
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].Index < rows[j].Index })
	var ok []RegShard
	next := len(c.HotShards)
	for _, r := range rows {
		if (c.Family != "" && c.Family != FamilyEVM) || r.Index != next {
			dropped = append(dropped, r)
			continue
		}
		ok = append(ok, r)
		next++
	}
	c.reg.rows.Store(&ok)
	return dropped
}

// regSameAs reports whether the installed registry shards are exactly rows (index, address, use).
func (c *Config) regSameAs(rows []RegShard) bool {
	cur := c.regShards()
	if len(cur) != len(rows) {
		return false
	}
	for i := range cur {
		if cur[i].Index != rows[i].Index || cur[i].Address != rows[i].Address || cur[i].Use != rows[i].Use {
			return false
		}
	}
	return true
}

// loadShardRows reads this org's and chain's registry.
func (s *Service) loadRegShards(ctx context.Context, q kq) ([]RegShard, error) {
	rows, err := q.Query(ctx, `SELECT idx, version, use, keyset_id, public_key, address, partitions, change_id::text FROM shards WHERE org = $1 AND chain = $2 AND status = 'active' ORDER BY idx`, s.Org(), s.Cfg.Chain)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RegShard
	for rows.Next() {
		var r RegShard
		var addr string
		if err := rows.Scan(&r.Index, &r.Version, &r.Use, &r.KeysetID, &r.PublicKey, &addr, &r.Partitions, &r.ChangeID); err != nil {
			return nil, err
		}
		r.Address = common.HexToAddress(addr)
		out = append(out, r)
	}
	return out, rows.Err()
}

// SyncShards reads the registry into this process's Config. When the shards changed it also loads the keyset registry again (a new shard has its generation 1 there) and drops the Gate
// registry's snapshot, so the next decision of this process sees the shard. It fails when the table cannot be read: the caller keeps what it had, and a reader of the Gate registry fails closed.
func (s *Service) SyncShards(ctx context.Context, log *slog.Logger) error {
	if s.Pool == nil || s.Cfg == nil || s.Cfg.reg == nil {
		return nil
	}
	rows, err := s.loadRegShards(ctx, s.Pool)
	if err != nil {
		return err
	}
	if s.Cfg.regSameAs(rows) {
		return nil
	}
	if log != nil {
		for _, d := range s.Cfg.setRegShards(rows) {
			log.Error("ALERT a registered shard does not continue the configuration's shard numbering (or the chain is not EVM): it is not used until the configuration is brought level", "index", d.Index, "keyset", d.KeysetID, "have", len(s.Cfg.HotShards))
		}
	} else {
		s.Cfg.setRegShards(rows)
	}
	s.gateReg.drop()
	if s.keysets.Load() != nil {
		return s.loadKeysets(ctx)
	}
	return nil
}

// RegisterShardsReport says what one pass of RegisterShards did.
type RegisterShardsReport struct {
	Registered []string // keyset ids
	Waiting    string   // why the next record is not registered yet ("": nothing waits)
}

// RegisterShards registers, in version order, the shards of the shard_activation changes the zone has applied, one per change, and stops at the first that cannot be yet. A change is registered
// only when ALL of these hold; every check is the core's own:
//   - the change was handed to the zone (zone_applied_at, no apply_error) and `shard_change_in_force` says the gateway, both cosigners and every live gateway replica hold it (the gateway's rows
//     and the chain hash the core recomputes from its own records: a cosigner's row, which the worker can write, is never enough alone, and the database trigger refuses the insert otherwise);
//   - the canonical bytes hash to the row's hash, parse as a shard_activation change of this org, and say what the row's payload says;
//   - the payload is valid on its own (ValidateShardPayload: the address is the one the public key derives, the partitions are hot omnibus partitions of the shard's index and chain);
//   - the chain is this core's, the index is the next one of the numbering (config shards then registry shards, no gap), every partition is this chain's partition of one of its assets at that index,
//     and the address is none the core already uses (hot shards, cold addresses, the factory, the sweep destination, a token).
//
// The shard's partitions and ledger accounts, its keyset registry generation 1 and an audit event are written in the same transaction.
func (s *Service) RegisterShards(ctx context.Context, log *slog.Logger) (RegisterShardsReport, error) {
	var rep RegisterShardsReport
	c := s.Cfg
	if c == nil || c.reg == nil || (c.Family != "" && c.Family != FamilyEVM) {
		return rep, nil
	}
	// fail closed: with the registry unread nothing is decided (and nothing recorded)
	if err := s.SyncShards(ctx, log); err != nil {
		return rep, err
	}
	rows, err := s.Pool.Query(ctx, `SELECT id::text, canonical, hash, org, payload::text, requested_by, idempotency_key FROM change_requests
		WHERE kind = 'shard_activation' AND zone_applied_at IS NOT NULL AND apply_error IS NULL AND org = $1
		  AND payload -> 'shard' ->> 'chain' = $2
		  AND NOT EXISTS (SELECT 1 FROM shards s WHERE s.change_id = change_requests.id)
		ORDER BY (payload ->> 'version')::bigint, created_at`, s.Org(), c.Chain)
	if err != nil {
		return rep, err
	}
	type cand struct {
		id, org, payload, requestedBy, key string
		canonical, hash                    []byte
	}
	var cands []cand
	for rows.Next() {
		var x cand
		if err := rows.Scan(&x.id, &x.canonical, &x.hash, &x.org, &x.payload, &x.requestedBy, &x.key); err != nil {
			rows.Close()
			return rep, err
		}
		cands = append(cands, x)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return rep, err
	}
	for _, x := range cands {
		var inForce bool
		if err := s.Pool.QueryRow(ctx, `SELECT COALESCE(shard_change_in_force($1::uuid), false)`, x.id).Scan(&inForce); err != nil {
			return rep, err
		}
		if !inForce {
			rep.Waiting = "change " + x.id + " is not in force at the gateway, every gateway replica and both cosigners yet"
			return rep, nil
		}
		// The check and, when the core refuses for good, the refusal's row are one transaction under the registry's lock, read from committed state: a refusal is decided from the signed bytes and the
		// database, never from the in-memory Config and never from an error.
		var def shardrec.ShardDef
		var version int64
		var err error
		if txerr := InTx(ctx, s.Pool, func(tx pgx.Tx) error {
			if _, e := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('qv-shard-registry'))`); e != nil {
				return e
			}
			def, version, err = s.verifyShardChangeQ(ctx, tx, x.id, x.org, x.canonical, x.hash, x.payload)
			if err != nil && permanentShardRefusal(err) {
				return s.recordShardRefusal(ctx, tx, x.id, "core", strings.TrimPrefix(err.Error(), ErrShardRefused.Error()+": "))
			}
			return nil
		}); txerr != nil {
			return rep, txerr
		}
		if err != nil {
			// The record is skipped, not waited behind: versions form one zone chain shared by every chain's cores, so a refusal here must not stop the changes after it.
			// An error that is not a refusal (a database error) is returned: nothing is skipped on a guess.
			if !errors.Is(err, ErrShardRefused) {
				return rep, err
			}
			if log != nil {
				log.Error("ALERT a shard activation change the zone applied cannot be registered: the core's own checks refuse it; it is skipped", "change", x.id, "error", err.Error())
			}
			if rep.Waiting == "" {
				rep.Waiting = "change " + x.id + ": " + err.Error()
			}
			continue
		}
		hookErr, err := s.registerShard(ctx, ShardChange{ID: x.id, RequestedBy: x.requestedBy, Key: x.key}, def, version)
		if hookErr != nil && log != nil {
			log.Error("ALERT a shard was registered but what hangs on it was refused: it stays registered", "change", x.id, "index", def.Index, "error", hookErr.Error())
		}
		if err != nil {
			if errors.Is(err, errShardRegistered) {
				if serr := s.SyncShards(ctx, log); serr != nil { // the next change is checked against the registry as it is now, not a stale replica of it
					return rep, serr
				}
				continue
			}
			if errors.Is(err, partition.ErrKeysetAddressChange) {
				if log != nil {
					log.Error("ALERT a shard activation change cannot be registered: the keyset registry already holds another address for its shard; it is skipped", "change", x.id, "error", err.Error())
				}
				if rerr := s.recordShardRefusal(ctx, s.Pool, x.id, "core", err.Error()); rerr != nil {
					return rep, rerr
				}
				if rep.Waiting == "" {
					rep.Waiting = "change " + x.id + ": " + err.Error()
				}
				continue
			}
			return rep, err
		}
		rep.Registered = append(rep.Registered, def.KeysetID)
		if log != nil {
			log.Info("shard registered", "index", def.Index, "keyset", def.KeysetID, "address", def.Address, "use", def.Use, "change", x.id)
		}
	}
	return rep, nil
}

var errShardRegistered = errors.New("custody: shard already registered")

// verifyShardChange is the core's own check of a shard_activation change, from its bytes.
func (s *Service) verifyShardChange(ctx context.Context, id, org string, canonical, hash []byte, payload string) (shardrec.ShardDef, int64, error) {
	return s.verifyShardChangeQ(ctx, s.Pool, id, org, canonical, hash, payload)
}

// verifyShardChangeQ is verifyShardChange reading the books and the registry through q.
func (s *Service) verifyShardChangeQ(ctx context.Context, q kq, id, org string, canonical, hash []byte, payload string) (shardrec.ShardDef, int64, error) {
	var zero shardrec.ShardDef
	h := change.Hash(canonical)
	if !bytes.Equal(h[:], hash) {
		return zero, 0, shardRefusal("%v", errors.New("the canonical bytes do not hash to the row's hash"))
	}
	f, err := change.Parse(canonical)
	if err != nil {
		return zero, 0, shardRefusal("%v", fmt.Errorf("the canonical bytes: %w", err))
	}
	if f.Kind != shardrec.ChangeKind || f.Org != org || f.Org != s.Org() || f.ID != id {
		return zero, 0, shardRefusal("%v", errors.New("the canonical bytes are not this shard_activation change of this org"))
	}
	if err := shardrec.Validate(f.Payload); err != nil {
		return zero, 0, shardRefusal("%v", err)
	}
	var rowP, bytesP shardrec.ShardPayload
	if err := json.Unmarshal([]byte(payload), &rowP); err != nil {
		return zero, 0, shardRefusal("%v", fmt.Errorf("the row's payload: %w", err))
	}
	if err := json.Unmarshal(f.Payload, &bytesP); err != nil {
		return zero, 0, shardRefusal("%v", err)
	}
	if fmt.Sprint(rowP) != fmt.Sprint(bytesP) {
		return zero, 0, shardRefusal("%v", errors.New("the row's payload is not the payload of the signed bytes"))
	}
	d := bytesP.Shard
	if err := s.checkShardDef(ctx, q, d, id); err != nil { // the check the proposal passed (CheckShardProposal), made again from the bytes
		return zero, 0, err
	}
	return d, bytesP.Version, nil
}

// HookRefusal is a shard hook's DECIDED refusal (the data says no: a slug that is taken, a partition another wallet holds). Any other error of a hook (a reset connection, a timeout) is not a refusal: the
// registration is rolled back whole and tried again, and nothing is recorded.
type HookRefusal struct{ Msg string }

func (e *HookRefusal) Error() string { return e.Msg }

// ShardChange is the change a shard was registered for.
type ShardChange struct{ ID, RequestedBy, Key string }

// ShardHook is what the core does in the transaction that registers a shard, for the flow that asked for it (V14c: gate_onboarding registers its Gate client and wallet here, in the core, from the
// shard record the zone applied). It runs in a savepoint: when it refuses, the shard stays registered (the zone has the record for good) and the refusal is returned to be logged as an ALERT.
type ShardHook func(ctx context.Context, tx pgx.Tx, ch ShardChange, d shardrec.ShardDef) error

// registerShard writes the registry row, the shard's partitions and ledger accounts, its keyset generation 1 and an audit event, in one transaction. The second result is the hook's refusal.
func (s *Service) registerShard(ctx context.Context, ch ShardChange, d shardrec.ShardDef, version int64) (hookErr error, err error) {
	changeID := ch.ID
	c := s.Cfg
	err = InTx(ctx, s.Pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('qv-shard-registry'))`); err != nil {
			return err
		}
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM shards WHERE change_id = $1::uuid)`, changeID).Scan(&exists); err != nil {
			return err
		}
		if exists {
			return errShardRegistered
		}
		parts := append([]string(nil), d.Partitions...)
		sort.Strings(parts)
		if _, err := tx.Exec(ctx, `INSERT INTO shards (org, chain, idx, use, keyset_id, public_key, address, partitions, version, change_id) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10::uuid)`,
			s.Org(), d.Chain, d.Index, d.Use, d.KeysetID, strings.ToLower(d.PublicKey), common.HexToAddress(d.Address).Hex(), parts, version, changeID); err != nil {
			return err
		}
		for _, sym := range c.AssetList {
			k := c.PartitionKey(sym, d.Index)
			if _, err := tx.Exec(ctx, `INSERT INTO partitions (id, entity, chain, asset, tier, pool, shard) VALUES ($1,$2,$3,$4,$5,$6,$7) ON CONFLICT (id) DO NOTHING`,
				k.String(), k.Entity, k.Chain, k.Asset, k.Tier, k.Pool, k.Shard); err != nil {
				return err
			}
			if err := s.Led.EnsureAccount(ctx, tx, ledger.Account{ID: hotAcct(k.String()), Kind: ledger.KindHot, Chain: c.Chain, Asset: sym, PartitionID: k.String(), AllowNegative: true}); err != nil {
				return err
			}
			if err := s.Led.EnsureAccount(ctx, tx, ledger.Account{ID: coldAcct(k.String()), Kind: ledger.KindCold, Chain: c.Chain, Asset: sym, PartitionID: k.String(), AllowNegative: true}); err != nil {
				return err
			}
		}
		if _, err := partition.RegisterInitial(ctx, tx, "system", c.PartitionKey(c.Native, d.Index).ShardID(), common.HexToAddress(d.Address).Hex(), "", nil); err != nil {
			return err
		}
		if err := auditEvent(ctx, tx, changeID, "shard.registered", map[string]any{"change": changeID, "index": d.Index, "use": d.Use, "keyset": d.KeysetID, "address": common.HexToAddress(d.Address).Hex(),
			"partitions": parts, "version": version}); err != nil {
			return err
		}
		hookErr = nil
		if s.OnShardRegistered != nil {
			// the hook is part of this transaction, and what it checks (the Gate registry's partition rule) reads the Config: it must know the shard now. SyncShards below puts the Config back on the
			// table, whatever this transaction does.
			// Only a gate shard has such a hook, and no withdrawal is ever pinned to a gate shard, so a reader that sees it a moment before the commit cannot use it.
			if d.Use == shardrec.UseGate {
				s.Cfg.setRegShards(append(append([]RegShard(nil), c.regShards()...), RegShard{Index: d.Index, Version: version, Use: d.Use, KeysetID: d.KeysetID, PublicKey: d.PublicKey,
					Address: common.HexToAddress(d.Address), Partitions: parts, ChangeID: changeID}))
			}
			sp, err := tx.Begin(ctx) // a savepoint: a refusing hook undoes only its own writes
			if err != nil {
				return err
			}
			if herr := s.OnShardRegistered(ctx, sp, ch, d); herr != nil {
				_ = sp.Rollback(ctx)
				var hr *HookRefusal
				if !errors.As(herr, &hr) {
					return herr // not a decision: the whole registration is undone and tried again
				}
				hookErr = herr
				if err := s.recordShardRefusal(ctx, tx, changeID, "hook", herr.Error()); err != nil {
					return err
				}
				return auditEvent(ctx, tx, changeID, "shard.hook_refused", map[string]any{"change": changeID, "index": d.Index, "reason": herr.Error()})
			}
			return sp.Commit(ctx)
		}
		return nil
	})
	if err != nil {
		_ = s.SyncShards(ctx, nil) // a failed registration leaves the Config as the table says
		return nil, err
	}
	return hookErr, s.SyncShards(ctx, nil)
}

// RunShardRegistry keeps this process on the registry: every interval it reads the table into the Config and, with register (the core), registers the shards whose changes the zone applied. A failure
// is logged and tried again; it never stops the process.
func (s *Service) RunShardRegistry(ctx context.Context, every time.Duration, register bool, log *slog.Logger) {
	t := time.NewTicker(every)
	defer t.Stop()
	var last string
	for {
		var msg string
		if register {
			if rep, err := s.RegisterShards(ctx, log); err != nil {
				msg = "shard registration: " + err.Error()
			} else if rep.Waiting != "" {
				msg = "shard registration waits: " + rep.Waiting
			}
		}
		if err := s.SyncShards(ctx, log); err != nil {
			msg += " shard registry: " + err.Error()
		}
		if msg != last && ctx.Err() == nil {
			if msg != "" {
				log.Warn(strings.TrimSpace(msg))
			}
			last = msg
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
