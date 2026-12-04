package custody

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ws4charlie/quorum-vault/internal/partition"
	"github.com/ws4charlie/quorum-vault/internal/pki"
)

// The Gate registry (V10, migration 0047): which Gate clients exist and which wallets each may use. The signing API reads it on every call (a snapshot at most
// registryTTL old); only the core writes it. Before V10 the wallets were the config's gate section and there was one Gate identity; now each Gate is its own client
// certificate (business/agentgate-<slug>; the old name business/agentgate stays a client of its own) bound to its wallets, and a client can use only its own.
//
// The config's gate.wallets is the IMPORT SOURCE: ImportGateConfig writes every entry that the database does not have yet (idempotent, audited, never overwriting
// a row) and from then on the database is the truth. A deployment moves off the config key by importing once, then removing gate.wallets from the config (the section's audience,
// skew and wait stay); until it does, an entry that the database lacks still serves (as bound to the legacy client), and an entry that conflicts with a row is reported, not applied.

// LegacyGateClient is the one Gate identity of before V10, kept as a client of the registry.
var LegacyGateClient = pki.ID(pki.ZoneBusiness, "agentgate")

var (
	reGateSlug   = regexp.MustCompile(`^[a-z0-9-]{1,32}$`)
	reGateWallet = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	reGateName   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
	reGateAddr   = regexp.MustCompile(`^0x[0-9a-f]{40}$`)
)

// GateClientName is the certificate name of the Gate client with the slug: business/agentgate-<slug>. The slug is 1-32 of [a-z0-9-].
func GateClientName(slug string) (string, error) {
	if !reGateSlug.MatchString(slug) {
		return "", fmt.Errorf("custody: a Gate client slug is 1-32 characters of [a-z0-9-], got %q", slug)
	}
	return pki.ID(pki.ZoneBusiness, "agentgate-"+slug), nil
}

// IsGateCertName reports whether a certificate name is a Gate client's: the legacy name or business/agentgate-<slug>.
func IsGateCertName(name string) bool {
	if name == LegacyGateClient {
		return true
	}
	zone, svc, err := pki.ParseID(name)
	if err != nil || zone != pki.ZoneBusiness || name != pki.ID(zone, svc) { // exactly the name a certificate carries: no percent-encoded variant
		return false
	}
	slug, ok := strings.CutPrefix(svc, "agentgate-")
	return ok && reGateSlug.MatchString(slug)
}

// GateClientReg is a registered Gate client.
type GateClientReg struct {
	Name         string     `json:"name"`
	Org          string     `json:"org"`
	Status       string     `json:"status"` // active | disabled
	RegisteredAt time.Time  `json:"registered_at"`
	RegisteredBy string     `json:"registered_by"`
	CertNotAfter *time.Time `json:"cert_not_after"` // from what the core has seen of its certificate; nil before its first call
	LastCallAt   *time.Time `json:"last_call_at"`
}

// GateWalletReg is a Gate wallet of the registry.
type GateWalletReg struct {
	ID        string    `json:"wallet_id"`
	Org       string    `json:"org"`
	Name      string    `json:"name"`
	Chain     string    `json:"chain"`
	Partition string    `json:"partition"`
	Address   *string   `json:"address"`
	Status    string    `json:"status"` // active | disabled
	Client    string    `json:"gate_client"`
	CreatedAt time.Time `json:"created_at"`
	CreatedBy string    `json:"created_by"`
}

// Org is the org of this Vault for the registry: the console's org, or "default" when the console is off.
func (s *Service) Org() string {
	if s.ChangeCfg.Org != "" {
		return s.ChangeCfg.Org
	}
	return "default"
}

// ---- writes (one place for the validation) ----

// RegisterGateClient registers a Gate client of this org, active, in tx. A client that is already registered is left as it is (false). The audit event is written
// in the same transaction. name is the certificate name (GateClientName, or LegacyGateClient).
func (s *Service) RegisterGateClient(ctx context.Context, tx pgx.Tx, name, by string) (bool, error) {
	if !IsGateCertName(name) {
		return false, fmt.Errorf("%w: %q is not a Gate client certificate name (business/agentgate or business/agentgate-<slug>)", ErrInvalid, name)
	}
	if by == "" {
		return false, fmt.Errorf("%w: registered_by is required", ErrInvalid)
	}
	tag, err := tx.Exec(ctx, `INSERT INTO gate_clients (name, cert_not_before, cert_not_after, last_call_at, org, status, registered_at, registered_by)
		VALUES ($1, 'epoch', 'epoch', 'epoch', $2, 'active', now(), $3)
		ON CONFLICT (name) DO UPDATE SET org = EXCLUDED.org, status = 'active', registered_at = now(), registered_by = EXCLUDED.registered_by WHERE gate_clients.registered_at IS NULL`,
		name, s.Org(), by)
	if err != nil {
		return false, err
	}
	if tag.RowsAffected() == 0 {
		return false, nil
	}
	return true, auditEvent(ctx, tx, "gate-client:"+name, "gate.client_registered", map[string]any{"actor": by, "client": name, "org": s.Org()})
}

// gateQuerier is what the validation reads with: a transaction or the pool.
type gateQuerier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

// ValidateGateWallet is the validation of RegisterGateWallet without the write: the id, name, address and client shapes, and (with a config) that the partition is a hot shard of this chain with an
// x402 section and fits Gate. The onboarding flow's worker calls it before the database function that registers.
func (s *Service) ValidateGateWallet(ctx context.Context, q gateQuerier, w GateWalletReg, by string) error {
	switch {
	case !reGateWallet.MatchString(w.ID):
		return fmt.Errorf("%w: wallet_id %q is not a lower-case UUIDv4", ErrInvalid, w.ID)
	case !reGateName.MatchString(w.Name):
		return fmt.Errorf("%w: name %q is 1-64 characters of [a-z0-9-], starting with a letter or digit", ErrInvalid, w.Name)
	case by == "":
		return fmt.Errorf("%w: created_by is required", ErrInvalid)
	case w.Address != nil && !reGateAddr.MatchString(*w.Address):
		return fmt.Errorf("%w: address must be lower-case 0x hex of 20 bytes", ErrInvalid)
	case !IsGateCertName(w.Client):
		return fmt.Errorf("%w: gate_client %q is not a Gate client certificate name", ErrInvalid, w.Client)
	}
	k, err := partition.Parse(w.Partition)
	if err != nil {
		return fmt.Errorf("%w: partition: %v", ErrInvalid, err)
	}
	if s.Cfg != nil {
		if !s.Cfg.isHotPartitionOf(w.Partition, k.Asset) {
			return fmt.Errorf("%w: partition %q is not a hot shard of this chain", ErrInvalid, w.Partition)
		}
		if w.Chain != s.Cfg.Chain {
			return fmt.Errorf("%w: chain %q is not the chain this core serves (%q): a core registers wallets of its own chain only", ErrInvalid, w.Chain, s.Cfg.Chain)
		}
		if s.Cfg.Family != FamilyEVM {
			return fmt.Errorf("%w: only the evm family serves the signing API", ErrInvalid)
		}
		if _, ok := s.Cfg.EVM.X402[k.Asset]; !ok { // the check buildGate makes for the config's wallets
			return fmt.Errorf("%w: %s has no x402 section, and EIP-3009 is the only kind this version serves", ErrInvalid, k.Asset)
		}
		var have []string
		rows, err := q.Query(ctx, `SELECT partition FROM gate_wallets WHERE chain = $1`, s.ownChain())
		if err != nil {
			return err
		}
		for rows.Next() {
			var p string
			if err := rows.Scan(&p); err != nil {
				rows.Close()
				return err
			}
			have = append(have, p)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		if err := s.Cfg.checkShardFitsGate(k.Shard, have); err != nil {
			return fmt.Errorf("%w: %v", ErrInvalid, err)
		}
	}
	return nil
}

// RegisterGateWallet registers a Gate wallet in tx, bound to a registered client of the same org. The validation lives here, for the importer, the admin tool and
// the later onboarding flow alike: the id is a UUIDv4 in lower case, the name 1-64 of [a-z0-9-], the partition a hot partition of this chain, the address (optional) lower-case hex.
// A wallet that exists (by id) is left as it is (false).
func (s *Service) RegisterGateWallet(ctx context.Context, tx pgx.Tx, w GateWalletReg, by string) (bool, error) {
	if err := s.ValidateGateWallet(ctx, tx, w, by); err != nil {
		return false, err
	}

	tag, err := tx.Exec(ctx, `INSERT INTO gate_wallets (wallet_id, org, name, chain, partition, address, gate_client, created_by) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		ON CONFLICT (wallet_id) DO NOTHING`, w.ID, s.Org(), w.Name, w.Chain, w.Partition, w.Address, w.Client, by)
	if err != nil {
		return false, err
	}
	if tag.RowsAffected() == 0 {
		return false, nil
	}
	return true, auditEvent(ctx, tx, "gate-wallet:"+w.ID, "gate.wallet_registered", map[string]any{"actor": by, "wallet_id": w.ID, "name": w.Name, "chain": w.Chain,
		"partition": w.Partition, "gate_client": w.Client, "org": s.Org()})
}

// SetGateWalletStatus moves a wallet between active and disabled, with its audit event. A disabled wallet is refused by the signing API at once on this
// replica and within the snapshot's age on the others.
func (s *Service) SetGateWalletStatus(ctx context.Context, tx pgx.Tx, walletID, status, by string) error {
	if status != "active" && status != "disabled" {
		return fmt.Errorf("%w: status is active or disabled", ErrInvalid)
	}
	var old string
	if err := tx.QueryRow(ctx, `SELECT status FROM gate_wallets WHERE wallet_id = $1 AND org = $2 FOR UPDATE`, walletID, s.Org()).Scan(&old); err != nil {
		if isNoRows(err) {
			return fmt.Errorf("%w: gate wallet %s", ErrNotFound, walletID)
		}
		return err
	}
	if old == status {
		return nil
	}
	if _, err := tx.Exec(ctx, `UPDATE gate_wallets SET status = $2 WHERE wallet_id = $1`, walletID, status); err != nil {
		return err
	}
	s.gateReg.drop()
	return auditEvent(ctx, tx, "gate-wallet:"+walletID, "gate.wallet_status_changed", map[string]any{"actor": by, "wallet_id": walletID, "from": old, "to": status})
}

// SetGateClientStatus is SetGateWalletStatus for a client: a disabled client is refused on every wallet.
func (s *Service) SetGateClientStatus(ctx context.Context, tx pgx.Tx, name, status, by string) error {
	if status != "active" && status != "disabled" {
		return fmt.Errorf("%w: status is active or disabled", ErrInvalid)
	}
	var old string
	if err := tx.QueryRow(ctx, `SELECT status FROM gate_clients WHERE name = $1 AND org = $2 AND registered_at IS NOT NULL FOR UPDATE`, name, s.Org()).Scan(&old); err != nil {
		if isNoRows(err) {
			return fmt.Errorf("%w: gate client %s", ErrNotFound, name)
		}
		return err
	}
	if old == status {
		return nil
	}
	if _, err := tx.Exec(ctx, `UPDATE gate_clients SET status = $2 WHERE name = $1`, name, status); err != nil {
		return err
	}
	s.gateReg.drop()
	return auditEvent(ctx, tx, "gate-client:"+name, "gate.client_status_changed", map[string]any{"actor": by, "client": name, "from": old, "to": status})
}

// ---- the import of the config's gate.wallets ----

// GateImportReport says what an import did.
type GateImportReport struct {
	Registered []string // wallet ids written
	Present    []string // already in the database, as the config says
	Conflicts  []string // not imported: in the database with other data, or refused (see the text); the config entry keeps serving only if the database lacks the id
}

// ImportGateConfig writes the config's gate wallets that the database does not have, bound to the legacy client (registered first when needed), with their audit
// events. Each wallet is its own savepoint: one that is refused (a bad entry, a shard Vault uses) is reported and the others still go in. Running it again changes
// nothing. A wallet that the database has with another partition is a conflict: reported, never overwritten. Every wallet left unimported is an ALERT at each start and
// is counted (GateUnimported, shown by the console's health). The database is the only off switch from then on: a wallet that was imported stays in the registry
// when its config entry is removed, and an id that is not a UUIDv4 is never imported.
func (s *Service) ImportGateConfig(ctx context.Context, log *slog.Logger) (GateImportReport, error) {
	var rep GateImportReport
	if s.Cfg == nil || s.Cfg.Gate == nil || len(s.Cfg.Gate.Wallets) == 0 {
		s.gateUnimported.Store(0)
		return rep, nil
	}
	ids := make([]string, 0, len(s.Cfg.Gate.Wallets))
	for id := range s.Cfg.Gate.Wallets {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	err := InTx(ctx, s.Pool, func(tx pgx.Tx) error {
		rep = GateImportReport{}
		for _, id := range ids {
			w := s.Cfg.Gate.Wallets[id]
			var part string
			err := tx.QueryRow(ctx, `SELECT partition FROM gate_wallets WHERE wallet_id = $1`, id).Scan(&part)
			switch {
			case err == nil && part == w.Partition:
				rep.Present = append(rep.Present, id)
				continue
			case err == nil:
				rep.Conflicts = append(rep.Conflicts, fmt.Sprintf("%s: the database has partition %q, the config %q", id, part, w.Partition))
				continue
			case !isNoRows(err):
				return err
			}
			if !reGateWallet.MatchString(id) {
				rep.Conflicts = append(rep.Conflicts, fmt.Sprintf("%s: not a UUIDv4, never imported (it keeps serving from the config)", id))
				continue
			}
			sp, err := tx.Begin(ctx) // a savepoint: a refusal of this wallet leaves the others alone
			if err != nil {
				return err
			}
			var added bool
			if _, err = s.RegisterGateClient(ctx, sp, LegacyGateClient, "import:config"); err == nil {
				added, err = s.RegisterGateWallet(ctx, sp, GateWalletReg{ID: id, Name: "gate-" + id[:8], Chain: s.Cfg.Chain, Partition: w.Partition, Client: LegacyGateClient}, "import:config")
			}
			if err != nil {
				sp.Rollback(ctx)
				rep.Conflicts = append(rep.Conflicts, fmt.Sprintf("%s: not imported: %v", id, err))
				continue
			}
			if err := sp.Commit(ctx); err != nil {
				return err
			}
			if added {
				rep.Registered = append(rep.Registered, id)
			} else {
				rep.Present = append(rep.Present, id)
			}
		}
		return nil
	})
	if err != nil {
		return rep, err
	}
	s.gateReg.drop()
	s.gateUnimported.Store(int64(len(rep.Conflicts)))
	for _, c := range rep.Conflicts {
		if log != nil {
			log.Error("ALERT gate wallet of the config is not in the registry; the registry (the database) is the truth", "reason", c)
		}
	}
	return rep, nil
}

// GateUnimported is how many wallets of the config the last import could not put into the registry.
func (s *Service) GateUnimported() int { return int(s.gateUnimported.Load()) }

// CheckGateRegistryOrg refuses a database whose registry belongs to another org than this core's (the console's org setting): every Gate call would be refused
// otherwise, and a start that says why is better. The org of the core is ChangeCfg.Org (the console's -console-org), "default" when the console is off.
func (s *Service) CheckGateRegistryOrg(ctx context.Context) error {
	var n int
	var other string
	err := s.Pool.QueryRow(ctx, `SELECT count(*), coalesce(min(org), '') FROM (SELECT org FROM gate_wallets WHERE org <> $1 UNION ALL SELECT org FROM gate_clients WHERE registered_at IS NOT NULL AND org <> $1) x`, s.Org()).Scan(&n, &other)
	if err != nil {
		return err
	}
	if n > 0 {
		return fmt.Errorf("custody: the Gate registry holds %d rows of org %q, but this core's org is %q (-console-org): set the same org on the core, or the Gate calls of the registry's org would all be refused", n, other, s.Org())
	}
	return nil
}

// GateTx runs fn in a transaction and, after it has committed, discards the registry snapshot of this process (a write inside the transaction must not be
// cached from a read that raced it).
func (s *Service) GateTx(ctx context.Context, fn func(tx pgx.Tx) error) error {
	err := InTx(ctx, s.Pool, fn)
	s.gateReg.drop()
	return err
}

// ---- reads: the snapshot the signing API uses ----

// registryTTL is how old the snapshot may be: a wallet or client disabled on another replica is refused here within this long.
const registryTTL = 5 * time.Second

type gateRegistry struct {
	at      time.Time
	wallets map[string]GateWalletReg
	clients map[string]GateClientReg
	shards  map[int]bool
}

// gateRegistryCache holds the last snapshot. Readers never wait for the database while a snapshot younger than registryMaxStale exists: a stale one is served and
// refreshed once, in the background. Without a usable snapshot they wait for one load (shared by all of them). drop discards the snapshot after a write of this
// process, so its own next read sees the write.
type gateRegistryCache struct {
	mu      sync.Mutex
	snap    *gateRegistry
	gen     int           // bumped by drop: a load that started before it does not install its result
	loading chan struct{} // non-nil while a load runs
	lastErr error
}

func (c *gateRegistryCache) drop() {
	c.mu.Lock()
	c.snap = nil
	c.gen++
	c.mu.Unlock()
}

func (s *Service) loadGateRegistry(ctx context.Context) (*gateRegistry, error) {
	r := &gateRegistry{at: s.Now(), wallets: map[string]GateWalletReg{}, clients: map[string]GateClientReg{}, shards: map[int]bool{}}
	// Only this core's own chain: cores of other chains share the database (kind runs one core per chain), and a wallet of another chain is unknown here (403
	// wallet_not_gate_governed), never a partition this core cannot read (503), and its shard index says nothing about this chain's shards.
	rows, err := s.Pool.Query(ctx, `SELECT wallet_id, org, name, chain, partition, address, status, gate_client, created_at, created_by FROM gate_wallets WHERE chain = $1`, s.ownChain())
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var w GateWalletReg
		if err := rows.Scan(&w.ID, &w.Org, &w.Name, &w.Chain, &w.Partition, &w.Address, &w.Status, &w.Client, &w.CreatedAt, &w.CreatedBy); err != nil {
			rows.Close()
			return nil, err
		}
		r.wallets[w.ID] = w
		if k, err := partition.Parse(w.Partition); err == nil {
			r.shards[k.Shard] = true // a disabled wallet's shard stays Gate's: Vault's own flows never take it
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// the shards of the shard registry (shardreg.go) of use gate are Gate's, whatever wallets exist
	srows, err := s.Pool.Query(ctx, `SELECT idx FROM shards WHERE org = $1 AND chain = $2 AND use = 'gate' AND status = 'active'`, s.Org(), s.ownChain())
	if err != nil {
		return nil, err
	}
	for srows.Next() {
		var idx int
		if err := srows.Scan(&idx); err != nil {
			srows.Close()
			return nil, err
		}
		r.shards[idx] = true
	}
	srows.Close()
	if err := srows.Err(); err != nil {
		return nil, err
	}
	crows, err := s.Pool.Query(ctx, `SELECT name, org, status, registered_at, registered_by FROM gate_clients WHERE registered_at IS NOT NULL`)
	if err != nil {
		return nil, err
	}
	defer crows.Close()
	for crows.Next() {
		var c GateClientReg
		if err := crows.Scan(&c.Name, &c.Org, &c.Status, &c.RegisteredAt, &c.RegisteredBy); err != nil {
			return nil, err
		}
		r.clients[c.Name] = c
	}
	return r, crows.Err()
}

// registryMaxStale is how long a snapshot may be served when the database cannot be read: after it the registry is unknown and every reader fails closed.
const registryMaxStale = 5 * time.Minute

// refresh loads the registry once and installs it unless a write of this process dropped the snapshot meanwhile.
func (s *Service) refreshGateRegistry(gen int) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	r, err := s.loadGateRegistry(ctx)
	c := &s.gateReg
	c.mu.Lock()
	defer c.mu.Unlock()
	if err == nil && c.gen == gen {
		c.snap, c.lastErr = r, nil
	} else if err != nil {
		c.lastErr = err
	}
	close(c.loading)
	c.loading = nil
}

// registrySnapshot returns the registry as last read (at most registryTTL old, or at most registryMaxStale old while a refresh runs or fails). Readers across
// replicas can therefore be behind a registration or a disabling by about registryTTL; that is acceptable because RegisterGateWallet refuses a shard that Vault
// itself uses (the sink, a shard with cold limits or rebalance targets, the last shards left), so a wallet that is not yet seen on another replica cannot put Vault's
// own flows on a Gate shard there, and a disabled wallet is refused on every replica within registryTTL.
func (s *Service) registrySnapshot(ctx context.Context) (*gateRegistry, error) {
	if s.Pool == nil {
		return &gateRegistry{at: s.Now(), wallets: map[string]GateWalletReg{}, clients: map[string]GateClientReg{}, shards: map[int]bool{}}, nil
	}
	c := &s.gateReg
	for try := 0; try < 3; try++ {
		c.mu.Lock()
		now := s.Now()
		if c.snap != nil {
			age := now.Sub(c.snap.at)
			if age < registryTTL {
				snap := c.snap
				c.mu.Unlock()
				return snap, nil
			}
			if age < registryMaxStale {
				snap := c.snap
				if c.loading == nil { // serve the stale one, refresh once in the background
					c.loading = make(chan struct{})
					go s.refreshGateRegistry(c.gen)
				}
				c.mu.Unlock()
				return snap, nil
			}
		}
		if c.loading == nil {
			c.loading = make(chan struct{})
			go s.refreshGateRegistry(c.gen)
		}
		ch := c.loading
		c.mu.Unlock()
		select {
		case <-ch:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		c.mu.Lock()
		snap, err := c.snap, c.lastErr
		c.mu.Unlock()
		if snap != nil {
			return snap, nil
		}
		if err != nil {
			return nil, err
		}
	}
	return nil, errors.New("custody: the Gate registry could not be read")
}

// GateWallet returns the wallet of the registry, or of the config when the database does not have it (see the comment at the top). The client is the one that may use it.
func (s *Service) GateWallet(ctx context.Context, id string) (GateWalletReg, bool, error) {
	r, err := s.registrySnapshot(ctx)
	if err != nil {
		return GateWalletReg{}, false, err
	}
	if w, ok := r.wallets[id]; ok {
		return w, true, nil
	}
	if s.Cfg != nil && s.Cfg.Gate != nil {
		if cw, ok := s.Cfg.Gate.Wallets[id]; ok {
			return GateWalletReg{ID: id, Org: s.Org(), Name: "gate-" + id[:8], Chain: s.Cfg.Chain, Partition: cw.Partition, Status: "active", Client: LegacyGateClient}, true, nil
		}
	}
	return GateWalletReg{}, false, nil
}

// GateClientActive reports whether the certificate name is a registered, active Gate client of this org. The legacy client counts as registered while the
// database has no row for it and the config has gate wallets (a core that has not imported yet).
func (s *Service) GateClientActive(ctx context.Context, name string) (bool, error) {
	r, err := s.registrySnapshot(ctx)
	if err != nil {
		return false, err
	}
	if c, ok := r.clients[name]; ok {
		return c.Status == "active" && c.Org == s.Org(), nil
	}
	return name == LegacyGateClient && s.Cfg != nil && s.Cfg.Gate != nil && len(s.Cfg.Gate.Wallets) > 0, nil
}

// GateShard reports whether hot shard i is Gate-governed: by the config (static) or by a wallet of the registry (disabled ones too: the zone governs the whole
// shard). It is the one answer every Vault flow that picks or leaves out a shard asks (withdrawals, refills, rebalance, cold moves) and it FAILS CLOSED: when the
// registry cannot be read the shard counts as Gate's, so Vault's own flows leave it alone and wait instead of spending from a shard the zone refuses.
func (s *Service) GateShard(i int) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	is, err := s.GateShards(ctx)
	if err != nil {
		slog.Error("the Gate registry cannot be read: treating every shard as Gate's until it can", "error", err.Error())
		return true
	}
	return is(i)
}

// ErrGateRegistry is a registry that could not be read: a request that needs it answers 503 (call again), never 500.
var ErrGateRegistry = errors.New("custody: the Gate registry cannot be read; call again")

// GateShards reads the registry once and returns the answer of GateShard for every shard (the config's and the registry's), or ErrGateRegistry. A caller that holds
// a database transaction calls it BEFORE opening the transaction: the read needs a pool connection of its own, and a pool whose connections are all held by
// transactions that wait for this read would wait until the read's timeout (a deadlock that the timeout ends, with every such request failed).
func (s *Service) GateShards(ctx context.Context) (func(i int) bool, error) {
	static := func(i int) bool { return s.Cfg != nil && s.Cfg.GateShard(i) }
	if s.Pool == nil {
		return static, nil
	}
	r, err := s.registrySnapshot(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrGateRegistry, err)
	}
	return func(i int) bool { return static(i) || r.shards[i] }, nil
}

// ownChain is the chain this core serves (the registry rows it reads and counts are the ones of this chain).
func (s *Service) ownChain() string {
	if s.Cfg == nil {
		return ""
	}
	return s.Cfg.Chain
}
