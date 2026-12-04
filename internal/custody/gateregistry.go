package custody

import (
	"context"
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
	if err != nil || zone != pki.ZoneBusiness {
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

// RegisterGateWallet registers a Gate wallet in tx, bound to a registered client of the same org. The validation lives here, for the importer, the admin tool and
// the later onboarding flow alike: the id is a UUIDv4 in lower case, the name 1-64 of [a-z0-9-], the partition a hot partition of this chain, the address (optional) lower-case hex.
// A wallet that exists (by id) is left as it is (false).
func (s *Service) RegisterGateWallet(ctx context.Context, tx pgx.Tx, w GateWalletReg, by string) (bool, error) {
	switch {
	case !reGateWallet.MatchString(w.ID):
		return false, fmt.Errorf("%w: wallet_id %q is not a lower-case UUIDv4", ErrInvalid, w.ID)
	case !reGateName.MatchString(w.Name):
		return false, fmt.Errorf("%w: name %q is 1-64 characters of [a-z0-9-], starting with a letter or digit", ErrInvalid, w.Name)
	case by == "":
		return false, fmt.Errorf("%w: created_by is required", ErrInvalid)
	case w.Address != nil && !reGateAddr.MatchString(*w.Address):
		return false, fmt.Errorf("%w: address must be lower-case 0x hex of 20 bytes", ErrInvalid)
	case !IsGateCertName(w.Client):
		return false, fmt.Errorf("%w: gate_client %q is not a Gate client certificate name", ErrInvalid, w.Client)
	}
	k, err := partition.Parse(w.Partition)
	if err != nil {
		return false, fmt.Errorf("%w: partition: %v", ErrInvalid, err)
	}
	if s.Cfg != nil && !s.Cfg.isHotPartitionOf(w.Partition, k.Asset) {
		return false, fmt.Errorf("%w: partition %q is not a hot shard of this chain", ErrInvalid, w.Partition)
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
	Conflicts  []string // in the database with other data than the config's: left as they are
}

// ImportGateConfig writes the config's gate wallets that the database does not have, bound to the legacy client (registered first when needed), in one
// transaction with their audit events. Running it again changes nothing. A wallet that the database has with another partition is a conflict: reported, logged
// as an ALERT, never overwritten.
func (s *Service) ImportGateConfig(ctx context.Context, log *slog.Logger) (GateImportReport, error) {
	var rep GateImportReport
	if s.Cfg == nil || s.Cfg.Gate == nil || len(s.Cfg.Gate.Wallets) == 0 {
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
			var part, client string
			err := tx.QueryRow(ctx, `SELECT partition, gate_client FROM gate_wallets WHERE wallet_id = $1`, id).Scan(&part, &client)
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
			if _, err := s.RegisterGateClient(ctx, tx, LegacyGateClient, "import:config"); err != nil {
				return err
			}
			if !reGateWallet.MatchString(id) {
				// a config id that is not a UUIDv4 (older configs allowed any UUID): it keeps serving from the config until it is replaced, not imported
				rep.Conflicts = append(rep.Conflicts, fmt.Sprintf("%s: not a UUIDv4, not imported (it keeps serving from the config)", id))
				continue
			}
			added, err := s.RegisterGateWallet(ctx, tx, GateWalletReg{ID: id, Name: "gate-" + id[:8], Chain: s.Cfg.Chain, Partition: w.Partition, Client: LegacyGateClient}, "import:config")
			if err != nil {
				return fmt.Errorf("import gate wallet %s: %w", id, err)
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
	for _, c := range rep.Conflicts {
		if log != nil {
			log.Error("ALERT gate wallet of the config conflicts with the registry; the registry row stands", "conflict", c)
		}
	}
	return rep, nil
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

type gateRegistryCache struct {
	mu   sync.Mutex
	snap *gateRegistry
}

func (c *gateRegistryCache) drop() {
	c.mu.Lock()
	c.snap = nil
	c.mu.Unlock()
}

func (s *Service) loadGateRegistry(ctx context.Context) (*gateRegistry, error) {
	r := &gateRegistry{at: s.Now(), wallets: map[string]GateWalletReg{}, clients: map[string]GateClientReg{}, shards: map[int]bool{}}
	rows, err := s.Pool.Query(ctx, `SELECT wallet_id, org, name, chain, partition, address, status, gate_client, created_at, created_by FROM gate_wallets`)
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

// gateRegistry returns the snapshot, read again when it is older than registryTTL. When the database cannot be read the last snapshot serves for up to five
// minutes (a restart is not needed for a short outage), then the error is returned.
func (s *Service) registrySnapshot(ctx context.Context) (*gateRegistry, error) {
	if s.Pool == nil {
		return &gateRegistry{at: s.Now(), wallets: map[string]GateWalletReg{}, clients: map[string]GateClientReg{}, shards: map[int]bool{}}, nil
	}
	c := &s.gateReg
	c.mu.Lock()
	defer c.mu.Unlock()
	now := s.Now()
	if c.snap != nil && now.Sub(c.snap.at) < registryTTL {
		return c.snap, nil
	}
	r, err := s.loadGateRegistry(ctx)
	if err != nil {
		if c.snap != nil && now.Sub(c.snap.at) < 5*time.Minute {
			return c.snap, nil
		}
		return nil, err
	}
	c.snap = r
	return r, nil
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

// GateShard reports whether hot shard i is Gate-governed: by the config (static) or by a wallet of the registry (disabled ones too: the zone governs the whole shard).
func (s *Service) GateShard(i int) bool {
	if s.Cfg != nil && s.Cfg.GateShard(i) {
		return true
	}
	if s.Pool == nil {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	r, err := s.registrySnapshot(ctx)
	if err != nil {
		return false
	}
	return r.shards[i]
}
