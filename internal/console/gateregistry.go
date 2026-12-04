package console

import (
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
)

// The Gate registry, read-only (V10): which Gate clients exist and which wallets each may use. The core reads the same tables on every call of the signing API;
// there is no write route here (rows come from the importer and the admin tool, and later from the onboarding flow). Both lists are of this Vault's org.
// A client that was registered before it ever called has no certificate to show: cert_not_after and last_call_at are null. The health answer's `gate_clients`
// keeps the certificates of the clients that called recently; this list is the registry, with the same expiry fields next to each client's status and wallets.

// GateClientItem is one item of GET /console/v1/gate-clients.
type GateClientItem struct {
	Name         string     `json:"name"`
	Slug         string     `json:"slug"` // "" for the legacy name business/agentgate
	Status       string     `json:"status"`
	RegisteredAt time.Time  `json:"registered_at"`
	RegisteredBy string     `json:"registered_by"`
	CertNotAfter *time.Time `json:"cert_not_after"`
	DaysLeft     *int       `json:"days_left"`
	LastCallAt   *time.Time `json:"last_call_at"`
	WalletIDs    []string   `json:"wallet_ids"`
}

// GateWalletItem is one item of GET /console/v1/gate-wallets.
type GateWalletItem struct {
	WalletID   string    `json:"wallet_id"`
	Name       string    `json:"name"`
	Chain      string    `json:"chain"`
	Partition  string    `json:"partition"`
	Address    *string   `json:"address"`
	Status     string    `json:"status"`
	GateClient string    `json:"gate_client"`
	CreatedAt  time.Time `json:"created_at"`
	CreatedBy  string    `json:"created_by"`
}

type gateClientCursor struct {
	After string `json:"a"`
	F     string `json:"f"`
}

type gateWalletCursor struct {
	T  int64     `json:"t"`
	ID uuid.UUID `json:"i"`
	F  string    `json:"f"`
}

var epoch = time.Unix(0, 0).UTC()

// listGateClients is GET /console/v1/gate-clients: the registered clients of this org, by name. Filter: status.
func (a *API) listGateClients(w http.ResponseWriter, r *http.Request) {
	q, e := Query(r, true, "status")
	if e != nil {
		WriteError(w, e)
		return
	}
	pg, e := ParsePage(q)
	if e != nil {
		WriteError(w, e)
		return
	}
	status := q["status"]
	if _, ok := q["status"]; ok && status != "active" && status != "disabled" {
		WriteError(w, BadRequest("status", "status is active or disabled"))
		return
	}
	after := ""
	if pg.Cursor != "" {
		var c gateClientCursor
		if e := DecodeCursor(pg.Cursor, &c); e != nil {
			WriteError(w, e)
			return
		}
		if c.F != status {
			WriteError(w, BadRequest("cursor", "the cursor was made for other filters"))
			return
		}
		after = c.After
	}
	rows, err := a.d.Pool.Query(r.Context(), `SELECT c.name, c.status, c.registered_at, c.registered_by, c.cert_not_after, c.last_call_at,
		COALESCE((SELECT array_agg(w.wallet_id ORDER BY w.wallet_id) FROM gate_wallets w WHERE w.gate_client = c.name AND w.org = c.org), '{}')
		FROM gate_clients c WHERE c.registered_at IS NOT NULL AND c.org = $1 AND ($2 = '' OR c.status = $2) AND c.name > $3 ORDER BY c.name LIMIT $4`, a.cfg.Org, status, after, pg.Limit+1)
	if err != nil {
		a.internal(w, "gate clients", err)
		return
	}
	defer rows.Close()
	out := []GateClientItem{}
	now := a.d.Now()
	for rows.Next() {
		var it GateClientItem
		var notAfter, last time.Time
		if err := rows.Scan(&it.Name, &it.Status, &it.RegisteredAt, &it.RegisteredBy, &notAfter, &last, &it.WalletIDs); err != nil {
			a.internal(w, "gate clients", err)
			return
		}
		if i := strings.LastIndex(it.Name, "/agentgate-"); i >= 0 {
			it.Slug = it.Name[i+len("/agentgate-"):]
		}
		if notAfter.After(epoch) {
			na := notAfter.UTC()
			d := int(na.Sub(now).Hours() / 24)
			it.CertNotAfter, it.DaysLeft = &na, &d
		}
		if last.After(epoch) {
			l := last.UTC()
			it.LastCallAt = &l
		}
		out = append(out, it)
	}
	if err := rows.Err(); err != nil {
		a.internal(w, "gate clients", err)
		return
	}
	var next *string
	if len(out) > pg.Limit {
		out = out[:pg.Limit]
		c, err := EncodeCursor(gateClientCursor{After: out[len(out)-1].Name, F: status})
		if err != nil {
			a.internal(w, "gate clients cursor", err)
			return
		}
		next = &c
	}
	WriteJSON(w, http.StatusOK, map[string]any{"gate_clients": out, "next_cursor": next})
}

// listGateWallets is GET /console/v1/gate-wallets: the Gate wallets of this org, newest first. Filters: status, gate_client.
func (a *API) listGateWallets(w http.ResponseWriter, r *http.Request) {
	q, e := Query(r, true, "status", "gate_client")
	if e != nil {
		WriteError(w, e)
		return
	}
	pg, e := ParsePage(q)
	if e != nil {
		WriteError(w, e)
		return
	}
	status, client := q["status"], q["gate_client"]
	if _, ok := q["status"]; ok && status != "active" && status != "disabled" {
		WriteError(w, BadRequest("status", "status is active or disabled"))
		return
	}
	if len(client) > 256 {
		WriteError(w, BadRequest("gate_client", "gate_client is a certificate name"))
		return
	}
	fh := status + "|" + client
	var curT *time.Time
	var curID uuid.UUID
	if pg.Cursor != "" {
		var c gateWalletCursor
		if e := DecodeCursor(pg.Cursor, &c); e != nil {
			WriteError(w, e)
			return
		}
		if c.F != fh {
			WriteError(w, BadRequest("cursor", "the cursor was made for other filters"))
			return
		}
		t := time.UnixMicro(c.T).UTC()
		curT, curID = &t, c.ID
	}
	rows, err := a.d.Pool.Query(r.Context(), `SELECT wallet_id, name, chain, partition, address, status, gate_client, created_at, created_by FROM gate_wallets
		WHERE org = $1 AND ($2 = '' OR status = $2) AND ($3 = '' OR gate_client = $3) AND ($4::timestamptz IS NULL OR (created_at, wallet_id) < ($4, $5::text))
		ORDER BY created_at DESC, wallet_id DESC LIMIT $6`, a.cfg.Org, status, client, curT, curID.String(), pg.Limit+1)
	if err != nil {
		a.internal(w, "gate wallets", err)
		return
	}
	defer rows.Close()
	out := []GateWalletItem{}
	for rows.Next() {
		var it GateWalletItem
		if err := rows.Scan(&it.WalletID, &it.Name, &it.Chain, &it.Partition, &it.Address, &it.Status, &it.GateClient, &it.CreatedAt, &it.CreatedBy); err != nil {
			a.internal(w, "gate wallets", err)
			return
		}
		it.CreatedAt = it.CreatedAt.UTC()
		out = append(out, it)
	}
	if err := rows.Err(); err != nil {
		a.internal(w, "gate wallets", err)
		return
	}
	var next *string
	if len(out) > pg.Limit {
		out = out[:pg.Limit]
		last := out[len(out)-1]
		id, _ := uuid.Parse(last.WalletID)
		c, err := EncodeCursor(gateWalletCursor{T: last.CreatedAt.UnixMicro(), ID: id, F: fh})
		if err != nil {
			a.internal(w, "gate wallets cursor", err)
			return
		}
		next = &c
	}
	WriteJSON(w, http.StatusOK, map[string]any{"gate_wallets": out, "next_cursor": next})
}
