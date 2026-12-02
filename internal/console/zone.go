package console

import (
	"context"
	"encoding/json"
	"math/big"
	"net/http"
	"sort"
	"time"

	"github.com/ws4charlie/quorum-vault/internal/gateway"
)

// The signing zone as the console sees it. Everything here comes from the table zone_status (migration 0043), which the zone's checkers fill about
// themselves: the gateway for its own row, the cosigners for theirs. It is information for people; the core makes no decision from it, and no code outside
// this package reads the table (a test checks that).

// zoneFresh is how young a heartbeat must be for the checker to count as up.
const zoneFresh = 60 * time.Second

// zoneCheckers are the checkers the console expects, in the order it shows them.
var zoneCheckers = []string{"gateway", "cosigner-b", "cosigner-c"}

type zoneRow struct {
	Name     string
	Beat     time.Time
	Setting  *int64
	Approver *int64
	Keyset   *int64
	Gate     json.RawMessage
}

// loadZone reads the reported rows, by checker name.
func (a *API) loadZone(ctx context.Context) (map[string]zoneRow, error) {
	rows, err := a.d.Pool.Query(ctx, `SELECT name, heartbeat, setting_version, approver_seq, keyset_seq, gate_setting FROM zone_status`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]zoneRow{}
	for rows.Next() {
		var r zoneRow
		var gs []byte
		if err := rows.Scan(&r.Name, &r.Beat, &r.Setting, &r.Approver, &r.Keyset, &gs); err != nil {
			return nil, err
		}
		r.Gate = gs
		out[r.Name] = r
	}
	return out, rows.Err()
}

func (r zoneRow) up(now time.Time) bool { return now.Sub(r.Beat) < zoneFresh }

type zoneChecker struct {
	Name           string     `json:"name"`
	Up             bool       `json:"up"`
	LastSeen       *time.Time `json:"last_seen"`
	SettingVersion *int64     `json:"gate_setting_version"`
}

type zoneGateway struct {
	Up             bool       `json:"up"`
	LastSeen       *time.Time `json:"last_seen"`
	SettingVersion *int64     `json:"gate_setting_version"`
	ApproverSeq    *int64     `json:"approver_seq"`
	KeysetSeq      *int64     `json:"keyset_seq"`
}

type signingZone struct {
	Up        bool          `json:"up"` // the gateway's heartbeat is younger than 60 s
	LastSeen  *time.Time    `json:"last_seen"`
	Gateway   zoneGateway   `json:"gateway"`
	Cosigners []zoneChecker `json:"cosigners"`
}

// guardsVersion is the Gate setting version each checker holds, and whether they agree.
type guardsVersion struct {
	Gateway    *int64 `json:"gateway"`
	CosignerB  *int64 `json:"cosigner-b"`
	CosignerC  *int64 `json:"cosigner-c"`
	Consistent bool   `json:"consistent"` // all three report a version and it is the same one
}

func zoneHealth(rows map[string]zoneRow, now time.Time) (*signingZone, *guardsVersion) {
	seen := func(r zoneRow, ok bool) *time.Time {
		if !ok {
			return nil
		}
		t := r.Beat.UTC()
		return &t
	}
	gw, ok := rows["gateway"]
	z := &signingZone{Up: ok && gw.up(now), LastSeen: seen(gw, ok), Cosigners: []zoneChecker{}}
	z.Gateway = zoneGateway{Up: z.Up, LastSeen: z.LastSeen}
	if ok {
		z.Gateway.SettingVersion, z.Gateway.ApproverSeq, z.Gateway.KeysetSeq = gw.Setting, gw.Approver, gw.Keyset
	}
	for _, n := range zoneCheckers[1:] {
		r, ok := rows[n]
		c := zoneChecker{Name: n, Up: ok && r.up(now), LastSeen: seen(r, ok)}
		if ok {
			c.SettingVersion = r.Setting
		}
		z.Cosigners = append(z.Cosigners, c)
	}
	g := &guardsVersion{Gateway: z.Gateway.SettingVersion, CosignerB: z.Cosigners[0].SettingVersion, CosignerC: z.Cosigners[1].SettingVersion}
	g.Consistent = g.Gateway != nil && g.CosignerB != nil && g.CosignerC != nil && *g.Gateway == *g.CosignerB && *g.Gateway == *g.CosignerC
	return z, g
}

// inForce is the Gate setting in force: the lowest version any checker reports (the safe reading: a payment is checked by all of them, so the oldest one
// decides what is enforced everywhere), with the report that carries it (the gateway's when versions tie). ok is false when nobody reported a setting.
func inForce(rows map[string]zoneRow) (version int64, from zoneRow, ok bool) {
	for _, n := range zoneCheckers {
		r, has := rows[n]
		if !has || r.Setting == nil || len(r.Gate) == 0 {
			continue
		}
		if !ok || *r.Setting < version {
			version, from, ok = *r.Setting, r, true
		}
	}
	return
}

type gateSettingKey = gateway.PublicGateKey

type gateSettingView struct {
	Version       int64                   `json:"version"` // the lowest across the checkers that reported
	Consistent    bool                    `json:"consistent"`
	Audience      string                  `json:"audience"`
	SkewSeconds   int64                   `json:"skew_seconds"`
	MaxTTLSeconds int64                   `json:"max_ttl_seconds"`
	Keys          []gateSettingKey        `json:"keys"`
	Signers       []string                `json:"signers"`
	Wallets       []gateSettingWalletItem `json:"wallets"`
	Checkers      []zoneChecker           `json:"checkers"`
}

type gateSettingWalletItem struct {
	WalletID  string `json:"wallet_id"`
	Partition string `json:"partition"`
}

func (a *API) getGateSettings(w http.ResponseWriter, r *http.Request) {
	if _, e := Query(r, false); e != nil {
		WriteError(w, e)
		return
	}
	rows, err := a.loadZone(r.Context())
	if err != nil {
		a.internal(w, "gate settings", err)
		return
	}
	v, from, ok := inForce(rows)
	if !ok {
		WriteError(w, &Error{Status: http.StatusNotFound, Code: CodeNotFound, Message: "the signing zone has not reported a gate setting yet"})
		return
	}
	var pub gateway.PublicGateSetting
	if err := json.Unmarshal(from.Gate, &pub); err != nil {
		a.internal(w, "gate setting report", err)
		return
	}
	z, g := zoneHealth(rows, a.d.Now())
	out := gateSettingView{Version: v, Consistent: g.Consistent, Audience: pub.Audience, SkewSeconds: pub.SkewSeconds, MaxTTLSeconds: pub.MaxTTLSeconds,
		Keys: pub.Keys, Signers: pub.Signers, Wallets: []gateSettingWalletItem{}, Checkers: append([]zoneChecker{{Name: "gateway", Up: z.Gateway.Up, LastSeen: z.Gateway.LastSeen, SettingVersion: z.Gateway.SettingVersion}}, z.Cosigners...)}
	for _, pw := range pub.Wallets {
		out.Wallets = append(out.Wallets, gateSettingWalletItem{WalletID: pw.WalletID, Partition: pw.Partition})
	}
	WriteJSON(w, http.StatusOK, out)
}

type walletLimit struct {
	Symbol     string `json:"symbol"` // the zone's name of the asset
	PerPayment Money  `json:"per_payment"`
	PerHour    Money  `json:"per_hour"`
	PerDay     Money  `json:"per_day"`
	UsedHour   Money  `json:"used_hour"` // signed in the last hour, from the core's own gate.request rows
	UsedDay    Money  `json:"used_day"`  // signed in the last 24 hours
}

type gateWalletSetting struct {
	WalletID  string        `json:"wallet_id"`
	Partition string        `json:"partition"`
	Version   int64         `json:"version"`
	Limits    []walletLimit `json:"limits"`
}

func (a *API) getGateWalletSetting(w http.ResponseWriter, r *http.Request) {
	if _, e := Query(r, false); e != nil {
		WriteError(w, e)
		return
	}
	id := r.PathValue("wallet_id")
	if !reUUID.MatchString(id) {
		WriteError(w, BadRequest("wallet_id", "wallet_id must be a lower-case UUID"))
		return
	}
	ctx := r.Context()
	rows, err := a.loadZone(ctx)
	if err != nil {
		a.internal(w, "gate wallet setting", err)
		return
	}
	v, from, ok := inForce(rows)
	var pub gateway.PublicGateSetting
	if ok {
		if err := json.Unmarshal(from.Gate, &pub); err != nil {
			a.internal(w, "gate setting report", err)
			return
		}
	}
	var pw *gateway.PublicGateWallet
	for i := range pub.Wallets {
		if pub.Wallets[i].WalletID == id {
			pw = &pub.Wallets[i]
		}
	}
	if pw == nil {
		WriteError(w, &Error{Status: http.StatusNotFound, Code: CodeNotFound, Message: "no Gate-governed wallet with this id in the setting in force"})
		return
	}
	// what was signed for the wallet in the last 24 hours, per asset: chained rows and the events the chainer has not taken yet
	now := a.d.Now()
	usage := map[string][2]*big.Int{} // CAIP-19 -> hour, day
	urows, err := a.d.Pool.Query(ctx, `SELECT chain, asset, coalesce(sum(amt) FILTER (WHERE at >= $2), 0)::text, coalesce(sum(amt), 0)::text FROM (
			SELECT payload->>'chain' AS chain, payload->>'asset' AS asset, CASE WHEN payload->>'amount' ~ '^[0-9]{1,78}$' THEN (payload->>'amount')::numeric END AS amt, `+atChain+` AS at
				FROM audit_log WHERE type = 'gate.request' AND payload->>'wallet_id' = $1 AND payload->>'outcome' = 'signed'
			UNION ALL
			SELECT payload->>'chain', payload->>'asset', CASE WHEN payload->>'amount' ~ '^[0-9]{1,78}$' THEN (payload->>'amount')::numeric END, `+atPending+`
				FROM gate_request_pending WHERE payload->>'wallet_id' = $1 AND payload->>'outcome' = 'signed') x
		WHERE at >= $3 GROUP BY chain, asset`, id, now.Add(-time.Hour), now.Add(-24*time.Hour))
	if err != nil {
		a.internal(w, "gate wallet usage", err)
		return
	}
	for urows.Next() {
		var chain, asset, h, d string
		if err := urows.Scan(&chain, &asset, &h, &d); err != nil {
			urows.Close()
			a.internal(w, "gate wallet usage scan", err)
			return
		}
		hb, _ := new(big.Int).SetString(h, 10)
		db, _ := new(big.Int).SetString(d, 10)
		usage[caip19(chain, asset)] = [2]*big.Int{hb, db}
	}
	urows.Close()
	if urows.Err() != nil {
		a.internal(w, "gate wallet usage rows", urows.Err())
		return
	}
	out := gateWalletSetting{WalletID: pw.WalletID, Partition: pw.Partition, Version: v, Limits: []walletLimit{}}
	syms := make([]string, 0, len(pw.Limits))
	for s := range pw.Limits {
		syms = append(syms, s)
	}
	sort.Strings(syms)
	for _, sym := range syms {
		l := pw.Limits[sym]
		asset, decimals := sym, (*int)(nil)
		if wa, ok := a.d.Wallets.Assets[sym]; ok {
			d := wa.Decimals
			asset, decimals = wa.Asset, &d
		}
		money := func(amount string) Money { return Money{Asset: asset, Amount: amount, Decimals: decimals} }
		used := usage[asset]
		zero := new(big.Int)
		if used[0] == nil {
			used = [2]*big.Int{zero, zero}
		}
		out.Limits = append(out.Limits, walletLimit{Symbol: sym, PerPayment: money(l.PerPayment), PerHour: money(l.PerHour), PerDay: money(l.PerDay),
			UsedHour: money(used[0].String()), UsedDay: money(used[1].String())})
	}
	WriteJSON(w, http.StatusOK, out)
}
