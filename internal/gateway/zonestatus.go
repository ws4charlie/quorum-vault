package gateway

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

// Zone status: what a checker (the gateway, a cosigner) tells the business side about itself so the console can show it (migration 0043, table zone_status).
// It is read-only information. Nothing in the zone or the core decides from it, and it carries no secret: versions, key ids and PUBLIC keys, limits, the names of
// the operators who signed. The checker reads its own guard database, so what it reports is what it enforces.

// ZoneStatus is one checker's report.
type ZoneStatus struct {
	Name           string          `json:"name"` // gateway | cosigner-b | cosigner-c
	At             time.Time       `json:"at"`   // the heartbeat
	SettingVersion *int64          `json:"setting_version"`
	ApproverSeq    *int64          `json:"approver_seq"`
	KeysetSeq      *int64          `json:"keyset_seq"`
	ShardVersion   *int64          `json:"shard_version"`          // the newest shard record the checker ENFORCES (V14a: the live version, not the stored one); nil: not reported
	ShardHash      string          `json:"shard_hash,omitempty"`   // hex SHA-256 of that record's bytes: next to the version it shows a split
	GateSetting    json.RawMessage `json:"gate_setting,omitempty"` // PublicGateSetting
}

// PublicGateKey is a Gate key in the public view.
type PublicGateKey struct {
	KID       string `json:"kid"`
	PublicKey string `json:"public_key"` // base64url
	NotBefore int64  `json:"not_before"`
	NotAfter  int64  `json:"not_after"` // 0: no end
}

// PublicGateLimit is one asset's fast-lane limits, in base units.
type PublicGateLimit struct {
	PerPayment string `json:"per_payment"`
	PerHour    string `json:"per_hour"`
	PerDay     string `json:"per_day"`
}

// PublicGateWallet is one Gate-governed wallet in the public view.
type PublicGateWallet struct {
	WalletID  string                     `json:"wallet_id"`
	Partition string                     `json:"partition"`
	Limits    map[string]PublicGateLimit `json:"limits"` // by the zone's asset symbol
}

// PublicGateSetting is the effective Gate setting as the console may see it.
type PublicGateSetting struct {
	Version       int64              `json:"version"`
	Audience      string             `json:"audience"`
	SkewSeconds   int64              `json:"skew_seconds"`
	MaxTTLSeconds int64              `json:"max_ttl_seconds"`
	Keys          []PublicGateKey    `json:"keys"`
	Wallets       []PublicGateWallet `json:"wallets"`
	Signers       []string           `json:"signers"`
}

// Public is the setting without anything that is not public.
func (s *GateSetting) Public() PublicGateSetting {
	p := PublicGateSetting{Version: s.Version, Audience: s.Audience, SkewSeconds: int64(s.Skew / time.Second), MaxTTLSeconds: int64(s.MaxTTL / time.Second),
		Keys: []PublicGateKey{}, Wallets: []PublicGateWallet{}, Signers: append([]string{}, s.Signers...)}
	for _, k := range s.Keys {
		p.Keys = append(p.Keys, PublicGateKey{KID: k.KID, PublicKey: base64.RawURLEncoding.EncodeToString(k.Public), NotBefore: k.NotBefore, NotAfter: k.NotAfter})
	}
	for _, w := range s.Wallets {
		pw := PublicGateWallet{WalletID: w.WalletID, Partition: w.Partition, Limits: map[string]PublicGateLimit{}}
		for asset, l := range w.Limits {
			pw.Limits[asset] = PublicGateLimit{PerPayment: l.PerPayment.String(), PerHour: l.PerHour.String(), PerDay: l.PerDay.String()}
		}
		p.Wallets = append(p.Wallets, pw)
	}
	sort.Slice(p.Wallets, func(i, j int) bool { return p.Wallets[i].WalletID < p.Wallets[j].WalletID })
	return p
}

// ZoneStatus reads the checker's own guard database and reports what it holds in force. A part that cannot be read is null (the heartbeat still says the
// checker is alive); a Gate setting that cannot be applied (broken) is reported as no setting.
func (g *Guard) ZoneStatus(ctx context.Context, cfg *Config, name string, now time.Time) ZoneStatus {
	st, _ := g.zoneStatus(ctx, cfg, name, now)
	return st
}

// zoneStatus is ZoneStatus with a note naming the parts that could not be read ("" when all could): the loops log a change of the note once.
func (g *Guard) zoneStatus(ctx context.Context, cfg *Config, name string, now time.Time) (ZoneStatus, string) {
	st := ZoneStatus{Name: name, At: now.UTC()}
	var notes []string
	if gs, err := g.effectiveGate(ctx, cfg, true); err == nil {
		v := gs.Version
		st.SettingVersion = &v
		if b, err := json.Marshal(gs.Public()); err == nil {
			st.GateSetting = b
		}
	} else {
		notes = append(notes, "gate setting: "+err.Error())
	}
	if as, err := g.EffectiveApprovers(ctx, cfg); err == nil {
		v := as.Seq
		st.ApproverSeq = &v
	} else {
		notes = append(notes, "approvers: "+err.Error())
	}
	if ks, err := g.EffectiveKeysets(ctx, cfg); err == nil {
		v := ks.Seq
		st.KeysetSeq = &v
	} else {
		notes = append(notes, "keysets: "+err.Error())
	}
	if g.liveShards != nil { // what the running checker enforces: behind the stored version when a reload failed
		v, h := g.liveShards()
		st.ShardVersion, st.ShardHash = &v, h
	} else if _, set, err := g.EffectiveShards(ctx, cfg); err == nil || set != nil { // no running view to ask (a tool, a test): what the guard holds
		v, h := set.ShardHead()
		v = set.Version
		st.ShardVersion, st.ShardHash = &v, h
	} else {
		notes = append(notes, "shard records: "+err.Error())
	}
	return st, strings.Join(notes, "; ")
}

// onceLog logs a message when its text changes, not on every round: the status loops run every few seconds, and a persisting fault is one line, its end another.
type onceLog struct{ last string }

func (o *onceLog) note(log *slog.Logger, what, text string) {
	if text == o.last {
		return
	}
	if text != "" {
		log.Warn(what, "detail", text)
	} else {
		log.Info(what + ": recovered")
	}
	o.last = text
}

// ZoneStatusExec is the pool's Exec, the only thing the writer needs.
type ZoneStatusExec interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

// UpsertZoneStatus writes one report: an UPDATE of the gateway's own row and, when that changed none, an INSERT. The gateway's database role can neither SELECT the table
// nor use ON CONFLICT (Postgres asks for SELECT on the conflict column for that): the UPDATE has no WHERE (the row policy limits it to the gateway's row, so it needs no
// column read) and the INSERT is plain. Two writers of one row (a restart overlapping the old process) can both reach the INSERT: the loser's duplicate-key error
// is answered by the UPDATE again.
// The heartbeat is the database's own time (now()), never a clock of the gateway: "up" is decided by one clock, the one the console's read compares with.
func UpsertZoneStatus(ctx context.Context, db ZoneStatusExec, st ZoneStatus) error {
	if st.Name != "gateway" {
		// The UPDATE names no row (the policy picks the gateway's), so the name must be the gateway's: any other would be written as the gateway's report.
		return fmt.Errorf("gateway: zone status: %q is not the gateway's row", st.Name)
	}
	update := func() (int64, error) {
		tag, err := db.Exec(ctx, `UPDATE zone_status SET heartbeat = now(), setting_version = $1, approver_seq = $2, keyset_seq = $3, gate_setting = $4, shard_version = $5, shard_hash = $6`,
			st.SettingVersion, st.ApproverSeq, st.KeysetSeq, nullJSON(st.GateSetting), st.ShardVersion, nullStr(st.ShardHash))
		return tag.RowsAffected(), err
	}
	n, err := update()
	if err != nil || n > 0 {
		return err
	}
	_, err = db.Exec(ctx, `INSERT INTO zone_status (name, heartbeat, setting_version, approver_seq, keyset_seq, gate_setting, shard_version, shard_hash) VALUES ($1, now(), $2, $3, $4, $5, $6, $7)`,
		st.Name, st.SettingVersion, st.ApproverSeq, st.KeysetSeq, nullJSON(st.GateSetting), st.ShardVersion, nullStr(st.ShardHash))
	var pe *pgconn.PgError
	if errors.As(err, &pe) && pe.Code == "23505" {
		_, err = update()
	}
	return err
}

// replicaName is this process's name in the replica rows: its host name (the pod's), cut to the characters a row name allows.
func replicaName() string {
	h, _ := os.Hostname()
	var b []byte
	for _, c := range []byte(h) {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '-' {
			b = append(b, c)
		}
	}
	if len(b) == 0 {
		return "unknown"
	}
	if len(b) > 63 {
		b = b[:63]
	}
	return string(b)
}

func nullStr(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func nullJSON(b json.RawMessage) any {
	if len(b) == 0 {
		return nil
	}
	return string(b)
}

// RunZoneStatus reports every interval (at most 30 s) until ctx ends. A failure is logged and the next round tries again; it never touches a signing decision.
func RunZoneStatus(ctx context.Context, db ZoneStatusExec, g *Guard, cfg *Config, name string, every time.Duration, log *slog.Logger) {
	if every <= 0 || every > 30*time.Second {
		every = 15 * time.Second
	}
	t := time.NewTicker(every)
	defer t.Stop()
	var parts, send onceLog
	for {
		rctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		st, note := g.zoneStatus(rctx, cfg, name, time.Now())
		parts.note(log, "zone status: a part of the report cannot be read", note)
		err := UpsertZoneStatus(rctx, db, st)
		if err == nil && name == "gateway" && st.ShardVersion != nil {
			// this replica's own shard state, in its own row: one replica that failed to reload does not hide behind another's report (migration 0051)
			if _, rerr := db.Exec(rctx, `SELECT zone_shard_replica_report($1, $2, $3)`, replicaName(), *st.ShardVersion, nullStr(st.ShardHash)); rerr != nil {
				send.note(log, "this gateway replica's shard state could not be reported", fmt.Sprint(rerr))
			}
		}
		if ctx.Err() == nil {
			if err != nil {
				send.note(log, "zone status could not be reported; the console shows the zone's last report", fmt.Sprint(err))
			} else {
				send.note(log, "zone status report", "")
			}
		}
		cancel()
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// ---- the cosigners' channel: Kafka ----
//
// A cosigner has no path to the gateway or to the business database; its one link out is the business Kafka (its audit heads, through its link certificate).
// It reports its status on its OWN topic, ZoneStatusTopic(name), and only its link principal may write there (deploy/redpanda/acl.sh): the topic, not the message,
// says who wrote it, because a consumer cannot see the producer's principal. The business worker reads the topics and fills zone_status (internal/zonestatus).

// ZoneStatusTopicPrefix is the prefix of the status topics; the checker's name follows.
const ZoneStatusTopicPrefix = "qv.zone.status."

// ZoneStatusTopic is the topic a checker reports on.
func ZoneStatusTopic(name string) string { return ZoneStatusTopicPrefix + name }

// CosignerNames are the checkers that report over Kafka.
var CosignerNames = []string{"cosigner-b", "cosigner-c"}

// StatusPublisher is the part of a Kafka producer the reporter needs.
type StatusPublisher interface {
	PublishStatus(ctx context.Context, topic, key string, payload []byte) error
}

// RunZoneStatusPublisher reports every interval (at most 30 s) until ctx ends: the checker's own report (Guard.ZoneStatus), as JSON, on its topic. A failure is
// logged and never touches a decision. name must be a cosigner's.
func RunZoneStatusPublisher(ctx context.Context, pub StatusPublisher, g *Guard, cfg *Config, name string, every time.Duration, log *slog.Logger) error {
	ok := false
	for _, n := range CosignerNames {
		ok = ok || n == name
	}
	if !ok {
		return fmt.Errorf("gateway: zone status: %q is not a cosigner name", name)
	}
	if every <= 0 || every > 30*time.Second {
		every = 15 * time.Second
	}
	t := time.NewTicker(every)
	defer t.Stop()
	var parts, send onceLog
	for {
		rctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		st, note := g.zoneStatus(rctx, cfg, name, time.Now())
		parts.note(log, "zone status: a part of the report cannot be read", note)
		b, err := json.Marshal(st)
		if err == nil {
			err = pub.PublishStatus(rctx, ZoneStatusTopic(name), name, b)
		}
		cancel()
		if ctx.Err() == nil {
			if err != nil {
				send.note(log, "zone status could not be published; the console shows the last report", err.Error())
			} else {
				send.note(log, "zone status publishing", "")
			}
		}
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}
