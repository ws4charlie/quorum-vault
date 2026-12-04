// Package zonestatus is the business side of the cosigners' status channel: the worker reads each cosigner's status topic (gateway.ZoneStatusTopic) and keeps
// the cosigner's row of the table zone_status up to date. The console shows the table; NOTHING decides from it, and only the worker's command may import this
// package (a test in internal/console checks that).
//
// Who wrote a message is known from its topic and nothing else (a consumer cannot see the producer's principal): the broker's access rules let only the
// cosigner's own link principal write its topic, and the consumer drops a message whose name is not the topic's checker. A message that is too old or from
// too far ahead is dropped too (a replay of an old heartbeat must not look alive). The checker's own clock is used for that check and for nothing else: the
// heartbeat that is stored is the database's time at receipt, so "up" is decided by one clock and a cosigner whose clock steps back is not shown down.
package zonestatus

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/twmb/franz-go/pkg/kgo"

	"github.com/ws4charlie/quorum-vault/internal/gateway"
)

// Group is the consumer group of the worker's reader.
const Group = "qv-zone-status"

// MaxAge is how old a report may be when it arrives; MaxAhead how far in the future its time may be (clock skew between the clusters). The time is only
// compared with these, never stored.
const (
	MaxAge   = 2 * time.Minute
	MaxAhead = 1 * time.Minute
)

// Limits of a message. A real report is a few KB (a handful of keys and wallets); these keep a bad one from filling the table.
const (
	MaxMessage         = 64 << 10 // bytes, checked before anything is parsed
	MaxKeys            = 64
	MaxWallets         = 1000
	MaxLimitsPerWallet = 32
	MaxSigners         = 32
	maxText            = 256 // audience, kid, partition, symbol, signer name
)

var reAmount = regexp.MustCompile(`^[0-9]{1,78}$`)

// Topics are the topics to read.
func Topics() []string {
	var t []string
	for _, n := range gateway.CosignerNames {
		t = append(t, gateway.ZoneStatusTopic(n))
	}
	return t
}

// decodeOne decodes exactly one JSON value into v: data after it is an error. strict refuses fields v does not have.
func decodeOne(b []byte, v any, strict bool) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	if strict {
		dec.DisallowUnknownFields()
	}
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("data after the JSON value")
	}
	return nil
}

func tooLong(ss ...string) bool {
	for _, s := range ss {
		if len(s) > maxText {
			return true
		}
	}
	return false
}

// checkSetting enforces the counts and the forms of the public setting.
func checkSetting(p gateway.PublicGateSetting) error {
	if len(p.Keys) > MaxKeys || len(p.Wallets) > MaxWallets || len(p.Signers) > MaxSigners || tooLong(p.Audience) || p.Version < 0 {
		return errors.New("the gate setting is over a limit (keys, wallets, signers, text length) or has a negative version")
	}
	for _, k := range p.Keys {
		if tooLong(k.KID, k.PublicKey) {
			return errors.New("a key field is too long")
		}
	}
	for _, s := range p.Signers {
		if tooLong(s) {
			return errors.New("a signer name is too long")
		}
	}
	for _, w := range p.Wallets {
		if len(w.Limits) > MaxLimitsPerWallet || tooLong(w.WalletID, w.Partition) {
			return errors.New("a wallet is over a limit or has a field that is too long")
		}
		for sym, l := range w.Limits {
			if tooLong(sym) || !reAmount.MatchString(l.PerPayment) || !reAmount.MatchString(l.PerHour) || !reAmount.MatchString(l.PerDay) {
				return fmt.Errorf("the limits of %.40q are not whole numbers of base units", sym)
			}
		}
	}
	return nil
}

// Parse checks one message read from topic against the rules above and returns the report to store.
func Parse(topic string, value []byte, now time.Time) (gateway.ZoneStatus, error) {
	if len(value) > MaxMessage {
		return gateway.ZoneStatus{}, fmt.Errorf("a message of %d bytes is over the %d limit", len(value), MaxMessage)
	}
	name := strings.TrimPrefix(topic, gateway.ZoneStatusTopicPrefix)
	known := false
	for _, n := range gateway.CosignerNames {
		known = known || n == name
	}
	if !known || topic != gateway.ZoneStatusTopic(name) {
		return gateway.ZoneStatus{}, fmt.Errorf("topic %q is not a cosigner's status topic", topic)
	}
	var st gateway.ZoneStatus
	// A field this build does not know at the top level is tolerated, so a cosigner that is upgraded first does not lose every report; what is stored is only
	// what this build knows. The gate setting inside is strict: nothing but its public fields gets in.
	if err := decodeOne(value, &st, false); err != nil {
		return gateway.ZoneStatus{}, fmt.Errorf("not a status report: %w", err)
	}
	if st.Name != name {
		return gateway.ZoneStatus{}, fmt.Errorf("a report named %q on the topic of %q is dropped", st.Name, name)
	}
	if age := now.Sub(st.At); age > MaxAge || age < -MaxAhead {
		return gateway.ZoneStatus{}, fmt.Errorf("time %s is not within %s behind or %s ahead of now", st.At.UTC().Format(time.RFC3339), MaxAge, MaxAhead)
	}
	for _, v := range []*int64{st.SettingVersion, st.ApproverSeq, st.KeysetSeq, st.ShardVersion} {
		if v != nil && *v < 0 {
			return gateway.ZoneStatus{}, errors.New("a version or sequence below 0")
		}
	}
	if h := st.ShardHash; h != "" && (len(h) != 64 || strings.Trim(h, "0123456789abcdef") != "") {
		return gateway.ZoneStatus{}, errors.New("shard_hash is 64 lowercase hex characters")
	}
	if len(st.GateSetting) > 0 {
		var pub gateway.PublicGateSetting
		if err := decodeOne(st.GateSetting, &pub, true); err != nil {
			return gateway.ZoneStatus{}, fmt.Errorf("the gate setting is not the public setting: %w", err)
		}
		if err := checkSetting(pub); err != nil {
			return gateway.ZoneStatus{}, err
		}
		b, _ := json.Marshal(pub)
		st.GateSetting = b
	}
	return st, nil
}

// Upsert stores a cosigner's report. The heartbeat is the database's time now, whatever the checker's own clock said.
func Upsert(ctx context.Context, pool *pgxpool.Pool, st gateway.ZoneStatus) error {
	var gs any
	if len(st.GateSetting) > 0 {
		gs = string(st.GateSetting)
	}
	var shardHash any
	if st.ShardHash != "" {
		shardHash = st.ShardHash
	}
	_, err := pool.Exec(ctx, `INSERT INTO zone_status (name, heartbeat, setting_version, approver_seq, keyset_seq, gate_setting, shard_version, shard_hash) VALUES ($1, now(), $2, $3, $4, $5::jsonb, $6, $7)
		ON CONFLICT (name) DO UPDATE SET heartbeat = now(), setting_version = $2, approver_seq = $3, keyset_seq = $4, gate_setting = $5::jsonb, shard_version = $6, shard_hash = $7`,
		st.Name, st.SettingVersion, st.ApproverSeq, st.KeysetSeq, gs, st.ShardVersion, shardHash)
	return err
}

// Handle parses and stores one message; a message that is dropped is logged and is not an error.
func Handle(ctx context.Context, pool *pgxpool.Pool, topic string, value []byte, now time.Time, log *slog.Logger) error {
	st, err := Parse(topic, value, now)
	if err != nil {
		log.Warn("zone status message dropped", "topic", topic, "reason", err.Error())
		return nil
	}
	if err := Upsert(ctx, pool, st); err != nil {
		return err
	}
	alertShardSplit(ctx, pool, log)
	return nil
}

// alertShardSplit says so, loudly, when two checkers hold DIFFERENT shard records: the same version with another chain hash. A cosigner cannot know every key the gateway's config holds, so the zone
// can split on a record one checker took and another would have refused; the checkers report their chain hashes and this is where a difference is seen (and the change is not "in force").
func alertShardSplit(ctx context.Context, pool *pgxpool.Pool, log *slog.Logger) {
	rows, err := pool.Query(ctx, `SELECT name, shard_version, shard_hash FROM zone_status WHERE shard_version IS NOT NULL AND shard_hash IS NOT NULL AND (name IN ('gateway', 'cosigner-b', 'cosigner-c') OR name LIKE 'gateway/%')`)
	if err != nil {
		return
	}
	defer rows.Close()
	byVersion := map[int64]map[string][]string{} // version -> chain hash -> checkers
	for rows.Next() {
		var name, h string
		var v int64
		if rows.Scan(&name, &v, &h) == nil {
			if byVersion[v] == nil {
				byVersion[v] = map[string][]string{}
			}
			byVersion[v][h] = append(byVersion[v][h], name)
		}
	}
	for v, hs := range byVersion {
		if len(hs) > 1 {
			log.Error("ALERT the signing zone's checkers hold different shard records at the same version: the zone has split; no change is in force until they agree", "version", v, "checkers", hs)
		}
	}
}

// backoff doubles from 1 s to a cap of 30 s.
type backoff struct{ d time.Duration }

func (b *backoff) next() time.Duration {
	if b.d == 0 {
		b.d = time.Second
	} else if b.d *= 2; b.d > 30*time.Second {
		b.d = 30 * time.Second
	}
	return b.d
}
func (b *backoff) reset() { b.d = 0 }

func sleep(ctx context.Context, d time.Duration) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(d):
		return true
	}
}

// Run reads the status topics until ctx ends and stores every report. The group commits its offsets; a group with none yet starts at the end of each topic (an
// old report is worth nothing), and a restart continues from the committed offset (what it replays is dropped as too old by Parse). A client that cannot be made
// is retried, and persistent fetch errors are waited out with a growing pause (up to 30 s), so a broken broker does not turn into a busy loop. A store failure is
// logged and the next heartbeat tries again.
func Run(ctx context.Context, pool *pgxpool.Pool, brokers []string, kopts []kgo.Opt, log *slog.Logger) error {
	var bo backoff
	var cl *kgo.Client
	for cl == nil {
		var err error
		if cl, err = kgo.NewClient(append([]kgo.Opt{kgo.SeedBrokers(brokers...), kgo.ConsumerGroup(Group), kgo.ConsumeTopics(Topics()...),
			kgo.ConsumeResetOffset(kgo.NewOffset().AtEnd())}, kopts...)...); err != nil {
			d := bo.next()
			log.Warn("zone status: kafka client could not be made; trying again", "error", err.Error(), "in", d.String())
			if !sleep(ctx, d) {
				return nil
			}
		}
	}
	defer cl.Close()
	bo.reset()
	for ctx.Err() == nil {
		fetches := cl.PollFetches(ctx)
		if ctx.Err() != nil {
			return nil
		}
		failed := false
		fetches.EachError(func(topic string, p int32, err error) {
			failed = true
			log.Warn("zone status fetch failed", "topic", topic, "partition", p, "error", err.Error())
		})
		if failed {
			if !sleep(ctx, bo.next()) {
				return nil
			}
		} else {
			bo.reset()
		}
		fetches.EachRecord(func(r *kgo.Record) {
			if err := Handle(ctx, pool, r.Topic, r.Value, time.Now(), log); err != nil && ctx.Err() == nil {
				log.Warn("zone status could not be stored; the next heartbeat tries again", "topic", r.Topic, "error", err.Error())
			}
		})
	}
	return nil
}
