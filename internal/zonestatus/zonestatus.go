// Package zonestatus is the business side of the cosigners' status channel: the worker reads each cosigner's status topic (gateway.ZoneStatusTopic) and keeps
// the cosigner's row of the table zone_status up to date. The console shows the table; NOTHING decides from it, and only the worker's command may import this
// package (a test in internal/console checks that).
//
// Who wrote a message is known from its topic and nothing else (a consumer cannot see the producer's principal): the broker's access rules let only the
// cosigner's own link principal write its topic, and the consumer drops a message whose name is not the topic's checker. A message that is too old or from
// too far ahead is dropped too (a replay of an old heartbeat must not look alive), and the stored row only ever moves forward in time.
package zonestatus

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/twmb/franz-go/pkg/kgo"

	"github.com/ws4charlie/quorum-vault/internal/gateway"
)

// Group is the consumer group of the worker's reader.
const Group = "qv-zone-status"

// MaxAge is how old a report may be when it arrives; MaxAhead how far in the future its heartbeat may be (clock skew between the clusters).
const (
	MaxAge   = 2 * time.Minute
	MaxAhead = 1 * time.Minute
)

// Topics are the topics to read.
func Topics() []string {
	var t []string
	for _, n := range gateway.CosignerNames {
		t = append(t, gateway.ZoneStatusTopic(n))
	}
	return t
}

// Parse checks one message read from topic against the rules above and returns the report to store.
func Parse(topic string, value []byte, now time.Time) (gateway.ZoneStatus, error) {
	name := strings.TrimPrefix(topic, gateway.ZoneStatusTopicPrefix)
	known := false
	for _, n := range gateway.CosignerNames {
		known = known || n == name
	}
	if !known || topic != gateway.ZoneStatusTopic(name) {
		return gateway.ZoneStatus{}, fmt.Errorf("topic %q is not a cosigner's status topic", topic)
	}
	var st gateway.ZoneStatus
	dec := json.NewDecoder(strings.NewReader(string(value)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&st); err != nil {
		return gateway.ZoneStatus{}, fmt.Errorf("not a status report: %w", err)
	}
	if st.Name != name {
		return gateway.ZoneStatus{}, fmt.Errorf("a report named %q on the topic of %q is dropped", st.Name, name)
	}
	if age := now.Sub(st.At); age > MaxAge || age < -MaxAhead {
		return gateway.ZoneStatus{}, fmt.Errorf("heartbeat %s is not within %s behind or %s ahead of now", st.At.UTC().Format(time.RFC3339), MaxAge, MaxAhead)
	}
	for _, v := range []*int64{st.SettingVersion, st.ApproverSeq, st.KeysetSeq} {
		if v != nil && *v < 0 {
			return gateway.ZoneStatus{}, errors.New("a version or sequence below 0")
		}
	}
	if len(st.GateSetting) > 0 {
		var pub gateway.PublicGateSetting
		sd := json.NewDecoder(strings.NewReader(string(st.GateSetting)))
		sd.DisallowUnknownFields() // nothing but the public setting's fields is accepted
		if err := sd.Decode(&pub); err != nil {
			return gateway.ZoneStatus{}, fmt.Errorf("the gate setting is not the public setting: %w", err)
		}
		b, _ := json.Marshal(pub)
		st.GateSetting = b
	}
	return st, nil
}

// Upsert stores a cosigner's report. A report with an older heartbeat than the stored one changes nothing.
func Upsert(ctx context.Context, pool *pgxpool.Pool, st gateway.ZoneStatus) error {
	var gs any
	if len(st.GateSetting) > 0 {
		gs = string(st.GateSetting)
	}
	_, err := pool.Exec(ctx, `INSERT INTO zone_status (name, heartbeat, setting_version, approver_seq, keyset_seq, gate_setting) VALUES ($1, $2, $3, $4, $5, $6::jsonb)
		ON CONFLICT (name) DO UPDATE SET heartbeat = EXCLUDED.heartbeat, setting_version = EXCLUDED.setting_version, approver_seq = EXCLUDED.approver_seq,
			keyset_seq = EXCLUDED.keyset_seq, gate_setting = EXCLUDED.gate_setting WHERE zone_status.heartbeat < EXCLUDED.heartbeat`,
		st.Name, st.At, st.SettingVersion, st.ApproverSeq, st.KeysetSeq, gs)
	return err
}

// Handle parses and stores one message; a message that is dropped is logged and is not an error.
func Handle(ctx context.Context, pool *pgxpool.Pool, topic string, value []byte, now time.Time, log *slog.Logger) error {
	st, err := Parse(topic, value, now)
	if err != nil {
		log.Warn("zone status message dropped", "topic", topic, "reason", err.Error())
		return nil
	}
	return Upsert(ctx, pool, st)
}

// Run reads the status topics until ctx ends and stores every report. Offsets are committed by the group; a restart starts at the end of each topic (an old
// heartbeat is worth nothing). A store failure is logged and the next heartbeat tries again.
func Run(ctx context.Context, pool *pgxpool.Pool, brokers []string, kopts []kgo.Opt, log *slog.Logger) error {
	cl, err := kgo.NewClient(append([]kgo.Opt{kgo.SeedBrokers(brokers...), kgo.ConsumerGroup(Group), kgo.ConsumeTopics(Topics()...),
		kgo.ConsumeResetOffset(kgo.NewOffset().AtEnd())}, kopts...)...)
	if err != nil {
		return fmt.Errorf("zone status: kafka client: %w", err)
	}
	defer cl.Close()
	for ctx.Err() == nil {
		fetches := cl.PollFetches(ctx)
		if ctx.Err() != nil {
			return nil
		}
		fetches.EachError(func(topic string, p int32, err error) {
			log.Warn("zone status fetch failed", "topic", topic, "partition", p, "error", err.Error())
		})
		fetches.EachRecord(func(r *kgo.Record) {
			if err := Handle(ctx, pool, r.Topic, r.Value, time.Now(), log); err != nil && ctx.Err() == nil {
				log.Warn("zone status could not be stored; the next heartbeat tries again", "topic", r.Topic, "error", err.Error())
			}
		})
	}
	return nil
}
