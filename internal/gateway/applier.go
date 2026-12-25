package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/twmb/franz-go/pkg/kgo"

	"github.com/ws4charlie/quorum-vault/internal/audit"
	"github.com/ws4charlie/quorum-vault/internal/change"
	"github.com/ws4charlie/quorum-vault/internal/domain"
)

// The zone applier (V9, D5): how an approved Gate setting change gets from the console to the guard databases without the business side ever writing one.
//
//   - The GATEWAY pulls approved gate_setting changes from the business database (the view zone_gate_changes: only that kind, only approved, only unmarked;
//     the only write it has is one marker through zone_gate_change_mark). For each it verifies the envelope itself and applies it to its guard database
//     (ApplyGateEnvelope), then forwards the same bytes to the cosigners on the topic ApplyTopic and marks the change handed over. A refusal on the merits is
//     recorded (the marker's reason, an ALERT, an audit event of the gateway) and never retried.
//   - Each COSIGNER reads that topic (only the gateway's link principal may write it, only the cosigners' read it: deploy/redpanda/acl.sh), verifies the
//     envelope on its own and applies it to its own guard database. It trusts nothing about the message but the bytes it can verify, so a forged or
//     altered message is refused like any other.
//   - The change becomes `applied` on the business side only when the gateway and both cosigners report the version through their status reports, which they write
//     themselves (zonestatus.go). The gateway's word alone is never enough.

// ApplyTopic carries the gate setting envelopes from the gateway to the cosigners.
const ApplyTopic = "qv.zone.apply"

// MaxApplyMessage bounds an envelope on the topic.
const MaxApplyMessage = 256 << 10

// ApplyOption adjusts the applier (V14a): the shard records need the parties' keyset check at the gateway, and both the gateway and a cosigner take a new shard into their running
// configuration (a reload) once one is stored.
type ApplyOption func(*applyOpts)

type applyOpts struct {
	keyset         KeysetChecker
	onShardApplied func(ctx context.Context)
}

// WithKeysetCheck makes the gateway ask the parties whether they hold a record's keyset with its key (a cosigner does not).
func WithKeysetCheck(c KeysetChecker) ApplyOption { return func(o *applyOpts) { o.keyset = c } }

// WithShardsApplied is called after a shard record was applied (or found already held), to open its signers and rebuild the decider without a restart.
func WithShardsApplied(f func(ctx context.Context)) ApplyOption {
	return func(o *applyOpts) { o.onShardApplied = f }
}

func applyOptions(opts []ApplyOption) applyOpts {
	var o applyOpts
	for _, f := range opts {
		f(&o)
	}
	return o
}

// kindOf reads only the kind of the change out of the bytes, to route it; the verification is the apply's own.
func kindOf(env GateEnvelope) string {
	f, err := change.Parse(env.Canonical)
	if err != nil {
		return ""
	}
	return f.Kind
}

// PendingChange is an approved gate_setting or shard_activation change offered to the gateway.
type PendingChange struct {
	ID       string
	Envelope GateEnvelope
}

// ApplierSource is the gateway's side of the business database.
type ApplierSource interface {
	// Pending lists the changes offered to the gateway, oldest first.
	Pending(ctx context.Context) ([]PendingChange, error)
	// Mark records that the gateway handed the change on (applied) or refused it (reason). It reports whether the change was still markable.
	Mark(ctx context.Context, id string, applied bool, reason string) (bool, error)
}

// ApplyForwarder sends an envelope to the cosigners.
type ApplyForwarder interface {
	Forward(ctx context.Context, key string, payload []byte) error
}

// PGSource is the ApplierSource of a business database pool connected as qv_gateway.
type PGSource struct{ Pool *pgxpool.Pool }

func (s PGSource) Pending(ctx context.Context) ([]PendingChange, error) {
	var out []PendingChange
	// the gate settings by expiry as before; the shard records in the order of their VERSION (the zone applies them in sequence: a record is not offered behind one that expires later and carries a higher version)
	for _, q := range []string{`SELECT id::text, canonical, approvals FROM zone_gate_changes ORDER BY expires_at, id LIMIT 20`,
		`SELECT id::text, canonical, approvals FROM zone_shard_changes ORDER BY version, expires_at, id LIMIT 20`} {
		rows, err := s.Pool.Query(ctx, q)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var p PendingChange
			var ap []byte
			if err := rows.Scan(&p.ID, &p.Envelope.Canonical, &ap); err != nil {
				rows.Close()
				return nil, err
			}
			if err := json.Unmarshal(ap, &p.Envelope.Approvals); err != nil {
				p.Envelope.Approvals = nil // unparseable approvals verify nothing: the apply refuses it
			}
			out = append(out, p)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (s PGSource) Mark(ctx context.Context, id string, applied bool, reason string) (bool, error) {
	var r *string
	if !applied {
		r = &reason
	}
	var ok bool
	// each function marks only its own kind and answers false for another: a gate setting change, then a shard record
	if err := s.Pool.QueryRow(ctx, `SELECT zone_gate_change_mark($1::uuid, $2, $3)`, id, applied, r).Scan(&ok); err != nil || ok {
		return ok, err
	}
	err := s.Pool.QueryRow(ctx, `SELECT zone_shard_change_mark($1::uuid, $2, $3)`, id, applied, r).Scan(&ok)
	return ok, err
}

// KafkaForwarder writes to ApplyTopic through a publisher with a Publish method like outbox.KafkaPublisher's.
type KafkaForwarder struct {
	Publish func(ctx context.Context, topic, key string, payload []byte) error
}

func (k KafkaForwarder) Forward(ctx context.Context, key string, payload []byte) error {
	return k.Publish(ctx, ApplyTopic, key, payload)
}

// RecordGateRefusal writes the zone's audit event of a refused change envelope to the guard database's audit chain.
func (g *Guard) RecordGateRefusal(ctx context.Context, actor, changeID, reason string) error {
	tx, err := g.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(context.WithoutCancel(ctx))
	pj, _ := json.Marshal(map[string]any{"change_id": changeID, "reason": reason})
	if _, err := audit.AppendTx(ctx, tx, domain.AuditEvent{Actor: actor, Type: EventGateChangeRefused, Payload: pj}, ""); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// EventGateChangeRefused is the audit event of a refused change envelope.
const EventGateChangeRefused = "gate.change_refused"

// ApplyPending does one round of the gateway's applier. It returns how many changes it handed to the zone. One change's trouble does not stop the others: a
// transient failure (the database, the forward) is logged and that change is tried again next round, and the round goes on (only the next version can apply, so a
// change that has to wait for its predecessor is refused or applied in turn, never out of order); the first such error is returned at the end.
func ApplyPending(ctx context.Context, src ApplierSource, g *Guard, cfg *Config, fwd ApplyForwarder, now time.Time, log *slog.Logger, opts ...ApplyOption) (int, error) {
	o := applyOptions(opts)
	pending, err := src.Pending(ctx)
	if err != nil {
		return 0, err
	}
	handed := 0
	var first error
	later := func(id string, err error) {
		log.Warn("zone applier: a change could not be handled this round; it is tried again", "change", id, "error", err.Error())
		if first == nil {
			first = fmt.Errorf("change %s: %w", id, err)
		}
	}
	refuse := func(p PendingChange, reason string) error {
		if kindOf(p.Envelope) == ChangeKindShardActivation {
			slog.Error("ALERT shard record refused by the zone: it is recorded and not retried", "change", p.ID, "reason", reason)
			if rerr := g.RecordShardRefusal(ctx, "gateway", p.ID, reason); rerr != nil {
				return rerr
			}
			_, merr := src.Mark(ctx, p.ID, false, reason)
			return merr
		}
		slog.Error("ALERT gate setting change refused by the zone: it is recorded and not retried", "change", p.ID, "reason", reason)
		if rerr := g.RecordGateRefusal(ctx, "gateway", p.ID, reason); rerr != nil {
			return rerr
		}
		_, merr := src.Mark(ctx, p.ID, false, reason)
		return merr
	}
	for _, p := range pending {
		if k := kindOf(p.Envelope); k == ChangeKindBTCWriteoff || k == ChangeKindParkedRelease { // verified by their own verifiers, never applied in the zone nor forwarded
			continue
		}
		// What the cosigners could not take is refused before the gateway holds it: an envelope too large to forward would leave the gateway on a version the
		// cosigners can never get.
		payload, merr := json.Marshal(p.Envelope)
		if merr == nil && len(payload) > MaxApplyMessage {
			if err := refuse(p, fmt.Sprintf("the change envelope is %d bytes, more than the %d the zone forwards", len(payload), MaxApplyMessage)); err != nil {
				later(p.ID, err)
			}
			continue
		}
		if merr != nil {
			later(p.ID, merr)
			continue
		}
		isShard := kindOf(p.Envelope) == ChangeKindShardActivation
		var err error
		if isShard {
			err = g.ApplyShardEnvelope(ctx, cfg, p.Envelope, now, "gateway", o.keyset)
			if err == nil && o.onShardApplied != nil {
				o.onShardApplied(ctx) // the gateway opens the new signers before it hands the record on
			}
		} else {
			err = g.ApplyGateEnvelope(ctx, cfg, p.Envelope, now, "gateway")
		}
		switch {
		case err == nil:
			// applied here (or already: that is decided before the window, so a retry after the window is not refused): hand it to the cosigners, then mark.
			// A failure before the marker repeats the whole step next round (idempotent).
			if ferr := fwd.Forward(ctx, p.ID, payload); ferr != nil {
				later(p.ID, fmt.Errorf("forward to the cosigners: %w", ferr))
				continue
			}
			if _, merr := src.Mark(ctx, p.ID, true, ""); merr != nil {
				later(p.ID, merr)
				continue
			}
			handed++
		case errors.Is(err, ErrGateChangeRefused) || errors.Is(err, ErrGateConfigDependent) || errors.Is(err, ErrShardRefused) || errors.Is(err, ErrShardConfigDependent) || errors.Is(err, ErrShardKeysetMismatch):
			reason := strings.TrimPrefix(strings.TrimPrefix(err.Error(), ErrGateChangeRefused.Error()+": "), ErrShardRefused.Error()+": ")
			if rerr := refuse(p, reason); rerr != nil {
				later(p.ID, rerr)
			}
		default:
			if isShard { // a party that cannot be asked, the database, the forward: the record waits, and an operator is told once per distinct trouble
				if v, ok := gapAlerted.Load("gateway/shard-transient/" + p.ID); !ok || v != err.Error() {
					gapAlerted.Store("gateway/shard-transient/"+p.ID, err.Error())
					log.Error("ALERT shard record not applied yet: the gateway could not finish the checks (a party that cannot be asked, a signer that cannot be opened); trying again every round", "change", p.ID, "error", err.Error())
				}
			}
			later(p.ID, err) // transient
		}
	}
	return handed, first
}

// RunApplier runs ApplyPending every interval until ctx ends.
func RunApplier(ctx context.Context, src ApplierSource, g *Guard, cfg *Config, fwd ApplyForwarder, every time.Duration, log *slog.Logger, opts ...ApplyOption) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		if _, err := ApplyPending(ctx, src, g, cfg, fwd, time.Now(), log, opts...); err != nil && ctx.Err() == nil {
			log.Warn("zone applier: a round failed; it tries again", "error", err.Error())
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

var gapAlerted sync.Map // cosigner name -> the last gap alerted, so a wait is one ALERT, not one per retry

// ConsumeApply handles one message of ApplyTopic at a cosigner: verify and apply, or record the refusal. It reports whether the message is done with (applied,
// stale or refused: move on) or must be tried again (a transient error).
func ConsumeApply(ctx context.Context, g *Guard, cfg *Config, actor string, value []byte, now time.Time, log *slog.Logger, opts ...ApplyOption) (done bool) {
	o := applyOptions(opts)
	if len(value) > MaxApplyMessage {
		log.Error("ALERT gate change envelope too large; dropped", "bytes", len(value))
		return true
	}
	var env GateEnvelope
	if err := strictJSON(value, &env); err != nil {
		log.Error("ALERT a message on the apply topic is not a change envelope; dropped", "error", err.Error())
		return true
	}
	if kindOf(env) == ChangeKindShardActivation {
		return consumeShard(ctx, g, cfg, actor, env, now, log, o)
	}
	err := g.ApplyForwardedGateEnvelope(ctx, cfg, env, now, actor) // the approval window bound the gateway's first apply, not this one
	switch {
	case err == nil:
		return true
	case errors.Is(err, ErrGateVersionStale):
		log.Info("gate change already in the zone; skipped", "error", err.Error())
		return true
	case errors.Is(err, ErrGateConfigDependent):
		// this cosigner's own configuration does not take the change yet (a partition or asset it does not have, no change_org, a broken setting): not a verdict on the
		// change. Wait without committing the message, with one ALERT, until the configuration has caught up.
		if v, ok := gapAlerted.Load(actor + "/config"); !ok || v != err.Error() {
			gapAlerted.Store(actor+"/config", err.Error())
			log.Error("ALERT gate setting change does not fit this cosigner's configuration: waiting, not dropping it; fix the cosigner's config and restart it", "error", err.Error())
		}
		return false
	case errors.Is(err, ErrGateVersionGap):
		// ahead of this cosigner: an earlier version is missing. Wait for it (the topic is in order, so it can only have been skipped, refused or applied from a file); one
		// ALERT per version, then a quiet retry.
		if v, ok := gapAlerted.Load(actor); !ok || v != err.Error() {
			gapAlerted.Store(actor, err.Error())
			log.Error("ALERT gate setting change is ahead of this cosigner: an earlier version is missing; waiting for it (apply it with qv-approvers gate-apply, docs/runbooks/gate-setting.md)", "error", err.Error())
		}
		return false
	case errors.Is(err, ErrGateChangeRefused):
		id := "unknown"
		if f, perr := changeID(env); perr == nil {
			id = f
		}
		reason := strings.TrimPrefix(err.Error(), ErrGateChangeRefused.Error()+": ")
		log.Error("ALERT gate setting change refused by this cosigner; not retried", "change", id, "reason", reason)
		if rerr := g.RecordGateRefusal(ctx, actor, id, reason); rerr != nil {
			log.Warn("the refusal could not be audited", "error", rerr.Error())
			return false
		}
		return true
	}
	log.Warn("gate change could not be applied yet; trying again", "error", err.Error())
	return false
}

// consumeShard is ConsumeApply for a shard record: verify and apply, or record the refusal; a version ahead waits (an earlier record is missing), a configuration that does not take the
// record yet waits with one ALERT; the record already held is skipped.
func consumeShard(ctx context.Context, g *Guard, cfg *Config, actor string, env GateEnvelope, now time.Time, log *slog.Logger, o applyOpts) bool {
	err := g.ApplyForwardedShardEnvelope(ctx, cfg, env, now, actor)
	switch {
	case err == nil:
		if o.onShardApplied != nil {
			o.onShardApplied(ctx)
		}
		return true
	case errors.Is(err, ErrShardStale):
		log.Info("shard record already in the zone; skipped", "error", err.Error())
		if o.onShardApplied != nil {
			o.onShardApplied(ctx)
		}
		return true
	case errors.Is(err, ErrShardConfigDependent):
		if v, ok := gapAlerted.Load(actor + "/shard-config"); !ok || v != err.Error() {
			gapAlerted.Store(actor+"/shard-config", err.Error())
			log.Error("ALERT shard record does not fit this cosigner's configuration: waiting, not dropping it; fix the cosigner's config and restart it", "error", err.Error())
		}
		return false
	case errors.Is(err, ErrShardGap):
		if v, ok := gapAlerted.Load(actor + "/shard"); !ok || v != err.Error() {
			gapAlerted.Store(actor+"/shard", err.Error())
			log.Error("ALERT shard record is ahead of this cosigner: an earlier record is missing; waiting for it", "error", err.Error())
		}
		return false
	case errors.Is(err, ErrShardApproversLagging):
		// an approver the record names is not in this cosigner's approver log yet (an enrolment still on its way): wait and try again, as a withdrawal waits for a lagging approver
		if v, ok := gapAlerted.Load(actor + "/shard-approvers"); !ok || v != err.Error() {
			gapAlerted.Store(actor+"/shard-approvers", err.Error())
			log.Error("ALERT shard record names an approver this cosigner does not know yet: waiting for its approver log to catch up, not refusing the record", "error", err.Error())
		}
		return false
	case errors.Is(err, ErrShardRefused):
		id := "unknown"
		if f, perr := changeID(env); perr == nil {
			id = f
		}
		reason := strings.TrimPrefix(err.Error(), ErrShardRefused.Error()+": ")
		log.Error("ALERT shard record refused by this cosigner; not retried", "change", id, "reason", reason)
		if rerr := g.RecordShardRefusal(ctx, actor, id, reason); rerr != nil {
			log.Warn("the refusal could not be audited", "error", rerr.Error())
			return false
		}
		return true
	}
	log.Warn("shard record could not be applied yet; trying again", "error", err.Error())
	return false
}

// changeID reads only the id of the change out of the bytes, for a log line; nothing else of it is trusted.
func changeID(env GateEnvelope) (string, error) {
	f, err := change.Parse(env.Canonical)
	return f.ID, err
}

// RunApplyConsumer reads ApplyTopic as the cosigner `name` (its own consumer group, from the start of the topic so a new cosigner catches up in order) until
// ctx ends. A message is committed once it is done; a transient failure repeats it with a back-off.
func RunApplyConsumer(ctx context.Context, g *Guard, cfg *Config, brokers []string, kopts []kgo.Opt, name string, log *slog.Logger, opts ...ApplyOption) error {
	cl, err := kgo.NewClient(append([]kgo.Opt{kgo.SeedBrokers(brokers...), kgo.ConsumerGroup("qv-zone-apply-" + name), kgo.ConsumeTopics(ApplyTopic),
		kgo.ConsumeResetOffset(kgo.NewOffset().AtStart()), kgo.DisableAutoCommit(), kgo.FetchMaxBytes(2 * MaxApplyMessage)}, kopts...)...)
	if err != nil {
		return err
	}
	defer cl.Close()
	wait := time.Second
	for ctx.Err() == nil {
		fetches := cl.PollFetches(ctx)
		if ctx.Err() != nil {
			return nil
		}
		fetches.EachError(func(topic string, p int32, err error) {
			log.Warn("zone apply fetch failed", "topic", topic, "partition", p, "error", err.Error())
		})
		var stop bool
		fetches.EachRecord(func(r *kgo.Record) {
			for !stop {
				if ConsumeApply(ctx, g, cfg, name, r.Value, time.Now(), log, opts...) {
					if err := cl.CommitRecords(ctx, r); err != nil && ctx.Err() == nil {
						log.Warn("zone apply: offset not committed", "error", err.Error())
					}
					wait = time.Second
					return
				}
				select {
				case <-ctx.Done():
					stop = true
				case <-time.After(wait):
				}
				if wait < 30*time.Second {
					wait *= 2
				}
			}
		})
	}
	return nil
}
