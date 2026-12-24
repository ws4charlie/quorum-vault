package gateway

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/ws4charlie/quorum-vault/internal/audit"
	"github.com/ws4charlie/quorum-vault/internal/change"
	"github.com/ws4charlie/quorum-vault/internal/domain"
)

// The zone's verification of a btc_writeoff (VW2). The core books a write-off of a lost Bitcoin output only after the zone has checked the approvals at the
// signature level, independently of the core: the gateway pulls approved btc_writeoff changes from the business database (the view zone_writeoff_changes),
// checks the canonical bytes and every approval against its own operators (OperatorConfig.VerifyHash, the check of gate_setting and shard_activation), records
// its verdict in its own audit chain (writeoff.verified or writeoff.refused, with the change's hash and the operators it counted) and marks the change through
// zone_writeoff_mark. Nothing is applied in the zone and nothing goes to the cosigners: there is no zone state for a write-off.
//
// The zone's rules, on top of VerifyHash's (a passkey answers the hash as the challenge with the console's RP ID, origin and the UP and UV flags; distinct
// operator identities; a signature by the requester is refused):
//   - kind btc_writeoff, org = change_org, a valid requester, a window of at most MaxChangeWindow, the approval window still open, a payload that parses
//     strictly (change.ParseBTCWriteoff) and names the same requester as the signed header;
//   - every approver is a zone operator: an approval by anyone else refuses the change ("approver <sub> not a zone operator"), so a write-off is never
//     booked on approvals the zone did not count;
//   - at least max(min_operators, 2) distinct operators;
//   - retired operators count only for write-offs created at or before their retired_after.writeoff (unix seconds).

// ChangeKindBTCWriteoff is the change kind the zone verifies (and never applies).
const ChangeKindBTCWriteoff = change.KindBTCWriteoff

// The zone's audit events of a write-off verdict.
const (
	EventWriteoffVerified = "writeoff.verified"
	EventWriteoffRefused  = "writeoff.refused"
)

// ErrWriteoffRefused marks a refusal on the merits (final: the change is marked refused). Anything else is transient and tried again.
var ErrWriteoffRefused = errors.New("gateway: write-off refused")

// openWriteoffEnvelope parses the bytes and checks what needs no operator.
func (c *Config) openWriteoffEnvelope(env GateEnvelope) (change.Fields, change.BTCWriteoff, error) {
	var w change.BTCWriteoff
	if c.ChangeOrg == "" {
		return change.Fields{}, w, errors.New("the zone's config has no change_org: change envelopes are off")
	}
	f, err := change.Parse(env.Canonical)
	if err != nil {
		return f, w, err
	}
	if f.Kind != ChangeKindBTCWriteoff {
		return f, w, fmt.Errorf("the change is of kind %q, not %s", f.Kind, ChangeKindBTCWriteoff)
	}
	if f.Org != c.ChangeOrg {
		return f, w, fmt.Errorf("the change is of org %q, not this zone's", f.Org)
	}
	if err := ValidIdentity(f.RequestedBy); err != nil {
		return f, w, fmt.Errorf("requested_by: %w", err)
	}
	if !f.ExpiresAt.After(f.CreatedAt) {
		return f, w, errors.New("the change expires before it was created")
	}
	if f.ExpiresAt.Sub(f.CreatedAt) > MaxChangeWindow {
		return f, w, fmt.Errorf("the approval window is longer than %s", MaxChangeWindow)
	}
	if w, err = change.ParseBTCWriteoff(f.Payload); err != nil {
		return f, w, fmt.Errorf("payload: %w", err)
	}
	if w.RequestedBy != f.RequestedBy {
		return f, w, fmt.Errorf("the payload names requester %q, the change %q", w.RequestedBy, f.RequestedBy)
	}
	return f, w, nil
}

// VerifyWriteoff checks a btc_writeoff envelope at now. It returns the hash of the bytes and the operators counted, or an error that wraps
// ErrWriteoffRefused.
func (c *Config) VerifyWriteoff(env GateEnvelope, now time.Time) ([]byte, []string, error) {
	hash := sha256.Sum256(env.Canonical)
	refuse := func(format string, a ...any) ([]byte, []string, error) {
		return hash[:], nil, fmt.Errorf("%w: %s", ErrWriteoffRefused, fmt.Sprintf(format, a...))
	}
	f, _, err := c.openWriteoffEnvelope(env)
	if err != nil {
		return refuse("%s", err.Error())
	}
	if now.After(f.ExpiresAt) {
		return refuse("the approval window ended at %s", f.ExpiresAt.UTC().Format(time.RFC3339))
	}
	if c.Operators == nil {
		return refuse("the zone's config has no operators section: write-offs cannot be verified")
	}
	if len(env.Approvals) == 0 {
		return refuse("the change carries no approvals")
	}
	var sigs []OperatorSignature
	for _, a := range env.Approvals {
		names := c.Operators.namesByIdentity(a.Actor)
		if len(names) == 0 {
			return refuse("approver %s not a zone operator", a.Actor)
		}
		for _, name := range names {
			s := OperatorSignature{Operator: name, WebAuthn: a.WebAuthn}
			if len(a.Signature) > 0 {
				s.Signature = hex.EncodeToString(a.Signature)
			}
			sigs = append(sigs, s)
		}
	}
	ops, err := c.Operators.VerifyHash(hash[:], sigs, VerifyOptions{RequestedBy: f.RequestedBy, Stream: StreamWriteoff, Seq: f.CreatedAt.Unix()})
	if err != nil {
		return refuse("%s", err.Error())
	}
	if len(ops) < 2 {
		return refuse("%d valid signatures of distinct configured operators, a write-off needs at least 2", len(ops))
	}
	return hash[:], ops, nil
}

// PendingWriteoffs lists the approved btc_writeoff changes the zone has not marked yet, oldest first.
func (s PGSource) PendingWriteoffs(ctx context.Context) ([]PendingChange, error) {
	rows, err := s.Pool.Query(ctx, `SELECT id::text, canonical, approvals FROM zone_writeoff_changes ORDER BY expires_at, id LIMIT 20`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PendingChange
	for rows.Next() {
		var p PendingChange
		var ap []byte
		if err := rows.Scan(&p.ID, &p.Envelope.Canonical, &ap); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(ap, &p.Envelope.Approvals); err != nil {
			p.Envelope.Approvals = nil // unparseable approvals verify nothing: the verdict is a refusal
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// MarkWriteoff records the zone's verdict on the change (zone_writeoff_mark). It reports whether the change was still markable.
func (s PGSource) MarkWriteoff(ctx context.Context, id string, ok bool, reason string) (bool, error) {
	var r *string
	if !ok {
		r = &reason
	}
	var marked bool
	err := s.Pool.QueryRow(ctx, `SELECT zone_writeoff_mark($1::uuid, $2, $3)`, id, ok, r).Scan(&marked)
	return marked, err
}

// WriteoffSource is the gateway's side of the business database for write-offs.
type WriteoffSource interface {
	PendingWriteoffs(ctx context.Context) ([]PendingChange, error)
	MarkWriteoff(ctx context.Context, id string, ok bool, reason string) (bool, error)
}

// RecordWriteoffVerdict appends the zone's verdict to the guard database's audit chain: the change, its hash, the operators counted or the reason.
func (g *Guard) RecordWriteoffVerdict(ctx context.Context, changeID string, hash []byte, operators []string, reason string) error {
	typ := EventWriteoffVerified
	p := map[string]any{"change_id": changeID, "change_hash": hex.EncodeToString(hash), "kind": ChangeKindBTCWriteoff}
	if reason != "" {
		typ = EventWriteoffRefused
		p["reason"] = reason
	} else {
		p["operators"] = operators
	}
	pj, err := json.Marshal(p)
	if err != nil {
		return err
	}
	tx, err := g.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(context.WithoutCancel(ctx))
	if _, err := audit.AppendTx(ctx, tx, domain.AuditEvent{Actor: "qv-gateway", Type: typ, Payload: pj}, ""); err != nil {
		return fmt.Errorf("gateway: audit %s: %w", typ, err)
	}
	return tx.Commit(ctx)
}

// VerifyPendingWriteoffs does one round: each pending write-off is verified, the verdict recorded in the zone's audit chain, then marked. The record comes
// first, so every mark has one (a mark that fails is verified and recorded again next round). It returns how many it marked.
func VerifyPendingWriteoffs(ctx context.Context, src WriteoffSource, g *Guard, cfg *Config, now time.Time, log *slog.Logger) (int, error) {
	pending, err := src.PendingWriteoffs(ctx)
	if err != nil {
		return 0, err
	}
	marked := 0
	var first error
	for _, p := range pending {
		hash, ops, verr := cfg.VerifyWriteoff(p.Envelope, now)
		reason := ""
		if verr != nil {
			if !errors.Is(verr, ErrWriteoffRefused) {
				if first == nil {
					first = fmt.Errorf("change %s: %w", p.ID, verr)
				}
				continue
			}
			reason = strings.TrimPrefix(verr.Error(), ErrWriteoffRefused.Error()+": ")
			log.Error("ALERT btc write-off refused by the zone: it is recorded, and the core cancels it", "change", p.ID, "reason", reason)
		}
		if err := g.RecordWriteoffVerdict(ctx, p.ID, hash, ops, reason); err != nil {
			if first == nil {
				first = fmt.Errorf("change %s: %w", p.ID, err)
			}
			continue
		}
		ok, err := src.MarkWriteoff(ctx, p.ID, verr == nil, reason)
		if err != nil {
			if first == nil {
				first = fmt.Errorf("change %s: %w", p.ID, err)
			}
			continue
		}
		if ok {
			marked++
			if verr == nil {
				log.Info("btc write-off verified by the zone", "change", p.ID, "operators", ops)
			}
		}
	}
	return marked, first
}

// RunWriteoffVerifier runs VerifyPendingWriteoffs every interval until ctx ends. It needs no Kafka: nothing is forwarded.
func RunWriteoffVerifier(ctx context.Context, src WriteoffSource, g *Guard, cfg *Config, every time.Duration, log *slog.Logger) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		if _, err := VerifyPendingWriteoffs(ctx, src, g, cfg, time.Now(), log); err != nil && ctx.Err() == nil {
			log.Warn("zone write-off verifier: a round failed; it tries again", "error", err.Error())
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
