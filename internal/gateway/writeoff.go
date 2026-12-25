package gateway

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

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

// zoneChange is what differs between the change kinds the zone verifies at the signature level and signs a verdict for, but never applies: btc_writeoff
// (VW2) and parked_release (PC1). Everything else (the envelope checks, the operators' rule, the audit record, the signed mark) is one code path.
type zoneChange struct {
	kind     string
	noun     string // in texts: "write-off", "parked release"
	stream   string // the operators' retired_after bound (approvers.go)
	refused  error  // wrapped by a refusal on the merits
	verified string // the zone's audit events
	refusedE string
	prior    string // the SQL that reads the last verdict (its types are literals, so a partial index matches)
	view     string // the business database's view of the approved, unmarked changes of the kind
	mark     string // the business database's function that stores the verdict
	prefix   string // the verdict's prefix (change.Verdict.Prefix)
	// payload parses the payload strictly and returns its requester and the action the verdict signs ("" for a write-off).
	payload func(p []byte) (requestedBy, action string, err error)
}

var zoneWriteoff = zoneChange{kind: ChangeKindBTCWriteoff, noun: "write-off", stream: StreamWriteoff, refused: ErrWriteoffRefused,
	verified: EventWriteoffVerified, refusedE: EventWriteoffRefused,
	prior: `SELECT type, payload->>'verified_at', ARRAY(SELECT jsonb_array_elements_text(COALESCE(payload->'operator_identities', '[]'::jsonb)))
		FROM audit_log WHERE type IN ('writeoff.verified', 'writeoff.refused') AND payload->>'change_id' = $1 AND payload->>'change_hash' = $2
		ORDER BY seq DESC LIMIT 1`,
	view: "zone_writeoff_changes", mark: "zone_writeoff_mark",
	payload: func(p []byte) (string, string, error) {
		w, err := change.ParseBTCWriteoff(p)
		return w.RequestedBy, "", err
	},
}

// openZoneChange parses the bytes and checks what needs no operator. It returns the action the payload names ("" for a write-off).
func (c *Config) openZoneChange(k zoneChange, env GateEnvelope) (change.Fields, string, error) {
	if c.ChangeOrg == "" {
		return change.Fields{}, "", errors.New("the zone's config has no change_org: change envelopes are off")
	}
	f, err := change.Parse(env.Canonical)
	if err != nil {
		return f, "", err
	}
	if f.Kind != k.kind {
		return f, "", fmt.Errorf("the change is of kind %q, not %s", f.Kind, k.kind)
	}
	if f.Org != c.ChangeOrg {
		return f, "", fmt.Errorf("the change is of org %q, not this zone's", f.Org)
	}
	if err := ValidIdentity(f.RequestedBy); err != nil {
		return f, "", fmt.Errorf("requested_by: %w", err)
	}
	if !f.ExpiresAt.After(f.CreatedAt) {
		return f, "", errors.New("the change expires before it was created")
	}
	if f.ExpiresAt.Sub(f.CreatedAt) > MaxChangeWindow {
		return f, "", fmt.Errorf("the approval window is longer than %s", MaxChangeWindow)
	}
	by, action, err := k.payload(f.Payload)
	if err != nil {
		return f, action, fmt.Errorf("payload: %w", err)
	}
	if by != f.RequestedBy {
		return f, action, fmt.Errorf("the payload names requester %q, the change %q", by, f.RequestedBy)
	}
	return f, action, nil
}

// VerifyWriteoff checks a btc_writeoff envelope at now. It returns the hash of the bytes and the operators counted, or an error that wraps
// ErrWriteoffRefused.
func (c *Config) VerifyWriteoff(env GateEnvelope, now time.Time) ([]byte, []string, error) {
	hash, ops, _, err := c.verifyZoneChange(zoneWriteoff, env, now)
	return hash, ops, err
}

// verifyZoneChange checks an envelope of a zone-verified kind at now: the hash of the bytes, the operators counted and the payload's action, or an error
// that wraps the kind's refusal.
func (c *Config) verifyZoneChange(k zoneChange, env GateEnvelope, now time.Time) ([]byte, []string, string, error) {
	hash := sha256.Sum256(env.Canonical)
	action := ""
	refuse := func(format string, a ...any) ([]byte, []string, string, error) {
		return hash[:], nil, action, fmt.Errorf("%w: %s", k.refused, fmt.Sprintf(format, a...))
	}
	f, act, err := c.openZoneChange(k, env)
	action = act
	if err != nil {
		return refuse("%s", err.Error())
	}
	if now.After(f.ExpiresAt) {
		return refuse("the approval window ended at %s", f.ExpiresAt.UTC().Format(time.RFC3339))
	}
	if c.Operators == nil {
		return refuse("the zone's config has no operators section: %ss cannot be verified", k.noun)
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
	// A retired operator counts only for a change created at or before its retired_after.writeoff, and only while the zone's own clock is not past it
	// either (VW1-fix3 P3-2): the later of the two is the bound's sequence, so a backdated created_at cannot stretch the window.
	ops, err := c.Operators.VerifyHash(hash[:], sigs, VerifyOptions{RequestedBy: f.RequestedBy, Stream: k.stream, Seq: max(f.CreatedAt.Unix(), now.Unix())})
	if err != nil {
		return refuse("%s", err.Error())
	}
	if len(ops) < 2 {
		return refuse("%d valid signatures of distinct configured operators, a %s needs at least 2", len(ops), k.noun)
	}
	return hash[:], ops, action, nil
}

// VerdictSigner is the zone's verdict key (VW1-fix2a): it signs every verdict, verified or refused, so the core can tell the zone's word from a row
// written without it.
type VerdictSigner struct {
	Kid string
	Key ed25519.PrivateKey
}

// Fingerprint is the verdict public key's fingerprint, as the core logs and exports it (change.VerdictKey.Fingerprint).
func (v *VerdictSigner) Fingerprint() string {
	return change.VerdictKey{Kid: v.Kid, Key: v.Key.Public().(ed25519.PublicKey)}.Fingerprint()
}

// LoadVerdictKey reads the verdict key the config names. The key must be one of its own: not an operator's or an approver's key.
func LoadVerdictKey(cfg *Config) (*VerdictSigner, error) {
	if cfg.WriteoffVerdict == nil {
		return nil, nil
	}
	fi, err := os.Stat(cfg.WriteoffVerdict.PrivateKeyFile)
	if err != nil {
		return nil, fmt.Errorf("gateway: writeoff_verdict_key: %w", err)
	}
	// Like the HSM PIN file: no world bit and no group write bit. Group READ is allowed on purpose (0440, 0640): the chart mounts the Secret 0440 with
	// the pod's fsGroup as its group, and refusing it would refuse every chart deployment. The e2e and kind keys are 0600. (VW1b d)
	if m := fi.Mode().Perm(); m&0o027 != 0 {
		return nil, fmt.Errorf("gateway: writeoff_verdict_key: %s has mode %04o: refused (a group write bit or any world bit); use 0600 or 0440", cfg.WriteoffVerdict.PrivateKeyFile, m)
	}
	b, err := os.ReadFile(cfg.WriteoffVerdict.PrivateKeyFile)
	if err != nil {
		return nil, fmt.Errorf("gateway: writeoff_verdict_key: %w", err)
	}
	key, err := change.ParseVerdictPrivateKey(b)
	if err != nil {
		return nil, fmt.Errorf("gateway: writeoff_verdict_key: %w", err)
	}
	pub := key.Public().(ed25519.PublicKey)
	if cfg.Operators != nil {
		for name, k := range cfg.Operators.Keys {
			if bytes.Equal(k, pub) {
				return nil, fmt.Errorf("gateway: writeoff_verdict_key: it is operator %q's key: the verdict key is used for nothing else", name)
			}
		}
	}
	for name, a := range cfg.Approvers {
		if bytes.Equal(a.Key, pub) {
			return nil, fmt.Errorf("gateway: writeoff_verdict_key: it is approver %q's key: the verdict key is used for nothing else", name)
		}
	}
	return &VerdictSigner{Kid: cfg.WriteoffVerdict.Kid, Key: key}, nil
}

// identities are the counted operators' identities, sorted.
func (c *Config) identities(ops []string) []string {
	out := make([]string, 0, len(ops))
	for _, o := range ops {
		out = append(out, c.Operators.identityOf(o))
	}
	sort.Strings(out)
	return out
}

// PendingWriteoffs lists the approved btc_writeoff changes the zone has not marked yet, oldest first.
func (s PGSource) PendingWriteoffs(ctx context.Context) ([]PendingChange, error) {
	return s.pendingZone(ctx, zoneWriteoff)
}

// pendingZone lists the approved changes of a zone-verified kind the zone has not marked yet, oldest first (the kind's view).
func (s PGSource) pendingZone(ctx context.Context, k zoneChange) ([]PendingChange, error) {
	rows, err := s.Pool.Query(ctx, `SELECT id::text, canonical, approvals FROM `+k.view+` ORDER BY expires_at, id LIMIT 20`)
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

// WriteoffMark is the zone's verdict as it is stored on the change: the decision, the refusal's reason, and the signed part (time, operator identities,
// kid, signature).
type WriteoffMark struct {
	OK         bool
	Reason     string
	VerifiedAt time.Time
	Operators  []string
	Kid        string
	Signature  []byte
}

// MarkWriteoff records the zone's verdict on the change (zone_writeoff_mark). It reports whether the change was still markable.
func (s PGSource) MarkWriteoff(ctx context.Context, id string, m WriteoffMark) (bool, error) {
	return s.markZone(ctx, zoneWriteoff, id, m)
}

// markZone records the zone's verdict on a change of a zone-verified kind (the kind's mark function).
func (s PGSource) markZone(ctx context.Context, k zoneChange, id string, m WriteoffMark) (bool, error) {
	var r *string
	if !m.OK {
		r = &m.Reason
	}
	ops := m.Operators
	if ops == nil {
		ops = []string{}
	}
	var marked bool
	err := s.Pool.QueryRow(ctx, `SELECT `+k.mark+`($1::uuid, $2, $3, $4, $5, $6, $7)`, id, m.OK, r, m.VerifiedAt, ops, m.Kid, m.Signature).Scan(&marked)
	return marked, err
}

// WriteoffSource is the gateway's side of the business database for write-offs.
type WriteoffSource interface {
	PendingWriteoffs(ctx context.Context) ([]PendingChange, error)
	MarkWriteoff(ctx context.Context, id string, m WriteoffMark) (bool, error)
}

// RecordWriteoffVerdict appends the zone's verdict to the guard database's audit chain: the change, its hash, the operators counted or the reason, the
// verify time and the verdict key's kid (never the signature).
func (g *Guard) RecordWriteoffVerdict(ctx context.Context, changeID string, hash []byte, operators, identities []string, reason string, at time.Time, kid string) error {
	return g.recordZoneVerdict(ctx, zoneWriteoff, changeID, hash, operators, identities, reason, at, kid)
}

func (g *Guard) recordZoneVerdict(ctx context.Context, k zoneChange, changeID string, hash []byte, operators, identities []string, reason string, at time.Time, kid string) error {
	typ := k.verified
	p := map[string]any{"change_id": changeID, "change_hash": hex.EncodeToString(hash), "kind": k.kind, "verified_at": at.UTC().Format(time.RFC3339), "kid": kid}
	if reason != "" {
		typ = k.refusedE
		p["reason"] = reason
	} else {
		p["operators"] = operators
		p["operator_identities"] = identities // what the signed verdict names (VW1b c): a later re-mark signs these, not a recount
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

// PriorVerdict is the last verdict this zone recorded for a change with a given hash.
type PriorVerdict struct {
	OK         bool
	At         time.Time
	Identities []string // the operator identities the verdict named (verified only); nil when the record predates them (VW1b c)
}

// PriorWriteoffVerdict is the last verdict this zone recorded for the change with this hash, or nil. The lookup runs for every pending change every round:
// the partial index audit_log_writeoff_verdict (store.sql) keeps it off the whole chain.
func (g *Guard) PriorWriteoffVerdict(ctx context.Context, changeID string, hash []byte) (*PriorVerdict, error) {
	return g.priorZoneVerdict(ctx, zoneWriteoff, changeID, hash)
}

func (g *Guard) priorZoneVerdict(ctx context.Context, k zoneChange, changeID string, hash []byte) (*PriorVerdict, error) {
	var typ, ts string
	var ids []string
	// the types are literals in k.prior, not parameters, so a generic plan still matches the kind's partial index (store.sql)
	err := g.pool.QueryRow(ctx, k.prior, changeID, hex.EncodeToString(hash)).Scan(&typ, &ts, &ids)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	at, err := time.Parse(time.RFC3339, ts)
	if err != nil {
		return nil, fmt.Errorf("gateway: the recorded verdict of %s has verified_at %q: %w", changeID, ts, err)
	}
	if len(ids) == 0 {
		ids = nil
	}
	return &PriorVerdict{OK: typ == k.verified, At: at, Identities: ids}, nil
}

// VerifyPendingWriteoffs does one round: each pending write-off is verified, the verdict signed with the verdict key, recorded in the zone's audit chain,
// then marked. The record comes first, so every mark has one (a mark that fails is verified and recorded again next round). It returns how many it marked.
func VerifyPendingWriteoffs(ctx context.Context, src WriteoffSource, g *Guard, cfg *Config, signer *VerdictSigner, now time.Time, log *slog.Logger) (int, error) {
	return verifyPendingZone(ctx, zoneWriteoff, src.PendingWriteoffs, src.MarkWriteoff, g, cfg, signer, now, log)
}

// verifyPendingZone is one round of the zone's verifier for a zone-verified kind (VerifyPendingWriteoffs, VerifyPendingParked).
func verifyPendingZone(ctx context.Context, k zoneChange, pendingFn func(context.Context) ([]PendingChange, error),
	markFn func(context.Context, string, WriteoffMark) (bool, error), g *Guard, cfg *Config, signer *VerdictSigner, now time.Time, log *slog.Logger) (int, error) {
	if signer == nil {
		return 0, errors.New("no writeoff_verdict_key: the zone cannot sign its verdicts")
	}
	now = now.UTC().Truncate(time.Second) // the signed time is whole seconds
	pending, err := pendingFn(ctx)
	if err != nil {
		return 0, err
	}
	marked := 0
	var first error
	for _, p := range pending {
		hash, ops, action, verr := cfg.verifyZoneChange(k, p.Envelope, now)
		if verr == nil {
			if f, err := change.Parse(p.Envelope.Canonical); err != nil || f.ID != p.ID {
				verr = fmt.Errorf("%w: the change's bytes name another change id", k.refused)
				ops = nil
			}
		}
		reason := ""
		if verr != nil {
			if !errors.Is(verr, k.refused) {
				if first == nil {
					first = fmt.Errorf("change %s: %w", p.ID, verr)
				}
				continue
			}
			reason = strings.TrimPrefix(verr.Error(), k.refused.Error()+": ")
			log.Error("ALERT "+k.noun+" refused by the zone: it is recorded, and the core cancels it", "kind", k.kind, "change", p.ID, "reason", reason)
		}
		var ids []string
		if verr == nil {
			ids = cfg.identities(ops)
		}
		// A change this zone already recorded the same verdict for (its mark failed, or another replica's did) is marked with that record's time, and
		// not recorded again (VW1-fix3 P3-1): one record per verdict, however many rounds the mark takes. The signature is deterministic (Ed25519), so the
		// mark is the one the record describes. A different verdict (the window ended since) is recorded once more.
		// The re-mark signs what the record says (its time and its operator identities), not a recount: a config change between rounds (a rotation, a
		// retirement) must not make the mark name other operators than the audit chain does (VW1b c).
		at := now
		prev, err := g.priorZoneVerdict(ctx, k, p.ID, hash)
		if err != nil {
			if first == nil {
				first = fmt.Errorf("change %s: %w", p.ID, err)
			}
			continue
		}
		if prev != nil && prev.OK == (verr == nil) && (!prev.OK || prev.Identities != nil) {
			at = prev.At
			if prev.OK {
				ids = prev.Identities
			}
		} else if err := g.recordZoneVerdict(ctx, k, p.ID, hash, ops, ids, reason, now, signer.Kid); err != nil {
			if first == nil {
				first = fmt.Errorf("change %s: %w", p.ID, err)
			}
			continue
		}
		v := change.Verdict{Org: cfg.ChangeOrg, ChangeID: p.ID, ChangeHash: hash, OK: verr == nil, Operators: ids, VerifiedAt: at, Prefix: k.prefix, Action: action}
		ok, err := markFn(ctx, p.ID, WriteoffMark{OK: verr == nil, Reason: reason, VerifiedAt: at, Operators: ids, Kid: signer.Kid, Signature: v.Sign(signer.Key)})
		if err != nil {
			if first == nil {
				first = fmt.Errorf("change %s: %w", p.ID, err)
			}
			continue
		}
		if ok {
			marked++
			if verr == nil {
				log.Info(k.noun+" verified by the zone", "kind", k.kind, "change", p.ID, "operators", ops)
			}
		}
	}
	return marked, first
}

// RunWriteoffVerifier runs VerifyPendingWriteoffs every interval until ctx ends. It needs no Kafka: nothing is forwarded.
func RunWriteoffVerifier(ctx context.Context, src WriteoffSource, g *Guard, cfg *Config, signer *VerdictSigner, every time.Duration, log *slog.Logger) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		if _, err := VerifyPendingWriteoffs(ctx, src, g, cfg, signer, time.Now(), log); err != nil && ctx.Err() == nil {
			log.Warn("zone write-off verifier: a round failed; it tries again", "error", err.Error())
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
