package gateway

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"time"

	"github.com/ws4charlie/quorum-vault/internal/audit"
	"github.com/ws4charlie/quorum-vault/internal/change"
	"github.com/ws4charlie/quorum-vault/internal/domain"
	"github.com/ws4charlie/quorum-vault/internal/webauthn"
)

// A Gate setting can arrive as a CHANGE ENVELOPE (V9): the console's change request of kind gate_setting, in the bytes the approvers signed (internal/change,
// "qv-change-v1"), with the operators' approvals. The zone does not trust the business side for any of it. At every apply and at every read of the log, the
// gateway and every cosigner themselves:
//
//   - parse the bytes (one canonical v1 statement, kind gate_setting, org = this zone's change_org, a requester that is a valid identity, a payload that is
//     exactly {"version", "setting"}),
//   - map each approval's actor (the identity provider's sub) to the operator with that identity, and verify the approvals over the SHA-256 of the bytes
//     (OperatorConfig.VerifyHash: an Ed25519 operator signs the hash, a passkey operator answers it as the challenge) with min_operators distinct operator
//     identities, none of them the requester, who is inside the signed bytes,
//   - at apply only: the approval window has not ended (now <= expires_at), the version is the next one, and the zone's own rules for a setting hold.
//
// Both forms (this one and the Ed25519 version files of qv-approvers gate-apply) fold into one version sequence.

// EnvelopeApproval is one approval of a change: the actor and the proof (an Ed25519 signature of the hash or a WebAuthn assertion over it). Other fields the
// core stores with an approval (time, scheme) are ignored.
type EnvelopeApproval struct {
	Actor     string              `json:"actor"`
	Signature []byte              `json:"signature,omitempty"`
	WebAuthn  *webauthn.Assertion `json:"webauthn,omitempty"`
}

// GateEnvelope is the proof of a gate_setting change.
type GateEnvelope struct {
	Canonical []byte             `json:"canonical"` // the change's canonical bytes, base64 in JSON
	Approvals []EnvelopeApproval `json:"approvals"`
}

// ErrGateChangeRefused marks a refusal of a change envelope on its merits (it does not verify, expired, not the next version, a setting the zone refuses): the
// decision is final for this envelope and is never retried. Anything else an apply returns (a database error) is transient.
var ErrGateChangeRefused = errors.New("gateway: gate change refused")

// ErrGateVersionStale is the refusal of an envelope whose version the zone already holds or passed: not a fault (a replay of a topic, a version applied
// by file), only not applied.
var ErrGateVersionStale = errors.New("gateway: gate change is not newer than the zone's setting")

// ErrGateVersionGap is the answer to an envelope that is ahead of the zone: its version is above the next one, so a version between is missing here. It is not
// final: a cosigner waits (and raises an ALERT once) because the missing version may arrive from the topic or be applied from a file; the gateway, which has no
// topic to wait on, refuses it.
var ErrGateVersionGap = errors.New("gateway: gate change is ahead of the zone's setting: an earlier version is missing")

// ErrGateConfigDependent marks a refusal that depends on this checker's own configuration (a wallet's partition or an asset it does not have, no change_org, a
// broken setting in its log), not on the change: a cosigner whose config is behind does not drop the message, it waits (one ALERT) until its config has caught up.
// The gateway, which has no later message to wait for, treats it as a refusal.
var ErrGateConfigDependent = errors.New("gateway: gate change depends on this checker's configuration")

// MaxChangeWindow is the longest approval window the zone accepts: expires_at - created_at.
const MaxChangeWindow = 7 * 24 * time.Hour

// ChangeKindGateSetting is the kind of the console's change request that carries a Gate setting.
const ChangeKindGateSetting = "gate_setting"

// GatePayload is the payload of a gate_setting change: the whole next setting and its version.
type GatePayload struct {
	Version int64           `json:"version"`
	Setting GateSettingFile `json:"setting"`
}

// open parses the bytes and checks what needs no operator: the statement, kind, org, requester and payload. It returns the change they say.
func (c *Config) openGateEnvelope(env GateEnvelope) (GateChange, change.Fields, error) {
	var zero GateChange
	if c.ChangeOrg == "" {
		return zero, change.Fields{}, fmt.Errorf("%w: the zone's config has no change_org: change envelopes are off", ErrGateConfigDependent)
	}
	f, err := change.Parse(env.Canonical)
	if err != nil {
		return zero, f, err
	}
	if f.Kind != ChangeKindGateSetting {
		return zero, f, fmt.Errorf("the change is of kind %q, not %s", f.Kind, ChangeKindGateSetting)
	}
	if f.Org != c.ChangeOrg {
		return zero, f, fmt.Errorf("the change is of org %q, not this zone's", f.Org)
	}
	if err := ValidIdentity(f.RequestedBy); err != nil {
		return zero, f, fmt.Errorf("requested_by: %w", err)
	}
	if !f.ExpiresAt.After(f.CreatedAt) {
		return zero, f, errors.New("the change expires before it was created")
	}
	if f.ExpiresAt.Sub(f.CreatedAt) > MaxChangeWindow {
		return zero, f, fmt.Errorf("the approval window is longer than %s", MaxChangeWindow)
	}
	var p GatePayload
	if err := strictJSON(f.Payload, &p); err != nil {
		return zero, f, fmt.Errorf("payload: %w", err)
	}
	return GateChange{Version: p.Version, SignedAt: f.CreatedAt.Unix(), Setting: p.Setting}, f, nil
}

func strictJSON(b []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("data after the JSON value")
	}
	return nil
}

// verifyGateEnvelope counts the operators whose approvals verify over the bytes' hash. The requester (inside the bytes) never counts: an approval by the
// requester's identity is refused.
func (c *Config) verifyGateEnvelope(env GateEnvelope, ch GateChange, f change.Fields) ([]string, error) {
	if c.Operators == nil {
		return nil, errors.New("the zone's config has no operators section: the gate setting cannot be approved")
	}
	hash := sha256.Sum256(env.Canonical)
	var sigs []OperatorSignature
	for _, a := range env.Approvals {
		for _, name := range c.Operators.namesByIdentity(a.Actor) { // none: not an operator, counts for nothing
			s := OperatorSignature{Operator: name, WebAuthn: a.WebAuthn}
			if len(a.Signature) > 0 {
				s.Signature = hex.EncodeToString(a.Signature)
			}
			sigs = append(sigs, s)
		}
	}
	return c.Operators.VerifyHash(hash[:], sigs, VerifyOptions{RequestedBy: f.RequestedBy, Stream: StreamGate, Seq: ch.Version})
}

// resolveGateEnvelopeRow is what the fold does with a stored row that carries an envelope: the change its bytes say, verified. A row whose columns do not
// match its bytes (a forged or damaged row) or whose approvals do not verify is an error and so ignored. The result has no Envelope, so apply sees an
// ordinary change; its message (applied[version]) is derived from the bytes, the same at every read.
func (c *Config) resolveGateEnvelopeRow(r GateChange) (GateChange, []string, error) {
	ch, f, err := c.openGateEnvelope(*r.Envelope)
	if err != nil {
		return r, nil, err
	}
	if ch.Version != r.Version {
		return r, nil, fmt.Errorf("the row says version %d, the bytes say %d", r.Version, ch.Version)
	}
	ops, err := c.verifyGateEnvelope(*r.Envelope, ch, f)
	if err != nil {
		return r, nil, err
	}
	return ch, ops, nil
}

// ApplyGateEnvelope is the gateway's first apply of a change envelope: it checks the envelope and records it, with its audit event, in one transaction. Besides the
// checks of every read (above) it refuses a change whose approval window has ended, one whose version is not the next, and one the zone's rules for a setting
// refuse (the same as for a signed version file). The same envelope applied twice is not an error, and that is decided before the window: a retry after the window
// is the same change, already held.
func (g *Guard) ApplyGateEnvelope(ctx context.Context, cfg *Config, env GateEnvelope, now time.Time, actor string) error {
	return g.applyGateEnvelope(ctx, cfg, env, now, actor, true)
}

// ApplyForwardedGateEnvelope is what a cosigner does with an envelope the gateway forwarded. The approval window bound the gateway's first apply; it does not bind
// a cosigner, which may have been down past it: the hash, the approvals and the order (exactly the next version) protect the change just as well.
func (g *Guard) ApplyForwardedGateEnvelope(ctx context.Context, cfg *Config, env GateEnvelope, now time.Time, actor string) error {
	return g.applyGateEnvelope(ctx, cfg, env, now, actor, false)
}

func (g *Guard) applyGateEnvelope(ctx context.Context, cfg *Config, env GateEnvelope, now time.Time, actor string, first bool) error {
	refuse := func(err error) error {
		if errors.Is(err, ErrGateConfigDependent) {
			return err
		}
		return fmt.Errorf("%w: %w", ErrGateChangeRefused, err)
	}
	ch, f, err := cfg.openGateEnvelope(env)
	if err != nil {
		return refuse(err)
	}
	operators, err := cfg.verifyGateEnvelope(env, ch, f)
	if err != nil {
		return refuse(err)
	}
	tx, err := g.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(context.WithoutCancel(ctx))
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('qv-gate-setting'))`); err != nil {
		return err
	}
	rows, err := loadGateRows(ctx, tx)
	if err != nil {
		return err
	}
	cur := cfg.foldGate(rows)
	if cur.Broken != nil {
		return fmt.Errorf("%w: %w: %v", ErrGateConfigDependent, ErrGateSettingBroken, cur.Broken)
	}
	if msg, done := cur.applied[ch.Version]; done && bytes.Equal(msg, GateChangeMessage(ch)) {
		return nil // already applied
	}
	if first { // the window binds the first apply only
		if now.After(f.ExpiresAt) {
			return refuse(fmt.Errorf("the approval window ended at %s", f.ExpiresAt.Format(time.RFC3339)))
		}
		if f.CreatedAt.After(now.Add(cfg.Operators.MaxAgeOrDefault())) {
			return refuse(errors.New("the change is dated in the future"))
		}
	}
	if ch.Version <= cur.Version {
		return fmt.Errorf("%w: %w: version %d, the zone holds %d", ErrGateChangeRefused, ErrGateVersionStale, ch.Version, cur.Version)
	}
	if ch.Version != cur.Version+1 {
		return fmt.Errorf("%w: %w: version %d, the zone holds %d", ErrGateChangeRefused, ErrGateVersionGap, ch.Version, cur.Version)
	}
	// the configuration the setting is checked against includes the shard records the guard holds: a wallet may sit on a record's partition (a gate shard), and not on a withdrawals shard
	effCfg, _, err := g.EffectiveShards(ctx, cfg)
	if err != nil {
		return err
	}
	next := cur.clone()
	if err := next.apply(effCfg, ch, true); err != nil {
		if errors.Is(err, errGateConfigFit) {
			return fmt.Errorf("%w: %w", ErrGateConfigDependent, err)
		}
		return refuse(err)
	}
	setting, _ := json.Marshal(ch.Setting)
	envJSON, _ := json.Marshal(env)
	if _, err := tx.Exec(ctx, `INSERT INTO gate_setting_changes (version, setting, signed_at, signatures, envelope) VALUES ($1, $2, $3, '[]'::jsonb, $4)`,
		ch.Version, setting, ch.SignedAt, envJSON); err != nil {
		return err
	}
	var wallets, kids []string
	for _, w := range next.Wallets {
		wallets = append(wallets, w.WalletID+"="+w.Partition)
	}
	for _, k := range next.Keys {
		kids = append(kids, k.KID)
	}
	sort.Strings(wallets)
	hash := sha256.Sum256(env.Canonical)
	pj, _ := json.Marshal(map[string]any{"version": ch.Version, "operators": operators, "signers": cfg.Operators.signers(operators), "signed_at": ch.SignedAt,
		"audience": next.Audience, "kids": kids, "retired": ch.Setting.Retired, "wallets": slices.Clone(wallets), "skew_seconds": int64(next.Skew / time.Second),
		"max_ttl_seconds": int64(next.MaxTTL / time.Second), "change_id": f.ID, "requested_by": f.RequestedBy, "change_hash": hex.EncodeToString(hash[:])})
	if _, err := audit.AppendTx(ctx, tx, domain.AuditEvent{Actor: actor, Type: EventGateSettingChanged, Payload: pj}, ""); err != nil {
		return fmt.Errorf("gateway: audit %s: %w", EventGateSettingChanged, err)
	}
	return tx.Commit(ctx)
}

// MaxAgeOrDefault is the operators' clock tolerance (the same limit that bounds the signing time of a version file).
func (o *OperatorConfig) MaxAgeOrDefault() time.Duration {
	if o == nil || o.MaxAge <= 0 {
		return 10 * time.Minute
	}
	return o.MaxAge
}
