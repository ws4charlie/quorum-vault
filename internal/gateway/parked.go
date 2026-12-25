package gateway

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/ws4charlie/quorum-vault/internal/change"
)

// The zone's verification of a parked_release (PC1): the same code path as a btc_writeoff's (writeoff.go, zoneChange), with its own view
// (zone_parked_changes), mark function (zone_parked_mark), audit events, operators' stream and verdict prefix (change.ParkedVerdictPrefix, the action
// signed). The core releases a parked owner's holds only after a cancel it starts on this verdict has settled; the verdict gates the core's action, not a
// signature: the cancel itself goes through the normal decider. Nothing is applied in the zone and nothing goes to the cosigners.

// ChangeKindParkedRelease is the change kind the zone verifies (and never applies).
const ChangeKindParkedRelease = change.KindParkedRelease

// The zone's audit events of a parked_release verdict.
const (
	EventParkedVerified = "parked.verified"
	EventParkedRefused  = "parked.refused"
)

// ErrParkedRefused marks a refusal of a parked_release on the merits (final). Anything else is transient and tried again.
var ErrParkedRefused = errors.New("gateway: parked release refused")

var zoneParked = zoneChange{kind: ChangeKindParkedRelease, noun: "parked release", stream: StreamParked, refused: ErrParkedRefused,
	verified: EventParkedVerified, refusedE: EventParkedRefused,
	prior: `SELECT type, payload->>'verified_at', ARRAY(SELECT jsonb_array_elements_text(COALESCE(payload->'operator_identities', '[]'::jsonb)))
		FROM audit_log WHERE type IN ('parked.verified', 'parked.refused') AND payload->>'change_id' = $1 AND payload->>'change_hash' = $2
		ORDER BY seq DESC LIMIT 1`,
	view: "zone_parked_changes", mark: "zone_parked_mark", prefix: change.ParkedVerdictPrefix,
	payload: func(p []byte) (string, string, error) {
		r, err := change.ParseParkedRelease(p)
		return r.RequestedBy, r.Action, err
	},
}

// VerifyParked checks a parked_release envelope at now: the hash of the bytes, the operators counted and the action, or an error that wraps
// ErrParkedRefused.
func (c *Config) VerifyParked(env GateEnvelope, now time.Time) ([]byte, []string, string, error) {
	return c.verifyZoneChange(zoneParked, env, now)
}

// PendingParked lists the approved parked_release changes the zone has not marked yet, oldest first.
func (s PGSource) PendingParked(ctx context.Context) ([]PendingChange, error) {
	return s.pendingZone(ctx, zoneParked)
}

// MarkParked records the zone's verdict on a parked_release (zone_parked_mark).
func (s PGSource) MarkParked(ctx context.Context, id string, m WriteoffMark) (bool, error) {
	return s.markZone(ctx, zoneParked, id, m)
}

// ParkedSource is the gateway's side of the business database for parked releases.
type ParkedSource interface {
	PendingParked(ctx context.Context) ([]PendingChange, error)
	MarkParked(ctx context.Context, id string, m WriteoffMark) (bool, error)
}

// PriorParkedVerdict is the last verdict this zone recorded for the parked_release with this hash, or nil.
func (g *Guard) PriorParkedVerdict(ctx context.Context, changeID string, hash []byte) (*PriorVerdict, error) {
	return g.priorZoneVerdict(ctx, zoneParked, changeID, hash)
}

// VerifyPendingParked does one round of the parked_release verifier (as VerifyPendingWriteoffs).
func VerifyPendingParked(ctx context.Context, src ParkedSource, g *Guard, cfg *Config, signer *VerdictSigner, now time.Time, log *slog.Logger) (int, error) {
	return verifyPendingZone(ctx, zoneParked, src.PendingParked, src.MarkParked, g, cfg, signer, now, log)
}

// RunParkedVerifier runs VerifyPendingParked every interval until ctx ends.
func RunParkedVerifier(ctx context.Context, src ParkedSource, g *Guard, cfg *Config, signer *VerdictSigner, every time.Duration, log *slog.Logger) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		if _, err := VerifyPendingParked(ctx, src, g, cfg, signer, time.Now(), log); err != nil && ctx.Err() == nil {
			log.Warn("zone parked-release verifier: a round failed; it tries again", "error", err.Error())
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
