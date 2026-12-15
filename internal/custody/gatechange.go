package custody

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// What the console's gate_setting flow needs of the change requests (V9). The zone applies a change itself (internal/gateway/applier.go); this side only
// proposes it, follows it and, when the zone's own reports say every checker holds it, marks it applied. The database holds that rule (migration 0046): marking
// a change applied without the reports is refused by a trigger whoever asks.

// GateChangeProgress is where an approved gate_setting change stands in the zone.
type GateChangeProgress struct {
	Status      string  // as stored: pending, approved, applied, rejected, expired, cancelled
	ApplyError  *string // the zone refused it, and why (never retried)
	HandedOver  bool    // the gateway applied it and forwarded it to the cosigners
	InForce     bool    // the gateway and every cosigner report its version
	ZoneVersion int64   // the version a new change should carry (one above what the checkers report)
}

// ChangeByKey returns the change a requester made with an idempotency key, or ErrNotFound.
func (s *Service) ChangeByKey(ctx context.Context, requestedBy, key string) (Change, error) {
	c, err := scanChange(s.Pool.QueryRow(ctx, `SELECT `+changeCols+` FROM change_requests WHERE requested_by=$1 AND idempotency_key=$2`, requestedBy, key))
	if isNoRows(err) {
		return c, fmt.Errorf("%w: change with key", ErrNotFound)
	}
	return c, err
}

// NextGateVersion is the version a new gate_setting change should carry.
func (s *Service) NextGateVersion(ctx context.Context) (int64, error) {
	var v int64
	err := s.Pool.QueryRow(ctx, `SELECT gate_setting_next_version()`).Scan(&v)
	return v, err
}

// withdrawSupersededGateChange cancels a PENDING gate_setting change whose version the gateway already reports in force (or passed), in the caller's transaction,
// with its audit event (change.cancelled, actor system, reason superseded), and says so. The database decides from the gateway's report (gate_change_superseded,
// migration 0054). The reports lag the zone (a checker reports every 15 s), so this narrows the window in which operators sign a change the zone will refuse; the
// zone's own refusal stays the last word.
func (s *Service) withdrawSupersededGateChange(ctx context.Context, tx pgx.Tx, c *Change) (bool, error) {
	if c.Kind != "gate_setting" || c.Status != ChangePending {
		return false, nil
	}
	var zone *int64
	if err := tx.QueryRow(ctx, `SELECT gate_change_superseded($1)`, c.ID).Scan(&zone); err != nil {
		return false, err
	}
	if zone == nil {
		return false, nil
	}
	if _, err := tx.Exec(ctx, `UPDATE change_requests SET status='cancelled', updated_at=now() WHERE id=$1 AND status='pending'`, c.ID); err != nil {
		return false, err
	}
	c.Status = ChangeCancelled
	if _, err := tx.Exec(ctx, `INSERT INTO gate_change_withdrawals (change_id, reason, zone_version) VALUES ($1, 'superseded', $2)`, c.ID, *zone); err != nil {
		return false, err
	}
	return true, auditEvent(ctx, tx, c.ID, "change.cancelled", map[string]any{"actor": "system", "change": c.ID, "change_id": c.ID, "requested_by": c.RequestedBy,
		"reason": "superseded", "zone_version": *zone})
}

// WithdrawGateChangeIfSuperseded is withdrawSupersededGateChange in its own transaction, for the gate_setting flow's await_approval step: a change nobody may
// approve any more must not keep the flow waiting until it expires.
func (s *Service) WithdrawGateChangeIfSuperseded(ctx context.Context, id string) (bool, error) {
	var did bool
	err := InTx(ctx, s.Pool, func(tx pgx.Tx) error {
		c, err := s.lockChange(ctx, tx, id)
		if err != nil {
			return err
		}
		did, err = s.withdrawSupersededGateChange(ctx, tx, &c)
		return err
	})
	return did, err
}

// GateChangeSuperseded says whether a gate_setting change was withdrawn as superseded (by an approval or by the flow), as the database recorded it
// (gate_change_withdrawals, migration 0054): the flow reports setting_superseded for it, not change_cancelled.
func (s *Service) GateChangeSuperseded(ctx context.Context, id string) (bool, error) {
	var ok bool
	err := s.Pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM gate_change_withdrawals WHERE change_id = $1::uuid AND reason = 'superseded')`, id).Scan(&ok)
	return ok, err
}

// GateProgress reads where a gate_setting change stands.
func (s *Service) GateProgress(ctx context.Context, id string) (GateChangeProgress, error) {
	if _, err := uuid.Parse(id); err != nil {
		return GateChangeProgress{}, fmt.Errorf("%w: change %s", ErrNotFound, id)
	}
	var p GateChangeProgress
	err := s.Pool.QueryRow(ctx, `SELECT status, apply_error, zone_applied_at IS NOT NULL, COALESCE(gate_change_in_force(id), false), gate_setting_next_version()
		FROM change_requests WHERE id = $1 AND kind = 'gate_setting'`, id).Scan(&p.Status, &p.ApplyError, &p.HandedOver, &p.InForce, &p.ZoneVersion)
	if isNoRows(err) {
		return p, fmt.Errorf("%w: change %s", ErrNotFound, id)
	}
	return p, err
}

// MarkGateChangeApplied moves an approved gate_setting change to applied and writes the audit event, in one transaction. The database refuses it unless the
// gateway handed the change over and every checker reports the version; ErrNotYet says so without an error of the database's.
var ErrNotYet = errors.New("custody: the zone does not report this change everywhere yet")

func (s *Service) MarkGateChangeApplied(ctx context.Context, id string) error {
	return InTx(ctx, s.Pool, func(tx pgx.Tx) error {
		c, err := s.lockChange(ctx, tx, id)
		if err != nil {
			return err
		}
		if c.Kind != "gate_setting" {
			return fmt.Errorf("%w: change %s is not a gate_setting change", ErrInvalid, id)
		}
		if c.Status == ChangeApplied {
			return nil
		}
		var inForce, handed bool
		if err := tx.QueryRow(ctx, `SELECT COALESCE(gate_change_in_force($1), false), zone_applied_at IS NOT NULL FROM change_requests WHERE id = $1`, id).Scan(&inForce, &handed); err != nil {
			return err
		}
		if c.Status != ChangeApproved || !inForce || !handed {
			return ErrNotYet
		}
		if _, err := tx.Exec(ctx, `UPDATE change_requests SET status = 'applied', updated_at = now() WHERE id = $1`, id); err != nil {
			return err
		}
		return auditOnce(ctx, tx, id, id, "console.change.applied", map[string]any{"actor": "system", "change": id, "kind": c.Kind, "hash": fmt.Sprintf("%x", c.Hash[:])})
	})
}

// NoteGateChangeApplyFailed writes the business-side audit event of a change the zone refused (once per change).
func (s *Service) NoteGateChangeApplyFailed(ctx context.Context, id, reason string) error {
	return InTx(ctx, s.Pool, func(tx pgx.Tx) error {
		return auditOnce(ctx, tx, id, id, "console.change.apply_failed", map[string]any{"actor": "system", "change": id, "reason": reason})
	})
}
