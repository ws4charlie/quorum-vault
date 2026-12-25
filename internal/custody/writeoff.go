package custody

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ws4charlie/quorum-vault/internal/change"
	"github.com/ws4charlie/quorum-vault/internal/ledger"
)

// The controlled write-off of a Bitcoin output after `resolve spent` (VW1, migration 0062, docs/runbooks/btc-books-vs-chain.md "Write the loss off").
//
// An output an admin resolved spent (VB2) left the output table, but the ledger still holds its value in the account that held it (hot:<partition>,
// cold:<partition> or dep:<chain>:<asset>), so Reconcile names it (awaiting_writeoff) and is not Clean. The write-off books the loss:
//
//	Transfer  From: loss:<chain>:<asset>  To: the holding account  Amount: the row's value  Request ID: writeoff:<diff record id>
//
// The holding accounts carry minus what the chain holds; the Transfer raises the holding account by the lost value, back to what the chain holds, and
// loss:<chain>:<asset> keeps the running total of operator losses. Customer accounts are never touched.
//
// The flow is a change request of kind btc_writeoff:
//   - request (RequestBTCWriteoff, POST /v2/btc/writeoffs, an admin with a passkey step-up): the core builds the payload from its own records;
//   - approve (POST /v2/changes/{id}/approvals): max(the configured change quorum, 2) distinct people, never the requester; one person counts once,
//     whatever passkeys or sessions they use;
//   - apply (ApplyBTCWriteoff), in one transaction, by the core that serves the chain: right after the approval that reaches the quorum, and again on
//     every Reconcile timer tick for any approved write-off still waiting (a core that stopped between the two commits, an approval taken by the core of
//     another chain). The apply checks the record again; a record, row or value that changed since the request, or an output already written off, ends
//     the change cancelled with the reason audited. It never stays approved.

var (
	// ErrWriteoffExists is returned for a record whose output is already written off.
	ErrWriteoffExists = fmt.Errorf("%w: the output is already written off", ErrNotPending)
	// ErrWriteoffInFlight is returned for a record that already has a write-off awaiting approval or apply.
	ErrWriteoffInFlight = fmt.Errorf("%w: a write-off of this record is already awaiting approval", ErrNotPending)
	// ErrChangesOff is returned when this core takes no change requests (no org: -console-org is not set).
	ErrChangesOff = errors.New("custody: this core takes no change requests (the console's org, -console-org, is not set)")
	// ErrWriteoffNoTimer is returned when this core's Reconcile timer is off (reconcile.interval: off): nothing would retry a write-off left approved by a
	// core that stopped between the last approval and the apply.
	ErrWriteoffNoTimer = errors.New("custody: write-offs need the core's Reconcile timer (reconcile.interval is off): it applies a write-off left approved")
	// ErrWriteoffNoVerdictKeys is returned when this core holds no zone verdict key (writeoff_verdict_keys): it could book no write-off (VW1-fix2a).
	ErrWriteoffNoVerdictKeys = errors.New("custody: write-offs need the signing zone's verdict keys (writeoff_verdict_keys): the core books only a zone-signed verdict")
)

// Write-off apply outcomes.
const (
	WriteoffApplied      = "applied"       // this call posted it
	WriteoffAlready      = "already"       // applied before: nothing to do
	WriteoffCancelled    = "cancelled"     // the zone refused it, its window ended unverified, or the re-check failed: cancelled, the reason audited
	WriteoffAwaitingZone = "awaiting_zone" // approved, the zone has not verified it yet: nothing booked, tried again next tick
	// WriteoffVerdictInvalid: the stored verdict's signature does not verify (missing, forged, an unknown kid, or a field changed since the zone signed):
	// nothing booked, an ALERT, Reconcile red. Tried again next tick; at the window's end the change is cancelled (writeoff_verdict_invalid).
	WriteoffVerdictInvalid = "verdict_invalid"
	WriteoffNotApproved    = "not_approved" // still pending, or rejected, expired or cancelled
	WriteoffOtherChain     = "other_chain"  // the core of another chain applies it
)

// WriteoffRequest is a request for a write-off: the record, and why. Everything else comes from the core's tables.
type WriteoffRequest struct {
	Record, Reason, Incident string
	RequestedBy              string // the token's sub
	IdempotencyKey           string
}

// writeoffSource is what the tables say of a diff record and its output row.
type writeoffSource struct {
	chain, outpoint, status, resolution string
	hasRow                              bool
	rowStatus, partition, address       string
	value                               int64
	deposit, cold                       bool
}

func (w writeoffSource) holding() string {
	switch {
	case w.deposit:
		return change.HoldingDeposit
	case w.cold:
		return change.HoldingCold
	}
	return change.HoldingHot
}

// problem says why the record cannot be written off, or "".
func (w writeoffSource) problem() string {
	switch {
	case w.status != "resolved" || w.resolution != "spent":
		return strings.TrimSpace("the record is "+w.status+" "+w.resolution) + ", not resolved spent"
	case !w.hasRow:
		return "the output row " + w.outpoint + " is not in the output table"
	case w.rowStatus != "spent":
		return "the output " + w.outpoint + " is " + w.rowStatus + ", not spent"
	}
	return ""
}

// loadWriteoffSource reads a record of this chain and its output row; lock takes the record's row lock (the request's guard and the apply). ErrNotFound for no such record.
func (s *Service) loadWriteoffSource(ctx context.Context, q ledger.Querier, record string, lock bool) (writeoffSource, error) {
	var w writeoffSource
	var rowStatus, partition *string
	var value *int64
	var deposit, cold *bool
	sql := `SELECT d.chain, d.outpoint, d.status, COALESCE(d.resolution, ''), u.status, u.partition_id, COALESCE(u.address, ''), u.value, u.deposit, u.cold
		FROM btc_books_chain_diffs d
		LEFT JOIN btc_utxos u ON u.chain = d.chain AND u.txid = split_part(d.outpoint, ':', 1) AND u.vout::text = split_part(d.outpoint, ':', 2)
		WHERE d.id = $1 AND d.chain = $2`
	if lock {
		sql += ` FOR UPDATE OF d`
	}
	err := q.QueryRow(ctx, sql, record, s.Cfg.Chain).Scan(&w.chain, &w.outpoint, &w.status, &w.resolution, &rowStatus, &partition, &w.address, &value, &deposit, &cold)
	if isNoRows(err) {
		return w, fmt.Errorf("%w: no books vs chain record %s on chain %s", ErrNotFound, record, s.Cfg.Chain)
	}
	if err != nil {
		return w, err
	}
	if rowStatus != nil {
		w.hasRow, w.rowStatus, w.partition, w.value, w.deposit, w.cold = true, *rowStatus, *partition, *value, *deposit, *cold
	}
	return w, nil
}

// writtenOffBy is the change that wrote the record's output off, or "".
func writtenOffBy(ctx context.Context, q ledger.Querier, record string) (string, error) {
	var id string
	err := q.QueryRow(ctx, `SELECT change_id::text FROM btc_writeoffs WHERE record_id = $1`, record).Scan(&id)
	if isNoRows(err) {
		return "", nil
	}
	return id, err
}

// RequestBTCWriteoff proposes the write-off of a resolved spent output as a btc_writeoff change. It is refused (ErrNotPending) unless the record is
// resolved spent, its row is spent, no write-off exists and none is awaiting approval. The same requester and Idempotency-Key with the same body return
// the stored change (created false).
func (s *Service) RequestBTCWriteoff(ctx context.Context, r WriteoffRequest) (Change, bool, error) {
	if s.Cfg.Family != FamilyBTC {
		return Change{}, false, fmt.Errorf("%w: chain %s keeps no output table", ErrInvalid, s.Cfg.Chain)
	}
	if s.ChangeCfg.Org == "" {
		return Change{}, false, ErrChangesOff
	}
	if s.Cfg.ReconcileInterval <= 0 {
		return Change{}, false, ErrWriteoffNoTimer
	}
	if len(s.Cfg.WriteoffVerdictKeys) == 0 {
		return Change{}, false, ErrWriteoffNoVerdictKeys
	}
	r.Reason, r.Incident = strings.TrimSpace(r.Reason), strings.TrimSpace(r.Incident)
	for _, f := range []struct{ name, v string }{{"record", r.Record}, {"reason", r.Reason}, {"incident", r.Incident}} {
		if f.v == "" {
			return Change{}, false, &InvalidChange{f.name, "is required"}
		}
	}
	src, err := s.loadWriteoffSource(ctx, s.Pool, r.Record, false)
	if err != nil {
		return Change{}, false, err
	}
	if p := src.problem(); p != "" {
		return Change{}, false, fmt.Errorf("%w: %s", ErrNotPending, p)
	}
	w := change.BTCWriteoff{Chain: s.Cfg.Chain, Record: r.Record, Outpoint: src.outpoint, ValueSats: fmt.Sprint(src.value), Asset: s.Cfg.Native,
		Partition: src.partition, Holding: src.holding(), Address: src.address, Reason: r.Reason, Incident: r.Incident, RequestedBy: r.RequestedBy}
	w.Account = change.HoldingAccount(w.Holding, w.Chain, w.Asset, w.Partition)
	payload, err := json.Marshal(w)
	if err != nil {
		return Change{}, false, err
	}
	return s.CreateChange(ctx, ChangeRequest{Kind: change.KindBTCWriteoff, Payload: payload, RequestedBy: r.RequestedBy, IdempotencyKey: r.IdempotencyKey, writeoff: true,
		// The checks again, under the record's lock, in the transaction that stores the change: two requests for one record cannot both pass. A repeat
		// of a stored request (same requester and key) is the idempotent answer and is not checked against itself.
		Guard: func(ctx context.Context, tx pgx.Tx) error {
			now, err := s.loadWriteoffSource(ctx, tx, r.Record, true)
			if err != nil {
				return err
			}
			var seen bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM change_requests WHERE requested_by = $1 AND idempotency_key = $2)`, r.RequestedBy, r.IdempotencyKey).Scan(&seen); err != nil || seen {
				return err
			}
			if p := now.problem(); p != "" {
				return fmt.Errorf("%w: %s", ErrNotPending, p)
			}
			if now != src {
				return fmt.Errorf("%w: the record or its output changed while the request was made; request again", ErrNotPending)
			}
			if by, err := writtenOffBy(ctx, tx, r.Record); err != nil {
				return err
			} else if by != "" {
				return fmt.Errorf("%w (change %s)", ErrWriteoffExists, by)
			}
			var live string
			err = tx.QueryRow(ctx, `SELECT id::text FROM change_requests WHERE kind = $1 AND payload->>'record' = $2 AND (status = 'approved' OR (status = 'pending' AND expires_at > $3)) LIMIT 1`,
				change.KindBTCWriteoff, r.Record, s.Now()).Scan(&live)
			if err == nil {
				return fmt.Errorf("%w (change %s)", ErrWriteoffInFlight, live)
			}
			if !isNoRows(err) {
				return err
			}
			return nil
		}})
}

// ApplyBTCWriteoff applies an approved btc_writeoff change of this core's chain in one transaction: the re-check, the ledger Transfer, the btc_writeoffs row,
// the change to applied, and the audit events (btc_output.written_off, change.applied). It runs only on the zone's word (VW2): the zone's verdict, read under
// the change's row lock, must say verified. A zone refusal, an approval window that ended with no verdict, or a failed re-check cancels the change instead
// (change.cancelled with the reason). No verdict yet changes nothing (WriteoffAwaitingZone). A change that is applied already, not approved, or of another
// chain changes nothing either.
func (s *Service) ApplyBTCWriteoff(ctx context.Context, id string) (string, error) {
	var outcome, why string
	var w change.BTCWriteoff
	err := InTx(ctx, s.Pool, func(tx pgx.Tx) error {
		outcome, why = "", ""
		c, err := s.lockChange(ctx, tx, id)
		if err != nil {
			return err
		}
		if c.Kind != change.KindBTCWriteoff {
			return fmt.Errorf("%w: change %s is not a %s change", ErrInvalid, id, change.KindBTCWriteoff)
		}
		switch c.Status {
		case ChangeApplied:
			outcome = WriteoffAlready
			return nil
		case ChangeApproved:
		default:
			outcome = WriteoffNotApproved
			return nil
		}
		if w, err = change.ParseBTCWriteoff(c.Payload); err != nil {
			why = "the payload does not read: " + err.Error()
		} else if w.Chain != s.Cfg.Chain {
			outcome = WriteoffOtherChain
			return nil
		}
		reason := "writeoff_recheck_failed"
		var zoneAt *time.Time
		if why == "" {
			// the zone's verdict, under the row lock lockChange took: only zone_writeoff_mark (the gateway's) writes it, and the zone's signature over it
			// must verify under a key this core holds (VW1-fix2a) before anything in it counts
			v, err := readVerdict(ctx, tx, id)
			if err != nil {
				return err
			}
			zoneAt = v.zoneAt
			d := s.zoneDecision(c, v, "writeoff")
			switch {
			case d.invalid:
				outcome, why = WriteoffVerdictInvalid, d.why
				return nil
			case d.await:
				outcome = WriteoffAwaitingZone
				return nil
			case d.why != "":
				reason, why = d.reason, d.why
			}
		}
		if why == "" {
			if why, err = s.writeoffRecheck(ctx, tx, w, c.RequestedBy); err != nil {
				return err
			}
		}
		if why != "" {
			if _, err := tx.Exec(ctx, `UPDATE change_requests SET status = 'cancelled', updated_at = now() WHERE id = $1 AND status = 'approved'`, id); err != nil {
				return err
			}
			outcome = WriteoffCancelled
			return auditEvent(ctx, tx, id, "change.cancelled", map[string]any{"actor": "system", "change": id, "change_id": id, "kind": c.Kind, "requested_by": c.RequestedBy,
				"reason": reason, "detail": why, "record": w.Record})
		}
		txn := "writeoff:" + w.Record
		if err := s.Led.Transfer(ctx, tx, ledger.TransferReq{ID: txn, From: lossAcct(w.Chain, w.Asset), To: w.Account, Amount: big.NewInt(w.Value()),
			Metadata: map[string]any{"record": w.Record, "change": id, "incident": w.Incident, "outpoint": w.Outpoint}}); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO btc_writeoffs (record_id, change_id, ledger_txn, chain, outpoint, value, account, applied_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
			w.Record, id, txn, w.Chain, w.Outpoint, w.Value(), w.Account, s.Now().UTC()); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE change_requests SET status = 'applied', updated_at = now() WHERE id = $1`, id); err != nil {
			return err
		}
		approvers := make([]string, 0, len(c.Approvals))
		for _, a := range c.Approvals {
			approvers = append(approvers, a.Actor)
		}
		if err := auditEvent(ctx, tx, w.Outpoint, "btc_output.written_off", map[string]any{"chain": w.Chain, "record": w.Record, "change": id, "ledger_txn": txn,
			"value": w.ValueSats, "account": w.Account, "loss_account": lossAcct(w.Chain, w.Asset), "incident": w.Incident, "reason": w.Reason,
			"requested_by": c.RequestedBy, "approvers": approvers, "zone_verified_at": zoneAt.UTC().Format(time.RFC3339)}); err != nil {
			return err
		}
		outcome = WriteoffApplied
		return auditEvent(ctx, tx, id, "change.applied", map[string]any{"actor": "system", "change": id, "kind": c.Kind})
	})
	if err != nil {
		return "", err
	}
	switch outcome {
	case WriteoffApplied:
		slog.Info("btc output written off", "chain", w.Chain, "outpoint", w.Outpoint, "value", w.ValueSats, "account", w.Account, "change", id, "record", w.Record)
	case WriteoffCancelled:
		slog.Warn("btc write-off cancelled (zone refusal, no zone verdict by expiry, an invalid verdict at expiry, or the apply re-check)", "chain", s.Cfg.Chain, "change", id, "record", w.Record, "reason", why)
	case WriteoffVerdictInvalid:
		slog.Error("ALERT btc write-off: the zone verdict does not verify, nothing booked: a verdict was written without the zone's verdict key, or changed since (docs/runbooks/btc-books-vs-chain.md)",
			"chain", s.Cfg.Chain, "change", id, "record", w.Record, "error", why)
	}
	return outcome, nil
}

// zoneDecision is what the stored zone verdict of an approved zone-verified change (btc_writeoff, parked_release) says at now:
//   - invalid: a verdict is stored and does not verify, and the window is still open (nothing is done; ALERT);
//   - await: no verdict yet, and the window is still open;
//   - why != "": the change is cancelled with reason <prefix>_<cause> and this detail (a zone refusal, a verdict after the window, no verdict by the end
//     of the window, or a verdict that does not verify at the end of the window);
//   - otherwise: verified, within the window.
type zoneDecision struct {
	invalid, await bool
	reason, why    string
}

func (s *Service) zoneDecision(c Change, v storedVerdict, prefix string) zoneDecision {
	if v.present() {
		if verr := s.checkVerdict(c, v); verr != nil {
			if s.Now().Before(c.ExpiresAt) {
				return zoneDecision{invalid: true, why: verr.Error()}
			}
			return zoneDecision{reason: prefix + "_verdict_invalid", why: "the zone verdict does not verify: " + verr.Error()}
		}
	}
	switch {
	case v.zoneErr == nil && v.zoneAt != nil && v.at != nil && v.at.After(c.ExpiresAt):
		// a verified verdict signed after the window (the zone refuses those, so only a zone with a wrong clock or a forger with its key): never applied;
		// the insert guards refuse it too (0063, 0065)
		return zoneDecision{reason: prefix + "_unverified_expired", why: "the zone's verdict is dated " + v.at.UTC().Format(time.RFC3339) + ", after the approval window ended at " + c.ExpiresAt.UTC().Format(time.RFC3339)}
	case v.zoneErr != nil && v.at != nil && v.at.After(c.ExpiresAt):
		// the zone refused because it verified after the window ended (its signed time says so): the change expired unverified (VW1-fix3 P3-3)
		return zoneDecision{reason: prefix + "_unverified_expired", why: "the zone did not verify the approvals by " + c.ExpiresAt.UTC().Format(time.RFC3339) + ": " + *v.zoneErr}
	case v.zoneErr != nil:
		return zoneDecision{reason: prefix + "_zone_refused", why: "the zone refused the approvals: " + *v.zoneErr}
	case v.zoneAt == nil && !s.Now().Before(c.ExpiresAt):
		return zoneDecision{reason: prefix + "_unverified_expired", why: "the zone did not verify the approvals by " + c.ExpiresAt.UTC().Format(time.RFC3339)}
	case v.zoneAt == nil:
		return zoneDecision{await: true}
	}
	return zoneDecision{}
}

// storedVerdict is a btc_writeoff change's zone markers and signed verdict, as stored.
type storedVerdict struct {
	zoneAt    *time.Time
	zoneErr   *string
	at        *time.Time
	operators []string
	kid       *string
	sig       []byte
}

// present: the zone (or someone) marked the change. A mark with no signature is present and fails the check.
func (v storedVerdict) present() bool { return v.zoneAt != nil || v.zoneErr != nil || v.sig != nil }

func readVerdict(ctx context.Context, q interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, id string) (storedVerdict, error) {
	var v storedVerdict
	err := q.QueryRow(ctx, `SELECT zone_applied_at, apply_error, zone_verdict_at, zone_verdict_operators, zone_verdict_kid, zone_verdict_sig FROM change_requests WHERE id = $1`, id).
		Scan(&v.zoneAt, &v.zoneErr, &v.at, &v.operators, &v.kid, &v.sig)
	return v, err
}

// checkVerdict verifies the zone's signature over the stored verdict (change.VerifyVerdict) with the change's own org, id and hash (a parked_release under
// its own prefix and with its payload's action), and checks what the
// verdict says against the change: a verified one names at least two distinct approvers of the change, none of them its requester.
func (s *Service) checkVerdict(c Change, v storedVerdict) error {
	if v.at == nil || v.kid == nil || v.sig == nil {
		return change.ErrVerdictMissing
	}
	if (v.zoneAt == nil) == (v.zoneErr == nil) {
		return errors.New("the zone markers say neither verified nor refused (or both)")
	}
	ok := v.zoneAt != nil
	want := change.Verdict{Org: c.Org, ChangeID: c.ID, ChangeHash: c.Hash[:], OK: ok, Operators: v.operators, VerifiedAt: *v.at}
	if c.Kind == change.KindParkedRelease { // its own prefix, and the action it was approved for (PC1)
		r, err := change.ParseParkedRelease(c.Payload)
		if err != nil {
			return fmt.Errorf("the change's payload: %w", err)
		}
		want = change.ParkedVerdict(c.Org, c.ID, c.Hash[:], ok, v.operators, *v.at, r.Action)
	}
	if err := change.VerifyVerdict(s.Cfg.WriteoffVerdictKeys, *v.kid, v.sig, want); err != nil {
		return err
	}
	if !ok {
		return nil
	}
	approvers := map[string]bool{}
	for _, a := range c.Approvals {
		approvers[a.Actor] = true
	}
	seen := map[string]bool{}
	for _, o := range v.operators {
		switch {
		case seen[o]:
			return fmt.Errorf("the verdict counts operator %q twice", o)
		case o == c.RequestedBy:
			return fmt.Errorf("the verdict counts the requester %q", o)
		case !approvers[o]:
			return fmt.Errorf("the verdict counts %q, who did not approve the change", o)
		}
		seen[o] = true
	}
	if len(seen) < 2 {
		return fmt.Errorf("the verdict counts %d operators, a %s change needs 2", len(seen), c.Kind)
	}
	return nil
}

// writeoffVerdictCheck is Reconcile's check of the write-offs (VW1-fix2a, fix3), on every run, in two checks; any failure is a real difference (red, an
// ALERT, qv_btc_writeoff_verdict_invalid above 0, which pages):
//   - writeoff_verdicts, driven from btc_writeoffs (what is booked), not from change_requests: each row's change is an applied btc_writeoff whose payload
//     says the row's chain, record, outpoint, value and account, its ledger transaction writeoff:<record> moved exactly that value from the loss account
//     to that account, and its zone verdict verifies (checkVerdict). Approved changes the zone has marked are checked for their verdict too.
//   - loss_account: per asset, the loss account's posted balance is minus the sum of the rows that passed, and every entry on it belongs to the
//     writeoff:<record> transaction of a row that passed. A loss posted with no row, or with a row that fails, is named here.
func (s *Service) writeoffVerdictCheck(ctx context.Context, rep *Report) error {
	type woRow struct {
		record, change, txn, outpoint, account string
		value                                  int64
	}
	rows, err := s.Pool.Query(ctx, `SELECT record_id, change_id::text, ledger_txn, outpoint, account, value FROM btc_writeoffs WHERE chain = $1 ORDER BY record_id`, s.Cfg.Chain)
	if err != nil {
		return err
	}
	var wos []woRow
	for rows.Next() {
		var r woRow
		if err := rows.Scan(&r.record, &r.change, &r.txn, &r.outpoint, &r.account, &r.value); err != nil {
			rows.Close()
			return err
		}
		wos = append(wos, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	var bad []string
	good := map[string]bool{}        // ledger txn ids of the rows that passed
	goodSum := map[string]*big.Int{} // per loss account
	for _, r := range wos {
		why, asset, err := s.checkWriteoffRow(ctx, r.record, r.change, r.txn, r.outpoint, r.account, r.value)
		if err != nil {
			return err
		}
		if why != "" {
			bad = append(bad, r.record+" (change "+r.change+"): "+why)
			continue
		}
		good[r.txn] = true
		la := lossAcct(s.Cfg.Chain, asset)
		if goodSum[la] == nil {
			goodSum[la] = new(big.Int)
		}
		goodSum[la].Add(goodSum[la], big.NewInt(r.value))
	}
	// approved changes with a mark: a verdict written without the zone's key pages before anything is booked on it
	var marked []string
	mrows, err := s.Pool.Query(ctx, `SELECT id::text FROM change_requests WHERE kind = $1 AND payload->>'chain' = $2 AND status = 'approved'
		AND (zone_applied_at IS NOT NULL OR apply_error IS NOT NULL OR zone_verdict_sig IS NOT NULL) ORDER BY created_at, id`, change.KindBTCWriteoff, s.Cfg.Chain)
	if err != nil {
		return err
	}
	for mrows.Next() {
		var id string
		if err := mrows.Scan(&id); err != nil {
			mrows.Close()
			return err
		}
		marked = append(marked, id)
	}
	mrows.Close()
	if err := mrows.Err(); err != nil {
		return err
	}
	for _, id := range marked {
		c, err := s.GetChange(ctx, id)
		if err != nil {
			return err
		}
		v, err := readVerdict(ctx, s.Pool, id)
		if err != nil {
			return err
		}
		if verr := s.checkVerdict(c, v); verr != nil {
			bad = append(bad, "change "+id+" (approved): "+verr.Error())
		}
	}
	n := len(wos) + len(marked)
	ck := Check{Name: "writeoff_verdicts", Asset: s.Cfg.Native, Ledger: fmt.Sprint(n), Chain: fmt.Sprint(n - len(bad)), OK: len(bad) == 0,
		Detail: fmt.Sprintf("%d write-offs and %d marked changes: each row matches its applied change and its ledger transaction, and every zone verdict verifies", len(wos), len(marked))}
	if len(bad) > 0 {
		ck.Detail = fmt.Sprintf("%d of %d write-offs or marked changes fail (a row not backed by its verified change, a ledger transaction that does not match, or a verdict written without the zone's key, changed since, or under a kid no longer configured): %s",
			len(bad), n, strings.Join(firstN(bad, 10), "; "))
	}
	rep.add(ck)

	// the loss accounts: only verified write-offs explain them
	lossBad := 0
	for _, sym := range s.Cfg.AssetList {
		if sym != s.Cfg.Native {
			continue
		}
		la := lossAcct(s.Cfg.Chain, sym)
		posted, err := s.posted(ctx, la)
		if err != nil {
			return err
		}
		want := new(big.Int)
		if goodSum[la] != nil {
			want.Neg(goodSum[la])
		}
		// the entries too, not only the posted column: a post written straight into ledger_entries does not move posted
		var entrySum string
		if err := s.Pool.QueryRow(ctx, `SELECT COALESCE(SUM(amount), 0)::text FROM ledger_entries WHERE account_id = $1`, la).Scan(&entrySum); err != nil {
			return err
		}
		erows, err := s.Pool.Query(ctx, `SELECT DISTINCT txn_id FROM ledger_entries WHERE account_id = $1 ORDER BY txn_id`, la)
		if err != nil {
			return err
		}
		var stray []string
		for erows.Next() {
			var txn string
			if err := erows.Scan(&txn); err != nil {
				erows.Close()
				return err
			}
			if !good[txn] {
				stray = append(stray, txn)
			}
		}
		erows.Close()
		if err := erows.Err(); err != nil {
			return err
		}
		lc := Check{Name: "loss_account", Asset: sym, Subject: la, Ledger: posted.String(), Chain: want.String(), OK: posted.Cmp(want) == 0 && parseBig(entrySum).Cmp(want) == 0 && len(stray) == 0,
			Detail: "the loss account is the sum of the verified write-offs"}
		if !lc.OK {
			lossBad++
			lc.Detail = fmt.Sprintf("the loss account holds %s (its entries sum to %s), the verified write-offs explain %s", posted, entrySum, want)
			if len(stray) > 0 {
				lc.Detail += fmt.Sprintf("; %d ledger transactions on it have no write-off row that passed writeoff_verdicts: %s", len(stray), strings.Join(firstN(stray, 10), ", "))
			}
		}
		rep.add(lc)
	}
	setWriteoffVerdictInvalid(s.Cfg.Chain, len(bad)+lossBad)
	return nil
}

func firstN(xs []string, n int) []string {
	if len(xs) <= n {
		return xs
	}
	return append(append([]string(nil), xs[:n]...), fmt.Sprintf("and %d more", len(xs)-n))
}

// checkWriteoffRow checks one btc_writeoffs row against its change, its ledger transaction and the zone's verdict: the reason it fails, or "", and the
// change's asset.
func (s *Service) checkWriteoffRow(ctx context.Context, record, changeID, txn, outpoint, account string, value int64) (string, string, error) {
	c, err := s.GetChange(ctx, changeID)
	if errors.Is(err, ErrNotFound) {
		return "the change does not exist", "", nil
	}
	if err != nil {
		return "", "", err
	}
	if c.Kind != change.KindBTCWriteoff {
		return "the change is a " + c.Kind + " change", "", nil
	}
	if c.Status != ChangeApplied {
		return "the change is " + c.Status + ", not applied", "", nil
	}
	w, err := change.ParseBTCWriteoff(c.Payload)
	if err != nil {
		return "the change's payload does not read: " + err.Error(), "", nil
	}
	if w.Chain != s.Cfg.Chain || w.Record != record || w.Outpoint != outpoint || w.Value() != value || w.Account != account {
		return fmt.Sprintf("the change says %s %s %s %d sats to %s", w.Chain, w.Record, w.Outpoint, w.Value(), w.Account), w.Asset, nil
	}
	if txn != "writeoff:"+record {
		return "the ledger transaction is " + txn, w.Asset, nil
	}
	erows, err := s.Pool.Query(ctx, `SELECT account_id, amount::text FROM ledger_entries WHERE txn_id = $1`, txn)
	if err != nil {
		return "", "", err
	}
	entries := map[string]string{}
	n := 0
	for erows.Next() {
		var a, amt string
		if err := erows.Scan(&a, &amt); err != nil {
			erows.Close()
			return "", "", err
		}
		entries[a], n = amt, n+1
	}
	erows.Close()
	if err := erows.Err(); err != nil {
		return "", "", err
	}
	la := lossAcct(w.Chain, w.Asset)
	if n != 2 || entries[la] != fmt.Sprint(-value) || entries[account] != fmt.Sprint(value) {
		return fmt.Sprintf("ledger transaction %s does not move %d from %s to %s", txn, value, la, account), w.Asset, nil
	}
	v, err := readVerdict(ctx, s.Pool, changeID)
	if err != nil {
		return "", "", err
	}
	if verr := s.checkVerdict(c, v); verr != nil {
		return "the zone verdict: " + verr.Error(), w.Asset, nil
	}
	return "", w.Asset, nil
}

// writeoffRecheck checks the payload against the tables again, under the record's lock: the reason it can no longer be applied, or "".
func (s *Service) writeoffRecheck(ctx context.Context, tx pgx.Tx, w change.BTCWriteoff, requestedBy string) (string, error) {
	src, err := s.loadWriteoffSource(ctx, tx, w.Record, true)
	if errors.Is(err, ErrNotFound) {
		return "the record " + w.Record + " is gone", nil
	}
	if err != nil {
		return "", err
	}
	if p := src.problem(); p != "" {
		return p, nil
	}
	if src.outpoint != w.Outpoint || src.value != w.Value() || src.holding() != w.Holding || src.partition != w.Partition {
		return fmt.Sprintf("the output changed since the request: %s %d sats %s %s, the change says %s %s sats %s %s", src.outpoint, src.value, src.holding(), src.partition,
			w.Outpoint, w.ValueSats, w.Holding, w.Partition), nil
	}
	// Every other field the approvers saw, against what the core would build now: a payload the core did not build cannot be applied.
	if w.Asset != s.Cfg.Native {
		return fmt.Sprintf("the change names asset %q, the chain's native asset is %s", w.Asset, s.Cfg.Native), nil
	}
	if want := change.HoldingAccount(src.holding(), s.Cfg.Chain, s.Cfg.Native, src.partition); w.Account != want {
		return fmt.Sprintf("the change names account %s, the output is held in %s", w.Account, want), nil
	}
	if w.Address != src.address {
		return fmt.Sprintf("the change names address %q, the output is at %q", w.Address, src.address), nil
	}
	if w.RequestedBy != requestedBy {
		return fmt.Sprintf("the change says requested_by %q, it was requested by %q", w.RequestedBy, requestedBy), nil
	}
	if by, err := writtenOffBy(ctx, tx, w.Record); err != nil {
		return "", err
	} else if by != "" {
		return "the output is already written off by change " + by, nil
	}
	return "", nil
}

// ApplyApprovedWriteoffs applies every approved btc_writeoff change of this core's chain (the Reconcile timer, each tick): a write-off whose apply did
// not run after its last approval (the core stopped in between, or the approval reached another chain's core) is applied here. It returns how many changed.
func (s *Service) ApplyApprovedWriteoffs(ctx context.Context) (int, error) {
	if s.Cfg.Family != FamilyBTC {
		return 0, nil
	}
	rows, err := s.Pool.Query(ctx, `SELECT id::text FROM change_requests WHERE kind = $1 AND status = 'approved' AND payload->>'chain' = $2 ORDER BY created_at, id`,
		change.KindBTCWriteoff, s.Cfg.Chain)
	if err != nil {
		return 0, err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return 0, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	n := 0
	var errs []error
	for _, id := range ids {
		out, err := s.ApplyBTCWriteoff(ctx, id)
		if err != nil {
			errs = append(errs, fmt.Errorf("change %s: %w", id, err))
			continue
		}
		if out == WriteoffApplied || out == WriteoffCancelled {
			n++
		}
	}
	return n, errors.Join(errs...)
}

// pendingWriteoff is a resolved spent output with no write-off: Reconcile takes its value out of its own account pair and names it (awaiting_writeoff).
type pendingWriteoff struct {
	record, outpoint, partition, address string
	value                                int64
	deposit, cold                        bool
	// zone is the state of the record's approved write-off change, if any: "" none, "unverified" (the zone has not verified it yet), "verified"
	// (the next tick applies it), "refused" (the next tick cancels it); unverifiedSecs is how long it has been approved without a verdict.
	zone           string
	unverifiedSecs float64
}

// pendingWriteoffs lists this chain's resolved spent records whose output is spent and not written off.
func (s *Service) pendingWriteoffs(ctx context.Context) ([]pendingWriteoff, error) {
	rows, err := s.Pool.Query(ctx, `SELECT d.id, d.outpoint, u.partition_id, COALESCE(u.address, ''), u.value, u.deposit, u.cold,
		  CASE WHEN c.id IS NULL THEN '' WHEN c.apply_error IS NOT NULL THEN 'refused' WHEN c.zone_applied_at IS NOT NULL THEN 'verified' ELSE 'unverified' END,
		  CASE WHEN c.id IS NOT NULL AND c.zone_applied_at IS NULL AND c.apply_error IS NULL THEN GREATEST(EXTRACT(EPOCH FROM now() - c.updated_at), 0) ELSE 0 END::float8
		FROM btc_books_chain_diffs d
		JOIN btc_utxos u ON u.chain = d.chain AND u.txid = split_part(d.outpoint, ':', 1) AND u.vout::text = split_part(d.outpoint, ':', 2)
		LEFT JOIN LATERAL (SELECT id, zone_applied_at, apply_error, updated_at FROM change_requests
		  WHERE kind = 'btc_writeoff' AND status = 'approved' AND payload ->> 'record' = d.id AND payload ->> 'chain' = d.chain ORDER BY created_at DESC LIMIT 1) c ON true
		WHERE d.chain = $1 AND d.status = 'resolved' AND d.resolution = 'spent' AND u.status = 'spent'
		  AND NOT EXISTS (SELECT 1 FROM btc_writeoffs w WHERE w.record_id = d.id)
		ORDER BY d.id`, s.Cfg.Chain)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []pendingWriteoff
	for rows.Next() {
		var p pendingWriteoff
		if err := rows.Scan(&p.record, &p.outpoint, &p.partition, &p.address, &p.value, &p.deposit, &p.cold, &p.zone, &p.unverifiedSecs); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}
