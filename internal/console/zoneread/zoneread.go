// Package zoneread reads the table zone_status for the console's handlers and for nothing else. The table is what the signing zone's checkers report about
// themselves; it is information for people, and the core decides nothing from it. A test in internal/console checks that this package is imported by the
// console alone and that no other source names the table.
//
// Note what that check is: a convention that the code follows, not enforcement. The database role of the core may SELECT the table (the console runs in the core's
// process), so a future change that read it elsewhere would work; the test is what stops it from merging.
package zoneread

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ws4charlie/quorum-vault/internal/gateway"
)

// Fresh is how young a heartbeat must be for the checker to count as up.
const Fresh = 60 * time.Second

// Row is one checker's report.
type Row struct {
	Name string
	Beat time.Time     // the heartbeat: the database's time when the row was written (never the checker's own clock)
	Age  time.Duration // how old it is by the same database's clock, at the read
	// Setting, Approver and Keyset are the versions the checker holds (nil: it could not read them).
	Setting  *int64
	Approver *int64
	Keyset   *int64
	Gate     json.RawMessage // the effective Gate setting, public data
}

// Up is true while the heartbeat is younger than Fresh. The age comes from the database, so no clock of a checker or of the core decides.
func (r Row) Up() bool { return r.Age < Fresh }

// Load reads every reported row, by checker name.
func Load(ctx context.Context, pool *pgxpool.Pool) (map[string]Row, error) {
	rows, err := pool.Query(ctx, `SELECT name, heartbeat, extract(epoch FROM now() - heartbeat), setting_version, approver_seq, keyset_seq, gate_setting FROM zone_status`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]Row{}
	for rows.Next() {
		var r Row
		var age float64
		var gs []byte
		if err := rows.Scan(&r.Name, &r.Beat, &age, &r.Setting, &r.Approver, &r.Keyset, &gs); err != nil {
			return nil, err
		}
		r.Age, r.Gate = time.Duration(age*float64(time.Second)), gs
		out[r.Name] = r
	}
	return out, rows.Err()
}

// InForce is the Gate setting in force across the named checkers: the lowest version reported by a live checker that has one, and the row it came from (the setting the zone
// would act on is the least advanced one). ok is false when no live checker reports a setting.
func InForce(rows map[string]Row, checkers []string) (version int64, from Row, ok bool) {
	for _, n := range checkers {
		r, has := rows[n]
		if !has || !r.Up() || r.Setting == nil || len(r.Gate) == 0 {
			continue
		}
		if !ok || *r.Setting < version {
			version, from, ok = *r.Setting, r, true
		}
	}
	return
}

// ErrBaseUnknown is a base for a proposal that cannot be told: the zone does not agree with the core's own record of the last applied change.
// ErrZoneSilent is the gateway not reporting a setting yet (a wait, not a disagreement).
var ErrZoneSilent = errors.New("zoneread: the gateway does not report a setting")

var ErrBaseUnknown = errors.New("zoneread: the setting in force cannot be told: the zone and the last applied change disagree, or the zone does not report")

// GateBase is the setting a new proposal and an approver's diff are measured against, and it is NOT taken from the rows that a worker can write (the cosigners' rows of zone_status: the
// worker writes them, and InForce picks the lowest). It is, in this order:
//  1. the payload of the last APPLIED gate_setting change (the core's own record, written only through the approval and the zone's marker), provided the GATEWAY's report (a row the
//     worker cannot write) says that version is in force; another version is ErrBaseUnknown;
//     the version is read as the database reads it everywhere (gate_change_payload_version, migration 0055): a change whose payload has no whole-number version
//     is never the base (it cannot become applied either: gate_change_in_force, 0056), so it neither fails this read nor is taken;
//  2. when no change was ever applied (the zone started from its bootstrap setting), the gateway's own published setting.
//
// The gateway must be up. A cosigner that lags or lies changes nothing here.
func GateBase(ctx context.Context, pool *pgxpool.Pool) (gateway.PublicGateSetting, error) {
	var zero gateway.PublicGateSetting
	rows, err := Load(ctx, pool)
	if err != nil {
		return zero, err
	}
	gw, ok := rows["gateway"]
	if !ok || !gw.Up() || gw.Setting == nil || len(gw.Gate) == 0 {
		return zero, ErrZoneSilent
	}
	var payload []byte
	err = pool.QueryRow(ctx, `SELECT payload::text FROM change_requests WHERE kind = 'gate_setting' AND status = 'applied' AND gate_change_payload_version(payload) IS NOT NULL ORDER BY gate_change_payload_version(payload) DESC LIMIT 1`).Scan(&payload)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		var pub gateway.PublicGateSetting
		if err := json.Unmarshal(gw.Gate, &pub); err != nil {
			return zero, err
		}
		return pub, nil
	case err != nil:
		return zero, err
	}
	var p gateway.GatePayload
	if err := json.Unmarshal(payload, &p); err != nil {
		return zero, err
	}
	if *gw.Setting != p.Version {
		return zero, fmt.Errorf("%w: the gateway has version %d in force, the last applied change is version %d", ErrBaseUnknown, *gw.Setting, p.Version)
	}
	return gateway.PublicOfFile(p.Version, p.Setting), nil
}
