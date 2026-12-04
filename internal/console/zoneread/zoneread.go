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
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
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
