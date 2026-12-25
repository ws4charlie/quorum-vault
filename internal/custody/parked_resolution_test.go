package custody

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ws4charlie/quorum-vault/internal/change"
)

// pkEnv: a parked batch B1 of the write-off environment's chain, and a parked_release proposed for it by alice.
type pkEnv struct {
	*woEnv
	change string
	reason string
}

func newPkEnv(t *testing.T) *pkEnv {
	t.Helper()
	e := &pkEnv{woEnv: newWoEnv(t), reason: "parked: the replacement of an input spent by a transaction we did not make was refused by the zone: keyset_state: generation 1 is compromised"}
	if _, err := e.s.Pool.Exec(e.ctx, `INSERT INTO btc_batches (id, chain, partition_id, status, reason) VALUES ('B1', $1, $2, 'broadcast', $3)`, e.s.Cfg.Chain, e.part, e.reason); err != nil {
		t.Fatal(err)
	}
	p, _ := json.Marshal(change.ParkedRelease{OwnerKind: "batch", OwnerID: "B1", Chain: e.s.Cfg.Chain, Action: change.ParkedActionCancel, Reason: e.reason,
		Tracks: []string{"batch:B1", "cancel:batch:B1"}, Note: "INC-7", RequestedBy: "alice"})
	c, _, err := e.s.CreateChange(e.ctx, ChangeRequest{Kind: change.KindParkedRelease, Payload: p, RequestedBy: "alice", IdempotencyKey: "pk-1", parked: true})
	if err != nil {
		t.Fatal(err)
	}
	e.change = c.ID
	return e
}

// approve records bob's and carol's approvals (the shape the routes store) and the change becomes approved.
func (e *pkEnv) approve(actors ...string) {
	e.t.Helper()
	var aps []map[string]string
	for _, a := range actors {
		aps = append(aps, map[string]string{"actor": a})
	}
	raw, _ := json.Marshal(aps)
	if _, err := e.s.Pool.Exec(e.ctx, `UPDATE change_requests SET approvals = $2::jsonb, status = 'approved' WHERE id = $1`, e.change, string(raw)); err != nil {
		e.t.Fatal(err)
	}
}

// mark records the zone's verdict on the parked_release as the gateway does (zone_parked_mark), signed by key under kid with what sign builds.
func (e *pkEnv) mark(ok bool, ops []string, at time.Time, key ed25519.PrivateKey, sign func(c Change, at time.Time) change.Verdict) {
	e.t.Helper()
	c, err := e.s.GetChange(e.ctx, e.change)
	if err != nil {
		e.t.Fatal(err)
	}
	v := sign(c, at)
	var r *string
	if !ok {
		why := "refused"
		r = &why
	}
	if ops == nil {
		ops = []string{}
	}
	var marked bool
	if err := e.s.Pool.QueryRow(e.ctx, `SELECT zone_parked_mark($1::uuid, $2, $3, $4, $5, $6, $7)`, e.change, ok, r, at, ops, "zone-1", v.Sign(key)).Scan(&marked); err != nil || !marked {
		e.t.Fatalf("zone mark: %v %v", marked, err)
	}
}

func (e *pkEnv) goodVerdict(ops []string) func(c Change, at time.Time) change.Verdict {
	return func(c Change, at time.Time) change.Verdict {
		return change.ParkedVerdict(c.Org, c.ID, c.Hash[:], true, ops, at, change.ParkedActionCancel)
	}
}

func (e *pkEnv) record() error {
	return InTx(e.ctx, e.s.Pool, func(tx pgx.Tx) error { _, err := e.s.recordResolution(e.ctx, tx, e.change); return err })
}

func (e *pkEnv) parkedCheck() Check {
	e.t.Helper()
	var rep Report
	if err := e.s.parkedVerdictCheck(e.ctx, &rep); err != nil {
		e.t.Fatal(err)
	}
	for _, c := range rep.Checks {
		if c.Name == "parked_verdicts" {
			return c
		}
	}
	e.t.Fatal("no parked_verdicts check")
	return Check{}
}

// PC1 items 2–3: a parked_resolutions row is written only on a verified, signed zone verdict within the window, for the owner still parked with the
// snapshot; the change is applied only with the row; one open resolution per owner; Reconcile re-checks every verdict.
func TestParkedResolutionOnlyOnTheZonesVerifiedWord(t *testing.T) {
	now := func() time.Time { return time.Now().UTC().Truncate(time.Second) }
	ops := []string{"bob", "carol"}

	t.Run("verified: recorded, applied, Reconcile green", func(t *testing.T) {
		e := newPkEnv(t)
		e.approve(ops...)
		e.mark(true, ops, now(), e.vkey, e.goodVerdict(ops))
		if err := e.record(); err != nil {
			t.Fatal(err)
		}
		if _, err := e.s.Pool.Exec(e.ctx, `UPDATE change_requests SET status='applied' WHERE id=$1`, e.change); err != nil {
			t.Fatal(err)
		}
		if c := e.parkedCheck(); !c.OK {
			t.Fatalf("red: %s", c.Detail)
		}
		// one open resolution per owner
		if _, err := e.s.Pool.Exec(e.ctx, `INSERT INTO parked_resolutions (change_id, owner_kind, owner_id, chain, action, reason, tracks)
			SELECT change_id, owner_kind, owner_id, chain, action, reason, tracks FROM parked_resolutions`); err == nil {
			t.Fatal("a second resolution of the same change/owner was written")
		}
	})
	t.Run("no verdict: nothing recorded, the guard refuses a direct insert, not applied", func(t *testing.T) {
		e := newPkEnv(t)
		e.approve(ops...)
		if err := e.record(); !errors.Is(err, ErrParkedVerdict) {
			t.Fatalf("got %v", err)
		}
		_, err := e.s.Pool.Exec(e.ctx, `INSERT INTO parked_resolutions (change_id, owner_kind, owner_id, chain, action, reason, tracks) VALUES ($1,'batch','B1',$2,'cancel',$3,$4)`,
			e.change, e.s.Cfg.Chain, e.reason, []string{"batch:B1", "cancel:batch:B1"})
		if err == nil || !strings.Contains(err.Error(), "not approved and verified by the zone") {
			t.Fatalf("direct insert: %v", err)
		}
		if _, err := e.s.Pool.Exec(e.ctx, `UPDATE change_requests SET status='applied' WHERE id=$1`, e.change); err == nil {
			t.Fatal("applied without a resolution")
		}
	})
	for name, c := range map[string]struct {
		key  func(e *pkEnv) ed25519.PrivateKey
		sign func(e *pkEnv) func(Change, time.Time) change.Verdict
		ops  []string
	}{
		"a forged signature (another key)": {key: func(*pkEnv) ed25519.PrivateKey { _, k, _ := ed25519.GenerateKey(rand.Reader); return k }},
		"a write-off verdict (wrong prefix)": {sign: func(e *pkEnv) func(Change, time.Time) change.Verdict {
			return func(c Change, at time.Time) change.Verdict {
				return change.Verdict{Org: c.Org, ChangeID: c.ID, ChangeHash: c.Hash[:], OK: true, Operators: ops, VerifiedAt: at}
			}
		}},
		"signed for abandon": {sign: func(e *pkEnv) func(Change, time.Time) change.Verdict {
			return func(c Change, at time.Time) change.Verdict {
				return change.ParkedVerdict(c.Org, c.ID, c.Hash[:], true, ops, at, change.ParkedActionAbandon)
			}
		}},
		"the requester counted":           {ops: []string{"alice", "bob"}},
		"an operator who did not approve": {ops: []string{"bob", "dave"}},
	} {
		t.Run(name, func(t *testing.T) {
			e := newPkEnv(t)
			e.approve(ops...)
			key, vops := e.vkey, ops
			if c.key != nil {
				key = c.key(e)
			}
			if c.ops != nil {
				vops = c.ops
			}
			sign := e.goodVerdict(vops)
			if c.sign != nil {
				sign = c.sign(e)
			}
			e.mark(true, vops, now(), key, sign)
			if err := e.record(); !errors.Is(err, ErrParkedVerdict) {
				t.Fatalf("recorded on a bad verdict: %v", err)
			}
			// written straight past the core (the database cannot check a signature): Reconcile names it
			if _, err := e.s.Pool.Exec(e.ctx, `INSERT INTO parked_resolutions (change_id, owner_kind, owner_id, chain, action, reason, tracks) VALUES ($1,'batch','B1',$2,'cancel',$3,$4)`,
				e.change, e.s.Cfg.Chain, e.reason, []string{"batch:B1", "cancel:batch:B1"}); err != nil {
				t.Fatal(err)
			}
			if _, err := e.s.Pool.Exec(e.ctx, `UPDATE change_requests SET status='applied' WHERE id=$1`, e.change); err != nil {
				t.Fatal(err)
			}
			if ck := e.parkedCheck(); ck.OK {
				t.Fatalf("Reconcile green on %s", name)
			}
		})
	}
	t.Run("verified after the window: the guard refuses", func(t *testing.T) {
		e := newPkEnv(t)
		e.approve(ops...)
		c, _ := e.s.GetChange(e.ctx, e.change)
		late := c.ExpiresAt.Add(time.Minute).Truncate(time.Second)
		e.mark(true, ops, late, e.vkey, e.goodVerdict(ops))
		if err := e.record(); err == nil || !strings.Contains(err.Error(), "within its approval window") {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("the owner's park changed since approval: the guard refuses", func(t *testing.T) {
		e := newPkEnv(t)
		e.approve(ops...)
		e.mark(true, ops, now(), e.vkey, e.goodVerdict(ops))
		if _, err := e.s.Pool.Exec(e.ctx, `UPDATE btc_batches SET reason = reason || ' (again)' WHERE id='B1'`); err != nil {
			t.Fatal(err)
		}
		if err := e.record(); err == nil || !strings.Contains(err.Error(), "no longer parked with the reason") {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("a zone refusal: nothing recorded", func(t *testing.T) {
		e := newPkEnv(t)
		e.approve(ops...)
		e.mark(false, nil, now(), e.vkey, func(c Change, at time.Time) change.Verdict {
			return change.ParkedVerdict(c.Org, c.ID, c.Hash[:], false, nil, at, change.ParkedActionCancel)
		})
		if err := e.record(); !errors.Is(err, ErrParkedVerdict) {
			t.Fatalf("got %v", err)
		}
		if ck := e.parkedCheck(); !ck.OK {
			t.Fatalf("a well-signed refusal is not a difference: %s", ck.Detail)
		}
	})
}

// A resolution only ends, once; rows are never removed.
func TestParkedResolutionOnlyEnds(t *testing.T) {
	e := newPkEnv(t)
	ops := []string{"bob", "carol"}
	e.approve(ops...)
	e.mark(true, ops, time.Now().UTC().Truncate(time.Second), e.vkey, e.goodVerdict(ops))
	if err := e.record(); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{`UPDATE parked_resolutions SET reason='parked: other'`, `UPDATE parked_resolutions SET status='settled'`, `DELETE FROM parked_resolutions`} {
		if _, err := e.s.Pool.Exec(e.ctx, q); err == nil {
			t.Fatalf("%s: allowed", q)
		}
	}
	if _, err := e.s.Pool.Exec(e.ctx, `UPDATE parked_resolutions SET status='settled', result='k1', ended_at=now()`); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.Pool.Exec(e.ctx, `UPDATE parked_resolutions SET status='refused', ended_at=now()`); err == nil {
		t.Fatal("an ended resolution changed")
	}
}
