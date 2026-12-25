package custody

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ws4charlie/quorum-vault/internal/chain"
	"github.com/ws4charlie/quorum-vault/internal/signjob"
)

type releaseChain struct {
	*fakeChain
	released []string
	keep     bool // the cell keeps the reservation (Bitcoin: the chain lost an output)
}

func (r *releaseChain) ReleaseUnsigned(_ context.Context, _ pgx.Tx, kind, id string) (bool, error) {
	if r.keep {
		return false, nil
	}
	r.released = append(r.released, kind+":"+id)
	return true, nil
}

// A refused attempt gives back what it reserved only when no signature can exist: every job is rejected, or still pending (and then it is rejected
// in the same transaction, so no gateway claims it afterwards). A job being signed, done or failed means a signature may exist: nothing is released.
func TestReleaseIfUnsignedOnlyWhenNoSignatureCanExist(t *testing.T) {
	ctx := context.Background()
	s, fc := newSvc(t)
	rc := &releaseChain{fakeChain: fc}
	s.Chain = rc
	part := s.Cfg.PartitionKey("ETH", 0).String()
	intent, _ := json.Marshal(signjob.Intent{Kind: "withdrawal", ID: "w1", PartitionID: part, Chain: testChain})
	mk := func(owner string, statuses ...string) Owner {
		o := Owner{Kind: "withdrawal", ID: owner, PartitionID: part}
		if err := InTx(ctx, s.Pool, func(tx pgx.Tx) error {
			for i, st := range statuses {
				id := JobAt(OwnerTrack(o).FirstJob(), i)
				if err := signjob.Enqueue(ctx, tx, signjob.Job{ID: id, PartitionID: part, KeyRef: "k", Chain: testChain, Intent: intent, Digest: []byte{byte(i), 1}, Payload: []byte(`{}`)}); err != nil {
					return err
				}
				if _, err := tx.Exec(ctx, `UPDATE sign_jobs SET status=$2 WHERE id=$1`, id, st); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		return o
	}
	status := func(o Owner, i int) string {
		var st string
		s.Pool.QueryRow(ctx, `SELECT status FROM sign_jobs WHERE id=$1`, JobAt(OwnerTrack(o).FirstJob(), i)).Scan(&st)
		return st
	}
	// All rejected: released.
	if ok, err := s.ReleaseIfUnsigned(ctx, mk("a", "rejected")); err != nil || !ok {
		t.Fatalf("one rejected job: %v %v", ok, err)
	}
	// One rejected, one still pending: released, and the pending one is rejected so no gateway claims it later.
	o := mk("b", "rejected", "pending")
	if ok, err := s.ReleaseIfUnsigned(ctx, o); err != nil || !ok {
		t.Fatalf("rejected and pending: %v %v", ok, err)
	}
	if status(o, 1) != "rejected" {
		t.Fatalf("the pending sibling is %s", status(o, 1))
	}
	// A signature may exist: nothing is released and nothing is touched.
	for _, st := range []string{"signing", "done", "failed"} {
		o := mk("c-"+st, "rejected", st, "pending")
		before := len(rc.released)
		if ok, err := s.ReleaseIfUnsigned(ctx, o); err != nil || ok || len(rc.released) != before {
			t.Fatalf("a %s sibling: released=%v err=%v", st, ok, err)
		}
		if status(o, 2) != "pending" {
			t.Fatalf("a %s sibling: the pending job was changed to %s", st, status(o, 2))
		}
	}
	if len(rc.released) != 2 {
		t.Fatalf("released %v", rc.released)
	}
	// The cell keeps the reservation (an output is gone): the result is false, not "released" (it used to be true).
	rc.keep = true
	if ok, err := s.ReleaseIfUnsigned(ctx, mk("e", "rejected")); err != nil || ok {
		t.Fatalf("kept by the cell: released=%v err=%v", ok, err)
	}
	rc.keep = false
	// A chain without a Releaser (EVM) releases nothing.
	s.Chain = fc
	if ok, err := s.ReleaseIfUnsigned(ctx, mk("d", "rejected")); err != nil || ok {
		t.Fatalf("no releaser: %v %v", ok, err)
	}
}

type cancelChain struct {
	*releaseChain
	built int
}

func (c *cancelChain) BuildCancel(context.Context, pgx.Tx, string, string) (chain.UnsignedTx, error) {
	c.built++
	return chain.UnsignedTx{Chain: testChain, Digest: []byte{9, 9}, Payload: []byte(`{}`), KeyRef: chain.KeyRef{Path: "k"}}, nil
}
func (c *cancelChain) Reservation(context.Context, chain.Querier, string, string) (chain.Reservation, error) {
	return chain.Reservation{Open: true, Account: "shard"}, nil
}

// On a chain whose attempts can be released, a cancel is built only when a signature may exist; otherwise EnqueueCancel says there is nothing to free
// and the caller releases the reservation. Refusals that the node makes of a broadcast are not retried for ever.
func TestEnqueueCancelOnlyWhenASignatureMayExist(t *testing.T) {
	ctx := context.Background()
	s, fc := newSvc(t)
	cc := &cancelChain{releaseChain: &releaseChain{fakeChain: fc}}
	s.Chain = cc
	part := s.Cfg.PartitionKey("ETH", 0).String()
	intent, _ := json.Marshal(signjob.Intent{Kind: "withdrawal", ID: "w1", PartitionID: part, Chain: testChain})
	mk := func(id string, statuses ...string) Owner {
		o := Owner{Kind: "withdrawal", ID: id, PartitionID: part}
		InTx(ctx, s.Pool, func(tx pgx.Tx) error {
			for i, st := range statuses {
				jid := JobAt(OwnerTrack(o).FirstJob(), i)
				if err := signjob.Enqueue(ctx, tx, signjob.Job{ID: jid, PartitionID: part, KeyRef: "k", Chain: testChain, Intent: intent, Digest: []byte{byte(i), 2}, Payload: []byte(`{}`)}); err != nil {
					return err
				}
				tx.Exec(ctx, `UPDATE sign_jobs SET status=$2 WHERE id=$1`, jid, st)
			}
			return nil
		})
		return o
	}
	if id, err := s.EnqueueCancel(ctx, mk("a", "rejected")); err != nil || id != "" || cc.built != 0 {
		t.Fatalf("all refused: id %q err %v built %d", id, err, cc.built)
	}
	if id, err := s.EnqueueCancel(ctx, mk("b", "done", "rejected")); err != nil || id == "" || cc.built != 1 {
		t.Fatalf("a signature exists: id %q err %v built %d", id, err, cc.built)
	}
	// SubmitJob does not return the node's judgement as an error that would be retried for ever.
	s.Chain = &sendChain{fakeChain: fc, err: chain.ErrBroadcastStuck}
	o := mk("c", "done")
	if h, err := s.SubmitJob(ctx, OwnerTrack(o).FirstJob(), o); err != nil || h != "" {
		t.Fatalf("stuck: %q %v", h, err)
	}
	s.Chain = &sendChain{fakeChain: fc, err: chain.ErrInputsSpent}
	if h, err := s.SubmitJob(ctx, OwnerTrack(o).FirstJob(), o); err != nil || h != "" {
		t.Fatalf("inputs spent: %q %v", h, err)
	}
}

type sendChain struct {
	*fakeChain
	err error
}

func (c *sendChain) Outcome(context.Context, string, string) (chain.Outcome, error) {
	return chain.Outcome{State: chain.OutcomeOpen}, nil
}
func (c *sendChain) Assemble(chain.UnsignedTx, []chain.Signature) (chain.SignedTx, error) {
	return chain.SignedTx{Raw: []byte{1}}, nil
}
func (c *sendChain) Broadcast(context.Context, chain.SignedTx) (string, error) { return "", c.err }

// Bitcoin (VB4b-fix2): an attempt of several inputs is one sign job per input (JobAt: input 0, input 1). The gateway refuses input 0 with NoClaim
// while it still retries input 1 (signing until its lease ends). EnqueueCancel decides nothing then: no cancel of coins nobody claimed (the zone would
// refuse it and the owner would park), a retryable ErrSiblingSigning. Once input 1 is refused too: nothing to free (released, not parked); once it is
// done: the cancel. A cosigner's refusal (the gateway reserved and holds the claim) is unchanged: the cancel is built at once.
func TestEnqueueCancelWaitsForTheAttemptsOtherInputs(t *testing.T) {
	s, fc := newSvc(t)
	orig := s.Cfg.Family
	s.Cfg.Family = FamilyBTC
	cc := &cancelChain{releaseChain: &releaseChain{fakeChain: fc}}
	s.Chain = cc
	part := s.Cfg.PartitionKey("ETH", 0).String()
	intent, _ := json.Marshal(signjob.Intent{Kind: "withdrawal", ID: "w1", PartitionID: part, Chain: testChain})
	bg := context.Background()
	type job struct{ status, why string }
	mk := func(id string, jobs ...job) Owner {
		o := Owner{Kind: "withdrawal", ID: id, PartitionID: part}
		if err := InTx(bg, s.Pool, func(tx pgx.Tx) error {
			for i, j := range jobs {
				jid := JobAt(OwnerTrack(o).FirstJob(), i)
				if err := signjob.Enqueue(bg, tx, signjob.Job{ID: jid, PartitionID: part, KeyRef: "k", Chain: testChain, Intent: intent, Digest: []byte{byte(i), 3}, Payload: []byte(`{}`)}); err != nil {
					return err
				}
				if _, err := tx.Exec(bg, `UPDATE sign_jobs SET status=$2, reject_reason=NULLIF($3, '') WHERE id=$1`, jid, j.status, j.why); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		return o
	}
	set := func(o Owner, i int, st string) {
		if _, err := s.Pool.Exec(bg, `UPDATE sign_jobs SET status=$2 WHERE id=$1`, JobAt(OwnerTrack(o).FirstJob(), i), st); err != nil {
			t.Fatal(err)
		}
	}
	// a deadline makes the call's own wait short (half of it): the test does not depend on how long the wait is
	short := func() (context.Context, context.CancelFunc) { return context.WithTimeout(bg, 200*time.Millisecond) }
	cancels := func() int {
		var n int
		s.Pool.QueryRow(bg, `SELECT count(*) FROM sign_jobs WHERE starts_with(id, 'cancel:')`).Scan(&n)
		return n
	}

	refused := job{"rejected", "zone_chain_check: missing: ..."}
	o := mk("w-a", refused, job{"signing", ""})
	ctx, cancel := short()
	id, err := s.EnqueueCancel(ctx, o)
	cancel()
	if !errors.Is(err, ErrSiblingSigning) || id != "" || cc.built != 0 || cancels() != 0 {
		t.Fatalf("input 1 still signing: id %q err %v built %d", id, err, cc.built)
	}
	// input 1 refused too (NoClaim): nothing to free, the caller releases
	set(o, 1, "rejected")
	if id, err := s.EnqueueCancel(bg, o); err != nil || id != "" || cc.built != 0 {
		t.Fatalf("both inputs refused: id %q err %v built %d", id, err, cc.built)
	}
	if ok, err := s.ReleaseIfUnsigned(bg, o); err != nil || !ok {
		t.Fatalf("both refused, not released: %v %v", ok, err)
	}
	// input 1 done instead: a signature exists, the cancel is built
	o = mk("w-b", refused, job{"signing", ""})
	set(o, 1, "done")
	if id, err := s.EnqueueCancel(bg, o); err != nil || id == "" || cc.built != 1 {
		t.Fatalf("input 1 done: id %q err %v built %d", id, err, cc.built)
	}
	// a cosigner's refusal of input 0 while input 1 is signing: the gateway holds the claims, the cancel is built at once (unchanged)
	o = mk("w-c", job{"rejected", "signer_refused: cosigner-b: zone_chain_check: missing"}, job{"signing", ""})
	if id, err := s.EnqueueCancel(bg, o); err != nil || id == "" || cc.built != 2 {
		t.Fatalf("cosigner refusal: id %q err %v built %d", id, err, cc.built)
	}
	// not Bitcoin (the service's own family in these tests): unchanged, a signing job means a signature may exist
	s.Cfg.Family = orig
	o = mk("w-d", refused, job{"signing", ""})
	if id, err := s.EnqueueCancel(bg, o); err != nil || id == "" || cc.built != 3 {
		t.Fatalf("not bitcoin: id %q err %v built %d", id, err, cc.built)
	}
}
