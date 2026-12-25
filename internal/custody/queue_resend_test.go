package custody

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/ws4charlie/quorum-vault/internal/auth/authtest"
	"github.com/ws4charlie/quorum-vault/internal/chain"
)

// lapse sets the withdrawal's approval to have ended `ago` before now.
func lapse(t *testing.T, s *Service, id string, ago time.Duration) {
	t.Helper()
	if _, err := s.Pool.Exec(context.Background(), `UPDATE withdrawals SET not_after=$2 WHERE id=$1`, id, s.Now().Add(-ago).Unix()); err != nil {
		t.Fatal(err)
	}
}

func holdOf(t *testing.T, s *Service, id string) (string, string) {
	t.Helper()
	var st, amt string
	if err := s.Pool.QueryRow(context.Background(), `SELECT status, amount::text FROM ledger_holds WHERE id=$1`, "wd-hold:"+id).Scan(&st, &amt); err != nil {
		t.Fatal(err)
	}
	return st, amt
}

// PC0-fix1: QueueTick voids a lapsed queued member resent from a cancelled batch only once the chain proves no version of that batch paid it. Otherwise
// it returns the state unchanged with no error (the workflow polls again), keeps the hold, and after 1 h past the approval writes one ALERT.
func TestQueueTickVoidsALapsedResendOnlyOnTheChainsWord(t *testing.T) {
	ctx := context.Background()
	below := fmt.Errorf("%w: batch B1: its cancel k1 is 5 confirmations, 6 needed", chain.ErrBatchMayHavePaid)
	mined := fmt.Errorf("%w: batch B1: its version v1 is in the chain (3 confirmations): it may have paid", chain.ErrBatchMayHavePaid)
	down := fmt.Errorf("%w: connection refused", chain.ErrNodeUnavailable)
	setup := func(t *testing.T, answer error) (*Service, *proverChain, string) {
		s, fc := newSvc(t)
		pc := &proverChain{fakeChain: fc, gone: map[string]error{"B1": answer}}
		s.Chain = pc
		return s, pc, resendMember(t, s, false)
	}
	alerted := func(s *Service, id string) bool { _, ok := s.resendAlerted.Load(id); return ok }
	pendingHold := func(t *testing.T, s *Service, id string) {
		t.Helper()
		if hs, amt := holdOf(t, s, id); hs != "pending" || amt != "100" {
			t.Fatalf("hold %s %s, want pending 100", hs, amt)
		}
	}

	t.Run("lapsed and proven: voided", func(t *testing.T) {
		s, pc, id := setup(t, nil)
		lapse(t, s, id, time.Minute)
		st, err := s.QueueTick(ctx, id)
		if err != nil || st.Status != WdFailed || len(pc.asked) != 1 {
			t.Fatalf("%+v %v asked %v", st, err, pc.asked)
		}
		if hs, _ := holdOf(t, s, id); hs != "voided" {
			t.Fatalf("hold %s", hs)
		}
	})
	t.Run("lapsed and below depth: waits, then voided once at depth", func(t *testing.T) {
		s, pc, id := setup(t, below)
		lapse(t, s, id, time.Minute)
		st, err := s.QueueTick(ctx, id)
		if err != nil || st.Status != WdApproved || !st.Queued {
			t.Fatalf("below depth: %+v %v", st, err)
		}
		pendingHold(t, s, id)
		if alerted(s, id) {
			t.Fatal("an ALERT before 1 h")
		}
		pc.gone["B1"] = nil
		if st, err = s.QueueTick(ctx, id); err != nil || st.Status != WdFailed {
			t.Fatalf("at depth: %+v %v", st, err)
		}
		asked := len(pc.asked)
		if st, err = s.QueueTick(ctx, id); err != nil || st.Status != WdFailed || len(pc.asked) != asked {
			t.Fatalf("again: %+v %v (asked %d, was %d)", st, err, len(pc.asked), asked)
		}
		var voids int
		if err := s.Pool.QueryRow(ctx, `SELECT count(*) FROM ledger_txns WHERE id=$1`, "wd-void:"+id).Scan(&voids); err != nil || voids != 1 {
			t.Fatalf("voided %d times %v", voids, err)
		}
	})
	t.Run("lapsed and a version mined: never voided, one ALERT after 1 h", func(t *testing.T) {
		s, _, id := setup(t, mined)
		lapse(t, s, id, 2*time.Hour)
		for i := 0; i < 3; i++ {
			if st, err := s.QueueTick(ctx, id); err != nil || st.Status != WdApproved {
				t.Fatalf("tick %d: %+v %v", i, st, err)
			}
		}
		if !alerted(s, id) {
			t.Fatal("no ALERT")
		}
		pendingHold(t, s, id)
	})
	t.Run("lapsed and the node down: not voided, no error", func(t *testing.T) {
		s, _, id := setup(t, down)
		lapse(t, s, id, time.Minute)
		st, err := s.QueueTick(ctx, id)
		if err != nil || st.Status != WdApproved {
			t.Fatalf("%+v %v", st, err)
		}
		pendingHold(t, s, id)
	})
	t.Run("lapsed without resend_of: voided as before, the chain not asked", func(t *testing.T) {
		s, pc, id := setup(t, mined)
		if _, err := s.Pool.Exec(ctx, `UPDATE withdrawals SET resend_of=NULL WHERE id=$1`, id); err != nil {
			t.Fatal(err)
		}
		lapse(t, s, id, time.Minute)
		st, err := s.QueueTick(ctx, id)
		if err != nil || st.Status != WdFailed || len(pc.asked) != 0 {
			t.Fatalf("%+v %v asked %v", st, err, pc.asked)
		}
	})
}

// flipChain proves the batch gone on the first question and refuses every later one.
type flipChain struct {
	*proverChain
}

func (c *flipChain) BatchGone(_ context.Context, batchID, _ string) error {
	c.asked = append(c.asked, batchID)
	if len(c.asked) == 1 {
		return nil
	}
	return fmt.Errorf("%w: batch %s: a second answer", chain.ErrBatchMayHavePaid, batchID)
}

// PC0-fix1 P3-1: the reject route checks the chain once (CheckResendVoid), records the rejection, then cancels without a second check, so no later answer
// can refuse after the rejection is recorded. The exported CancelWithdrawal still checks for itself.
func TestRejectRouteAsksTheChainOnce(t *testing.T) {
	ctx := context.Background()
	s, fc := newSvc(t)
	fl := &flipChain{&proverChain{fakeChain: fc, gone: map[string]error{}}}
	s.Chain = fl
	id := resendMember(t, s, false)
	is, h := apiWith(t, s, false)
	res := do(h, "POST", "/v2/withdrawals/"+id+"/rejections", tok(is, authtest.Spec{Sub: "bob", Roles: []string{"approver"}}), map[string]any{"reason": "customer asked"})
	if res.Code != 200 || len(fl.asked) != 1 || wdStatus(t, s, id) != WdFailed {
		t.Fatalf("code %d (%s), asked %v, status %s", res.Code, res.Body.String(), fl.asked, wdStatus(t, s, id))
	}
	var rejections int
	if err := s.Pool.QueryRow(ctx, `SELECT count(*) FROM outbox WHERE topic='qv.audit' AND payload->>'type'='withdrawal.rejected' AND key=$1`, id).Scan(&rejections); err != nil || rejections != 1 {
		t.Fatalf("%d rejections %v", rejections, err)
	}

	s2, fc2 := newSvc(t)
	fl2 := &flipChain{&proverChain{fakeChain: fc2, gone: map[string]error{}}}
	s2.Chain = fl2
	id2 := resendMember(t, s2, false)
	if err := s2.CheckResendVoid(ctx, id2); err != nil {
		t.Fatal(err)
	}
	if err := s2.CancelWithdrawal(ctx, id2, "x", nil); !errors.Is(err, ErrResendUnproven) || wdStatus(t, s2, id2) != WdApproved {
		t.Fatalf("CancelWithdrawal without its own check: %v", err)
	}
	if hs, amt := holdOf(t, s2, id2); hs != "pending" || amt != "100" {
		t.Fatalf("hold after the refusal: %s %s", hs, amt)
	}
}
