package custody

import (
	"context"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/jackc/pgx/v5"

	"github.com/ws4charlie/quorum-vault/internal/auth/authtest"
	"github.com/ws4charlie/quorum-vault/internal/chain"
)

// proverChain answers BatchGone per batch as the chain would (chain.BatchGoneProver) and records which batches were asked.
type proverChain struct {
	*fakeChain
	gone  map[string]error // batch -> BatchGone's answer
	asked []string
}

func (c *proverChain) BatchGone(_ context.Context, batchID, _ string) error {
	c.asked = append(c.asked, batchID)
	return c.gone[batchID]
}

// A queued withdrawal resent from batch B1 (cancelled, cancel_tx k1), parked or not.
func resendMember(t *testing.T, s *Service, parked bool) string {
	t.Helper()
	ctx := context.Background()
	if _, _, err := s.CreateCustomer(ctx, "ops", "c1", ""); err != nil {
		t.Fatal(err)
	}
	if err := InTx(ctx, s.Pool, func(tx pgx.Tx) error {
		return s.transfer(ctx, tx, "pre", depAcct(testChain, "ETH"), custAcct("c1", testChain, "ETH"), big.NewInt(1000), nil)
	}); err != nil {
		t.Fatal(err)
	}
	to := common.HexToAddress("0x52908400098527886E0F7030069857D2E4169EE7").Hex()
	w, _, err := s.RequestWithdrawal(ctx, WithdrawalRequest{Actor: "ini", IdempotencyKey: "k1", Customer: "c1", Asset: "ETH", To: to, Amount: big.NewInt(100)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Pool.Exec(ctx, `INSERT INTO btc_batches (id, chain, partition_id, status, cancel_tx) VALUES ('B1', $1, $2, 'cancelled', 'k1')`, testChain, w.PartitionID); err != nil {
		t.Fatal(err)
	}
	fr := ""
	if parked {
		fr = ParkedPrefix + " no output is held for the resend of a cancelled batch: batch B1: held output ab:0 quarantined as books vs chain drift"
	}
	if _, err := s.Pool.Exec(ctx, `UPDATE withdrawals SET status='approved', queued_at=now(), resend_of='B1', failure_reason=NULLIF($2,'') WHERE id=$1`, w.ID, fr); err != nil {
		t.Fatal(err)
	}
	return w.ID
}

func wdStatus(t *testing.T, s *Service, id string) string {
	t.Helper()
	var st string
	if err := s.Pool.QueryRow(context.Background(), `SELECT status FROM withdrawals WHERE id=$1`, id).Scan(&st); err != nil {
		t.Fatal(err)
	}
	return st
}

// PC0 G1: the reject route voids a member resent from a cancelled batch only when the chain proves no version of that batch paid it; otherwise 409 (503
// when the node cannot answer), the hold kept and no rejection recorded. Parked and unparked members alike.
func TestRejectOfAResendMemberChecksTheChain(t *testing.T) {
	ctx := context.Background()
	for _, parked := range []bool{false, true} {
		for _, c := range []struct {
			name   string
			answer error
			code   int
		}{
			{"cancel at depth", nil, 200},
			{"cancel below depth", fmt.Errorf("%w: batch B1: its cancel k1 is 5 confirmations, 6 needed", chain.ErrBatchMayHavePaid), 409},
			{"cancel missing", fmt.Errorf("%w: batch B1: its cancel k1 is not known to the node", chain.ErrBatchMayHavePaid), 409},
			{"a version mined", fmt.Errorf("%w: batch B1: its version v1 is in the chain (3 confirmations): it may have paid; see docs/runbooks/btc-deep-reorg.md", chain.ErrBatchMayHavePaid), 409},
			{"a version shares no input", fmt.Errorf("%w: batch B1: version v2 shares no input with the cancel k1", chain.ErrBatchMayHavePaid), 409},
			{"node down", fmt.Errorf("%w: connection refused", chain.ErrNodeUnavailable), 503},
		} {
			t.Run(fmt.Sprintf("parked %v/%s", parked, c.name), func(t *testing.T) {
				s, fc := newSvc(t)
				pc := &proverChain{fakeChain: fc, gone: map[string]error{"B1": c.answer}}
				s.Chain = pc
				id := resendMember(t, s, parked)
				is, h := apiWith(t, s, false)
				res := do(h, "POST", "/v2/withdrawals/"+id+"/rejections", tok(is, authtest.Spec{Sub: "bob", Roles: []string{"approver"}}), map[string]any{"reason": "customer asked"})
				if res.Code != c.code {
					t.Fatalf("code %d (%s), want %d", res.Code, res.Body.String(), c.code)
				}
				var rejections int
				if err := s.Pool.QueryRow(ctx, `SELECT count(*) FROM outbox WHERE topic='qv.audit' AND payload->>'type'='withdrawal.rejected' AND key=$1`, id).Scan(&rejections); err != nil {
					t.Fatal(err)
				}
				st := wdStatus(t, s, id)
				if c.code == 200 {
					if st != WdFailed || rejections != 1 {
						t.Fatalf("proven: status %s, %d rejections; want voided once", st, rejections)
					}
					return
				}
				if st != WdApproved || rejections != 0 || !strings.Contains(res.Body.String(), "batch B1") {
					t.Fatalf("refused: status %s, %d rejections, body %s; want the hold kept, nothing recorded, the reason named", st, rejections, res.Body.String())
				}
			})
		}
	}
}

// A resend of a resend: the withdrawal was in B1 (cancelled), then in B2 (cancelled, resend_of B1 on its item). Every batch back to the first is checked:
// B2 proven but B1 not refuses (B1's cancel may have been reorged out from under B2's inputs); both proven voids. CancelWithdrawal itself checks too.
// A chain that cannot prove a batch gone, or a batch with no cancel recorded, refuses.
func TestRejectOfAResendOfAResendChecksEveryBatch(t *testing.T) {
	ctx := context.Background()
	setup := func(t *testing.T, gone map[string]error) (*Service, *proverChain, string) {
		s, fc := newSvc(t)
		pc := &proverChain{fakeChain: fc, gone: gone}
		s.Chain = pc
		id := resendMember(t, s, false)
		var part string
		s.Pool.QueryRow(ctx, `SELECT partition_id FROM btc_batches WHERE id='B1'`).Scan(&part)
		if _, err := s.Pool.Exec(ctx, `INSERT INTO btc_batches (id, chain, partition_id, status, cancel_tx) VALUES ('B2', $1, $2, 'cancelled', 'k2')`, testChain, part); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Pool.Exec(ctx, `INSERT INTO btc_batch_items (batch_id, withdrawal_id, position, vout, amount, resend_of) VALUES ('B2', $1, 0, 0, 100, 'B1')`, id); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Pool.Exec(ctx, `UPDATE withdrawals SET resend_of='B2' WHERE id=$1`, id); err != nil {
			t.Fatal(err)
		}
		return s, pc, id
	}
	t.Run("the first batch not proven", func(t *testing.T) {
		s, pc, id := setup(t, map[string]error{"B1": fmt.Errorf("%w: batch B1: its cancel k1 is not known to the node", chain.ErrBatchMayHavePaid)})
		err := s.CancelWithdrawal(ctx, id, "x", nil)
		if !errors.Is(err, ErrResendUnproven) || wdStatus(t, s, id) != WdApproved || strings.Join(pc.asked, ",") != "B2,B1" {
			t.Fatalf("%v, status %s, asked %v: want refused after asking B2 then B1", err, wdStatus(t, s, id), pc.asked)
		}
	})
	t.Run("both proven", func(t *testing.T) {
		s, pc, id := setup(t, map[string]error{})
		if err := s.CancelWithdrawal(ctx, id, "x", nil); err != nil || wdStatus(t, s, id) != WdFailed || strings.Join(pc.asked, ",") != "B2,B1" {
			t.Fatalf("%v, status %s, asked %v: want voided", err, wdStatus(t, s, id), pc.asked)
		}
	})
	t.Run("no cancel recorded", func(t *testing.T) {
		s, _, id := setup(t, map[string]error{})
		s.Pool.Exec(ctx, `UPDATE btc_batches SET cancel_tx=NULL WHERE id='B1'`)
		if err := s.CancelWithdrawal(ctx, id, "x", nil); !errors.Is(err, ErrResendUnproven) || wdStatus(t, s, id) != WdApproved {
			t.Fatalf("%v: want refused", err)
		}
	})
	t.Run("a chain that cannot prove it", func(t *testing.T) {
		s, pc, id := setup(t, map[string]error{})
		s.Chain = pc.fakeChain
		if err := s.CancelWithdrawal(ctx, id, "x", nil); !errors.Is(err, ErrResendUnproven) || wdStatus(t, s, id) != WdApproved {
			t.Fatalf("%v: want refused", err)
		}
	})
}

// G2: a queued member never in a cancelled batch is rejected as before, by one person, with nothing asked of the chain.
func TestRejectOfAMemberWithoutResendIsUnchanged(t *testing.T) {
	ctx := context.Background()
	s, fc := newSvc(t)
	pc := &proverChain{fakeChain: fc}
	s.Chain = pc
	id := resendMember(t, s, true)
	if _, err := s.Pool.Exec(ctx, `UPDATE withdrawals SET resend_of=NULL WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	is, h := apiWith(t, s, false)
	res := do(h, "POST", "/v2/withdrawals/"+id+"/rejections", tok(is, authtest.Spec{Sub: "bob", Roles: []string{"approver"}}), map[string]any{"reason": "x"})
	if res.Code != 200 || wdStatus(t, s, id) != WdFailed || len(pc.asked) != 0 {
		t.Fatalf("code %d, status %s, asked %v", res.Code, wdStatus(t, s, id), pc.asked)
	}
}
