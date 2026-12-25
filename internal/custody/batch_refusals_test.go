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

	"github.com/ws4charlie/quorum-vault/internal/chain/btc"
	"github.com/ws4charlie/quorum-vault/internal/signjob"
)

// A batch of two members (one sign job per input, two inputs) in signing, as the batch workflow leaves it before it discards a refusal.
func twoInputBatch(t *testing.T, s *Service, fc *fakeChain) (job string, ids []string) {
	t.Helper()
	ctx := context.Background()
	s.Chain = &releaseChain{fakeChain: fc}
	if _, _, err := s.CreateCustomer(ctx, "ops", "c1", ""); err != nil {
		t.Fatal(err)
	}
	if err := InTx(ctx, s.Pool, func(tx pgx.Tx) error {
		return s.transfer(ctx, tx, "pre", depAcct(testChain, "ETH"), custAcct("c1", testChain, "ETH"), big.NewInt(1000), nil)
	}); err != nil {
		t.Fatal(err)
	}
	to := common.HexToAddress("0x52908400098527886E0F7030069857D2E4169EE7").Hex()
	var part string
	for i := 0; i < 2; i++ {
		w, _, err := s.RequestWithdrawal(ctx, WithdrawalRequest{Actor: "ini", IdempotencyKey: fmt.Sprint("k", i), Customer: "c1", Asset: "ETH", To: to, Amount: big.NewInt(100)})
		if err != nil {
			t.Fatal(err)
		}
		ids, part = append(ids, w.ID), w.PartitionID
	}
	s.Cfg.Family = FamilyBTC
	if _, err := s.Pool.Exec(ctx, `INSERT INTO btc_batches (id, chain, partition_id, status) VALUES ('b1', $1, $2, 'signing')`, testChain, part); err != nil {
		t.Fatal(err)
	}
	for i, wid := range ids {
		if _, err := s.Pool.Exec(ctx, `UPDATE withdrawals SET status='signing', batch_id='b1' WHERE id=$1`, wid); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Pool.Exec(ctx, `INSERT INTO btc_batch_items (batch_id, withdrawal_id, position, vout, amount) VALUES ('b1', $1, $2, $2, 100)`, wid, i); err != nil {
			t.Fatal(err)
		}
	}
	job = OwnerTrack(Owner{Kind: OwnerKindBatch, ID: "b1", PartitionID: part}).FirstJob()
	if err := InTx(ctx, s.Pool, func(tx pgx.Tx) error {
		return signjob.Enqueue(ctx, tx, signjob.Job{ID: job, PartitionID: part, KeyRef: "1/0", Chain: testChain, Intent: []byte(`{"kind":"batch"}`), Digest: []byte{7, 7}, Payload: []byte(`{}`)})
	}); err != nil {
		t.Fatal(err)
	}
	addSibling(t, s, job, "pending")
	return job, ids
}

// PC1 carry-over from VB4b: the batch discard reads every refused input, not only the first one the workflow saw (groupStatus). The workflow passes
// refused = the first reason is not a fee-cap refusal; DiscardBatch counts the refusal unless every input's refusal was for fee caps, and parks a member
// named by any input's refusal. Either input order gives the same result.
func TestDiscardBatchReadsEveryRefusedInput(t *testing.T) {
	ctx := context.Background()
	feeCaps := "tx_mismatch: " + btc.FeeCapsSeqNote
	unnamed := "zone_chain_check: value_mismatch: the node disagrees"
	for _, c := range []struct {
		name     string
		in0, in1 string // %s: the first member's id
		parked   bool   // the first member is parked, naming the refusal
		counted  int    // each unparked member's batch_refusals
	}{
		{"fee caps, then a refusal naming a member", feeCaps, "destination: withdrawal %s: not a configured destination", true, 0},
		{"a refusal naming a member, then fee caps", "destination: withdrawal %s: not a configured destination", feeCaps, true, 0},
		{"fee caps, then a refusal naming none", feeCaps, unnamed, false, 1},
		{"a refusal naming none, then fee caps", unnamed, feeCaps, false, 1},
		{"both fee caps", feeCaps, feeCaps, false, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			s, fc := newSvc(t)
			job, ids := twoInputBatch(t, s, fc)
			in0, in1 := c.in0, c.in1
			if strings.Contains(in0, "%s") {
				in0 = fmt.Sprintf(in0, ids[0])
			}
			if strings.Contains(in1, "%s") {
				in1 = fmt.Sprintf(in1, ids[0])
			}
			setSibJob(t, s, job, "rejected", in0)
			setSibJob(t, s, job+".1", "rejected", in1)
			// What the batch workflow passes (workflows.go: discard of txRefused), from the first refused input only.
			ok, err := s.DiscardBatch(ctx, "b1", "gateway refused: "+in0, !IsFeeCapsRefusal(in0), nil)
			if err != nil || !ok {
				t.Fatalf("discard: %v %v", ok, err)
			}
			for i, id := range ids {
				var fr string
				var refusals int
				if err := s.Pool.QueryRow(ctx, `SELECT COALESCE(failure_reason,''), batch_refusals FROM withdrawals WHERE id=$1`, id).Scan(&fr, &refusals); err != nil {
					t.Fatal(err)
				}
				if parked := strings.HasPrefix(fr, ParkedPrefix); i == 0 && parked != c.parked || i == 1 && parked {
					t.Fatalf("member %d: reason %q, want parked %v", i, fr, i == 0 && c.parked)
				}
				if i == 0 && c.parked && !strings.Contains(fr, "not a configured destination") {
					t.Fatalf("member 0 parked without the refusal that names it: %q", fr)
				}
				if !(i == 0 && c.parked) && refusals != c.counted {
					t.Fatalf("member %d: %d refusals counted, want %d", i, refusals, c.counted)
				}
			}
		})
	}
}

// The first input refused for fee caps while input 1 is still signing: the workflow passes refused=false, yet the discard waits (ErrSiblingSigning),
// changing nothing, because input 1 may still be refused for another reason.
func TestDiscardBatchOfAFeeCapsRefusalWaitsForTheOtherInput(t *testing.T) {
	ctx := context.Background()
	s, fc := newSvc(t)
	job, _ := twoInputBatch(t, s, fc)
	setSibJob(t, s, job+".1", "signing", "")
	setSibJob(t, s, job, "rejected", "tx_mismatch: "+btc.FeeCapsSeqNote)
	ok, err := s.DiscardBatch(ctx, "b1", "gateway refused: tx_mismatch: "+btc.FeeCapsSeqNote, false, nil)
	if !errors.Is(err, ErrSiblingSigning) || ok {
		t.Fatalf("input 1 signing: %v %v, want ErrSiblingSigning", ok, err)
	}
	var st string
	s.Pool.QueryRow(ctx, `SELECT status FROM btc_batches WHERE id='b1'`).Scan(&st)
	if st != BatchSigning {
		t.Fatalf("batch %s after the retry", st)
	}
}
