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

	"github.com/ws4charlie/quorum-vault/internal/chain"
)

// resendGoneChain builds batches as the BTC adapter does when the output held for the resend of batch "old" is gone: a batch with any member of that
// group is refused with the whole group (chain.BatchMemberError with ErrResendHoldGone); a batch without them pays everyone.
type resendGoneChain struct {
	*fakeChain
	builds [][]string
}

func (c *resendGoneChain) BuildBatch(_ context.Context, _ pgx.Tx, _ string, partitionID string, members []chain.BatchMember) (chain.BatchBuild, error) {
	var ids, group []string
	for _, m := range members {
		ids = append(ids, m.ID)
		if m.ResendOf == "old" {
			group = append(group, m.ID)
		}
	}
	c.builds = append(c.builds, ids)
	if len(group) > 0 {
		return chain.BatchBuild{}, &chain.BatchMemberError{ID: group[0], Group: group,
			Err: fmt.Errorf("%w: batch old: held output ab:0 quarantined as books vs chain drift (drift:spent:batch b1; held for resend of old)", chain.ErrResendHoldGone)}
	}
	shares := make([]uint64, len(members))
	return chain.BatchBuild{Tx: chain.UnsignedTx{Chain: testChain, Digest: []byte{4, 2}, Payload: []byte(`{}`), KeyRef: chain.KeyRef{PartitionID: partitionID, Path: "1/0"}},
		Funded: len(members), FeeShares: shares}, nil
}
func (c *resendGoneChain) HoldForResend(context.Context, pgx.Tx, string, string) error { return nil }
func (c *resendGoneChain) ReleaseResend(context.Context, pgx.Tx, string) error         { return nil }
func (c *resendGoneChain) BatchShares(context.Context, chain.Querier, string, string, int, uint64) ([]uint64, error) {
	return nil, nil
}

// The members of a cancelled batch head the queue (they keep their queued_at). When the output held for their resend is gone (quarantined as books vs
// chain drift), the batch build takes the whole group out and parks it, saying why, and the member behind them is paid at once by the same batch
// built again: the partition's batching does not stall behind a group that can never be paid.
func TestABatchParksAResendGroupWhoseHeldOutputIsGoneAndPaysTheMemberBehindIt(t *testing.T) {
	ctx := context.Background()
	s, fc := newSvc(t)
	rc := &resendGoneChain{fakeChain: fc}
	s.Chain = rc
	if _, _, err := s.CreateCustomer(ctx, "ops", "c1", ""); err != nil {
		t.Fatal(err)
	}
	if err := InTx(ctx, s.Pool, func(tx pgx.Tx) error {
		return s.transfer(ctx, tx, "pre", depAcct(testChain, "ETH"), custAcct("c1", testChain, "ETH"), big.NewInt(1000), nil)
	}); err != nil {
		t.Fatal(err)
	}
	to := common.HexToAddress("0x52908400098527886E0F7030069857D2E4169EE7").Hex()
	var ids []string
	var part string
	for i := 0; i < 3; i++ {
		w, _, err := s.RequestWithdrawal(ctx, WithdrawalRequest{Actor: "ini", IdempotencyKey: fmt.Sprint("k", i), Customer: "c1", Asset: "ETH", To: to, Amount: big.NewInt(100)})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, w.ID)
		part = w.PartitionID
	}
	// The queue order: the cancelled batch's two members first (resend of "old"), then a plain one.
	if _, err := s.Pool.Exec(ctx, `INSERT INTO btc_batches (id, chain, partition_id, status) VALUES ('b1', $1, $2, 'sealed')`, testChain, part); err != nil {
		t.Fatal(err)
	}
	for i, id := range ids {
		resend := map[bool]string{true: "old", false: ""}[i < 2]
		if _, err := s.Pool.Exec(ctx, `UPDATE withdrawals SET status='approved', queued_at=now() - make_interval(hours => 3 - $2), batch_id='b1', resend_of=NULLIF($3,'') WHERE id=$1`, id, i, resend); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Pool.Exec(ctx, `INSERT INTO btc_batch_items (batch_id, withdrawal_id, position, vout, amount, resend_of) VALUES ('b1', $1, $2, $2, 100, NULLIF($3,''))`, id, i, resend); err != nil {
			t.Fatal(err)
		}
	}

	_, err := s.BuildBatchJob(ctx, "b1")
	if !errors.Is(err, ErrMemberRemoved) || !errors.Is(err, chain.ErrResendHoldGone) {
		t.Fatalf("err %v: want the group taken out (ErrMemberRemoved, ErrResendHoldGone)", err)
	}
	for _, id := range ids[:2] {
		var batch, reason string
		if err := s.Pool.QueryRow(ctx, `SELECT COALESCE(batch_id,''), COALESCE(failure_reason,'') FROM withdrawals WHERE id=$1`, id).Scan(&batch, &reason); err != nil {
			t.Fatal(err)
		}
		if batch != "" || !strings.HasPrefix(reason, ParkedPrefix) || !strings.Contains(reason, "held output ab:0 quarantined as books vs chain drift") ||
			!strings.Contains(reason, "an operator checks the chain") {
			t.Fatalf("group member %s: batch %q, reason %q: want parked, out of the batch", id, batch, reason)
		}
	}
	job, err := s.BuildBatchJob(ctx, "b1")
	if err != nil || job == "" {
		t.Fatalf("the batch built again: %q %v", job, err)
	}
	if last := rc.builds[len(rc.builds)-1]; len(last) != 1 || last[0] != ids[2] {
		t.Fatalf("the batch built again pays %v, want only the member behind the group", last)
	}
	var st string
	if err := s.Pool.QueryRow(ctx, `SELECT status FROM withdrawals WHERE id=$1`, ids[2]).Scan(&st); err != nil || st != WdSigning {
		t.Fatalf("the member behind the group is %q (%v), want signing", st, err)
	}
	// Parked, the group is out of the queue: a new batch is not sealed for it.
	var queued int
	if err := s.Pool.QueryRow(ctx, `SELECT count(*) FROM withdrawals WHERE id = ANY($1) AND queued_at IS NOT NULL AND batch_id IS NULL AND status='approved'
		AND COALESCE(failure_reason,'') NOT LIKE 'parked:%'`, ids[:2]).Scan(&queued); err != nil || queued != 0 {
		t.Fatalf("%d group members still queued (%v)", queued, err)
	}
}
