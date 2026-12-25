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
	"github.com/ws4charlie/quorum-vault/internal/chain/btc"
	"github.com/ws4charlie/quorum-vault/internal/signjob"
)

// VB4b-fix3: every caller that decides a refused Bitcoin attempt waits while another input's sign job is still with the gateway (btcSiblingSigning):
// a retryable ErrSiblingSigning, nothing decided. No test here depends on timing.

// addSibling adds input 1's sign job of the attempt whose input 0 is job, in status st.
func addSibling(t *testing.T, s *Service, job, st string) {
	t.Helper()
	if _, err := s.Pool.Exec(context.Background(), `INSERT INTO sign_jobs (id, partition_id, key_ref, chain, intent, digest, payload, status)
		SELECT $2, partition_id, key_ref, chain, intent, '\x05', payload, $3 FROM sign_jobs WHERE id=$1`, job, job+".1", st); err != nil {
		t.Fatal(err)
	}
}

func setSibJob(t *testing.T, s *Service, id, st, why string) {
	t.Helper()
	if _, err := s.Pool.Exec(context.Background(), `UPDATE sign_jobs SET status=$2, reject_reason=NULLIF($3,''), no_claim=($2='rejected') WHERE id=$1`, id, st, why); err != nil {
		t.Fatal(err)
	}
}

// Fee caps: input 0 refused for another fee-cap change while input 1 is signing: a retry, nothing rebuilt or voided. Then input 1 refused too: rebuilt.
// Input 1 done instead: not rebuilt (a signature exists: the cancel path decides).
func TestRebuildWithdrawalJobWaitsForTheOtherInput(t *testing.T) {
	ctx := context.Background()
	for _, then := range []string{"rejected", "done"} {
		t.Run("input 1 "+then, func(t *testing.T) {
			s, fc := newSvc(t)
			rc := &rebuildChain{fakeChain: fc}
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
			w, _, err := s.RequestWithdrawal(ctx, WithdrawalRequest{Actor: "ini", IdempotencyKey: "k1", Customer: "c1", Asset: "ETH", To: to, Amount: big.NewInt(300)})
			if err != nil {
				t.Fatal(err)
			}
			rc.partsOf = func(string) string { return w.PartitionID }
			jobID, err := s.BuildWithdrawalJob(ctx, w.ID)
			if err != nil {
				t.Fatal(err)
			}
			s.Cfg.Family = FamilyBTC
			addSibling(t, s, jobID, "signing")
			setSibJob(t, s, jobID, "rejected", "tx_mismatch: "+btc.FeeCapsSeqNote)
			ok, err := s.RebuildWithdrawalJob(ctx, w.ID)
			if !errors.Is(err, ErrSiblingSigning) || ok || rc.builds != 1 || rc.undone != 0 {
				t.Fatalf("input 1 signing: %v %v (builds %d, undone %d)", ok, err, rc.builds, rc.undone)
			}
			var st string
			s.Pool.QueryRow(ctx, `SELECT status FROM withdrawals WHERE id=$1`, w.ID).Scan(&st)
			if st != WdSigning {
				t.Fatalf("withdrawal %s while input 1 is signing", st)
			}
			setSibJob(t, s, jobID+".1", then, "tx_mismatch: "+btc.FeeCapsSeqNote)
			ok, err = s.RebuildWithdrawalJob(ctx, w.ID)
			if then == "rejected" && (err != nil || !ok || rc.builds != 2) {
				t.Fatalf("both inputs refused for fee caps: rebuilt %v %v (builds %d)", ok, err, rc.builds)
			}
			if then == "done" && (err != nil || ok || rc.builds != 1) {
				t.Fatalf("input 1 done: rebuilt %v %v (builds %d)", ok, err, rc.builds)
			}
		})
	}
}

// DiscardBatch of a refusal while input 1 is signing: a retry that changes nothing, so the reason and the refused flag survive; once input 1 is
// refused, the member the refusal names is parked. CancelBatch (an operator's call) does not wait: it records the request.
func TestDiscardBatchOfARefusalWaitsForTheOtherInput(t *testing.T) {
	ctx := context.Background()
	s, fc := newSvc(t)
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
	var ids []string
	var part string
	for i := 0; i < 2; i++ {
		w, _, err := s.RequestWithdrawal(ctx, WithdrawalRequest{Actor: "ini", IdempotencyKey: fmt.Sprint("k", i), Customer: "c1", Asset: "ETH", To: to, Amount: big.NewInt(100)})
		if err != nil {
			t.Fatal(err)
		}
		ids, part = append(ids, w.ID), w.PartitionID
	}
	s.Cfg.Family = FamilyBTC
	mkBatch := func(id string) string {
		if _, err := s.Pool.Exec(ctx, `INSERT INTO btc_batches (id, chain, partition_id, status) VALUES ($1, $2, $3, 'signing')`, id, testChain, part); err != nil {
			t.Fatal(err)
		}
		for i, wid := range ids {
			if _, err := s.Pool.Exec(ctx, `UPDATE withdrawals SET status='signing', batch_id=$2 WHERE id=$1`, wid, id); err != nil {
				t.Fatal(err)
			}
			if _, err := s.Pool.Exec(ctx, `INSERT INTO btc_batch_items (batch_id, withdrawal_id, position, vout, amount) VALUES ($1, $2, $3, $3, 100)`, id, wid, i); err != nil {
				t.Fatal(err)
			}
		}
		o := Owner{Kind: OwnerKindBatch, ID: id, PartitionID: part}
		job := OwnerTrack(o).FirstJob()
		intent := []byte(`{"kind":"batch"}`)
		if err := InTx(ctx, s.Pool, func(tx pgx.Tx) error {
			return signjob.Enqueue(ctx, tx, signjob.Job{ID: job, PartitionID: part, KeyRef: "1/0", Chain: testChain, Intent: intent, Digest: []byte{7, 7}, Payload: []byte(`{}`)})
		}); err != nil {
			t.Fatal(err)
		}
		addSibling(t, s, job, "signing")
		return job
	}
	job := mkBatch("b1")
	reason := "gateway refused: destination: withdrawal " + ids[0] + ": not a configured destination"
	setSibJob(t, s, job, "rejected", "destination: withdrawal "+ids[0]+": not a configured destination")
	ok, err := s.DiscardBatch(ctx, "b1", reason, true, nil)
	if !errors.Is(err, ErrSiblingSigning) || ok {
		t.Fatalf("input 1 signing: %v %v", ok, err)
	}
	var bst string
	s.Pool.QueryRow(ctx, `SELECT status FROM btc_batches WHERE id='b1'`).Scan(&bst)
	if bst != BatchSigning {
		t.Fatalf("batch %s after the retry", bst)
	}
	setSibJob(t, s, job+".1", "rejected", "destination: ...")
	if ok, err := s.DiscardBatch(ctx, "b1", reason, true, nil); err != nil || !ok {
		t.Fatalf("both refused: %v %v", ok, err)
	}
	var fr string
	var refusals int
	s.Pool.QueryRow(ctx, `SELECT COALESCE(failure_reason,''), batch_refusals FROM withdrawals WHERE id=$1`, ids[0]).Scan(&fr, &refusals)
	if !strings.HasPrefix(fr, ParkedPrefix) || !strings.Contains(fr, "not a configured destination") {
		t.Fatalf("the named member: %q, want parked with the refusal", fr)
	}
	s.Pool.QueryRow(ctx, `SELECT COALESCE(failure_reason,''), batch_refusals FROM withdrawals WHERE id=$1`, ids[1]).Scan(&fr, &refusals)
	if strings.HasPrefix(fr, ParkedPrefix) {
		t.Fatalf("the other member parked: %q", fr)
	}

	// CancelBatch does not wait for input 1: it records the operator's request.
	if _, err := s.Pool.Exec(ctx, `UPDATE withdrawals SET failure_reason=NULL`); err != nil {
		t.Fatal(err)
	}
	job = mkBatch("b2")
	setSibJob(t, s, job, "rejected", "destination: ...")
	if err := s.CancelBatch(ctx, "b2", nil); err != nil {
		t.Fatalf("CancelBatch with input 1 signing: %v", err)
	}
	var asked bool
	s.Pool.QueryRow(ctx, `SELECT cancel_requested FROM btc_batches WHERE id='b2'`).Scan(&asked)
	if !asked {
		t.Fatal("the operator's cancel was not recorded")
	}
}

// NothingToFree's release (ReleaseIfUnsigned) with input 1 signing: ErrSiblingSigning, nothing released. The ALERT is measured from the refusal (the
// refused job's updated_at), not from the signing job's locked_at, which a retrying gateway renews at every lease.
func TestReleaseIfUnsignedWaitsAndAlertsFromTheRefusal(t *testing.T) {
	ctx := context.Background()
	s, fc := newSvc(t)
	s.Cfg.Family = FamilyBTC
	rc := &releaseChain{fakeChain: fc}
	s.Chain = rc
	part := s.Cfg.PartitionKey("ETH", 0).String()
	intent := []byte(`{"kind":"withdrawal"}`)
	mk := func(id string, refusedAgo string) Owner {
		o := Owner{Kind: "withdrawal", ID: id, PartitionID: part}
		job := OwnerTrack(o).FirstJob()
		if err := InTx(ctx, s.Pool, func(tx pgx.Tx) error {
			return signjob.Enqueue(ctx, tx, signjob.Job{ID: job, PartitionID: part, KeyRef: "k", Chain: testChain, Intent: intent, Digest: []byte{8, 8}, Payload: []byte(`{}`)})
		}); err != nil {
			t.Fatal(err)
		}
		addSibling(t, s, job, "signing")
		if _, err := s.Pool.Exec(ctx, `UPDATE sign_jobs SET status='rejected', reject_reason='zone_chain_check: missing', no_claim=true, updated_at=now() - $2::interval WHERE id=$1`, job, refusedAgo); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Pool.Exec(ctx, `UPDATE sign_jobs SET locked_at=now(), updated_at=now() WHERE id=$1`, job+".1"); err != nil { // the gateway just took it again
			t.Fatal(err)
		}
		return o
	}
	for _, c := range []struct {
		ago   string
		alert bool
	}{{"10 minutes", true}, {"1 minute", false}} {
		o := mk("w-"+strings.ReplaceAll(c.ago, " ", ""), c.ago)
		ok, err := s.ReleaseIfUnsigned(ctx, o)
		if !errors.Is(err, ErrSiblingSigning) || ok || len(rc.released) != 0 {
			t.Fatalf("refused %s ago, input 1 signing: %v %v (released %v)", c.ago, ok, err, rc.released)
		}
		if _, alerted := s.siblingAlerted.Load(string(OwnerTrack(o))); alerted != c.alert {
			t.Fatalf("refused %s ago: ALERT %v, want %v", c.ago, alerted, c.alert)
		}
	}
}

// rebuildCancelChain can rebuild an unsent build, release an unsigned one, tell the coins' generation, and build a cancel.
type rebuildCancelChain struct {
	*rebuildChain
	cancels  int
	released int
}

func (c *rebuildCancelChain) BuildCancel(context.Context, pgx.Tx, string, string) (chain.UnsignedTx, error) {
	c.cancels++
	return chain.UnsignedTx{Chain: testChain, Digest: []byte{9, 9}, Payload: []byte(`{}`), KeyRef: chain.KeyRef{Path: "1/0"}}, nil
}
func (c *rebuildCancelChain) Reservation(context.Context, chain.Querier, string, string) (chain.Reservation, error) {
	return chain.Reservation{Open: true, Account: "shard"}, nil
}
func (c *rebuildCancelChain) ReleaseUnsigned(context.Context, pgx.Tx, string, string) (bool, error) {
	c.released++
	return true, nil
}
func (c *rebuildCancelChain) OwnerGen(context.Context, pgx.Tx, string, string) (int, error) {
	return 1, nil
}

// VB4b-fix4: the fee-cap rebuild reads every refused input, not only the first (groupStatus). An input refused by a cosigner under a compromised
// generation keeps its coins claimed in the zone: no rebuild, nothing undone, both job rows kept, and the cancel is built. Either input order. An input
// refused by the gateway for another reason (NoClaim): no rebuild; it goes to release. Both refused for fee caps: rebuilt.
func TestRebuildWithdrawalJobOnlyWhenEveryRefusalIsFeeCaps(t *testing.T) {
	ctx := context.Background()
	feeCaps := "tx_mismatch: " + btc.FeeCapsSeqNote
	compromised := "signer_refused: cosigner-b: keyset_state: generation 1 of the tree is compromised"
	other := "zone_chain_check: value_mismatch: x"
	for _, c := range []struct {
		name          string
		in0, in1      string
		rebuilt       bool
		cancel, freed bool
	}{
		{"fee caps then compromised", feeCaps, compromised, false, true, false},
		{"compromised then fee caps", compromised, feeCaps, false, true, false},
		{"fee caps then another gateway refusal", feeCaps, other, false, false, true},
		{"both fee caps", feeCaps, feeCaps, true, false, false},
		{"a cosigner's fee-cap refusal counts as fee caps", feeCaps, "signer_refused: cosigner-b: " + feeCaps, true, false, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			s, fc := newSvc(t)
			rc := &rebuildCancelChain{rebuildChain: &rebuildChain{fakeChain: fc}}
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
			w, _, err := s.RequestWithdrawal(ctx, WithdrawalRequest{Actor: "ini", IdempotencyKey: "k1", Customer: "c1", Asset: "ETH", To: to, Amount: big.NewInt(300)})
			if err != nil {
				t.Fatal(err)
			}
			rc.partsOf = func(string) string { return w.PartitionID }
			jobID, err := s.BuildWithdrawalJob(ctx, w.ID)
			if err != nil {
				t.Fatal(err)
			}
			s.Cfg.Family = FamilyBTC
			addSibling(t, s, jobID, "pending")
			setSibJob(t, s, jobID, "rejected", c.in0)
			setSibJob(t, s, jobID+".1", "rejected", c.in1)
			ok, err := s.RebuildWithdrawalJob(ctx, w.ID)
			if err != nil || ok != c.rebuilt {
				t.Fatalf("rebuilt %v %v, want %v", ok, err, c.rebuilt)
			}
			if c.rebuilt {
				return
			}
			var rows int
			s.Pool.QueryRow(ctx, `SELECT count(*) FROM sign_jobs WHERE id = ANY($1)`, []string{jobID, jobID + ".1"}).Scan(&rows)
			if rc.undone != 0 || rc.builds != 1 || rows != 2 {
				t.Fatalf("undone %d, builds %d, job rows %d: want nothing changed", rc.undone, rc.builds, rows)
			}
			id, err := s.EnqueueCancel(ctx, Owner{Kind: "withdrawal", ID: w.ID, PartitionID: w.PartitionID})
			if err != nil || (id != "") != c.cancel || (rc.cancels == 1) != c.cancel {
				t.Fatalf("EnqueueCancel: %q %v (cancels %d), want a cancel %v", id, err, rc.cancels, c.cancel)
			}
			if c.freed {
				if ok, err := s.ReleaseIfUnsigned(ctx, Owner{Kind: "withdrawal", ID: w.ID, PartitionID: w.PartitionID}); err != nil || !ok || rc.released != 1 {
					t.Fatalf("release: %v %v (released %d)", ok, err, rc.released)
				}
			}
		})
	}
}
