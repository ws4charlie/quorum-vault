package custody

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/ws4charlie/quorum-vault/internal/signjob"
)

// PC1-fix1a: which renewal EnqueueResolutionCancel makes, read from every job of every cancel attempt. The zone side of each case (that the gateway and
// the cosigners take the renewal) is in internal/gateway/parked_renew_test.go, with the real decider.

type rnJob struct {
	id, status, why string
}

// rnEnv is a BTC core with an owner's cancel track written job by job.
type rnEnv struct {
	*woEnv
	o    Owner
	part string
}

func newRnEnv(t *testing.T) *rnEnv {
	e := &rnEnv{woEnv: newWoEnv(t)}
	if err := e.s.Pool.QueryRow(e.ctx, `SELECT id FROM partitions LIMIT 1`).Scan(&e.part); err != nil {
		t.Fatal(err)
	}
	e.o = Owner{Kind: "withdrawal", ID: "w1", PartitionID: e.part}
	return e
}

const rnTrack = "cancel:withdrawal:w1"

// put writes the jobs; an attempt's jobs share its intent (ID = the attempt's track, NotAfter 0, as EnqueueCancel writes it) and payload.
func (e *rnEnv) put(t *testing.T, jobs ...rnJob) {
	t.Helper()
	for i, j := range jobs {
		in, _ := json.Marshal(signjob.Intent{Kind: "cancel", ID: rnTrack, PartitionID: e.part, Chain: e.s.Cfg.Chain, Asset: "BTC", To: "bcrt1qx", Amount: "0"})
		if _, err := e.s.Pool.Exec(e.ctx, `INSERT INTO sign_jobs (id, partition_id, key_ref, chain, intent, digest, payload, status, reject_reason, created_at)
			VALUES ($1,$2,'k',$3,$4::jsonb,$5,'{"tx":"K"}'::jsonb,$6,NULLIF($7,''), now() - make_interval(secs => $8))`,
			j.id, e.part, e.s.Cfg.Chain, string(in), []byte("digest-"+j.id), j.status, j.why, 100-i); err != nil {
			t.Fatal(err)
		}
	}
}

func (e *rnEnv) renew(t *testing.T) ResolutionCancel {
	t.Helper()
	rc, err := e.s.EnqueueResolutionCancel(e.ctx, e.o)
	if err != nil {
		t.Fatal(err)
	}
	return rc
}

// copied requires the renewal's jobs to be the source attempt's, job by job: the same digest and payload, and the given intent.
func (e *rnEnv) copied(t *testing.T, rc ResolutionCancel, src string, inputs int) signjob.Intent {
	t.Helper()
	var in signjob.Intent
	for i := 0; i < inputs; i++ {
		var sd, nd []byte
		var sp, np, si, ni string
		var st string
		if err := e.s.Pool.QueryRow(e.ctx, `SELECT s.digest, n.digest, s.payload::text, n.payload::text, s.intent::text, n.intent::text, n.status FROM sign_jobs s, sign_jobs n WHERE s.id=$1 AND n.id=$2`,
			JobAt(src, i), JobAt(rc.Job, i)).Scan(&sd, &nd, &sp, &np, &si, &ni, &st); err != nil {
			t.Fatalf("input %d of %s: %v", i, rc.Job, err)
		}
		if string(sd) != string(nd) || sp != np || st != signjob.StatusPending {
			t.Fatalf("input %d: digest %q -> %q, payload %s -> %s, status %s", i, sd, nd, sp, np, st)
		}
		_ = json.Unmarshal([]byte(ni), &in)
		if rc.Case == RenewB && si != ni {
			t.Fatalf("case b changed the intent: %s -> %s", si, ni)
		}
	}
	var more int
	_ = e.s.Pool.QueryRow(e.ctx, `SELECT count(*) FROM sign_jobs WHERE id=$1`, JobAt(rc.Job, inputs)).Scan(&more)
	if more != 0 {
		t.Fatalf("the renewal has more than %d inputs", inputs)
	}
	return in
}

const (
	gwRefused  = "keyset_state: generation 1 is compromised: no active successor, and the intent has expired"
	cosRefused = "signer_refused: party B: authorizer on B refused: keyset_state: generation 1 of the account key is compromised, and the intent has expired"
)

func TestParkedRenewalCases(t *testing.T) {
	a1 := rnTrack + ":a1"
	t.Run("gateway refusal: case a, a new intent with a NotAfter", func(t *testing.T) {
		e := newRnEnv(t)
		e.put(t, rnJob{a1, "rejected", gwRefused})
		rc := e.renew(t)
		if rc.Case != RenewA || rc.Job != rnTrack+":n2:a1" || rc.Track != rnTrack+":n2" {
			t.Fatalf("%+v", rc)
		}
		in := e.copied(t, rc, a1, 1)
		if in.ID != rc.Job || in.NotAfter < time.Now().Add(CancelWindow-time.Minute).Unix() {
			t.Fatalf("intent %+v", in)
		}
		// the renewal is live now: asked again, it is followed, not renewed twice
		if again := e.renew(t); again.Case != RenewFollow || again.Job != rc.Job {
			t.Fatalf("again %+v", again)
		}
	})
	t.Run("signer_refused: case b, the same intent bytes", func(t *testing.T) {
		e := newRnEnv(t)
		e.put(t, rnJob{a1, "rejected", cosRefused})
		rc := e.renew(t)
		if rc.Case != RenewB {
			t.Fatalf("%+v", rc)
		}
		e.copied(t, rc, a1, 1)
	})
	t.Run("refused again: renewed again as b, numbered on", func(t *testing.T) {
		e := newRnEnv(t)
		e.put(t, rnJob{a1, "rejected", cosRefused}, rnJob{rnTrack + ":n2:a1", "rejected", cosRefused})
		rc := e.renew(t)
		if rc.Case != RenewB || rc.Job != rnTrack+":n3:a1" {
			t.Fatalf("%+v", rc)
		}
		e.copied(t, rc, a1, 1)
	})
	t.Run("two inputs, input 0 done and input 1 rejected by the gateway: case b", func(t *testing.T) {
		e := newRnEnv(t)
		e.put(t, rnJob{a1, "done", ""}, rnJob{a1 + ".1", "rejected", gwRefused})
		rc := e.renew(t)
		if rc.Case != RenewB {
			t.Fatalf("%+v", rc)
		}
		e.copied(t, rc, a1, 2)
	})
	t.Run("attempt 1 signer_refused, attempt 2 gateway-refused: case b with attempt 1's intent", func(t *testing.T) {
		e := newRnEnv(t)
		e.put(t, rnJob{a1, "rejected", cosRefused})
		// attempt 2 under a new intent, refused by the gateway (the claims are the cancel's: replay_nonce_cancelled)
		in2, _ := json.Marshal(signjob.Intent{Kind: "cancel", ID: rnTrack + ":n2:a1", PartitionID: e.part, Chain: e.s.Cfg.Chain, Asset: "BTC", To: "bcrt1qx", Amount: "0", NotAfter: 1})
		if _, err := e.s.Pool.Exec(e.ctx, `INSERT INTO sign_jobs (id, partition_id, key_ref, chain, intent, digest, payload, status, reject_reason)
			VALUES ($1,$2,'k',$3,$4::jsonb,'d2','{"tx":"K"}'::jsonb,'rejected','keyset_state: x, and the intent has expired')`, rnTrack+":n2:a1", e.part, e.s.Cfg.Chain, string(in2)); err != nil {
			t.Fatal(err)
		}
		rc := e.renew(t)
		if rc.Case != RenewB || rc.Job != rnTrack+":n3:a1" {
			t.Fatalf("%+v", rc)
		}
		if in := e.copied(t, rc, a1, 1); in.ID != rnTrack {
			t.Fatalf("the renewal carries intent %q, want attempt 1's %q", in.ID, rnTrack)
		}
	})
	t.Run("a job still signing: no renewal", func(t *testing.T) {
		e := newRnEnv(t)
		e.put(t, rnJob{a1, "rejected", cosRefused}, rnJob{a1 + ".1", "signing", ""})
		if rc := e.renew(t); !rc.Wait || rc.Job != "" {
			t.Fatalf("%+v", rc)
		}
		if n := e.count(`SELECT count(*) FROM sign_jobs WHERE starts_with(id, '` + rnTrack + `:n')`); n != 0 {
			t.Fatalf("%d renewal jobs", n)
		}
	})
	t.Run("all inputs done: followed, never renewed", func(t *testing.T) {
		e := newRnEnv(t)
		e.put(t, rnJob{a1, "done", ""}, rnJob{a1 + ".1", "done", ""})
		if rc := e.renew(t); rc.Case != RenewFollow || rc.Job != a1 || rc.Track != rnTrack {
			t.Fatalf("%+v", rc)
		}
	})
	t.Run("failed: today's retry first, then case b once it is exhausted", func(t *testing.T) {
		e := newRnEnv(t)
		e.put(t, rnJob{a1, "failed", "signer timeout"})
		if rc := e.renew(t); rc.Case != RenewFollow || rc.Job != a1 {
			t.Fatalf("failed a1: %+v", rc)
		}
		e.put(t, rnJob{rnTrack + ":a2", "failed", "signer timeout"})
		rc := e.renew(t)
		if rc.Case != RenewB {
			t.Fatalf("exhausted: %+v", rc)
		}
		e.copied(t, rc, a1, 1)
	})
	t.Run("a refusal a renewal cannot get past: final", func(t *testing.T) {
		e := newRnEnv(t)
		e.put(t, rnJob{a1, "rejected", "replay_cancel_claims: not the claims of one signed intent"})
		if rc := e.renew(t); rc.Final == "" || rc.Job != "" {
			t.Fatalf("%+v", rc)
		}
	})
}
