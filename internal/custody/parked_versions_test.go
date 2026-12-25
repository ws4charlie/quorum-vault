package custody

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/ws4charlie/quorum-vault/internal/signjob"
)

// PC2: OwnerVersions reads every job of every attempt on every track of the owner: the send track, the cancel track with its renewals (:a3, :n<k>), the CPFP
// track, and the claim-release track of each of its intents; nothing of another owner. Attempts are judged by all their jobs.
func TestOwnerVersionsReadsEveryTrack(t *testing.T) {
	e := newRnEnv(t)
	put := func(id, intentID, status, why string) {
		t.Helper()
		in, _ := json.Marshal(signjob.Intent{Kind: "withdrawal", ID: intentID, PartitionID: e.part, Chain: e.s.Cfg.Chain, Asset: "BTC", To: "bcrt1qx", Amount: "1"})
		if _, err := e.s.Pool.Exec(e.ctx, `INSERT INTO sign_jobs (id, partition_id, key_ref, chain, intent, digest, payload, status, reject_reason)
			VALUES ($1,$2,'k',$3,$4::jsonb,$5,'{}'::jsonb,$6,NULLIF($7,''))`, id, e.part, e.s.Cfg.Chain, string(in), []byte("d-"+id), status, why); err != nil {
			t.Fatal(err)
		}
	}
	put("wd:w1:a1", "w1", "rejected", "keyset_state: x")     // gateway refusal: not a version
	put("wd:w1:a1.1", "w1", "rejected", "signer_refused: y") // ... but this input may exist: the attempt is a version
	put("wd:w1:r1", "w1", "done", "")                        // a signed replacement
	put("cancel:withdrawal:w1:a1", "cancel:withdrawal:w1", "rejected", "keyset_state: z")
	put("cancel:withdrawal:w1:a3", "cancel:withdrawal:w1", "failed", "")
	put("cancel:withdrawal:w1:n2:a1", "cancel:withdrawal:w1", "signing", "") // a PC1 renewal still with the gateway
	put("cpfp:withdrawal:w1:r1", "cpfp:withdrawal:w1", "done", "")
	put("claim-release:w1:a1", "claim-release:w1", "done", "")                                        // R of the send intent
	put("claim-release:cancel:withdrawal:w1:a1", "claim-release:cancel:withdrawal:w1", "pending", "") // of the cancel's intent
	put("wd:w10:a1", "w10", "done", "")                                                               // another owner
	put("claim-release:w10:a1", "claim-release:w10", "done", "")
	as, err := e.s.OwnerVersions(e.ctx, e.s.Pool, e.o)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, a := range as {
		st := ""
		if a.Live {
			st += "live"
		}
		if a.MayExist {
			st += "may"
		}
		got[a.ID] = st + "/" + a.Track + "/" + strings.Repeat("j", len(a.Jobs))
	}
	want := map[string]string{
		"wd:w1:a1":                              "may/wd:w1/jj",
		"wd:w1:r1":                              "may/wd:w1/j",
		"cancel:withdrawal:w1:a1":               "/cancel:withdrawal:w1/j",
		"cancel:withdrawal:w1:a3":               "may/cancel:withdrawal:w1/j",
		"cancel:withdrawal:w1:n2:a1":            "live/cancel:withdrawal:w1:n2/j",
		"cpfp:withdrawal:w1:r1":                 "may/cpfp:withdrawal:w1/j",
		"claim-release:w1:a1":                   "may/claim-release:w1/j",
		"claim-release:cancel:withdrawal:w1:a1": "live/claim-release:cancel:withdrawal:w1/j",
	}
	if len(got) != len(want) {
		t.Fatalf("attempts %v, want %v", got, want)
	}
	for id, w := range want {
		if got[id] != w {
			t.Errorf("%s: %q, want %q", id, got[id], w)
		}
	}
	if id, live := OwnerVersionsLive(as); !live || !strings.HasPrefix(id, "c") {
		t.Fatalf("live: %s %v", id, live)
	}
}
