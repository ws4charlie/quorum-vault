package approvecli_test

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ws4charlie/quorum-vault/internal/change"
	"github.com/ws4charlie/quorum-vault/internal/ctap/ctaptest"
	"github.com/ws4charlie/quorum-vault/internal/webauthn"
)

// changeCore serves the statement of one btc_writeoff change and records approvals. SIMULATED, as the rest of this package's tests.
type changeCore struct {
	srv       *httptest.Server
	id        string
	canonical []byte
	hash      [32]byte
	tamper    func(m map[string]any)
	approvals []map[string]any
}

func newChangeCore(t *testing.T) *changeCore {
	t.Helper()
	payload, _ := json.Marshal(change.BTCWriteoff{Chain: "btc", Record: "bcd-9", Outpoint: strings.Repeat("cd", 32) + ":0", ValueSats: "30000000", Asset: "BTC",
		Partition: "qv/btc/BTC/hot/omnibus/0", Holding: "hot", Account: "hot:qv/btc/BTC/hot/omnibus/0", Reason: "spent by a leaked key", Incident: "INC-42", RequestedBy: "ops"})
	pj, err := change.CanonicalJSON(payload)
	must(t, err)
	now := time.Unix(1_900_000_000, 0).UTC()
	f := &changeCore{id: "0f8fad5b-d9cb-469f-a165-70867728950e"}
	f.canonical, err = change.Canonical(change.Header{ID: f.id, Org: "org-1", Kind: change.KindBTCWriteoff, RequestedBy: "ops", CreatedAt: now, ExpiresAt: now.Add(time.Hour)}, pj)
	must(t, err)
	f.hash = change.Hash(f.canonical)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v2/changes/{id}/intent", func(w http.ResponseWriter, r *http.Request) {
		m := map[string]any{"id": f.id, "canonical": base64.StdEncoding.EncodeToString(f.canonical), "hash": hex.EncodeToString(f.hash[:]),
			"summary": map[string]any{"text": "anything the core likes"}, "approvals_required": 2, "status": "pending"}
		if f.tamper != nil {
			f.tamper(m)
		}
		json.NewEncoder(w).Encode(m)
	})
	mux.HandleFunc("POST /v2/changes/{id}/approvals", func(w http.ResponseWriter, r *http.Request) {
		var m map[string]any
		json.NewDecoder(r.Body).Decode(&m)
		f.approvals = append(f.approvals, m)
		io.WriteString(w, `{"change":"`+f.id+`","status":"pending","approvals":1,"approvals_required":2}`)
	})
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

// show-change prints the write-off's outpoint, value, account, incident and reason, read from the canonical bytes (not from the JSON beside them), and
// refuses a statement whose hash or id is not the one asked for.
func TestShowChangePrintsTheWriteoffFromTheSignedBytes(t *testing.T) {
	f := newChangeCore(t)
	r := run(t, nil, jwt("bob"), "", "show-change", f.id, "-api", f.srv.URL)
	if r.code != 0 {
		t.Fatalf("%+v", r)
	}
	for _, want := range []string{strings.Repeat("cd", 32) + ":0", "0.30000000 BTC (30000000 sats)", "hot:qv/btc/BTC/hot/omnibus/0", "INC-42", "spent by a leaked key",
		"Approvals needed 2", hex.EncodeToString(f.hash[:])} {
		if !strings.Contains(r.out, want) {
			t.Errorf("the output lacks %q:\n%s", want, r.out)
		}
	}
	if strings.Contains(r.out, "anything the core likes") {
		t.Error("printed the core's summary instead of the one read from the bytes")
	}
	f.tamper = func(m map[string]any) { m["hash"] = strings.Repeat("00", 32) }
	if r := run(t, nil, jwt("bob"), "", "show-change", f.id, "-api", f.srv.URL); r.code == 0 || !strings.Contains(r.err, "REFUSED") {
		t.Fatalf("a lying hash: %+v", r)
	}
	f.tamper = nil
	if r := run(t, nil, jwt("bob"), "", "show-change", "11111111-1111-4111-8111-111111111111", "-api", f.srv.URL); r.code == 0 || !strings.Contains(r.err, "REFUSED") {
		t.Fatalf("another change's statement: %+v", r)
	}
}

// approve-change sends an assertion over the change's hash that the zone's verifier accepts; the requester is refused before the key is asked.
func TestApproveChangeSendsAnAssertionOverTheHash(t *testing.T) {
	f := newChangeCore(t)
	s := ctaptest.New()
	file, e := enrol(t, s, "bob")
	r := run(t, s, jwt("bob"), "", "approve-change", f.id, "-api", f.srv.URL, "-entry", file, "-yes")
	if r.code != 0 || !strings.Contains(r.out, "Approval accepted by the core (approvals so far: 1 of 2") {
		t.Fatalf("%+v", r)
	}
	if len(f.approvals) != 1 || f.approvals[0]["actor"] != "bob" {
		t.Fatalf("approvals %v", f.approvals)
	}
	w := f.approvals[0]["webauthn"].(map[string]any)
	dec := func(k string) []byte {
		b, err := base64.RawURLEncoding.DecodeString(w[k].(string))
		must(t, err)
		return b
	}
	as := &webauthn.Assertion{CredentialID: dec("credential_id"), AuthenticatorData: dec("authenticator_data"), ClientDataJSON: dec("client_data_json"), Signature: dec("signature")}
	if err := webauthn.Verify(zoneKey(t, e), f.hash[:], as); err != nil {
		t.Fatalf("verify: %v", err)
	}
	if r := run(t, s, jwt("ops"), "", "approve-change", f.id, "-api", f.srv.URL, "-entry", file, "-yes"); r.code == 0 || !strings.Contains(r.err, "you requested this change") {
		t.Fatalf("the requester: %+v", r)
	}
	if len(f.approvals) != 1 {
		t.Fatal("the requester's approval was sent")
	}
}
