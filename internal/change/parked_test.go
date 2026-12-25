package change

import (
	"bytes"
	"crypto/ed25519"
	"strings"
	"testing"
	"time"
)

func goodParked() map[string]any {
	return map[string]any{"owner_kind": "withdrawal", "owner_id": "wd-1", "chain": "btc-t", "action": "cancel",
		"reason": "parked: the replacement of an input spent by a transaction we did not make was refused by the zone: keyset_state: x",
		"tracks": []string{"wd:wd-1", "cancel:withdrawal:wd-1"}, "note": "INC-7 cosigner refusal", "requested_by": "alice"}
}

func TestParkedReleasePayload(t *testing.T) {
	prod := NewRegistry(true)
	if _, err := prod.Validate(KindParkedRelease, mustJSON(t, goodParked())); err != nil {
		t.Fatalf("a good payload: %v", err)
	}
	for name, edit := range map[string]func(m map[string]any){
		"unknown owner kind": func(m map[string]any) { m["owner_kind"] = "refill" },
		"unknown action":     func(m map[string]any) { m["action"] = "broadcast" },
		"not parked":         func(m map[string]any) { m["reason"] = "stuck" },
		"no tracks":          func(m map[string]any) { m["tracks"] = []string{} },
		"another's track":    func(m map[string]any) { m["tracks"] = []string{"wd:wd-2"} },
		"no note":            func(m map[string]any) { m["note"] = " " },
		"long note":          func(m map[string]any) { m["note"] = strings.Repeat("n", MaxParkedNote+1) },
		"extra field":        func(m map[string]any) { m["amount"] = "1" },
		"no requester":       func(m map[string]any) { delete(m, "requested_by") },
	} {
		m := goodParked()
		edit(m)
		if _, err := prod.Validate(KindParkedRelease, mustJSON(t, m)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if s := Summarize(KindParkedRelease, mustJSON(t, goodParked())); s.Fields["action"] != "cancel" || !strings.Contains(s.Text, "wd-1") {
		t.Fatalf("summary %+v", s)
	}
}

// A parked_release verdict signs its prefix and action: it never verifies as a write-off verdict, nor under another action; a write-off verdict's bytes
// are unchanged by the generalization (signatures already in the database keep verifying).
func TestParkedVerdictIsItsOwnMessage(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	keys := []VerdictKey{{Kid: "z1", Key: pub}}
	at := time.Unix(1_800_000_000, 0)
	wo := Verdict{Org: "o", ChangeID: "c", ChangeHash: []byte{1}, OK: true, Operators: []string{"b", "a"}, VerifiedAt: at}
	if !bytes.HasPrefix(wo.Bytes(), []byte(VerdictPrefix)) || bytes.Contains(wo.Bytes(), []byte(ParkedVerdictPrefix)) {
		t.Fatal("write-off bytes changed")
	}
	pv := ParkedVerdict("o", "c", []byte{1}, true, []string{"a", "b"}, at, ParkedActionCancel)
	sig := pv.Sign(priv)
	if err := VerifyVerdict(keys, "z1", sig, pv); err != nil {
		t.Fatal(err)
	}
	if err := VerifyVerdict(keys, "z1", sig, wo); err == nil {
		t.Fatal("a parked verdict verified as a write-off verdict")
	}
	other := pv
	other.Action = ParkedActionAbandon
	if err := VerifyVerdict(keys, "z1", sig, other); err == nil {
		t.Fatal("a cancel verdict verified for abandon")
	}
	if err := VerifyVerdict(keys, "z1", wo.Sign(priv), pv); err == nil {
		t.Fatal("a write-off verdict verified as a parked verdict")
	}
}
