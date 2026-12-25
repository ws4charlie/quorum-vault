package change

import (
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"
)

// Guard: golden vectors. The expected bytes and hashes were made by a separate Python script (struct.pack and hashlib), not by this code, so a bug in
// the encoder is not copied into the test. A change of any byte of the encoding fails here and must be a new domain version.
func TestGoldenVectors(t *testing.T) {
	for _, v := range []struct {
		name      string
		h         Header
		payload   string
		canonical string
		hash      string
	}{
		{"noop note",
			Header{ID: "7f1c2d3e-4a5b-4c6d-8e9f-0a1b2c3d4e5f", Org: "org-1", Kind: "noop", RequestedBy: "user-a", CreatedAt: time.Unix(1796295600, 0), ExpiresAt: time.Unix(1796382000, 0)},
			`{"note":"hello"}`,
			"71762d6368616e67652d76310a0000002437663163326433652d346135622d346336642d386539662d306131623263336434653566000000056f72672d31000000046e6f6f7000000006757365722d610000000a313739363239353630300000000a31373936333832303030000000107b226e6f7465223a2268656c6c6f227d",
			"2b8078b1d8d258199683b01517ceb667961ffbfab86e08cccbdc13071fc31dce"},
		{"keys sorted, unicode, no html escaping",
			Header{ID: "00000000-0000-4000-8000-000000000001", Org: "acme", Kind: "noop", RequestedBy: "sub/ü", CreatedAt: time.Unix(1, 0), ExpiresAt: time.Unix(2, 0)},
			"{ \"a\" : {\"z\":1, \"b\":[true,null,\"<&>\"]},\n \"note\":\"é\" }",
			"71762d6368616e67652d76310a0000002430303030303030302d303030302d343030302d383030302d3030303030303030303030310000000461636d65000000046e6f6f70000000067375622fc3bc000000013100000001320000002f7b2261223a7b2262223a5b747275652c6e756c6c2c223c263e225d2c227a223a317d2c226e6f7465223a22c3a9227d",
			"e75adab97265eaa9555f75299e9f5449579e6c689e3bc738402beef023a1ffe7"},
	} {
		got, err := Canonical(v.h, []byte(v.payload))
		if err != nil {
			t.Fatalf("%s: %v", v.name, err)
		}
		if hex.EncodeToString(got) != v.canonical {
			t.Errorf("%s: canonical =\n%x\nwant\n%s", v.name, got, v.canonical)
		}
		if h := Hash(got); hex.EncodeToString(h[:]) != v.hash {
			t.Errorf("%s: hash = %x, want %s", v.name, h, v.hash)
		}
		back, err := Parse(got)
		if err != nil {
			t.Fatalf("%s: parse: %v", v.name, err)
		}
		if back.ID != v.h.ID || back.Org != v.h.Org || back.Kind != v.h.Kind || back.RequestedBy != v.h.RequestedBy || !back.CreatedAt.Equal(v.h.CreatedAt) || !back.ExpiresAt.Equal(v.h.ExpiresAt) {
			t.Errorf("%s: parse gave %+v", v.name, back)
		}
	}
}

func TestParseRefusesWhatIsNotOneStatement(t *testing.T) {
	good, err := Canonical(Header{ID: "i", Org: "o", Kind: "noop", RequestedBy: "r", CreatedAt: time.Unix(1, 0), ExpiresAt: time.Unix(2, 0)}, []byte(`{"note":"x"}`))
	if err != nil {
		t.Fatal(err)
	}
	for name, b := range map[string][]byte{
		"empty":        nil,
		"other domain": append([]byte("qv-intent-v2\n"), good[len(Domain):]...),
		"cut short":    good[:len(good)-1],
		"extra bytes":  append(append([]byte{}, good...), 0),
	} {
		if _, err := Parse(b); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
	// a payload that is valid JSON but not in canonical form is not a statement this code made
	loose, _ := Canonical(Header{ID: "i", Org: "o", Kind: "noop", RequestedBy: "r", CreatedAt: time.Unix(1, 0), ExpiresAt: time.Unix(2, 0)}, []byte(`{"note":"x"}`))
	loose = []byte(strings.Replace(string(loose), `{"note":"x"}`, `{"note": "x"}`, 1))
	if _, err := Parse(loose); err == nil {
		t.Error("a payload with a space parsed")
	}
}

func TestCanonicalJSONRefusals(t *testing.T) {
	for _, in := range []string{``, `{`, `{"a":1}{"b":2}`, `{"a":1,"a":2}`, `{"x":{"k":1,"k":2}}`, `[{"a":1,"a":1}]`} {
		if _, err := CanonicalJSON([]byte(in)); err == nil {
			t.Errorf("%q was accepted", in)
		}
	}
	got, err := CanonicalJSON([]byte(`{"n":1.50,"s":"a<b","l":[2,1]}`))
	if err != nil || string(got) != `{"l":[2,1],"n":1.50,"s":"a<b"}` {
		t.Errorf("got %s, %v", got, err)
	}
}

func TestNoopKind(t *testing.T) {
	dev, prod := NewRegistry(false), NewRegistry(true)
	if _, err := dev.Validate("noop", []byte(`{"note":"hi"}`)); err != nil {
		t.Errorf("dev refuses a good noop: %v", err)
	}
	// Guard: production has no noop.
	if _, err := prod.Validate("noop", []byte(`{"note":"hi"}`)); !errors.Is(err, ErrUnknownKind) {
		t.Errorf("production allowed a noop: %v", err)
	}
	if got := prod.Kinds(); len(got) != 2 || got[0] != KindBTCWriteoff || got[1] != KindParkedRelease { // this package's own kinds; the gateway and ceremony register theirs at start
		t.Errorf("production kinds = %v, want only %s and %s", got, KindBTCWriteoff, KindParkedRelease)
	}
	for name, p := range map[string]string{
		"no note":     `{}`,
		"null note":   `{"note":null}`,
		"number":      `{"note":5}`,
		"extra field": `{"note":"x","y":1}`,
		"not object":  `"x"`,
		"too long":    `{"note":"` + strings.Repeat("a", MaxNote+1) + `"}`,
		"duplicate":   `{"note":"a","note":"b"}`,
	} {
		if _, err := dev.Validate("noop", []byte(p)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := dev.Validate("noop", []byte(`{"note":"`+strings.Repeat("é", MaxNote)+`"}`)); err != nil {
		t.Errorf("a note of exactly %d characters (multi-byte) was refused: %v", MaxNote, err)
	}
	if _, err := dev.Validate("nope", []byte(`{}`)); !errors.Is(err, ErrUnknownKind) {
		t.Errorf("unknown kind: %v", err)
	}
	if s := Summarize("noop", []byte(`{"note":"hi"}`)); !strings.Contains(s.Text, "hi") || s.Fields["note"] != "hi" {
		t.Errorf("summary %+v", s)
	}
}

// Guard: no registered kind may use a name the approvals queue uses for another source, and Lookup refuses such a name even if one were registered.
func TestReservedKindNames(t *testing.T) {
	for name := range registry {
		if Reserved[name] {
			t.Errorf("kind %q is reserved", name)
		}
	}
	registry["withdrawal"] = Kind{Name: "withdrawal"}
	defer delete(registry, "withdrawal")
	for _, prod := range []bool{false, true} {
		if _, err := NewRegistry(prod).Lookup("withdrawal"); !errors.Is(err, ErrUnknownKind) {
			t.Errorf("production=%v: a reserved kind was looked up: %v", prod, err)
		}
		if _, err := NewRegistry(prod).Validate("withdrawal", []byte(`{}`)); err == nil {
			t.Errorf("production=%v: a reserved kind validated", prod)
		}
	}
}
