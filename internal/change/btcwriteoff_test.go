package change

import (
	"encoding/json"
	"strings"
	"testing"
)

func goodWriteoff() map[string]any {
	return map[string]any{"chain": "btc", "record": "bcd-1", "outpoint": strings.Repeat("ab", 32) + ":1", "value_sats": "10000000", "asset": "BTC",
		"partition": "qv/btc/BTC/hot/omnibus/0", "holding": "hot", "account": "hot:qv/btc/BTC/hot/omnibus/0", "reason": "spent outside", "incident": "INC-1",
		"requested_by": "ops"}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// A btc_writeoff payload names an output, a positive value and the account of its holding; it exists in production; its summary shows what an approver
// compares (outpoint, value, account, incident, reason).
func TestBTCWriteoffKind(t *testing.T) {
	prod := NewRegistry(true)
	if _, err := prod.Validate(KindBTCWriteoff, mustJSON(t, goodWriteoff())); err != nil {
		t.Fatalf("a good payload: %v", err)
	}
	for name, edit := range map[string]func(m map[string]any){
		"no incident":            func(m map[string]any) { delete(m, "incident") },
		"blank reason":           func(m map[string]any) { m["reason"] = "  " },
		"zero value":             func(m map[string]any) { m["value_sats"] = "0" },
		"a number value":         func(m map[string]any) { m["value_sats"] = 5 },
		"value too large":        func(m map[string]any) { m["value_sats"] = "99999999999999999999" },
		"bad outpoint":           func(m map[string]any) { m["outpoint"] = "abc:1" },
		"a customer account":     func(m map[string]any) { m["account"] = "cust:c1:btc:BTC" },
		"cold holding, hot acct": func(m map[string]any) { m["holding"] = "cold" },
		"unknown holding":        func(m map[string]any) { m["holding"] = "fee" },
		"not a diff record":      func(m map[string]any) { m["record"] = "x-1" },
		"an extra field":         func(m map[string]any) { m["amount"] = "1" },
		"incident too long":      func(m map[string]any) { m["incident"] = strings.Repeat("i", MaxWriteoffIncident+1) },
	} {
		m := goodWriteoff()
		edit(m)
		if _, err := prod.Validate(KindBTCWriteoff, mustJSON(t, m)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	m := goodWriteoff()
	m["holding"], m["account"] = "deposit", "dep:btc:BTC"
	if _, err := prod.Validate(KindBTCWriteoff, mustJSON(t, m)); err != nil {
		t.Errorf("a deposit output: %v", err)
	}
	s := Summarize(KindBTCWriteoff, mustJSON(t, goodWriteoff()))
	for k, v := range map[string]string{"outpoint": strings.Repeat("ab", 32) + ":1", "value": "0.10000000 BTC (10000000 sats)", "account": "hot:qv/btc/BTC/hot/omnibus/0",
		"incident": "INC-1", "reason": "spent outside"} {
		if s.Fields[k] != v {
			t.Errorf("summary %s = %q, want %q", k, s.Fields[k], v)
		}
	}
	if !strings.Contains(s.Text, "0.10000000 BTC") || !strings.Contains(s.Text, "INC-1") {
		t.Errorf("summary text %q", s.Text)
	}
	if BTCAmount(1) != "0.00000001" || BTCAmount(-123456789) != "-1.23456789" {
		t.Errorf("BTCAmount: %s %s", BTCAmount(1), BTCAmount(-123456789))
	}
}
