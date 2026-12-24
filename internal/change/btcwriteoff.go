package change

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// KindBTCWriteoff is the controlled write-off of a Bitcoin output after `resolve spent` (internal/custody/writeoff.go, docs/runbooks/btc-books-vs-chain.md):
// the core builds the payload from its own records (the client gives only the record, a reason and an incident), people approve it, and the core applies
// it as one ledger Transfer from loss:<chain>:<asset> to the account that held the output. It is registered here, not by the core, so qv-approve reads it too.
const KindBTCWriteoff = "btc_writeoff"

// Limits of the free text of a write-off, in characters.
const (
	MaxWriteoffReason   = 256
	MaxWriteoffIncident = 128
)

// Holdings of a written-off output: the account pair of Reconcile it belongs to.
const (
	HoldingHot     = "hot"
	HoldingCold    = "cold"
	HoldingDeposit = "deposit"
)

// BTCWriteoff is the payload of a btc_writeoff change. Every field comes from the core's tables except Reason and Incident.
type BTCWriteoff struct {
	Chain       string `json:"chain"`
	Record      string `json:"record"`     // the diff record (btc_books_chain_diffs.id), resolved spent
	Outpoint    string `json:"outpoint"`   // txid:vout
	ValueSats   string `json:"value_sats"` // the row's value, decimal satoshis
	Asset       string `json:"asset"`
	Partition   string `json:"partition"`
	Holding     string `json:"holding"` // hot, cold or deposit (the row's flags)
	Account     string `json:"account"` // the ledger account the Transfer credits: hot:<partition>, cold:<partition> or dep:<chain>:<asset>
	Address     string `json:"address,omitempty"`
	Reason      string `json:"reason"`
	Incident    string `json:"incident"`
	RequestedBy string `json:"requested_by"`
}

var (
	outpointRE = regexp.MustCompile(`^[0-9a-f]{64}:[0-9]{1,10}$`)
	satsRE     = regexp.MustCompile(`^[1-9][0-9]{0,18}$`)
)

// HoldingAccount is the ledger account of a holding (the chart of accounts, internal/custody/accounts.go); "" for an unknown holding.
func HoldingAccount(holding, chain, asset, partition string) string {
	switch holding {
	case HoldingHot:
		return "hot:" + partition
	case HoldingCold:
		return "cold:" + partition
	case HoldingDeposit:
		return "dep:" + chain + ":" + asset
	}
	return ""
}

// Value is the value in satoshis (0 for a payload ParseBTCWriteoff refuses).
func (w BTCWriteoff) Value() int64 {
	v, _ := strconv.ParseInt(w.ValueSats, 10, 64)
	return v
}

// ParseBTCWriteoff reads and checks a btc_writeoff payload.
func ParseBTCWriteoff(p []byte) (BTCWriteoff, error) {
	var w BTCWriteoff
	if err := strictDecode(p, &w); err != nil {
		return w, err
	}
	for _, f := range []struct{ name, v string }{{"chain", w.Chain}, {"record", w.Record}, {"outpoint", w.Outpoint}, {"value_sats", w.ValueSats}, {"asset", w.Asset},
		{"partition", w.Partition}, {"holding", w.Holding}, {"account", w.Account}, {"reason", w.Reason}, {"incident", w.Incident}, {"requested_by", w.RequestedBy}} {
		if strings.TrimSpace(f.v) == "" {
			return w, fmt.Errorf(`payload needs "%s"`, f.name)
		}
	}
	if !strings.HasPrefix(w.Record, "bcd-") {
		return w, errors.New("record is not a books vs chain diff record (bcd-...)")
	}
	if !outpointRE.MatchString(w.Outpoint) {
		return w, errors.New("outpoint must be txid:vout (64 lowercase hex characters, a colon, the output index)")
	}
	if !satsRE.MatchString(w.ValueSats) {
		return w, errors.New("value_sats must be a positive whole number of satoshis")
	}
	if _, err := strconv.ParseInt(w.ValueSats, 10, 64); err != nil {
		return w, errors.New("value_sats is too large")
	}
	if want := HoldingAccount(w.Holding, w.Chain, w.Asset, w.Partition); want == "" {
		return w, errors.New("holding must be hot, cold or deposit")
	} else if w.Account != want {
		return w, fmt.Errorf("account must be %s for a %s output", want, w.Holding)
	}
	if utf8.RuneCountInString(w.Reason) > MaxWriteoffReason {
		return w, fmt.Errorf("reason is longer than %d characters", MaxWriteoffReason)
	}
	if utf8.RuneCountInString(w.Incident) > MaxWriteoffIncident {
		return w, fmt.Errorf("incident is longer than %d characters", MaxWriteoffIncident)
	}
	return w, nil
}

// BTCAmount is a satoshi amount in BTC with eight decimals.
func BTCAmount(sats int64) string {
	neg := ""
	if sats < 0 {
		neg, sats = "-", -sats
	}
	return fmt.Sprintf("%s%d.%08d", neg, sats/100_000_000, sats%100_000_000)
}

func summarizeBTCWriteoff(p []byte) Summary {
	w, err := ParseBTCWriteoff(p)
	if err != nil {
		return Summary{Text: "Bitcoin write-off (unreadable payload: " + err.Error() + ")", Fields: map[string]string{}}
	}
	return Summary{
		Text: fmt.Sprintf("Write off %s %s spent outside the system from %s (output %s, incident %s)", BTCAmount(w.Value()), w.Asset, w.Account, w.Outpoint, w.Incident),
		Fields: map[string]string{"outpoint": w.Outpoint, "value": fmt.Sprintf("%s %s (%s sats)", BTCAmount(w.Value()), w.Asset, w.ValueSats), "account": w.Account,
			"incident": w.Incident, "reason": w.Reason, "record": w.Record, "chain": w.Chain, "holding": w.Holding, "requested_by": w.RequestedBy},
	}
}

func init() {
	Register(Kind{Name: KindBTCWriteoff,
		Validate:  func(p []byte) error { _, err := ParseBTCWriteoff(p); return err },
		Summarize: summarizeBTCWriteoff,
	})
}
