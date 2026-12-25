package custody

import (
	"testing"

	"github.com/ws4charlie/quorum-vault/internal/chain"
)

// PC2 B6: every parked reason the workflows write lands in its class; the Bitcoin ForeignSpend parks (which say "this system did not make") are
// nonce_consumed, not other.
func TestParkedReasonClassOfEveryParkSite(t *testing.T) {
	for reason, want := range map[string]string{
		ParkedPrefix + ParkedReasonReplacementRefused + "keyset_state: x":                                                               "replacement_refused",
		ParkedPrefix + ParkedReasonCannotBuildCancel + "cannot bump":                                                                    "cannot_build_cancel",
		ParkedPrefix + "refused, the chain has no cancel and is not clean: an attempt was broadcast":                                    "no_cancel_not_clean",
		ParkedPrefix + "the gateway refused to cancel the nonce: keyset_state: y":                                                       "cancel_refused",
		ParkedPrefix + "nonce consumed by an unknown transaction (address 0xab nonce 4)":                                                "nonce_consumed",
		ParkedPrefix + chain.ForeignSpend + ": aa:0":                                                                                    "nonce_consumed",
		ParkedPrefix + chain.ForeignSpend + ": aa:0: the anchor of the transaction was spent by a transaction this system did not make": "nonce_consumed",
		ParkedPrefix + "books vs chain drift: 1 output":                                                                                 "nonce_consumed",
		ParkedPrefix + "the zone has refused fee caps: z":                                                                               "fee_caps",
		ParkedResolvingPrefix + "c1":                                                                                                    "resolving",
		ParkedPrefix + "something else":                                                                                                 "other",
	} {
		if got := parkedReasonClass("sweep", reason, false); got != want {
			t.Errorf("%q: %s, want %s", reason, got, want)
		}
	}
	if got := parkedReasonClass("withdrawal", ParkedPrefix+"x", true); got != "batch_member" {
		t.Errorf("a queued withdrawal: %s", got)
	}
}
