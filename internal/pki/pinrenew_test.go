package pki_test

import (
	"bytes"
	"testing"

	"github.com/ws4charlie/quorum-vault/internal/pki"
	"github.com/ws4charlie/quorum-vault/internal/pki/pkitest"
)

// A renewal of a pinned identity keeps its key, so the pin (the SHA-256 of the public key) its peers hold stays valid; any other identity gets a new key.
// OpenBao's issue endpoint always makes a new key, so the issuer script signs a CSR for the key on disk for the pinned names. Runs when the shared PKI
// directory is from OpenBao (the e2e lanes and CI); unit runs with in-memory authorities skip it.
func TestRenewingAPinnedIdentityKeepsItsPin(t *testing.T) {
	pinned, other := 0, 0
	for _, e := range pki.Catalog {
		before, after, ok := pkitest.Renewed(t, e.Zone, e.Service)
		if !ok {
			t.Skip("the PKI directory is not from OpenBao (scripts/pki.sh): nothing to renew from")
		}
		if before.SerialNumber.Cmp(after.SerialNumber) == 0 {
			t.Errorf("%s/%s: the renewal is the same certificate", e.Zone, e.Service)
		}
		same := bytes.Equal(before.RawSubjectPublicKeyInfo, after.RawSubjectPublicKeyInfo)
		switch {
		case e.Pinned && !same:
			t.Errorf("%s/%s is pinned and its renewal changed the key: every peer's pin breaks", e.Zone, e.Service)
		case !e.Pinned && same:
			t.Errorf("%s/%s is not pinned and its renewal kept the key", e.Zone, e.Service)
		}
		if e.Pinned {
			pinned++
		} else {
			other++
		}
	}
	if pinned == 0 || other == 0 {
		t.Fatalf("the catalog has %d pinned and %d other identities: the test proves nothing", pinned, other)
	}
}
