package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/url"
	"testing"
	"time"
)

func leafWith(t *testing.T, uri string) *x509.Certificate {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	u, _ := url.Parse(uri)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "x"}, URIs: []*url.URL{u}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	c, _ := x509.ParseCertificate(der)
	return c
}

// Guard (V12): a name off the static list passes only through the AllowFunc, and only for a name of the right zone; the static list and the zone check are unchanged.
func TestCheckPeerOr(t *testing.T) {
	gate := "spiffe://quorumvault/business/agentgate-acme"
	allow := Allow{"spiffe://quorumvault/business/guardian"}
	registered := func(n string) bool { return n == gate }
	if _, err := CheckPeerOr(leafWith(t, gate), ZoneBusiness, allow, registered); err != nil {
		t.Errorf("a registered per-Gate name: %v", err)
	}
	if _, err := CheckPeerOr(leafWith(t, "spiffe://quorumvault/business/agentgate-other"), ZoneBusiness, allow, registered); err == nil {
		t.Error("an unregistered per-Gate name passes")
	}
	if _, err := CheckPeerOr(leafWith(t, gate), ZoneBusiness, allow, nil); err == nil {
		t.Error("without the AllowFunc the per-Gate name passes")
	}
	if _, err := CheckPeer(leafWith(t, gate), ZoneBusiness, allow); err == nil {
		t.Error("CheckPeer admits a name that is not on the list")
	}
	if _, err := CheckPeerOr(leafWith(t, "spiffe://quorumvault/signing/agentgate-acme"), ZoneBusiness, allow, func(string) bool { return true }); err == nil {
		t.Error("a name of the other zone passes through the AllowFunc")
	}
	if _, err := CheckPeerOr(leafWith(t, "spiffe://quorumvault/business/guardian"), ZoneBusiness, allow, nil); err != nil {
		t.Errorf("the static list: %v", err)
	}
}
