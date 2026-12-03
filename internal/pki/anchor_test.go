package pki_test

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"github.com/ws4charlie/quorum-vault/internal/pki"
	"github.com/ws4charlie/quorum-vault/internal/pki/pkitest"
)

func certsIn(t *testing.T, file string) []*x509.Certificate {
	t.Helper()
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var out []*x509.Certificate
	for {
		var blk *pem.Block
		blk, b = pem.Decode(b)
		if blk == nil {
			break
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, c)
	}
	return out
}

// Each zone trusts ONLY its own child CA: the trust file of every identity of the zone holds that zone's anchor (the child CA re-issued by its own key,
// self-issued, because OpenSSL consumers such as Postgres cannot take a child CA that is not self-signed) and nothing else: not the root, not the other
// zone's CA. A certificate of the other zone fails against it. (Postgres's side of this is TestBusinessPostgresMatrix and TestSigningPostgresMatrix.)
func TestEachZoneTrustsOnlyItsOwnAnchor(t *testing.T) {
	root := pkitest.Root()
	trust := map[string][]*x509.Certificate{}
	for _, e := range pki.Catalog {
		zone := e.Zone
		got := certsIn(t, filepath.Join(pki.Dir(root, zone, e.Service), "ca.crt"))
		if len(got) == 0 {
			t.Fatalf("%s/%s: no CA in ca.crt", zone, e.Service)
		}
		if prev, ok := trust[zone]; ok {
			if len(prev) != len(got) || !bytes.Equal(prev[0].Raw, got[0].Raw) {
				t.Errorf("%s/%s: another trust file than the other identities of zone %s", zone, e.Service, zone)
			}
			continue
		}
		trust[zone] = got
	}
	// the root (development only: made by scripts/pki.sh in the state directory) is in no trust file. With an OpenBao-made directory the root MUST be there to compare
	// with: a state directory that is missing or has no root fails the test instead of letting it pass without the check (CI sets QV_BAO_STATE).
	var rootCert *x509.Certificate
	if _, err := os.Stat(filepath.Join(root, pki.ZoneBusiness, "ca.key")); err != nil { // not the in-memory authorities of unit tests: made by OpenBao
		state := os.Getenv("QV_BAO_STATE")
		if state == "" {
			t.Fatal("the PKI directory is from OpenBao but QV_BAO_STATE is not set: the test cannot compare the trust files with the root")
		}
		if _, err := os.Stat(filepath.Join(state, "root.crt")); err != nil {
			t.Fatalf("QV_BAO_STATE=%s has no root.crt: %v", state, err)
		}
		rootCert = certsIn(t, filepath.Join(state, "root.crt"))[0]
	}
	// the anchor of a zone, structurally: named for the zone's CA, self-issued, a CA that can sign no further CA (path length 0), and it is the key that signed the
	// zone's leaves. The root fails all three; so does the other zone's CA.
	names := map[string][]string{pki.ZoneBusiness: {"QuorumVault business CA", "QuorumVault business zone CA"}, pki.ZoneSigning: {"QuorumVault signing CA", "QuorumVault signing zone CA"}}
	for zone, cs := range trust {
		signedLeaf := false
		for _, e := range pki.Catalog {
			if e.Zone != zone {
				continue
			}
			leaf := certsIn(t, filepath.Join(pki.Dir(root, zone, e.Service), "tls.crt"))[0]
			if leaf.CheckSignatureFrom(cs[0]) == nil || (len(cs) > 1 && leaf.CheckSignatureFrom(cs[1]) == nil) {
				signedLeaf = true
			}
		}
		if !signedLeaf {
			t.Errorf("zone %s: no leaf of the zone was signed by a key in its trust file", zone)
		}
		for _, c := range cs {
			if !c.IsCA || c.CheckSignatureFrom(c) != nil || c.Subject.String() != c.Issuer.String() {
				t.Errorf("zone %s trusts %q, which is not a self-issued CA (the anchor)", zone, c.Subject)
			}
			if !c.MaxPathLenZero || c.MaxPathLen != 0 {
				t.Errorf("zone %s trusts %q, which can sign a further CA (path length %d)", zone, c.Subject, c.MaxPathLen)
			}
			known := false
			for _, n := range names[zone] {
				known = known || c.Subject.CommonName == n
			}
			if !known {
				t.Errorf("zone %s trusts %q, which is not the zone's CA (want one of %v)", zone, c.Subject.CommonName, names[zone])
			}
			if rootCert != nil && bytes.Equal(c.RawSubjectPublicKeyInfo, rootCert.RawSubjectPublicKeyInfo) {
				t.Errorf("zone %s trusts the root CA", zone)
			}
			for other, ocs := range trust {
				for _, oc := range ocs {
					if other != zone && bytes.Equal(c.RawSubjectPublicKeyInfo, oc.RawSubjectPublicKeyInfo) {
						t.Errorf("zones %s and %s trust the same CA key", zone, other)
					}
				}
			}
		}
	}
	// Go: the zone's own leaf verifies against the zone's trust file, the other zone's does not
	pool := func(zone string) *x509.CertPool {
		p := x509.NewCertPool()
		for _, c := range trust[zone] {
			p.AddCert(c)
		}
		return p
	}
	for _, e := range pki.Catalog {
		leaf := certsIn(t, filepath.Join(pki.Dir(root, e.Zone, e.Service), "tls.crt"))[0]
		inter := x509.NewCertPool()
		opts := func(zone string) x509.VerifyOptions {
			return x509.VerifyOptions{Roots: pool(zone), Intermediates: inter, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}
		}
		if _, err := leaf.Verify(opts(e.Zone)); err != nil {
			t.Errorf("%s/%s does not verify against its own zone's trust file: %v", e.Zone, e.Service, err)
		}
		other := pki.ZoneBusiness
		if e.Zone == pki.ZoneBusiness {
			other = pki.ZoneSigning
		}
		if _, err := leaf.Verify(opts(other)); err == nil {
			t.Errorf("%s/%s verifies against the %s zone's trust file", e.Zone, e.Service, other)
		}
	}
}

// The clients that talk to a zone as people (pkitest.PeopleClient, qv-rekey -core-ca in the e2e tests) read <dir>/<zone>/ca.crt: the zone's whole trust bundle, beside the
// identities. With OpenBao-made files that file is written by scripts/pki.sh; a missing one made the e2e groups panic.
func TestZoneTrustBundleIsBesideTheIdentities(t *testing.T) {
	root := pkitest.Root()
	for _, zone := range []string{pki.ZoneBusiness, pki.ZoneSigning} {
		if n := len(certsIn(t, filepath.Join(root, zone, "ca.crt"))); n == 0 {
			t.Errorf("%s/ca.crt holds no certificate", zone)
		}
	}
	if c := pkitest.PeopleClient(); c == nil {
		t.Error("no people client")
	}
}
