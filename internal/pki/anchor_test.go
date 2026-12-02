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
	// the root (development only: made by scripts/pki.sh in the state directory) is in no trust file
	var rootCert *x509.Certificate
	if state := os.Getenv("QV_BAO_STATE"); state != "" {
		if _, err := os.Stat(filepath.Join(state, "root.crt")); err == nil {
			rootCert = certsIn(t, filepath.Join(state, "root.crt"))[0]
		}
	}
	for zone, cs := range trust {
		for _, c := range cs {
			if !c.IsCA || c.CheckSignatureFrom(c) != nil || c.Subject.String() != c.Issuer.String() {
				t.Errorf("zone %s trusts %q, which is not a self-issued CA (the anchor)", zone, c.Subject)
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
