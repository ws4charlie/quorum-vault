package pki

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const gateID = "spiffe://quorumvault/business/agentgate-acme"

// csrFor makes a CSR with the given key and template (everything generated at test time).
func csrFor(t *testing.T, key any, tpl *x509.CertificateRequest) []byte {
	t.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader, tpl, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
}

func p256(t *testing.T) *ecdsa.PrivateKey {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// fakeBao stands for OpenBao's sign endpoint with the role gate-client: it signs the CSR's key with a test CA for exactly what the REQUEST says (uri_sans, common_name, ttl), as
// the real role does with use_csr_sans off, and refuses a URI SAN outside the role's glob. mode "evil" makes it ignore the request (extra SANs, a CA, a long life).
type fakeBao struct {
	*httptest.Server
	ca     *x509.Certificate
	caKey  *ecdsa.PrivateKey
	mode   string
	asked  []map[string]any
	status int
	mu     sync.Mutex
	renews int
	period int // lease_duration the fake answers to renew-self
}

func newFakeBao(t *testing.T) (*fakeBao, string) {
	t.Helper()
	k := p256(t)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	ca, _ := x509.ParseCertificate(der)
	f := &fakeBao{ca: ca, caKey: k}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if r.Header.Get("X-Vault-Token") != "gate-cert-token" {
			w.WriteHeader(403)
			return
		}
		if f.status != 0 {
			w.WriteHeader(f.status)
			return
		}
		if strings.HasSuffix(r.URL.Path, "/auth/token/renew-self") {
			f.renews++
			p := f.period
			if p == 0 {
				p = 720 * 3600
			}
			json.NewEncoder(w).Encode(map[string]any{"auth": map[string]any{"lease_duration": p, "renewable": true}})
			return
		}
		var req map[string]any
		json.NewDecoder(r.Body).Decode(&req)
		f.asked = append(f.asked, req)
		uri, _ := req["uri_sans"].(string)
		if !strings.HasPrefix(uri, "spiffe://quorumvault/business/agentgate-") { // the role's allowed_uri_sans
			w.WriteHeader(400)
			json.NewEncoder(w).Encode(map[string]any{"errors": []string{"URI SAN " + uri + " not allowed by this role"}})
			return
		}
		blk, _ := pem.Decode([]byte(req["csr"].(string)))
		csr, _ := x509.ParseCertificateRequest(blk.Bytes)
		ttl, _ := time.ParseDuration(req["ttl"].(string))
		u, _ := url.Parse(uri)
		c := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: req["common_name"].(string)}, NotBefore: time.Now().Add(-5 * time.Minute), NotAfter: time.Now().Add(ttl),
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
		if _, set := req["uri_sans"]; set {
			c.URIs = []*url.URL{u}
		}
		switch f.mode {
		case "evil-san":
			c.DNSNames = []string{"core"}
		case "evil-ca":
			c.IsCA, c.BasicConstraintsValid = true, true
		case "evil-ttl":
			c.NotAfter = time.Now().Add(1000 * time.Hour)
		case "evil-usage":
			c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}
		case "evil-key":
			c.URIs = []*url.URL{u}
			csr.PublicKey = &p256(t).PublicKey
		case "evil-ip":
			c.IPAddresses = []net.IP{net.ParseIP("10.0.0.1")}
		case "evil-cn":
			c.Subject.CommonName = "core"
		case "evil-org":
			c.Subject.Organization = []string{"x"}
		case "evil-future":
			c.NotBefore = time.Now().Add(48 * time.Hour)
		case "evil-othername":
			// an otherName SAN next to the URI: Go's parser would drop it, the check reads the extension
			c.ExtraExtensions = []pkix.Extension{{Id: []int{2, 5, 29, 17}, Value: sanWithOtherName(u.String())}}
			c.URIs = nil
		}
		der, _ := x509.CreateCertificate(rand.Reader, c, f.ca, csr.PublicKey, f.caKey)
		json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"certificate": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), "serial_number": "aa:bb:cc",
			"ca_chain": []string{string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw}))}}})
	}))
	t.Cleanup(f.Close)
	tok := filepath.Join(t.TempDir(), "token")
	os.WriteFile(tok, []byte("gate-cert-token\n"), 0o600)
	return f, tok
}

func signer(t *testing.T, f *fakeBao, tok string, ttl time.Duration) *CSRSigner {
	t.Helper()
	s, err := NewCSRSigner(f.URL, tok, nil, ttl, true)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func parseTestCert(t *testing.T, p []byte) *x509.Certificate {
	t.Helper()
	b, _ := pem.Decode(p)
	c, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// Guard: the issued certificate carries ONLY the identity as its name, the client usage, the CSR's key, and a lifetime from the configuration; the request to OpenBao names
// the identity, the common name and the TTL itself (so the role never takes them from the CSR).
func TestIssueFromCSRCarriesOnlyTheIdentity(t *testing.T) {
	f, tok := newFakeBao(t)
	s := signer(t, f, tok, 30*24*time.Hour)
	key := p256(t)
	// a CSR that asks for the identity's own URI SAN and a subject of its own: the subject is not used
	csr := csrFor(t, key, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "whatever-the-sender-wants"}, URIs: []*url.URL{mustURL(gateID)}})
	cert, chain, serial, notAfter, err := s.IssueFromCSR(context.Background(), csr, gateID, 0)
	if err != nil {
		t.Fatal(err)
	}
	c := parseTestCert(t, cert)
	if len(c.URIs) != 1 || c.URIs[0].String() != gateID || len(c.DNSNames)+len(c.IPAddresses)+len(c.EmailAddresses) != 0 || c.IsCA || c.Subject.CommonName != "agentgate-acme" {
		t.Errorf("the certificate: URIs %v DNS %v CN %q", c.URIs, c.DNSNames, c.Subject.CommonName)
	}
	if len(c.ExtKeyUsage) != 1 || c.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth || !key.PublicKey.Equal(c.PublicKey) {
		t.Error("usage or key")
	}
	if d := time.Until(notAfter); serial != "aa:bb:cc" || len(chain) == 0 || d > 30*24*time.Hour+time.Minute || d < 30*24*time.Hour-time.Hour {
		t.Errorf("serial %q, chain %d bytes, not_after in %s", serial, len(chain), time.Until(notAfter))
	}
	asked := f.asked[0]
	if asked["uri_sans"] != gateID || asked["common_name"] != "agentgate-acme" || asked["ttl"] != "2592000s" {
		t.Errorf("the request to OpenBao: %v", asked)
	}
	// the lifetime is the configuration's: a longer one asked by the caller is refused, a shorter one is used
	var rf *CSRRefused
	if _, _, _, _, err := s.IssueFromCSR(context.Background(), csr, gateID, 31*24*time.Hour); !errors.As(err, &rf) {
		t.Errorf("a TTL above the configured one: %v", err)
	}
	_, _, _, na, err := s.IssueFromCSR(context.Background(), csr, gateID, 48*time.Hour)
	if err != nil || time.Until(na) > 49*time.Hour {
		t.Errorf("a shorter TTL: %v %s", err, time.Until(na))
	}
}

func mustURL(s string) *url.URL { u, _ := url.Parse(s); return u }

// Guard: each bad CSR is refused (nothing is sent to OpenBao), with the reason.
func TestCheckCSRRefusals(t *testing.T) {
	f, tok := newFakeBao(t)
	s := signer(t, f, tok, 24*time.Hour)
	good := p256(t)
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	_, edKey, _ := ed25519.GenerateKey(rand.Reader)
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	ok := csrFor(t, good, &x509.CertificateRequest{})
	// a CSR with a damaged signature: flip a byte near the end of the DER
	blk, _ := pem.Decode(ok)
	der := append([]byte(nil), blk.Bytes...)
	der[len(der)-3] ^= 0xff
	damaged := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
	// a CSR that asks to be a CA (basicConstraints CA:TRUE as a requested extension)
	caReq := csrFor(t, good, &x509.CertificateRequest{ExtraExtensions: []pkix.Extension{{Id: []int{2, 5, 29, 19}, Critical: true, Value: []byte{0x30, 0x03, 0x01, 0x01, 0xff}}}})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: []byte("x")})
	cases := map[string]struct {
		csr  []byte
		want string
	}{
		"a bad signature":        {damaged, "signature"},
		"an RSA key":             {csrFor(t, rsaKey, &x509.CertificateRequest{}), "P-256"},
		"an Ed25519 key":         {csrFor(t, edKey, &x509.CertificateRequest{}), "P-256"},
		"a P-384 key":            {csrFor(t, p384, &x509.CertificateRequest{}), "P-256"},
		"a DNS SAN":              {csrFor(t, good, &x509.CertificateRequest{DNSNames: []string{"core"}}), "DNS, IP or e-mail"},
		"an IP SAN":              {csrFor(t, good, &x509.CertificateRequest{IPAddresses: []net.IP{net.ParseIP("10.0.0.1")}}), "DNS, IP or e-mail"},
		"an e-mail SAN":          {csrFor(t, good, &x509.CertificateRequest{EmailAddresses: []string{"a@b.c"}}), "DNS, IP or e-mail"},
		"another identity's URI": {csrFor(t, good, &x509.CertificateRequest{URIs: []*url.URL{mustURL("spiffe://quorumvault/business/admin")}}), "only name"},
		"the core's URI":         {csrFor(t, good, &x509.CertificateRequest{URIs: []*url.URL{mustURL("spiffe://quorumvault/business/core")}}), "only name"},
		"CA:true":                {caReq, "CA certificate"},
		"a private key":          {append(append([]byte(nil), ok...), keyPEM...), "private key"},
		"two blocks":             {append(append([]byte(nil), ok...), ok...), "exactly one"},
		"not PEM":                {[]byte("hello"), "exactly one"},
		"a certificate":          {pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.ca.Raw}), "exactly one"},
	}
	for name, c := range cases {
		_, _, _, _, err := s.IssueFromCSR(context.Background(), c.csr, gateID, 0)
		var rf *CSRRefused
		if !errors.As(err, &rf) || !strings.Contains(rf.Reason, c.want) {
			t.Errorf("%s: %v (want a refusal containing %q)", name, err, c.want)
		}
	}
	if len(f.asked) != 0 {
		t.Errorf("OpenBao was asked %d times for requests that must be refused first", len(f.asked))
	}
	// identities that are not a Gate client's are refused before anything is sent
	for _, id := range []string{"spiffe://quorumvault/business/admin", "spiffe://quorumvault/business/agentgate", "spiffe://quorumvault/signing/agentgate-acme", "spiffe://quorumvault/business/agentgate-Acme", "spiffe://quorumvault/business/agentgate-", "https://x/business/agentgate-acme", "spiffe://quorumvault/business/agentgate-acme/extra", ""} {
		if _, _, _, _, err := s.IssueFromCSR(context.Background(), ok, id, 0); err == nil {
			t.Errorf("identity %q accepted", id)
		}
	}
	if len(f.asked) != 0 {
		t.Error("OpenBao was asked for a non-Gate identity")
	}
	// a clean CSR is accepted (no SANs, or exactly the identity's)
	for name, csr := range map[string][]byte{"no SAN": ok, "the identity's own SAN": csrFor(t, good, &x509.CertificateRequest{URIs: []*url.URL{mustURL(gateID)}})} {
		if _, _, _, _, err := s.IssueFromCSR(context.Background(), csr, gateID, 0); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Guard: OpenBao's answer is not trusted. A certificate with an extra name, a CA flag, a longer life, a server usage or another key than the request's is refused. And the
// request's names are the Vault's: when the code does not send the URI SAN, the certificate comes back without it and is refused (the mutation check of this guard).
func TestIssuedCertificateIsCheckedAgainstTheRequest(t *testing.T) {
	for _, mode := range []string{"evil-san", "evil-ip", "evil-ca", "evil-ttl", "evil-usage", "evil-key", "evil-cn", "evil-org", "evil-future", "evil-othername"} {
		f, tok := newFakeBao(t)
		f.mode = mode
		s := signer(t, f, tok, 24*time.Hour)
		csr := csrFor(t, p256(t), &x509.CertificateRequest{})
		_, _, _, _, err := s.IssueFromCSR(context.Background(), csr, gateID, 0)
		var rf *CSRRefused
		if !errors.As(err, &rf) || !strings.Contains(rf.Reason, "not what was asked for") {
			t.Errorf("%s: %v", mode, err)
		}
	}
	// the Vault sets the SAN: a role that took the names from the CSR (or a request that left uri_sans out) would give no URI, and that is refused too
	f, tok := newFakeBao(t)
	s := signer(t, f, tok, 24*time.Hour)
	s.sendURISANs = false // test hook of the mutation check: the request without the Vault's own SAN
	if _, _, _, _, err := s.IssueFromCSR(context.Background(), csrFor(t, p256(t), &x509.CertificateRequest{}), gateID, 0); err == nil {
		t.Error("a certificate without the identity's SAN was accepted")
	}
}

// Transient and refusal mapping of OpenBao's answers; a wrong token is a refusal, 503 is transient; the token and the URL rules.
func TestCSRSignerOpenBaoAnswers(t *testing.T) {
	f, tok := newFakeBao(t)
	s := signer(t, f, tok, 24*time.Hour)
	csr := csrFor(t, p256(t), &x509.CertificateRequest{})
	f.status = 503
	if _, _, _, _, err := s.IssueFromCSR(context.Background(), csr, gateID, 0); !errors.Is(err, ErrTransient) {
		t.Errorf("503: %v", err)
	}
	f.status = 403
	var rf *CSRRefused
	// the worker's own token refused (expired, revoked): ErrAuth, not a refusal of the CSR
	if _, _, _, _, err := s.IssueFromCSR(context.Background(), csr, gateID, 0); !errors.Is(err, ErrAuth) || errors.As(err, &rf) {
		t.Errorf("403: %v", err)
	}
	if st := s.Status(); st.OK {
		t.Error("the token is reported ok after a refusal")
	}
	f.status = 0
	os.WriteFile(tok, []byte("wrong"), 0o600)
	if _, _, _, _, err := s.IssueFromCSR(context.Background(), csr, gateID, 0); !errors.Is(err, ErrAuth) {
		t.Errorf("a wrong token: %v", err)
	}
	if _, err := NewCSRSigner("http://openbao:8200", tok, nil, time.Hour, false); err == nil {
		t.Error("http accepted outside dev and test")
	}
	for _, ttl := range []time.Duration{0, time.Minute, 721 * time.Hour} {
		if _, err := NewCSRSigner("https://openbao:8200", tok, nil, ttl, false); err == nil {
			t.Errorf("a TTL of %s accepted", ttl)
		}
	}
	if _, err := NewCSRSigner("https://openbao:8200", tok, nil, 720*time.Hour, false); err != nil {
		t.Errorf("30 days: %v", err)
	}
}

// sanWithOtherName is a SAN extension value with an otherName GeneralName ([0]) and the URI.
func sanWithOtherName(uri string) []byte {
	other := []byte{0xa0, 0x0e, 0x06, 0x03, 0x2a, 0x03, 0x04, 0xa0, 0x07, 0x0c, 0x05, 'h', 'e', 'l', 'l', 'o'}
	u := append([]byte{0x86, byte(len(uri))}, []byte(uri)...)
	body := append(other, u...)
	return append([]byte{0x30, byte(len(body))}, body...)
}

// Guard (V12 fix1): the worker renews its own periodic token itself: at the first sign call, again only after half the period, by RunRenewal on a timer, and a refusal is
// ErrAuth with the state and the ALERT line that say so.
func TestTokenIsRenewedByTheWorker(t *testing.T) {
	f, tok := newFakeBao(t)
	f.period = 3600 // one hour
	s := signer(t, f, tok, 24*time.Hour)
	now := time.Now()
	s.Now = func() time.Time { return now }
	csr := csrFor(t, p256(t), &x509.CertificateRequest{})
	if _, _, _, _, err := s.IssueFromCSR(context.Background(), csr, gateID, 0); err != nil {
		t.Fatal(err)
	}
	if f.renews != 1 || !s.Status().OK || !s.Status().Expires.After(now.Add(59*time.Minute)) {
		t.Fatalf("after the first call: %d renewals, %+v", f.renews, s.Status())
	}
	now = now.Add(20 * time.Minute) // less than half the period: no renewal
	s.IssueFromCSR(context.Background(), csr, gateID, 0)
	if f.renews != 1 {
		t.Errorf("renewed before half the period: %d", f.renews)
	}
	now = now.Add(15 * time.Minute) // 35 min: past half
	s.IssueFromCSR(context.Background(), csr, gateID, 0)
	if f.renews != 2 {
		t.Errorf("not renewed after half the period: %d", f.renews)
	}
	// the loop renews on its own, and a refusal is an ALERT line
	var logs strings.Builder
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.RunRenewal(ctx, 20*time.Millisecond, slog.New(slog.NewTextHandler(&logs, nil))); close(done) }()
	time.Sleep(150 * time.Millisecond)
	f.mu.Lock()
	f.status = 403
	f.mu.Unlock()
	time.Sleep(100 * time.Millisecond)
	cancel()
	<-done
	f.mu.Lock()
	n := f.renews
	f.mu.Unlock()
	if n < 4 {
		t.Errorf("the loop renewed %d times", n)
	}
	if !strings.Contains(logs.String(), "ALERT") || s.Status().OK {
		t.Errorf("a refused renewal: status %+v, log %q", s.Status(), logs.String())
	}
}
