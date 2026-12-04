package pki

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
)

// Gate client certificates from a CSR (V12). Gate makes its own key and sends only a CSR; the Vault signs it through OpenBao's PKI `sign` endpoint with the role
// gate-client (deploy/openbao/pki-plan.json), which allows only URI SANs of the shape spiffe://quorumvault/business/agentgate-* and the client flag, for at most 30 days.
//
// What is checked, in this order, and why:
//  1. the identity is business/agentgate-<slug> with a slug of the V10 rule (the Vault, not the CSR, decides the name);
//  2. the CSR: one PEM block of type CERTIFICATE REQUEST, no private key anywhere in the input, a valid signature (proof that the sender holds the key), an ECDSA P-256 key
//     (the role's key type: the zone's TLS stack takes it, and OpenBao refuses another), no SAN other than the identity itself, no CA basic constraint;
//  3. OpenBao is asked with the identity as common name and URI SAN, a TTL from the Vault's configuration, never from the request (the role ignores the CSR's own names:
//     use_csr_sans and use_csr_common_name are off);
//  4. the answer is checked again, as if OpenBao were wrong: the certificate carries exactly the one URI SAN, no DNS, IP or e-mail SAN, is not a CA, has the client
//     usage only, holds the CSR's public key, and ends within the TTL asked (plus a minute).
//
// The worker holds no CA key: its credential is an OpenBao token whose policy is `update` on pki-business/sign/gate-client and nothing else (deploy/openbao/prod/policies/
// gate-cert-signer.hcl), read from a mounted file. The old certificate of a Gate stays valid until it expires: there is no revocation in v1.

// GateCertMaxTTL is the longest lifetime the Vault asks for (the role's maximum).
const GateCertMaxTTL = 720 * time.Hour

var reGateService = regexp.MustCompile(`^agentgate-[a-z0-9-]{1,32}$`)

// GateIdentity is the name of the Gate client with the slug: spiffe://quorumvault/business/agentgate-<slug>.
func GateIdentity(slug string) (string, error) {
	svc := "agentgate-" + slug
	if !reGateService.MatchString(svc) {
		return "", fmt.Errorf("pki: a Gate client slug is 1-32 characters of [a-z0-9-], got %q", slug)
	}
	return ID(ZoneBusiness, svc), nil
}

// CSRSigner signs Gate CSRs through OpenBao.
type CSRSigner struct {
	BaseURL   string // https://openbao.example:8200
	Mount     string // pki-business
	Role      string // gate-client
	TokenFile string // a mounted file with the token (read on every call: a renewed token is picked up)
	HTTP      *http.Client
	TTL       time.Duration // from the Vault's configuration, never from the request
	Now       func() time.Time

	sendURISANs bool // always true outside the mutation check of csr_test.go
}

// NewCSRSigner checks the settings. http is refused unless allowHTTP (dev and test).
func NewCSRSigner(baseURL, tokenFile string, hc *http.Client, ttl time.Duration, allowHTTP bool) (*CSRSigner, error) {
	u, err := url.Parse(baseURL)
	if err != nil || u.Host == "" || (u.Scheme != "https" && !(u.Scheme == "http" && allowHTTP)) || (u.Path != "" && u.Path != "/") {
		return nil, fmt.Errorf("pki: the OpenBao URL must be https://host[:port] (http only in dev and test), got %q", baseURL)
	}
	if tokenFile == "" {
		return nil, errors.New("pki: the OpenBao token file is required")
	}
	if ttl < time.Hour || ttl > GateCertMaxTTL {
		return nil, fmt.Errorf("pki: the Gate certificate TTL must be from 1h to %s, got %s", GateCertMaxTTL, ttl)
	}
	if hc == nil {
		hc = &http.Client{Timeout: 20 * time.Second}
	}
	return &CSRSigner{BaseURL: strings.TrimRight(baseURL, "/"), Mount: MountBusiness, Role: RoleGateClient, TokenFile: tokenFile, HTTP: hc, TTL: ttl, Now: time.Now, sendURISANs: true}, nil
}

// ErrTransient wraps a failure that may pass (OpenBao unreachable, 5xx, 429).
var ErrTransient = errors.New("pki: OpenBao could not be reached or is busy")

// CSRRefused is a refusal that retrying does not change: the CSR or the identity is wrong, or OpenBao's role refused it. The text is fit for the console and holds no key material.
type CSRRefused struct{ Reason string }

func (e *CSRRefused) Error() string { return "pki: certificate request refused: " + e.Reason }

// CheckCSR validates a CSR for the identity and returns it parsed. It is the part of IssueFromCSR that needs no OpenBao.
func CheckCSR(csrPEM []byte, identity string) (*x509.CertificateRequest, error) {
	refuse := func(f string, a ...any) (*x509.CertificateRequest, error) {
		return nil, &CSRRefused{Reason: fmt.Sprintf(f, a...)}
	}
	if z, svc, err := ParseID(identity); err != nil || z != ZoneBusiness || !reGateService.MatchString(svc) {
		return refuse("the identity %q is not a Gate client name (spiffe://%s/business/agentgate-<slug>)", identity, TrustDomain)
	}
	if bytes.Contains(csrPEM, []byte("PRIVATE KEY")) {
		return refuse("the request contains a private key: send the CSR only, and treat the key as compromised")
	}
	block, rest := pem.Decode(csrPEM)
	if block == nil || block.Type != "CERTIFICATE REQUEST" || len(bytes.TrimSpace(rest)) != 0 {
		return refuse("the request must be exactly one PEM block of type CERTIFICATE REQUEST")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return refuse("the request cannot be parsed: %v", err)
	}
	if err := csr.CheckSignature(); err != nil {
		return refuse("the request's signature is not valid (the sender must hold the key): %v", err)
	}
	pub, ok := csr.PublicKey.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		return refuse("the key must be ECDSA P-256 (the zone's client certificate key type)")
	}
	// the CSR names nothing outside the identity: the Vault sets the SAN, so a request for another name (or any DNS, IP or e-mail name) is refused, not quietly dropped
	if len(csr.DNSNames) > 0 || len(csr.IPAddresses) > 0 || len(csr.EmailAddresses) > 0 {
		return refuse("the request names DNS, IP or e-mail SANs: the Vault sets the names of a Gate certificate; send a CSR without SANs")
	}
	for _, u := range csr.URIs {
		if u.String() != identity {
			return refuse("the request asks for the URI SAN %q: the only name a Gate certificate has is %s", u.String(), identity)
		}
	}
	for _, ext := range csr.Extensions {
		if ext.Id.Equal([]int{2, 5, 29, 19}) { // basicConstraints: a CSR that asks to be a CA is refused
			var bc struct {
				IsCA       bool `asn1:"optional"`
				MaxPathLen int  `asn1:"optional,default:-1"`
			}
			if _, err := asn1Unmarshal(ext.Value, &bc); err != nil || bc.IsCA {
				return refuse("the request asks for a CA certificate")
			}
		}
	}
	return csr, nil
}

// IssueFromCSR checks the CSR and has OpenBao sign it for the identity (spiffe://quorumvault/business/agentgate-<slug>). It returns the certificate (PEM, public), the
// issuing CA chain (PEM, public), the serial and the end of its validity. ttl 0 uses the signer's TTL; a ttl above the signer's is refused: the lifetime is the Vault's
// decision, not the caller's.
func (s *CSRSigner) IssueFromCSR(ctx context.Context, csrPEM []byte, identity string, ttl time.Duration) (certPEM, chainPEM []byte, serial string, notAfter time.Time, err error) {
	if ttl == 0 {
		ttl = s.TTL
	}
	if ttl > s.TTL {
		return nil, nil, "", time.Time{}, &CSRRefused{Reason: fmt.Sprintf("a lifetime of %s is above the configured %s", ttl, s.TTL)}
	}
	csr, err := CheckCSR(csrPEM, identity)
	if err != nil {
		return nil, nil, "", time.Time{}, err
	}
	_, svc, _ := ParseID(identity)
	tok, err := os.ReadFile(s.TokenFile)
	if err != nil {
		return nil, nil, "", time.Time{}, &CSRRefused{Reason: "the OpenBao token cannot be read from the mounted file"}
	}
	ask := map[string]any{"csr": string(csrPEM), "common_name": svc, "uri_sans": identity, "ttl": fmt.Sprintf("%ds", int(ttl.Seconds())), "format": "pem", "exclude_cn_from_sans": true}
	if !s.sendURISANs {
		delete(ask, "uri_sans") // only the mutation check of csr_test.go: the check of the answer must catch it
	}
	body, _ := json.Marshal(ask)
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, s.BaseURL+"/v1/"+s.Mount+"/sign/"+s.Role, bytes.NewReader(body))
	req.Header.Set("X-Vault-Token", strings.TrimSpace(string(tok)))
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.HTTP.Do(req)
	if err != nil {
		var ue *url.Error
		msg := err.Error()
		if errors.As(err, &ue) {
			msg = ue.Op + ": " + ue.Err.Error()
		}
		return nil, nil, "", time.Time{}, fmt.Errorf("%w: %s", ErrTransient, msg)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	switch {
	case resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests:
		return nil, nil, "", time.Time{}, fmt.Errorf("%w: HTTP %d", ErrTransient, resp.StatusCode)
	case resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusUnauthorized:
		return nil, nil, "", time.Time{}, &CSRRefused{Reason: fmt.Sprintf("OpenBao refused the Vault's token for %s/sign/%s (HTTP %d)", s.Mount, s.Role, resp.StatusCode)}
	case resp.StatusCode != http.StatusOK:
		var e struct {
			Errors []string `json:"errors"`
		}
		_ = json.Unmarshal(raw, &e)
		return nil, nil, "", time.Time{}, &CSRRefused{Reason: fmt.Sprintf("OpenBao refused the request (HTTP %d): %s", resp.StatusCode, strings.Join(e.Errors, "; "))}
	}
	var out struct {
		Data struct {
			Certificate string   `json:"certificate"`
			CAChain     []string `json:"ca_chain"`
			IssuingCA   string   `json:"issuing_ca"`
			Serial      string   `json:"serial_number"`
		} `json:"data"`
	}
	if json.Unmarshal(raw, &out) != nil || out.Data.Certificate == "" {
		return nil, nil, "", time.Time{}, fmt.Errorf("%w: no certificate in the answer", ErrTransient)
	}
	cert, err := s.checkIssued([]byte(out.Data.Certificate), csr, identity, ttl)
	if err != nil {
		return nil, nil, "", time.Time{}, err
	}
	chain := strings.Join(out.Data.CAChain, "\n")
	if chain == "" {
		chain = out.Data.IssuingCA
	}
	return []byte(strings.TrimSpace(out.Data.Certificate) + "\n"), []byte(strings.TrimSpace(chain) + "\n"), out.Data.Serial, cert.NotAfter.UTC(), nil
}

// checkIssued trusts nothing in the answer: the certificate has the identity as its only name and nothing else of a CA or a server, and holds the CSR's key.
func (s *CSRSigner) checkIssued(certPEM []byte, csr *x509.CertificateRequest, identity string, ttl time.Duration) (*x509.Certificate, error) {
	bad := func(f string, a ...any) (*x509.Certificate, error) {
		return nil, &CSRRefused{Reason: "the issued certificate is not what was asked for (refused): " + fmt.Sprintf(f, a...)}
	}
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return bad("not PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return bad("not a certificate")
	}
	if len(cert.URIs) != 1 || cert.URIs[0].String() != identity || len(cert.DNSNames) > 0 || len(cert.IPAddresses) > 0 || len(cert.EmailAddresses) > 0 {
		return bad("its names are not exactly %s", identity)
	}
	if cert.IsCA || cert.BasicConstraintsValid && cert.IsCA {
		return bad("it is a CA certificate")
	}
	if len(cert.ExtKeyUsage) != 1 || cert.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth {
		return bad("its usage is not client authentication only")
	}
	if !csr.PublicKey.(*ecdsa.PublicKey).Equal(cert.PublicKey) {
		return bad("it holds another key than the request's")
	}
	if cert.NotAfter.Sub(s.Now()) > ttl+time.Minute {
		return bad("it lives longer than the %s asked", ttl)
	}
	return cert, nil
}

func asn1Unmarshal(b []byte, v any) ([]byte, error) { return asn1.Unmarshal(b, v) }
