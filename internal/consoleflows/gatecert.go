package consoleflows

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"time"

	"github.com/ws4charlie/quorum-vault/internal/custody"
	"github.com/ws4charlie/quorum-vault/internal/flow"
	"github.com/ws4charlie/quorum-vault/internal/pki"
)

// Kind gate_cert (V12): issue a client certificate for a Gate from its CSR, for a new Gate (V13's onboarding uses the steps) and for renewal.
//
//	params  {"slug": "<1-32 of [a-z0-9-]>", "csr_pem": "<a PEM CERTIFICATE REQUEST, ECDSA P-256, no SANs>"}
//	validate  the Gate client business/agentgate-<slug> is registered and active (V10), unless the flow is part of onboarding (V13 passes RequireRegistered false)
//	issue     OpenBao signs the CSR (role gate-client, internal/pki/csr.go); idempotent by flow id (a rerun finds the certificate of the first run)
//	record    the certificate's end is recorded on the client (gate_clients), so the expiry alert and metric work before Gate's first call; audit console.cert.issued
//
// Starters: console-operator and console-admin, with no approval in v1 (B9): a certificate is useless without Gate's private key, which only Gate holds, and the Vault
// signs only the identity of a client it already registered. The old certificate stays valid until it expires: there is no revocation in v1. The result holds the
// certificate and the issuing CA chain (public) and no private material: the CSR is public key and signature only, and the private key never reaches the Vault.

// GateCertParams are the params of the kind.
type GateCertParams struct {
	Slug   string `json:"slug"`
	CSRPEM string `json:"csr_pem"`
}

// ValidateGateCertParams checks the params, the CSR included (a bad CSR is refused when the flow is created, not after), and returns them in canonical form.
func ValidateGateCertParams(raw json.RawMessage) (json.RawMessage, error) {
	var p GateCertParams
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return nil, &flow.ParamError{Field: "params", Message: "params must be {slug, csr_pem}: " + err.Error()}
	}
	id, err := pki.GateIdentity(p.Slug)
	if err != nil {
		return nil, &flow.ParamError{Field: "params.slug", Message: "slug is 1-32 characters of [a-z0-9-]"}
	}
	if len(p.CSRPEM) > 4096 {
		return nil, &flow.ParamError{Field: "params.csr_pem", Message: "the CSR is at most 4096 bytes"}
	}
	if _, err := pki.CheckCSR([]byte(p.CSRPEM), id); err != nil {
		var rf *pki.CSRRefused
		if errors.As(err, &rf) {
			return nil, &flow.ParamError{Field: "params.csr_pem", Message: rf.Reason}
		}
		return nil, &flow.ParamError{Field: "params.csr_pem", Message: "the CSR is not acceptable"}
	}
	return json.Marshal(p)
}

// CertDeps is what the steps need.
type CertDeps struct {
	Svc     *custody.Service
	Signer  *pki.CSRSigner
	MaxWait time.Duration // how long a transient OpenBao failure is waited out (default 10 minutes)
	// RequireRegistered: the Gate client must be registered and active (the default for renewals and for now); V13's onboarding flow, which registers the client itself, sets false
	// for the validate step.
	RequireRegistered bool
}

// GateCertResult is the issue step's stored result: public material only.
type GateCertResult struct {
	Client    string `json:"client"`
	CertPEM   string `json:"cert_pem"`
	CAChain   string `json:"ca_chain_pem"`
	Serial    string `json:"serial"`
	NotBefore string `json:"not_before"`
	NotAfter  string `json:"not_after"`
}

// GateCertSteps are the reusable steps of the kind.
func GateCertSteps(d *CertDeps) []flow.Step {
	configured := func() error {
		if d == nil || d.Svc == nil || d.Signer == nil {
			return &flow.StepError{Code: "pki_not_configured", Message: "this worker has no certificate issuer configured"}
		}
		return nil
	}
	identity := func(in *flow.In) (string, GateCertParams, error) {
		var p GateCertParams
		if err := json.Unmarshal(in.Params, &p); err != nil {
			return "", p, err
		}
		id, err := pki.GateIdentity(p.Slug)
		return id, p, err
	}
	return []flow.Step{
		{Name: "validate", Run: func(ctx context.Context, in *flow.In) (json.RawMessage, error) {
			if err := configured(); err != nil {
				return nil, err
			}
			id, _, err := identity(in)
			if err != nil {
				return nil, err
			}
			if d.RequireRegistered {
				ok, err := d.Svc.GateClientActive(ctx, id)
				if err != nil {
					return nil, flow.ErrNotYet
				}
				if !ok {
					return nil, &flow.StepError{Code: "client_not_registered", Message: "no registered, active Gate client " + id + ": register the Gate first"}
				}
			}
			return json.Marshal(map[string]string{"client": id})
		}},
		{Name: "issue", Run: func(ctx context.Context, in *flow.In) (json.RawMessage, error) {
			if err := configured(); err != nil {
				return nil, err
			}
			id, p, err := identity(in)
			if err != nil {
				return nil, err
			}
			iss, err := d.Svc.GateCertIssuanceOf(ctx, in.FlowID)
			if err != nil {
				return nil, err
			}
			if iss == nil { // the first run
				cert, chain, serial, notAfter, err := d.Signer.IssueFromCSR(ctx, []byte(p.CSRPEM), id, 0)
				if err != nil {
					return nil, certFailure(err, in, d.MaxWait)
				}
				c, _ := certNotBefore(cert)
				if iss, err = d.Svc.StoreGateCertIssuance(ctx, custody.GateCertIssuance{FlowID: in.FlowID, Client: id, Serial: serial, NotBefore: c, NotAfter: notAfter, CertPEM: string(cert), CAPEM: string(chain)}, []byte(p.CSRPEM), in.RequestedBy); err != nil {
					return nil, err
				}
			}
			return json.Marshal(GateCertResult{Client: iss.Client, CertPEM: iss.CertPEM, CAChain: iss.CAPEM, Serial: iss.Serial, NotBefore: iss.NotBefore.UTC().Format(time.RFC3339), NotAfter: iss.NotAfter.UTC().Format(time.RFC3339)})
		}},
		{Name: "record", Run: func(ctx context.Context, in *flow.In) (json.RawMessage, error) {
			if err := configured(); err != nil {
				return nil, err
			}
			var res GateCertResult
			if err := json.Unmarshal(in.Results["issue"], &res); err != nil || res.Client == "" {
				return nil, fmt.Errorf("the issue step has no certificate")
			}
			nb, _ := time.Parse(time.RFC3339, res.NotBefore)
			na, _ := time.Parse(time.RFC3339, res.NotAfter)
			if err := d.Svc.RecordGateCertEnd(ctx, res.Client, nb, na); err != nil {
				if errors.Is(err, custody.ErrNotFound) {
					if d.RequireRegistered {
						return nil, &flow.StepError{Code: "client_not_registered", Message: "the Gate client is not registered: the certificate end cannot be recorded"}
					}
					return json.RawMessage(`{"recorded":false}`), nil // onboarding: the registration comes later and the core observes the certificate at the first call
				}
				return nil, err
			}
			in.Audit("console.cert.issued", map[string]any{"name": res.Client, "serial": res.Serial, "not_after": res.NotAfter})
			return json.RawMessage(`{"recorded":true}`), nil
		}},
	}
}

func certFailure(err error, in *flow.In, maxWait time.Duration) error {
	if maxWait == 0 {
		maxWait = 10 * time.Minute
	}
	var rf *pki.CSRRefused
	switch {
	case errors.Is(err, pki.ErrTransient):
		if in.Now.After(in.StartedAt.Add(maxWait)) {
			return &flow.StepError{Code: "pki_unavailable", Message: "the certificate issuer could not be reached for " + maxWait.String()}
		}
		return flow.ErrNotYet
	case errors.As(err, &rf):
		return &flow.StepError{Code: "cert_refused", Message: rf.Reason}
	}
	return err
}

// GateCert is the kind gate_cert. d is nil in the core, which only checks params.
func GateCert(d *CertDeps) flow.Kind {
	return flow.Kind{Name: "gate_cert", Validate: ValidateGateCertParams, Steps: GateCertSteps(d)}
}

func certNotBefore(certPEM []byte) (time.Time, error) {
	b, _ := pem.Decode(certPEM)
	if b == nil {
		return time.Time{}, errors.New("not PEM")
	}
	c, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		return time.Time{}, err
	}
	return c.NotBefore.UTC(), nil
}
