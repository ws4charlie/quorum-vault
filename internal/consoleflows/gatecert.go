package consoleflows

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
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
//	record    audit console.cert.issued. The issued certificate is recorded in gate_cert_issuances (the issue step) and NOWHERE ELSE: the expiry alert and metric use the certificate the
//	          core has seen in use, and an issued one only for a client not seen yet (custody.GateClients), so a certificate someone else asked for never hides a Gate's real expiry
//
// Starters: console-admin (the console's kind rule, console.kindRoles), with no approval in v1 (B9). What the Vault signs is the identity of a client it already registered,
// for whatever key the starter's CSR carries: whoever starts the flow can get a valid certificate for any registered Gate with a key of their own. What that certificate
// cannot do alone: a payment still needs Gate's credential, signed with Gate's credential key and verified by the signing zone against the gate setting. The old certificate
// stays valid until it expires: there is no revocation in v1. The result holds the certificate and the issuing CA chain (public) and no private material.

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
	// MinInterval: a new gate_cert for a Gate is refused while another for it is running, or one was issued less than this ago (default 10 minutes; negative turns it off: tests).
	MinInterval time.Duration
	Log         *slog.Logger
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
			id, p, err := identity(in)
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
			if err := d.rateLimit(ctx, in, id, p.Slug); err != nil {
				return nil, err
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
					return nil, d.certFailure(err, in)
				}
				c, _ := certNotBefore(cert)
				// logged BEFORE it is stored: a crash between the signing and the store leaves a certificate that OpenBao holds and the Vault does not; its serial is here to find it
				// (the rerun issues another one; the first stays valid until it expires, as there is no revocation in v1)
				if d.Log != nil {
					d.Log.Info("gate certificate signed, storing it", "client", id, "serial", serial, "not_after", notAfter.Format(time.RFC3339), "flow", in.FlowID.String())
				}
				if iss, err = d.Svc.StoreGateCertIssuance(ctx, custody.GateCertIssuance{FlowID: in.FlowID, Client: id, Serial: serial, NotBefore: c, NotAfter: notAfter, CertPEM: string(cert), CAPEM: string(chain)}, []byte(p.CSRPEM), in.RequestedBy); err != nil {
					return nil, err
				}
			}
			return json.Marshal(GateCertResult{Client: iss.Client, CertPEM: iss.CertPEM, CAChain: iss.CAPEM, Serial: iss.Serial, NotBefore: iss.NotBefore.UTC().Format(time.RFC3339), NotAfter: iss.NotAfter.UTC().Format(time.RFC3339)})
		}},
		{Name: "record", Run: func(ctx context.Context, in *flow.In) (json.RawMessage, error) {
			var res GateCertResult
			if err := json.Unmarshal(in.Results["issue"], &res); err != nil || res.Client == "" {
				return nil, fmt.Errorf("the issue step has no certificate")
			}
			in.Audit("console.cert.issued", map[string]any{"name": res.Client, "serial": res.Serial, "not_after": res.NotAfter})
			return json.RawMessage(`{"audited":true}`), nil
		}},
	}
}

func (d *CertDeps) certFailure(err error, in *flow.In) error {
	maxWait := d.MaxWait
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
	case errors.Is(err, pki.ErrAuth):
		// the worker's own OpenBao token was refused: not the request's fault, and not a refusal of the CSR. The flow fails with a code of its own (the step can be retried once
		// the token is renewed or replaced) and an ALERT line says what to do.
		if d.Log != nil {
			d.Log.Error("ALERT the worker's OpenBao token for Gate certificates was refused: renew or replace it (docs/runbooks/agentgate-client.md), then retry the flow's step", "flow", in.FlowID.String(), "error", err.Error())
		}
		return &flow.StepError{Code: "pki_auth", Message: "the certificate issuer refused the Vault's own credential: the operator must renew or replace the worker's OpenBao token, then retry this step"}
	case errors.As(err, &rf):
		return &flow.StepError{Code: "cert_refused", Message: rf.Reason}
	}
	return err
}

// rateLimit refuses a second gate_cert for a Gate while another for the same slug is running (the older one goes first), or while one was issued less than MinInterval ago.
func (d *CertDeps) rateLimit(ctx context.Context, in *flow.In, client, slug string) error {
	min := d.MinInterval
	if min < 0 {
		return nil
	}
	if min == 0 {
		min = 10 * time.Minute
	}
	var running, recent int
	if err := d.Svc.Pool.QueryRow(ctx, `SELECT count(*) FROM flows WHERE kind = 'gate_cert' AND params->>'slug' = $1 AND status IN ('running', 'waiting') AND id <> $2
		AND created_at < (SELECT created_at FROM flows WHERE id = $2)`, slug, in.FlowID).Scan(&running); err != nil {
		return err
	}
	if err := d.Svc.Pool.QueryRow(ctx, `SELECT count(*) FROM gate_cert_issuances WHERE client = $1 AND flow_id <> $2 AND issued_at > now() - make_interval(secs => $3)`, client, in.FlowID, min.Seconds()).Scan(&recent); err != nil {
		return err
	}
	if running > 0 || recent > 0 {
		return &flow.StepError{Code: "cert_rate_limited", Message: fmt.Sprintf("a certificate for this Gate is being issued or was issued less than %s ago: wait and start the flow again", min)}
	}
	return nil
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
