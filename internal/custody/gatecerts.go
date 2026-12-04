package custody

import (
	"context"
	"crypto/sha256"
	"fmt"
	"time"

	"github.com/google/uuid"
)

// Gate client certificates issued by the gate_cert flow (V12), and the per-Gate names the core's TLS layer admits.

// GateCertIssuance is what a flow issued: public material only.
type GateCertIssuance struct {
	FlowID    uuid.UUID
	Client    string // spiffe://quorumvault/business/agentgate-<slug>
	Serial    string
	NotBefore time.Time
	NotAfter  time.Time
	CertPEM   string
	CAPEM     string
}

// GateCertIssuanceOf returns what the flow issued, or nil when it has not issued yet (the issuing step is idempotent by flow id: it asks this first).
func (s *Service) GateCertIssuanceOf(ctx context.Context, flowID uuid.UUID) (*GateCertIssuance, error) {
	var g GateCertIssuance
	err := s.Pool.QueryRow(ctx, `SELECT flow_id, client, serial, cert_not_before, cert_not_after, cert_pem, ca_pem FROM gate_cert_issuances WHERE flow_id = $1`, flowID).
		Scan(&g.FlowID, &g.Client, &g.Serial, &g.NotBefore, &g.NotAfter, &g.CertPEM, &g.CAPEM)
	if isNoRows(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &g, nil
}

// StoreGateCertIssuance records an issued certificate for the flow; a second call for the same flow keeps the first and returns it (so two racing runs agree on one certificate).
func (s *Service) StoreGateCertIssuance(ctx context.Context, g GateCertIssuance, csrPEM []byte, requestedBy string) (*GateCertIssuance, error) {
	h := sha256.Sum256(csrPEM)
	_, err := s.Pool.Exec(ctx, `INSERT INTO gate_cert_issuances (flow_id, client, serial, cert_not_before, cert_not_after, cert_pem, ca_pem, csr_sha256, requested_by)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) ON CONFLICT (flow_id) DO NOTHING`, g.FlowID, g.Client, g.Serial, g.NotBefore, g.NotAfter, g.CertPEM, g.CAPEM, h[:], requestedBy)
	if err != nil {
		return nil, err
	}
	return s.GateCertIssuanceOf(ctx, g.FlowID)
}

// RecordGateCertEnd notes the certificate the flow issued on the client's row, so the expiry alert and metric see it before Gate's first call. The later end wins, as for the
// core's own observations (UpsertGateClient): a renewal moves it forward and an older certificate never moves it back. The client must be registered.
func (s *Service) RecordGateCertEnd(ctx context.Context, client string, notBefore, notAfter time.Time) error {
	tag, err := s.Pool.Exec(ctx, `UPDATE gate_clients SET
			cert_not_before = CASE WHEN $3 > cert_not_after THEN $2 ELSE cert_not_before END,
			cert_not_after  = GREATEST(cert_not_after, $3)
		WHERE name = $1 AND registered_at IS NOT NULL`, client, notBefore, notAfter)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return fmt.Errorf("%w: gate client %s", ErrNotFound, client)
	}
	return nil
}

// GateCertPeerAllowed is the core's pki.AllowFunc for per-Gate names: a certificate name business/agentgate-<slug> that the Gate registry holds as an active client of this org.
// The legacy name business/agentgate stays on the static service allow-list. A registry that cannot be read admits nobody new (fail closed). The signing API still applies V10's
// binding checks (the client's own wallets) on top: this only decides whether the TLS identity is one the Vault knows.
func (s *Service) GateCertPeerAllowed(name string) bool {
	if name == LegacyGateClient || !IsGateCertName(name) {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	ok, err := s.GateClientActive(ctx, name)
	return err == nil && ok
}
