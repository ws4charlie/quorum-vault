# The policy of the worker's OpenBao token for the gate_cert flow (V12): sign a CSR with the role gate-client of the business PKI, renew its own token, and nothing else. The token is
# PERIODIC and renewable (a period of 30 days or more): the worker renews it itself, at half the period before a sign call and every 6 hours, so it never ends while the worker runs.
# If the renewals stop (a revoked token, an OpenBao that was rebuilt), the flow fails with pki_auth, the worker logs an ALERT and qv_gate_cert_token_ok drops to 0.
# The role allows only URI SANs spiffe://quorumvault/business/agentgate-* (a glob: OpenBao's `*` also matches `/` and `.`, so the core, not the role, is what keeps an odd name out:
# IsGateCertName and the Gate registry), client use only, 30 days at most (deploy/openbao/pki-plan.json). No read of the CA key, no other role, no other mount, no listing.
# The token is made in the ceremony (an operator token never writes policies), e.g.
#   bao token create -policy=qv-gate-cert-signer -no-default-policy -orphan -period=720h -display-name=qv-gate-cert-signer
# and mounted into the worker as a file.
path "pki-business/sign/gate-client" {
  capabilities = ["update"]
}
path "auth/token/renew-self" {
  capabilities = ["update"]
}
