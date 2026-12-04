# The policy of the worker's OpenBao token for the gate_cert flow (V12): sign a CSR with the role gate-client of the business PKI, and nothing else. The role allows only
# URI SANs spiffe://quorumvault/business/agentgate-*, client use only, 30 days at most (deploy/openbao/pki-plan.json). No read of the CA key (OpenBao never gives it out), no
# other role, no other mount, no listing. The token is made in the ceremony (an operator token never writes policies) and mounted into the worker as a file.
path "pki-business/sign/gate-client" {
  capabilities = ["update"]
}
