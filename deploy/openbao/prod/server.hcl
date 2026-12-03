# OpenBao for production, ONE INSTANCE PER ZONE (docs/runbooks/certificates.md, "Production"): copy this file for the business instance and for the signing instance,
# replace <zone> and the <...>, and give each instance its own nodes, its own KMS key, its own audit sink and its own operator tokens. The two never share a seal,
# a Raft barrier or a token, so the compromise of one is not the compromise of the other zone's CA. Three or five nodes, integrated Raft storage; the master key is
# auto-unsealed by the KMS key (it never touches disk and nobody holds an unseal share); the API is TLS only. Snapshot Raft on a schedule
# (`bao operator raft snapshot save`), keep snapshots off the nodes, test a restore.
storage "raft" {
  path    = "/openbao/raft"
  node_id = "<this node's name>"
  retry_join {
    leader_api_addr         = "https://<node-1>:8200"
    leader_ca_cert_file     = "/tls/ca.crt" # the CA that signs the nodes' own TLS certificates, so a join cannot be answered by a stranger
  }
  retry_join {
    leader_api_addr         = "https://<node-2>:8200"
    leader_ca_cert_file     = "/tls/ca.crt"
  }
  retry_join {
    leader_api_addr         = "https://<node-3>:8200"
    leader_ca_cert_file     = "/tls/ca.crt"
  }
}
listener "tcp" {
  address         = "0.0.0.0:8200"
  cluster_address = "0.0.0.0:8201"
  tls_cert_file   = "/tls/tls.crt"
  tls_key_file    = "/tls/tls.key"
  tls_min_version = "tls13"
  # no client CA: cert-manager and operators log in with tokens (Kubernetes auth), not client certificates
}
# auto-unseal: AWS KMS (deploy/cloud/aws), a key only this zone's nodes' role may use (Encrypt, Decrypt, DescribeKey). An HSM (pkcs11 seal) fits as well.
seal "awskms" {
  region     = "<region>"
  kms_key_id = "<this zone's KMS key id or alias>"
}
# every request and response is recorded from the first start, before any mount exists; scripts/openbao-prod.sh refuses to work on an instance without an audit device
audit "file" "main" {
  description = "audit log of the <zone> zone"
  options {
    file_path = "/openbao/audit/audit.log"
  }
}
api_addr      = "https://<this node's DNS name>:8200"
cluster_addr  = "https://<this node's DNS name>:8201"
ui            = false
telemetry { disable_hostname = true }
