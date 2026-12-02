# OpenBao for production: the certificate authority of both zones (docs/runbooks/certificates.md, "Production"). Three or five nodes with integrated Raft storage;
# the master key is auto-unsealed by a cloud KMS key (it never touches disk and nobody holds an unseal share); the API is TLS only. Fill in the <...>.
# Take a Raft snapshot on a schedule (`bao operator raft snapshot save`), keep it off the nodes, and test a restore.
storage "raft" {
  path    = "/openbao/raft"
  node_id = "<this node's name>"
  retry_join { leader_api_addr = "https://<node-1>:8200" }
  retry_join { leader_api_addr = "https://<node-2>:8200" }
  retry_join { leader_api_addr = "https://<node-3>:8200" }
}
listener "tcp" {
  address            = "0.0.0.0:8200"
  cluster_address    = "0.0.0.0:8201"
  tls_cert_file      = "/tls/tls.crt"
  tls_key_file       = "/tls/tls.key"
  tls_client_ca_file = "/tls/ca.crt"
  tls_min_version    = "tls13"
}
# auto-unseal: AWS KMS (deploy/cloud/aws), a key only these nodes' role may use for Encrypt, Decrypt and DescribeKey. An HSM (pkcs11 seal) fits as well.
seal "awskms" {
  region     = "<region>"
  kms_key_id = "<KMS key id or alias>"
}
api_addr      = "https://<this node's DNS name>:8200"
cluster_addr  = "https://<this node's DNS name>:8201"
ui            = false
telemetry { disable_hostname = true }
