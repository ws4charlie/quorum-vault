# OpenBao for development, CI and the kind lane: ONE node, file storage, plain HTTP on a port that compose publishes on 127.0.0.1 only, manual
# unseal (scripts/pki.sh does it from data/openbao/init.json, which is DEV ONLY). Nothing here is for production: see deploy/openbao/prod.hcl.
storage "file" {
  path = "/openbao/file"
}
listener "tcp" {
  address     = "0.0.0.0:8200"
  tls_disable = true
}
ui            = false
disable_mlock = true
api_addr      = "http://127.0.0.1:8200"
