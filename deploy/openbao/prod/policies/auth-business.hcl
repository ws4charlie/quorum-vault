# The Kubernetes auth roles of the clusters, on the business OpenBao: configure a cluster's auth mount (the mount itself is made in the ceremony: that needs sudo, which
# no policy here has) and write its roles. The policies the roles name (qv-<role>, made by `scripts/openbao-prod.sh ZONE ADDR policies DIR`) are loaded in the
# ceremony: no policy here can write policies.
path "auth/k8s-+/config"  { capabilities = ["create", "update", "read"] }
path "auth/k8s-+/role/*"  { capabilities = ["create", "update", "read", "list"] }
path "sys/auth"           { capabilities = ["read"] }
path "sys/audit"          { capabilities = ["read"] }
