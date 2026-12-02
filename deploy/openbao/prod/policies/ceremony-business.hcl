# The CA ceremony of the business zone, on the business OpenBao only: mount, child CA key and CSR, install of the root-signed certificate, the anchor (cross-sign and
# sign-intermediate by the child itself), import of the anchor, the default issuer, removal of an old issuer. Held by the people who run the ceremony, for the
# ceremony. The cross-sign, sign-intermediate and import endpoints can mint a new trust anchor for this zone: they are in NO other policy. No sudo, no sys/policies.
path "sys/mounts/pki-business"                          { capabilities = ["create", "update", "read"] }
path "pki-business/intermediate/generate/internal"      { capabilities = ["update"] }
path "pki-business/intermediate/set-signed"             { capabilities = ["update"] }
path "pki-business/intermediate/cross-sign"             { capabilities = ["update"] }
path "pki-business/issuer/+/sign-intermediate"          { capabilities = ["update"] }
path "pki-business/issuers/import/cert"                 { capabilities = ["update"] }
path "pki-business/config/issuers"                      { capabilities = ["read", "update"] }
path "pki-business/issuers"                             { capabilities = ["list"] }
path "pki-business/issuer/+"                            { capabilities = ["read", "delete"] }
path "pki-business/issuer/+/json"                       { capabilities = ["read"] }
path "sys/audit"                                  { capabilities = ["read"] }
