# The CA ceremony of the signing zone, on the signing OpenBao only: mount, child CA key and CSR, install of the root-signed certificate, the anchor (cross-sign and
# sign-intermediate by the child itself), import of the anchor, the default issuer, removal of an old issuer. Held by the people who run the ceremony, for the
# ceremony. The cross-sign, sign-intermediate and import endpoints can mint a new trust anchor for this zone: they are in NO other policy. No sudo, no sys/policies.
path "sys/mounts/pki-signing"                          { capabilities = ["create", "update", "read"] }
path "pki-signing/intermediate/generate/internal"      { capabilities = ["update"] }
path "pki-signing/intermediate/set-signed"             { capabilities = ["update"] }
path "pki-signing/intermediate/cross-sign"             { capabilities = ["update"] }
path "pki-signing/issuer/+/sign-intermediate"          { capabilities = ["update"] }
path "pki-signing/issuers/import/cert"                 { capabilities = ["update"] }
path "pki-signing/config/issuers"                      { capabilities = ["read", "update"] }
path "pki-signing/issuers"                             { capabilities = ["list"] }
path "pki-signing/issuer/+"                            { capabilities = ["read", "delete"] }
path "pki-signing/issuer/+/json"                       { capabilities = ["read"] }
path "sys/audit"                                  { capabilities = ["read"] }
