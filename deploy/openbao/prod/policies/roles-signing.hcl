# The roles of the signing zone, on the signing OpenBao: write and read roles, turn on auto-tidy. Cannot touch issuers, the anchor, policies or auth methods.
path "pki-signing/roles/*"           { capabilities = ["create", "update", "read", "list"] }
path "pki-signing/config/auto-tidy"  { capabilities = ["read", "update"] }
path "sys/audit"                { capabilities = ["read"] }
