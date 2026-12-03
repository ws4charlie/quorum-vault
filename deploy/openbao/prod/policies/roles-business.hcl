# The roles of the business zone, on the business OpenBao: write and read roles, turn on auto-tidy. Cannot touch issuers, the anchor, policies or auth methods.
path "pki-business/roles/*"           { capabilities = ["create", "update", "read", "list"] }
path "pki-business/config/auto-tidy"  { capabilities = ["read", "update"] }
path "sys/audit"                { capabilities = ["read"] }
