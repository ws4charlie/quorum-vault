# AgentGate client: certificate, token and the signing API

AgentGate asks the core to sign x402 payments (EIP-3009 authorizations) from Gate-governed wallets: `POST /v2/gate/signatures`, contract in [docs/gate-credential.md](../gate-credential.md#the-signing-api). This runbook turns it on for one deployment, issues AgentGate's identity, and checks it. Vault never calls AgentGate; nothing here gives AgentGate a key or a key share.

## What AgentGate needs

| Item | What | Where it comes from |
|:---|:---|:---|
| Client certificate | name `spiffe://quorumvault/business/agentgate`, client usage only | the business issuer (below); never made in a Vault cluster |
| Trust | the business CA bundle, to verify the core's server certificate | ConfigMap `qv-trust-business-<hash>` (qv-certs README, "Trust") |
| Token | client-credentials token of a client of Vault's identity provider, role `gate` and no other role | the identity provider (below) |
| Address | the core's passthrough ingress host (the client certificate must reach the core: TLS cannot end at a controller) | `ingress.passthrough` of `qv-business` |
| Deployment name | the `audience` it writes into every credential, e.g. `qv-staging` | the gate setting of the zone and the core's config (below); equal in both |

## 1. Issue the client certificate

The business issuer signs it, as it signs the operator certificates; the certificate goes to AgentGate's deployment and nowhere in Vault.

- **Production (Vault or OpenBao PKI).** A role on the business PKI that may sign only `spiffe://quorumvault/business/agentgate` as a URI SAN, client usage, short TTL (72 h like the services), and that AgentGate's own cert-manager or agent renews. Do not reuse the role of the in-cluster services.
- **Development and the kind lane.** `scripts/pki.sh` makes it with every other identity, from OpenBao's business PKI and its own narrow role `agentgate` (catalog entry `business/agentgate`, an operator identity; the kind lane asks OpenBao for it too and writes the Secret `qv-agentgate-tls`). Files: `data/pki/business/agentgate/{tls.crt,tls.key,ca.crt}`.

Check it: `openssl x509 -checkend 3600 -noout -in tls.crt`, and that its URI SAN is exactly the name above.

## 2. The token

In the identity provider, a confidential client for AgentGate (client-credentials grant only) whose tokens carry the role `gate` in the roles claim the core reads (`-oidc-roles-claim`; map it with `-oidc-role-map` if the provider names it otherwise). Give it no other role: the core refuses a caller with the role `gate` on every other route anyway, and refuses this route unless the token holds `gate` **and** the certificate is AgentGate's. Add the client id to `oidc.serviceClients` (`QV_OIDC_SERVICE_CLIENTS`).

## 3. Turn it on in the core

1. **Custody config** (the Secret `qv-custody-config`): the token's `x402` section (runbook [x402-hot-wallet](x402-hot-wallet.md)), then a `gate` section:

   | Key | Value |
   |:---|:---|
   | `audience` | this deployment's name; must equal the `audience` of the zone's signed gate setting |
   | `wallets` | `wallet_id` (lower-case UUID) → `{"partition": "<entity>/<chain>/<asset>/hot/omnibus/<shard>"}`; the same mapping as the zone's signed gate setting; one wallet per partition |
   | `skew` | optional, default `30s`, at most `5m`: the zone's skew |
   | `wait` | optional, default `20s`, at most `2m`: how long one request waits for the zone before answering `retry_later` |

   The core cannot read the zone's signed setting (it has no path into the zone), so it cannot compare the audience and the wallets at start-up. Keep them equal by procedure: change the zone's setting first, then the core's config. A wallet only in the core's config is refused by the zone (`wallet_not_gate_governed`); a wallet only in the zone's setting is refused by the core.
2. **Chart** `qv-business`: `agentgate.enabled: true` (adds `business/agentgate` to the core's service allow-list) and `ingress.passthrough.enabled: true` with a host AgentGate can reach.
3. **Migration** `0037_gate_requests.sql` runs with the release (`qv-migrate` Job).
4. **Order.** The zone first: gateway and every cosigner have the gate setting naming the wallet (GC2). Then the core. Then point AgentGate at the wallet.

## 4. Check it

- AgentGate's call with its certificate and token: a request for an unknown wallet answers 403 `wallet_not_gate_governed` (the route is reached, nothing is signed).
- The same token on `GET /v2/reconcile`: 403 `client_not_authorized`.
- The core's audit trail has a `gate.request` event per credential, with `credential_id`, `obligation_id`, `policy_version`, `decision_reason` and the outcome.

## Answers and what to do

| Answer | Meaning | Action |
|:---|:---|:---|
| 503 `retry_later` | nothing decided yet: the zone did not answer within `wait`, the paying shard has no free funds yet, or a store was unreachable | AgentGate sends the same request again (same credential) |
| 503 `signing_failed` | the zone's signer failed, or the zone refused for a reason outside the spec's table; stored | look at the job's `reject_reason` (`sign_jobs`, id `x402:<credential_id>`) and the gateway log; AgentGate mints a new credential and a new EIP-3009 nonce |
| 403 / 409 / 422 | a refusal with its code; stored | none on the Vault side unless the code points at configuration (`wallet_not_gate_governed`, `audience_mismatch`: the two configs differ) |

Rows of `gate_requests` are removed by the worker's x402 pass after the credential's `expires_at` + skew + 1 day. The x402 authorizations themselves stay, with their books ([x402-hot-wallet](x402-hot-wallet.md)).

## Making a Gate's OAuth client with the Vault, and receiving its secret (V11)

Today the client in section 2 is made by hand (or by `ci/kind/gate.sh`, which uses the IdP's admin password). The Vault's worker can make it instead, with an adapter that holds **no admin
password**: the flow kind `gate_client` (dev and test only until the onboarding flow uses its step) runs `internal/idp`'s Keycloak adapter.

**Who may ask for a secret.** A client the adapter makes carries the attributes `qv.managed=true`, `qv.flow=<the creating flow>` and `qv.delivery=<where its secret goes>` (the mode and the SHA-256 of the
sealing key, or the Secret). The adapter **never adopts a client without the marker**, and hands the secret of a client it made out again **only to the same delivery target**: a second flow
(another operator, with their own sealing key or Secret) for an existing slug is refused (`idp_refused`). Sending the secret somewhere else is a **rotation**, a console-admin's act
(`RotateGateSecret`; there is no flow for it yet, V13).

**What the adapter makes.** A confidential client `agentgate-<slug>` (the slug is the one of the certificate name `business/agentgate-<slug>`, 1-32 of `[a-z0-9-]`) with client
credentials only (no browser, password or implicit flow), a service account that holds the realm role `gate` and no other role (the realm's default roles `default-roles-*`, `offline_access`
and `uma_authorization` are taken off it), full scope off with the scope mapped to `gate` alone, and two mappers: the `roles` claim (the realm roles of the service account) and the audience the
core expects (`QV_OIDC_AUDIENCE`). Its token carries `roles: ["gate"]`, `aud` with `qv-core` and no `realm_access` or `resource_access`. Running the flow again changes nothing and never makes a
second client. A client of that id whose service account holds another role (realm or client), or that has a scope or mapper the adapter did not put there, is **refused** with the reason, never changed:
remove the extra or use another slug.

**The adapter's own credential.** The worker holds one service-account client of the realm (dev realm: `qv-idp-admin`), mounted from a Secret as the files `client_id` and `client_secret`
(`idp.keycloak.credentialsSecret`; never a flag, an env value, a log line or an audit field). Its service account has exactly three roles of the `realm-management` client and nothing else:

| Role | Why |
|---|---|
| `manage-clients` | create and update the Gate's client, read and regenerate its secret, its mappers and scope mapping |
| `manage-users` | read the client's service-account user and change its realm role mappings (Keycloak has no narrower right for that) |
| `view-realm` | read the realm's roles: the role `gate` must exist |

**What that credential can do (the real blast radius).** The three roles are **realm-wide**: with them the holder can create users and give them any realm role (console-admin, approver, ...),
edit any client (the console's redirect URIs, mappers and secrets) and read every client's secret. The adapter's own code does none of this (it touches only `agentgate-<slug>` clients it made and
their service accounts), but a stolen credential or a compromised worker would. It cannot create realm roles (that needs `manage-realm`): create the realm role `gate` once. **Because of this the
adapter is dev and test only**: the chart refuses to render it with `worker.env` empty and the worker refuses to start with `-idp-keycloak-url` in production. Keycloak's fine-grained admin permissions
(v2, in the repo's Keycloak 26.4.7) were tried and do not fit: they bind to named resources or to a whole resource type, with no pattern such as `agentgate-*`, and creating a client needs the
type-wide permission, since a client that does not exist yet has no permission of its own. A production adapter needs another design (a V13 precondition: for example the IdP's own
registration or a customer-run step that creates the client, with the Vault only reading it).

**Receiving the secret (C8).** The flow's params choose the mode:

- `{"delivery": {"mode": "k8s_secret"}}`: the worker fills the Secret `idp.delivery.k8sSecret.name` in Gate's namespace (`.namespace`) with the keys `client_id` and `client_secret`. **The chart
  pre-creates that Secret** (empty, Opaque) and the worker's Role there is `get` and `update` of that one Secret and nothing else: the worker cannot create a Secret (with an unbounded create it could
  mint a service-account-token Secret for any service account of the namespace). It refuses a Secret that is missing, not Opaque, or holds another client (one Secret per Gate). Dev and kind only.
- `{"delivery": {"mode": "sealed", "sealed_public_key": "<base64>"}}`: Gate makes a key pair with `go run ./cmd/qv-seal keygen -out gate-seal.key`, which prints the public key to put in the
  params and keeps the private key. The worker seals `{client_id, client_secret}` to it (a NaCl sealed box: X25519 and XSalsa20-Poly1305, `internal/idp/seal.go`) and stores only the
  ciphertext in the step result (`GET /console/v1/flows/{id}`, `steps[0].result.delivery.sealed`). Gate opens it on its side:
  `qv-seal open -key gate-seal.key -in blob.txt -out client_secret`. Another key cannot.

The flow record keeps `client_id`, the roles, and `delivery: {mode, delivered: true, at, target}`; the audit trail has `idp.client_ensured` (client_id, roles, mode, created, changed) and
`idp.secret_delivered` (client_id, mode, target). The secret is in neither, nor in a log, an error or a console answer (tests grep for it). To rotate, the adapter has `RotateGateSecret`
(no flow yet): the old secret stops at once.

The core still has to list the client: `oidc.serviceClients` (section 3) names every client id statically, so a new `agentgate-<slug>` needs a chart value and a restart until the per-Gate flow
(V13) makes that dynamic.

## A Gate's own certificate from its CSR (V12)

A Gate makes its own key and sends the Vault only a **CSR**; the Vault signs it for that Gate's identity `business/agentgate-<slug>` through OpenBao. The flow kind `gate_cert` does this
for a new Gate (V13's onboarding will use the same steps) and for **renewal**.

**Make the CSR** (ECDSA P-256; no SANs, no extensions, no CA flag; the Vault sets the name and the lifetime and ignores or refuses the rest):

```bash
openssl ecparam -name prime256v1 -genkey -noout -out gate-tls.key && chmod 600 gate-tls.key
openssl req -new -key gate-tls.key -subj "/CN=gate" -out gate.csr
```

**Ask for the certificate** (a console-operator or console-admin starts it; the Gate must be registered and active):
`POST /console/v1/flows {"kind":"gate_cert","params":{"slug":"<slug>","csr_pem":"<the CSR, PEM>"}}` with an `Idempotency-Key`. A CSR the Vault will refuse (a bad signature, another key type,
a SAN, a CA flag, a private key in the text) is a 400 at once. When the flow has succeeded, `GET /console/v1/flows/{id}`: `steps[1].result` has `cert_pem` and `ca_chain_pem` (public),
`serial`, `not_before`, `not_after`. Put `cert_pem` next to `gate-tls.key`; trust the business CA chain for the Vault's server certificate as before (section 1).

- **What the certificate is:** subject CN `agentgate-<slug>`, one URI SAN `spiffe://quorumvault/business/agentgate-<slug>`, client authentication only, your key, **30 days**
  (`gateCert.ttl`, from the Vault's configuration, never from the request; the role's maximum is also 30 days). Renew at **two thirds, about day 20**: run the flow again with a new CSR (a new
  key is better than the same one). Why 30 days and not the 72 hours of the catalog's default: a renewal is a person's request through a flow, not a controller's automatic renewal,
  so a 72-hour certificate would be expired over a weekend; 30 days leaves about 10 days to notice and renew. The alert and the metric (`qv_gate_cert_days_left`, the daily check) use the certificate the **core has seen in use**; an issued certificate counts only for a Gate the core has not
  seen yet (so it alerts before the first call), and once one has been seen, certificates issued for the client never move the alert (an operator cannot silence a real expiry by having another certificate issued).
- **The old certificate stays valid until it expires.** There is **no revocation in v1**: to cut a Gate off, disable its client (`qv-gate client-status`, or the registry's status): the
  TLS layer admits a per-Gate name only while the registry holds it active, so a disabled client's certificate stops working within seconds, wherever it is. While the database cannot be read, the core serves the last registry snapshot for up to **5 minutes**: a Gate disabled just before an outage stays admitted for up to that long.
- **Who may start it, and no approval in v1:** only a **console-admin** (an operator gets 403; V13's onboarding flow, run by an operator, calls the issue step itself and is not blocked; one rule, `kindRoles` in the console). There is no change request or second approver in v1 (decision to confirm, B9). What the Vault signs is the identity of a client it already registered **for whatever key the starter's CSR carries**: whoever starts the flow can get a valid certificate for any registered Gate with a key of their own. What that certificate cannot do alone is pay: a payment still needs Gate's credential, signed with Gate's credential key and verified by the signing zone against the gate setting. A second `gate_cert` for a Gate is refused while another runs or one was issued less than 10 minutes ago (`gateCert.minInterval`).
- **The core needs no config edit for it.** The per-Gate names are not on the service allow-list (`business/guardian,business/worker`, the legacy `business/agentgate`): the core's TLS
  layer and its service-certificate check ask the Gate registry for every name `business/agentgate-<slug>` and admit it only for a registered, active client of this org. V10's binding
  checks still apply: a Gate's token and certificate reach only its own wallets. (The token side still lists the OAuth client statically: `oidc.serviceClients`, section 3.)
- **Who signs, with what.** The worker holds **no CA key**. Its credential is an OpenBao **periodic, renewable token** whose policy is `update` on `pki-business/sign/gate-client` and `update`
  on `auth/token/renew-self` (`deploy/openbao/prod/policies/gate-cert-signer.hcl`), mounted as the file `gateCert.tokenSecret`/`token`. The worker renews it itself, at half its period
  before a sign call and every 6 hours, so it does not end while the worker runs. If it is refused anyway (revoked, OpenBao rebuilt, the file stale) the flow step fails with
  **`pki_auth`** (not `cert_refused`; retry the step after fixing the token), the worker logs an **ALERT** line and the metric `qv_gate_cert_token_ok` is 0
  (`qv_gate_cert_token_expires_seconds` says when it ends). **What the operator must provide in production:** the policy loaded in the ceremony; a token made with
  `bao token create -policy=qv-gate-cert-signer -no-default-policy -orphan -period=720h`; its value in the Secret `gateCert.tokenSecret` (key `token`); an alert on `qv_gate_cert_token_ok == 0`;
  and a new token if the worker was down for longer than the period. The production path has **never run**; the kind lane tests it with its own OpenBao.
- **What the role limits, and what does.** The role allows URI SANs matching `spiffe://quorumvault/business/agentgate-*`, client use only, 30 days at most. OpenBao's glob `*` also matches `/`
  and `.`, and its role has no regular expression, so the role alone does **not** stop a compromised worker token from getting `agentgate-a/b` or `agentgate-x.evil.com` signed. What stops such
  a certificate is the **core**: the name must pass `IsGateCertName` (slug `[a-z0-9-]`, one path part) and be a registered, active client, both in the TLS handshake and in the service-certificate
  check (the kind case signs both names with the worker's token and shows the core refusing them). A compromised worker token can therefore mint certificates only for names the registry
  already holds (and cannot make a Gate's key). Registered clients are the real boundary.
- **A certificate signed but not stored.** The worker logs the serial **before** it stores the certificate (`gate certificate signed, storing it`). After a crash between the two, OpenBao holds a
  certificate the Vault does not; its serial is in that log line, and the rerun issues another one. The first stays valid until it expires (no revocation in v1).

## Several Gates, and the registry

Every Gate has its own client certificate and its own wallets. The certificate name is `business/agentgate-<slug>` (the slug is 1-32 of `[a-z0-9-]`); the older `business/agentgate` is one more client. The registry in the database (tables `gate_clients` and `gate_wallets`) says which clients exist and which wallets each may use, and the signing API reads it on every call: a call is served only when its certificate is a registered, active client, its token has the `gate` role, and the wallet in the request is an active wallet bound to that client. A client that asks for another client's wallet, an unregistered client and a disabled wallet or client are all refused with 403 (`client_not_authorized`, or `wallet_not_gate_governed`, which is also what a wallet of another client looks like), and the refusal is not stored.

To add a Gate in a development or test environment: issue its client certificate with the new name and put the name on the core's service allow list (`QV_CORE_SERVICE_ALLOW`), then `qv-gate register-client -slug acme` and `qv-gate register-wallet -id <UUIDv4> -name acme-main -partition <hot partition> -client acme`. `qv-gate` refuses to write in production; there the registry is filled by the import and, later, by the onboarding flow. `qv-gate wallet-status` and `client-status` disable and re-enable (nothing is deleted). Every change is audited (`gate.client_registered`, `gate.wallet_registered`, `gate.wallet_status_changed`).

**Moving off the config key.** On start the core imports every `gate.wallets` entry of the config that the database does not have yet, bound to the legacy client, once (audited, idempotent). Each wallet is imported on its own: an entry that is refused (a bad id, a shard Vault itself uses) or that differs from the database row is reported, the others still go in, and every wallet left out is an ALERT at each start and is counted in the console's health (`gate_registry.unimported_config_wallets`). After the first start with the import, remove `gate.wallets` from the config (keep `audience`, `skew` and `wait`) and restart. **From then on the database is the only off switch**: removing a config entry after the import does not revoke the wallet (disable it with `qv-gate wallet-status`), and an id that is not a UUIDv4 is never imported (it serves from the config only while the database lacks it; replace it by a wallet with a new UUIDv4). Until the import has run, a config entry that the database lacks still serves, bound to the legacy client.

**The org.** The registry rows carry the org of the core (`-console-org`, `QV_CONSOLE_ORG`; "default" when the console is off). A core whose org differs from the rows' refuses to start and says so, instead of refusing every Gate call: set the same org.

**A wallet is bound for good.** A wallet cannot be re-bound to another client, and a partition is used by one wallet (the registry has no delete and no re-bind: the status is the only thing that moves). To retire the legacy name: register each Gate's own client (`business/agentgate-<slug>`) with NEW wallets on NEW hot partitions (new UUIDv4s), have the Gate switch to the new wallet ids and fund them, disable the old wallets (`qv-gate wallet-status -status disabled`), then disable the legacy client (`qv-gate client-status -legacy -status disabled`) and remove its certificate from the service allow list. Moving an existing wallet to another client is not supported yet.

A new wallet may not sit on a shard Vault uses: registration refuses the sweep destination, a shard with cold limits or rebalance targets in the config, an asset with no `x402` section and a registration that would leave Vault without the shards its config needs. Vault's own flows (withdrawals, refills, rebalance, cold moves) ask the registry which shards are Gate's and treat every shard as Gate's while the registry cannot be read.

## Revoking AgentGate

Remove `business/agentgate` from the allow-list (`agentgate.enabled: false`) and disable the client in the identity provider; revoke the certificate at the issuer. Either one alone already stops every call. Signatures already returned stay valid until their `validBefore`: their liability is in the books until the worker sees them used or expired.

## AgentGate's certificate runs out

The core notes the client certificate on every authenticated call (table `gate_clients`: its start, its end and the last call, written at most once a minute and never on the request's path; a renewed certificate is written at once). `GET /console/v1/health` shows it under `gate_clients` with `days_left`. The worker serves `qv_gate_cert_days_left{client}` and `qv_gate_cert_lifetime_days{client}` from that row and logs an `ALERT` line (once per state change, and at most once a day while it stays), so an idle Gate still alerts. A Gate that has never called has no row.

The warning starts at a third of the certificate's own lifetime before its end, and at most 30 days before it: a one-year certificate warns at 30 days, a 72-hour one at 24 hours. `QVGateCertExpiring` (ticket) is that warning, `QVGateCertExpired` (page) the end. The 30 and the 3 are in `monitoring/gate-cert.rules.yml` and in `GateCertWarnAt` (`internal/custody/gateclients.go`): change both together.

**After a renewal, make one call** (AgentGate's next signing request will do) so the row shows the new certificate; the alert closes then. A client that stops calling (renamed, retired) drops out of health, the metric and the daily check after 14 days (`GateClientMaxIdle`), and so stops alerting. `QVGateCertMetricsError` means the worker cannot read the table. Issue AgentGate's new certificate as in [step 1](#1-issue-the-client-certificate).
