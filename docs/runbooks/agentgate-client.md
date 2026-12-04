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
