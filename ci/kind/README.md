# The kind lane

A local Kubernetes cluster (kind) that installs the **real charts** (`deploy/helm/*`, with their `values-kind.yaml`) and runs a small smoke set against them. It is separate from the compose e2e groups, which stay as they are. The production shape is Kubernetes; this lane exists so that test and production differ in configuration only.

```bash
make kind-up      # cluster + dependencies + charts (builds missing images first)
make kind-smoke   # the smoke set
make kind-down    # removes this checkout's cluster and generated files
```

Prerequisites: `docker`, `kind`, `kubectl`, `helm`, `openssl`, `jq`, `go` (and `psql` for one role check). The cluster is named per checkout (`qv-kind-<hash of the path>`, override with `QV_KIND_NAME`), so two checkouts and the compose e2e never collide.

## What it installs

| Piece | How |
|---|---|
| Cluster | one kind node, image pinned by digest (`versions.env`, `kind.yaml`). Default CNI (kindnet): **it enforces NetworkPolicy** (ingress and egress, verified with a control pair, `smoke/netpol.sh`), so no second CNI is needed |
| Namespaces | `qv` (business), `qv-signing` (gateway, party A), `qv-party-b`, `qv-party-c`. **Isolation between domains is NetworkPolicy-level only here**: one cluster, one control plane, one node. It does not show what four separate clusters give |
| cert-manager, CloudNativePG | Helm, chart versions pinned |
| Postgres | CloudNativePG, one instance per database, the same `pg_hba`/`pg_ident` files as compose, TLS 1.3 and client certificates only |
| Redpanda, Temporal + name gate, Keycloak (dev realm), SeaweedFS (Object Lock), anvil, bitcoind (regtest) | plain manifests in `deps/`, the same flags and scripts as compose, images by digest |
| Certificates | OpenBao in the cluster (namespace `qv-openbao`, one node, a volume, `deps/openbao.yaml`): the same flow as production. A root CA made with openssl outside it (gitignored work dir), a child CA per zone made inside it, each zone's trust file is its own child CA's anchor (`docs/runbooks/certificates.md`). `qv-certs` once per namespace; cert-manager logs in with the Kubernetes auth method, one OpenBao role per cluster. The operator identities (`admin`, `agentgate`, `postgres-replication`) are asked of OpenBao by `install.sh`. The servers of the lane (CloudNativePG, Redpanda, Temporal and its gate, Keycloak, SeaweedFS) read the zone's whole bundle from the Secret `lane-trust-<zone>`, not the `ca.crt` of a certificate Secret (that is the single newest anchor): a CA roll then has an overlap. One auth mount per cluster (`auth/k8s-<cluster>`); a NetworkPolicy lets only cert-manager reach OpenBao |
| Business chart | `qv-business` (EVM custody config; the Bitcoin one is switched in by the `withdraw` case) |
| Signing zone | `qv-party` ×3 (A in `qv-signing`, B and C in their namespaces, SoftHSM shares), `qv-signing-core` (the gateway, no HSM: every signer is an MPC signer) |
| Keys and configs | `dkg.sh`: an ECDSA 2-of-3 keyset `hot-0` (the EVM hot key) and an HD keyset `btc-0` (the Bitcoin account), made through party A's caller port by `tools/kindctl` with a generated admin key. `signing.sh`: deploys the deposit factory on anvil, then `tools/kindcfg` writes the signing config (auto approver, both hot keys, the parties' addresses and pins), the cosigners' copy, and the two custody configs. Every file is parsed by the services' own parsers before it is used |

Images: third-party ones are pulled **by digest** and loaded into the node; the service images are built from the checkout (`deploy/images/build.sh`) and loaded. The cluster pulls nothing itself. A pull is tried 4 times (10, 20, 40 s apart). `check-pins.sh` (run by the helm workflow on every change under `ci/kind/`) fails when a lane file names an image that is not pinned in `versions.env`, not built by the lane and not exempt, or when a pin is unused. Everything generated (CAs, passwords, keys) is in `ci/kind/.work/<name>/`, gitignored; nothing secret is in the repository.

Solana is **not** in the kind lane (the validator image is 778 MB and not needed for install-to-ready); it stays covered by compose.

## Smoke cases

`make kind-smoke` runs every case on one lane in the order below; CI runs them as groups ("Smoke groups" below; `ci/kind/smoke/run.sh [case ...]` runs the cases named):

| Case | What it shows |
|---|---|
| `install` | every pod ready, the migration hook ran, roles log in with their certificates |
| `netpol` | an unlisted pod cannot reach Postgres, a listed one can; business pods cannot reach the signing zone except where the charts say; the gateway pod cannot reach the internet |
| `withdraw` | an EVM and a Bitcoin withdrawal through the real pods: Keycloak token, deposit on the local chain, request, auto approval, signing by the gateway with parties A and B (cosigner B authorises), broadcast, confirmation, **exactly one payout** of the amount, Reconcile clean. The EVM deposit is swept by the pods too |
| `crash` | party A deleted while the sign job is in flight, the worker deleted right after the job exists, the gateway rolled while signing: each withdrawal still pays once and Reconcile stays clean |
| `upgrade` | a no-change `helm upgrade` replaces no pod; a changed value rolls the pods that read it and core stays available (a prober dials it twice a second: no refused connection) |
| `admission` | the cluster policies (`deploy/policy/qv-policy`, installed by `policy.sh` in kind mode for the namespace `qv-ptest` only) are live: every policy has its binding and no type-checking warning; each denied example is refused by the real API server **with the policy's own message** (foreign registry, hostNetwork, hostPath, privileged, added capability, root, escalation, automounted token, mutable ConfigMap, NodePort, public LoadBalancer, externalIPs, Ingress; Pod Security `restricted` in `qv-ptest`), the controls are admitted (conforming pod, immutable ConfigMap, private LoadBalancer), and exec, port-forward and debug into a pod are refused outside the break-glass group and, for a member, reach the pod (the runtime answers the exec, the forward is ready, the ephemeral container is added). The helpers can fail: a negative control passes an admitted manifest to `deny` and requires it to register a failure (checked: a denied example made admissible turns the case red) |
| `certs` | rotation without restart: the core's certificate Secret is deleted, cert-manager issues a new one, and the same pod (same uid, no restart) serves it about a minute later, trusted by the authority; an expired certificate refuses start: the core's own pod template with a certificate that expired two days ago (made by `tools/kindcert` with a tiny CA of its own: OpenBao will not issue an expired certificate) exits with the service's expiry message |
| `gate` | AgentGate onboarding (below): `gate.sh` with a Gate key made at test time; a pod in namespace `agentgate` with **only the output files** (and Gate's own key) mounted gets a token by client credentials, calls `/v2/gate/signatures` for a 0.01 USDC EIP-3009 payment (200), checks the signature against the token's EIP-712 domain and `wallet_address`, and submits `transferWithAuthorization` to anvil (it mines and pays). A second `gate.sh` changes nothing (same files, no pod replaced, same setting version; the funding tops up only what was paid). Reconcile is clean. From `agentgate` the business database is refused, from another namespace the core's port is refused. The same call without Gate's client certificate, and one without a credential, are refused. An ETH withdrawal (the `withdraw` helper) still pays from shard 0, and Gate's shard 1 has sent nothing. Runs in any order and again on the same cluster: Gate has its own hot shard |
| `gate-change` | a Gate setting changed from the console (V9): the draft, a `gate_setting` flow, two passkey operators (bob and carol, software authenticators, simulated) approve through the core, the gateway applies it and hands it to the cosigners on `qv.zone.apply`, each verifies it itself, the flow succeeds when all three report the version and the console shows it in force |
| `gate-client` | the IdP adapter and secret delivery (V11), against the lane's Keycloak: the dev/test flow `gate_client` makes the client `agentgate-kindflow` (client credentials only, the one role `gate`, audience `qv-core`) with the worker's own narrow credential (the client `qv-idp-admin`), writes the one Secret `qv-gate-delivery/gate-credentials` with the worker's service account, keeps the secret out of the flow, logs and audit, converges on a second run, refuses a second Gate into the same Secret, delivers sealed to a public key (opened with `cmd/qv-seal`), and the worker's Role touches that one Secret only; the core takes the token as a service token on `/v2/gate/signatures` |
| `dkg-flow` | a DKG authorized by party admins who sign offline, run by the ceremony runner in the signing zone (V13a): a `dkg` flow proposes a `dkg_authorization` change; a stranger's signature and a signature under another key are refused, one admin's signature (twice) changes nothing, the second admin's approves it; the runner (caller certificate, no signing key) verifies the request itself and runs the DKG on party A; the flow ends with the public key and the EVM address; all three parties report the keyset; the same Idempotency-Key makes no second flow, a restarted runner does nothing; no admin seed in its log. The case enables the runner and the core's DKG settings from overlays (`values-signing-dkg.yaml`, `values-business-zdkg.yaml`; `lib.sh` `sign_values`, `biz_values`) |
| `gate-onboarding` | a whole Gate onboarded by ONE flow (V13b `gate_onboarding`, V14c): the flow's DKG is signed by two dev admin keys and run by the runner; `verify_key` re-derives the address and checks party A's report; no step is assisted and no config is patched: the flow proposes the shard record (use `gate`, bound to its DKG change), bob, carol and the lane's approver approve it, the zone applies it with no restart (the zone's pods are the same pods) and the CORE registers the shard, the client and the wallet; the gate setting (bob and carol approve, the zone applies it), the IdP client (Keycloak, sealed delivery) and the certificate (OpenBao); the new address is funded from anvil and the balance poll ends `await_funding`; then a Gate-style x402 payment with the NEW client's certificate and token and a credential of the NEW Gate key, for the NEW wallet, is signed by the zone. The flow is driven by `gate-flow-lib.sh`, the library of `make kind-gate-flow`, and the flow's output written by its writer is compared with `gate.sh`'s (the same file names, each of the same format, plus `flow_id`). The overlays (ceremony, dkg, service client) are rolled back with the releases' revisions at the end; no config of the lane changes |
| `shard-record` | a hot shard added to the signing zone by a signed record with no restart (V14a): a fresh keyset made by a `dkg` flow (a `dkg_authorization` change, signed by two admin keys, run by the runner) that the record names (`dkg_change_id`); a console-admin proposes a `shard_activation` change (a record with an address that is not its key's is a 400); it needs the operators AND an approver of withdrawals: bob and carol approve (still pending, the zone holds nothing), then the lane's approver signs its hash; the gateway asks party A for the keyset, applies it and hands it to the cosigners on `qv.zone.apply`; the gateway and both cosigners report `shard_version` and the core's `shard_change_in_force` says so; every pod of the zone keeps its uid and restart count and the checkers log taking the record into the running configuration; the CORE then registers the shard (V14b: the zone reports it in force at the gateway, its replicas and both cosigners), the new address is funded (anvil and the books) and a customer's real withdrawal through the core is pinned to it, signed by the parties and paid from the new address on the chain; one more transfer is queued straight at the zone (no core) and signed too, the signature recovering to the new address. The releases `gate.sh` re-applies are rolled back to the revisions the case found, so the lane's values are as they were |
| `hot-shard` | a hot shard for withdrawals added by ONE flow (V14c `hot_shard`): no assisted step, no restart; the flow's DKG (two admin signatures, the runner), `verify_key`, the shard record (bob, carol and the lane's approver approve), the zone applies it, the core registers it (index = the core's next); a second shard flow is refused while this one is unfinished; the address is funded from anvil and in the books (`kindcfg fundshard`), the flow finishes; a customer's real withdrawal through the core is pinned to the new shard and paid from its address on the chain |
| `zone` | the signing zone's status in `GET /console/v1/health` (`signing_zone`, `guards_setting_version`) and `/console/v1/gate-settings`: the gateway and both cosigners report (the cosigners on their own Kafka topics, read by the worker), the zone is up and the Gate setting versions agree; party B is scaled to 0 and cosigner-b shows down within 90 s while the gateway and cosigner-c stay up; party B is scaled back and everything is up again. Runs after `gate` |
| `gate-sepolia` | `kind-gate CHAIN=base-sepolia` against an in-cluster stand-in for Base Sepolia ("Gate on Base Sepolia" below). Runs after `gate` or alone; a later `gate` case removes its release |
| `gate-base` | `kind-gate CHAIN=base` against an in-cluster stand-in for Base mainnet ("Gate on Base mainnet (pilot)" below): the token checks before any key, a payment, 0.050001 USDC refused, pause (kept through pod and guard database restarts and another `kind-gate`), resume, the encrypted backup and its check |
| `console` | the console login (below): `console.sh` sets up the client and users, then by HTTP only (no browser) a real authorization code flow with PKCE for `console-admin-1` (login form, credentials, redirect with `code`, exchange with `code_verifier`); both tokens carry `roles` `["console-admin"]`, `org`, `aud` `allowra-console` and not `qv-core` (the access token also `qv-console`, the ID token not), and the core answers the console's access token 401 on `/v2` like no token but takes it on `/console/v1/health` (200; 401 without a token). Refused: the exchange without `code_verifier`, a request without `code_challenge`, a redirect not listed (another host, a longer path), a password grant, a wrong password. A second run changes nothing; new `REDIRECTS` change only the client; a missing `users.json` resets the passwords; a loosened `org` attribute and a stray `direct_grant` flow override are put back. The core's 401 body names the reason (`wrong audience`). No password is in any run's output, in any argv of the commands `console.sh` ran (PATH shims log them), or in a ConfigMap. About 10 s |
| `teesim` | **simulated enclave**; run last because it replaces the three parties (new keys). A broker per party in its own namespace (chart `qv-attest-broker`), the parties in attested mode with sealed TLS keys and no HSM, the enrolment Jobs, signed allowlists made by the lane, a DKG through party A, and a restarted party that attests again. Not shown: a signature (the gateway's config would need the new pins), isolation (the evidence is a mock) |

### Smoke groups

The cases are split into groups in `ci/kind/smoke/groups`, one line per group: its name, then its cases in order. CI runs each group as its own job, on its own fresh lane, in parallel (`.github/workflows/kind.yml`, one matrix entry per group). So a group holds every case its cases depend on, before them.

| Group | Cases, in order | Why together |
|---|---|---|
| `base` | `install console netpol withdraw admission gate gate-change gate-cert zone` | the lane's basics, then `gate` and the cases that need it before them. CI runs the keep-mode `gate` before it, in this job only |
| `shards` | `certs gate-onboarding shard-record hot-shard` | the cases that add a shard by a DKG (each runs `gate.sh` itself) |
| `gates` | `crash upgrade gate-client dkg-flow gate-sepolia gate-base teesim` | cases that stand alone (`upgrade` after `crash`, as in the single run); `teesim` last: it replaces the three parties, and no DKG works after it |

What each case needs before it, on a fresh lane:

- Stated to stand alone: `crash` (books its own gas), `gate` (any order), `gate-sepolia` and `gate-base` (alone or after `gate`). The others have no known dependency; each group keeps the relative order the single run had, and each group passed on its own fresh lane.
- Needs `gate`: `zone`, `gate-change` and `gate-cert`. The last two run `gate.sh` but do not put the release values back; the first `gate.sh` on a lane changes them, and only `gate` may (`smoke/values-changes`). Alone on a fresh lane they fail the values check (`gate-change` in CI run 49653670367, `gate-cert` locally).
- Runs `gate.sh` and puts the values back itself: `gate-onboarding`, `shard-record`, `hot-shard`.
- Kept after `crash`: `upgrade`. On a loaded machine it saw one refused connection during the roll without `crash` before it (2 of 2) and none after it; CI passed it either way.
- Must be last on its lane: `teesim`.

Run one group on a lane, as one CI job does (best on a fresh `make kind-up`):

```bash
make kind-smoke GROUP=shards
```

`make kind-smoke` with no `GROUP` runs the line `@all` of the same file on one lane: the single-lane order `main` ran before the split (`install console netpol withdraw crash upgrade admission certs gate gate-change gate-client gate-cert dkg-flow gate-onboarding shard-record hot-shard zone gate-sepolia gate-base teesim`), not the groups one after another, so the cases' states build on each other as they always did (for example `crash` and `upgrade` before any case adds a hot shard). CI runs only the groups; it ignores `@all`. `ci/kind/smoke/run.sh --list [--group NAME]` prints what would run. Every case (a `smoke/*.sh` that is not `run.sh` or a `*-lib.sh`) must be in exactly one group and exactly once in `@all`; a `*-lib.sh` is a library, only sourced, and the guard fails on an executable one (a case so named would never run): `run.sh` with no case named fails before running anything when one is left out, and `ci/kind/groups_test.sh` (in `ci/prepush.sh` and in every kind job) also checks that the CI matrix runs exactly the file's groups (the `- { group: ... }` items under `include:`; a commented-out item does not count). A new case goes into a group's line and into `@all`; a new group needs a matrix entry with its timeout (about 1.5x its measured job time).

Measured on CI (run 49671682195; each job includes checkout, tools and a `kind-up` of about 13 minutes): `base` 20.4 min, `shards` 24.9 min, `gates` 21.9 min, in parallel. The single job took 44-46 min. Timeouts: 31, 37, 33 min.

`smoke/run.sh --pending` lists what is not done. Each case's output also goes to `QV_KIND_SMOKE_LOGS` (default `.work/<name>/smoke-logs/<case>.log`), and the full output of every failed case is printed again at the end; CI uploads these logs and `up`'s as the artifact `kind-logs-<group>` (one per job) on failure. `withdraw` and `crash` drive the pods from the host through port-forwards (`tools/kindwd`); the person tokens come from the dev realm's test-only login (`qv-e2e`, as `e2e/idp`), passwords from the gitignored work dir. kind's qv-core runs `QV_ENV=dev` (`core.env: dev` in `deploy/helm/qv-business/values-kind.yaml`) because the smoke logs in with the dev realm's e2e clients, which a production core refuses; TLS stays on everywhere (`QV_ALLOW_PLAINTEXT` is not set).

## AgentGate onboarding

One idempotent command, after `make kind-up`, connects an AgentGate to this cluster and writes what it needs into a directory:

```bash
make kind-gate PUBKEY=gate.pub KID=gate-1 FUND=1000000 OUT=/abs/out    # NAMESPACE=agentgate by default
"$QV_REPO/ci/kind/gate.sh" --pubkey gate.pub --kid gate-1 --namespace agentgate --fund 1000000 --out out   # from another repository
```

| Input | Meaning |
|---|---|
| `--pubkey` | Gate's Ed25519 public key: base64url (as `agentgate` keygen prints it), base64, hex or PEM |
| `--kid` | its key id in the gate setting |
| `--namespace` | where Gate runs; only this namespace gets the network access below (default `agentgate`) |
| `--fund` | USDC base units the Gate wallet holds afterwards (a top-up, not an addition) |
| `--out` | the output directory. Relative paths are read against the caller's directory (with `make -C`, give absolute ones). `QV_KIND_NAME` picks the cluster |

It writes one file per value (the PHASE2 onboarding contract); Gate maps them 1:1 to its `AG_VAULT_*` and `AG_RPC_URL` settings:

| File | Value here |
|---|---|
| `vault_url` | `https://qv-core.qv.svc:8443` (a Service named as the core's server certificate is) |
| `ca.crt`, `token_ca.crt` | the business CA (it signs the core's and Keycloak's server certificates) |
| `tls.crt`, `tls.key` | Gate's client certificate `spiffe://quorumvault/business/agentgate` (Secret `qv-agentgate-tls`) |
| `token_url` | `https://keycloak.qv.svc:8443/realms/quorumvault/protocol/openid-connect/token` |
| `client_id`, `client_secret` | the Keycloak client `agentgate` (client credentials only, realm role `gate` and no other); the secret is written here and nowhere else |
| `audience` | `qv-kind`: the credential audience, the same in the core's gate section and the signed gate setting |
| `wallet_id`, `wallet_address` | the Gate-governed wallet (made once) and its address: Gate's own EVM hot shard 1, an MPC 2-of-3 keyset `hot-1` that `gate.sh` makes |
| `chain_id`, `rpc_url`, `usdc_address` | the lane's chain id (`lib.sh` `QV_KIND_CHAIN_ID`: anvil's own, which no public chain uses, so nothing signed on the lane is valid on Base Sepolia or any other public chain), `http://anvil.qv.svc:8545`, the mock USDC with EIP-3009 (EIP-712 name `USDC`, version `2`, 6 decimals) |

What it changes, all from the gitignored work dir (`.work/<name>/gate/`): a DKG of keyset `hot-1` on the three parties (once) for Gate's hot shard 1; the mock USDC is deployed once (reused while anvil has it) and minted up to `--fund`, each mint booked as the operator's seed; the gateway's and both cosigners' configs get shard 1, USDC with x402 on it and two zone operators (keys made once); the gate setting (Gate's key, the wallet, fast lane 0.05 USDC per payment, 0.50 USDC per hour, 1 USDC per day) is signed by both operators and applied to the three guard databases with `qv-approvers`; Keycloak gets the role and the client; `qv-business` gets the gate section in the custody config and `agentgate.enabled`, `oidc.serviceClients=agentgate` from an overlay values file in the work dir (`values-business-gate.yaml`; `lib.sh` `biz_values` gives every later upgrade of the chart, such as the `upgrade` case's, the same values; `values-kind.yaml` is unchanged, so a plain `kind-up` stays as it was); NetworkPolicies let `--namespace` reach the core's 8443, Keycloak's 8443 and anvil's 8545, nothing else. A second run changes nothing: no second client, wallet, keyset or token, no new setting version, no pod replaced. Runs are serialised by a lock dir; a run killed halfway is finished by the next one (the core is restarted until a restart with the current config has completed).

Gate governs its whole shard (every asset), so it has its own: Vault's shard 0 keeps paying Vault's withdrawals (a withdrawal takes the shard with the most free balance of its asset, the first on a tie; nothing books ETH on shard 1) and receives the sweeps (`sweep_destination`). One gap the config cannot close: a Vault **USDC** withdrawal would pick shard 1 while it holds the most USDC, and the zone refuses it (the lane has no Vault USDC flow). `make kind-up` again puts the lane's own configs back on the zone; run `kind-gate` again after it.

## AgentGate onboarding by the console flow

`make kind-gate-flow` onboards a Gate the way an operator does: a console-admin starts the flow `gate_onboarding` (`POST /console/v1/flows`), and the lane's approvers approve each step. It writes the same output directory as `kind-gate`, plus `flow_id`, so a caller can switch with no other change. Mock lane only.

```bash
make kind-gate-flow PUBKEY=/abs/gate.pub KID=gate-1 OUT=/abs/out    # NAMESPACE=agentgate FUND=1000000 SLUG=<from KID> by default
"$QV_REPO/ci/kind/gate-flow.sh" --pubkey gate.pub --kid gate-1 --out out [--namespace agentgate] [--fund 1000000] [--slug gate-1]
```

| Input | Meaning |
|---|---|
| `PUBKEY`, `KID`, `NAMESPACE` | as for `kind-gate` |
| `FUND` | the flow's `await_funding` minimum in USDC base units (default 1 USDC); the lane mints it on anvil to the flow's new address. `0`: no `await_funding` |
| `SLUG` | the Gate's name in the flow (1-32 of `a-z0-9-`; default: the kid in lower case, `.` and `_` as `-`). Its client is `agentgate-<slug>`, its certificate `business/agentgate-<slug>` |
| `OUT` | the output directory |

**The contract.** The files and formats of `kind-gate` (the table above); the values are the flow's:

| File | Value from the flow |
|---|---|
| `tls.crt`, `tls.key` | the `cert` step's certificate (OpenBao, `spiffe://quorumvault/business/agentgate-<slug>`); its key is made here with the CSR and never leaves (0600) |
| `client_id`, `client_secret` | `agentgate-<slug>`; the secret comes sealed to a key made here (`delivery.mode=sealed`) and is opened into `OUT/client_secret` (0600) only, never printed |
| `wallet_id`, `wallet_address` | the flow's new wallet and the address of its new shard (a DKG the dev admin keys sign, a shard record the zone applies with no restart) |
| `audience`, `ca.crt`, `token_ca.crt`, `vault_url`, `token_url`, `chain_id`, `rpc_url`, `usdc_address` | the same as `kind-gate` |
| `flow_id` | the flow's id (also printed on stdout) |

The smoke case `gate-onboarding` checks the contract: it runs `gate.sh` and the flow on one lane and compares the two directories' file names and each file's format (`gate-flow-lib.sh` `gf_contract`), not the values.

**Idempotent.** The flow is recorded per kid in the work dir (`.work/<name>/gate-flow/kid-<KID>/`: the TLS key, the sealing key, the params, the flow id) and in `OUT/flow_id`. A second run with the same `OUT` and `KID` starts no second flow: a finished flow rewrites `OUT` from its result; a running one is resumed from the step it is in. A different public key or slug for a recorded kid is refused, and so is an `OUT` that holds another kid's flow or another Gate's files (files but no `flow_id`; an empty `OUT` is fine). A run stopped anywhere is taken up by the next: the kid's keys are made under temp names and renamed when whole, a zone base begun but not finished (`gate-flow/base.pending`) is done again whole, and `OUT/flow_id` is written first, so an `OUT` a stopped run left half-written is this kid's and is rewritten (an `OUT` with no `flow_id` is taken only when it is the one this kid's last run began to write: its resolved path is recorded in the kid dir, `out_path`, before the first file; any other `OUT` with files and no `flow_id` stays refused). Each approval (bob, carol, the lane's approver) is given only if the change's approvals (`GET /console/v1/approvals/<kind>/<id>`) do not already hold it and the change is still pending. The reconciling `gate_setting` change of a `kind-gate` lane is keyed per lane and zone version (`kind-recon-<name>-v<version>`): a rerun takes up the same flow; one that ended failed or cancelled is not replayed but posted again as `-r2`, `-r3` (counted in `gate-flow/reconcile`, with the flow each key holds), and the run says so. The key moves on only when the flow under it is failed or cancelled: on a 409 (the key holds another setting) a live flow under it is resumed, and with no flow recorded for it the run stops while any `gate_setting` flow is live. Upgrading from an entry before V15 fix2 (whose key held the kid, `kind-recon-<name>-<kid>-v<N>`): a reconcile it left unfinished is not taken up; finish or cancel it in the console before running this one. A flow that failed twice (one retry per run) or was cancelled is not restarted on its own: the error says what to remove for a new flow with this kid.

**It needs no `gate.sh` Gate.** The flow needs of the lane: the zone's operators bob and carol (passkeys) and the change org, USDC with x402 on the zone and the core, the core's gate section, the realm role `gate`, the Gate namespace with its NetworkPolicies, the service-client overlay, and the ceremony and DKG overlays. On a lane where `kind-gate` never ran, the entry sets all of it up itself (`kindgate cfg-base`: no shard 1, no gate setting, a gate section with no wallet; a flow's wallets live in the core's registry). The flow cannot make a zone's first gate setting (its setting is the one in force plus its Gate, and the audience, skew and TTL come from that), so on a zone with none the entry first puts one in force through a console `gate_setting` change that bob and carol approve: the audience and this Gate's own key, no wallet. The ceremony and DKG overlays (`values-signing-zgateflow.yaml`, `values-business-zgateflow.yaml` in the work dir) stay on while the entry's Gates live, unlike in the smoke. On a lane where `kind-gate` onboarded a Gate (anvil mode), that Gate's zone is the base, and the entry first records the setting in force through one console change (the core's record is behind the zone, which `gate.sh` set outside the console).

**Limits.**

- `CHAIN=base-sepolia` is refused (exit 2): Sepolia stays on `kind-gate` in keep mode. So is any `CHAIN` but the lane's anvil (argument or environment), the cluster `allowra-sepolia`, and a lane whose parties hold a real-chain key (`gate/real-chain`). A funded address must survive `kind-down` / `kind-up`, which keep mode handles for `gate.sh`'s shard 1; a flow-made shard in keep mode is its own design and a later task.
- A lane is one or the other: once `kind-gate-flow` began the zone base (`base.pending`, then `base.json`; checked under the lock both take), `kind-gate` refuses on that lane (its shard 1 would take the index of the flow's first shard, which the core's registry holds). `kind-down` and `kind-up` to switch.
- A lane in base-sepolia mode, or whose core no longer serves `gate.sh`'s config (the `gate-sepolia` smoke case leaves it so), is refused: run `make kind-gate` (anvil) first.
- After the `teesim` case (it replaces the parties) a new DKG fails, so no flow onboards a Gate there; `kind-down` and `kind-up`.

## Console login (AgentGate's console)

One idempotent command, after `make kind-up`, sets up the login of AgentGate's console (a public single-page app: authorization code flow with PKCE, no client secret) in the lane's Keycloak realm and writes what the console needs into a directory:

```bash
make kind-console REDIRECTS=http://localhost:5173/callback ORG=tenant-1 OUT=/abs/out   # REDIRECTS: comma-separated, exact URLs
make kind-console-forward                                                               # the browser's way to the issuer (foreground)
```

| Output | Value |
|---|---|
| `issuer` | `https://keycloak.localhost:8443/realms/quorumvault`: Keycloak's fixed name (`KC_HOSTNAME`), the same in every token, also for the core |
| `client_id` | `allowra-console` |
| `ca.crt` | the business CA that signs Keycloak's certificate (names `keycloak.localhost`, `keycloak`, `keycloak.qv.svc`, `localhost`) |
| `users.json` | mode 0600: `[{username, role, password}]` for `console-admin-1`, `console-operator-1`, `console-approver-1`, `console-viewer-1` |

What it changes in the realm `quorumvault`, nothing else: realm roles `console-admin`, `console-operator`, `console-approver`, `console-viewer`; the user profile attribute `org` (only an admin sees or edits it); the public client `allowra-console` (standard flow only, PKCE S256 required, redirect URIs exactly `REDIRECTS` and the same as post-logout URIs, web origins their origins, no wildcard, no direct access grants, implicit flow, service account or device flow, the password login flow `qv-test-browser`, only the four console roles in its scope, default scopes `basic`, `profile`, `web-origins`); its mappers `roles` (realm roles, a flat list), `org` (the user attribute) and the audience `allowra-console`, in the access and the ID token; one user per role with only that role (not the realm's default roles), `org` = `ORG`, no required action. Passwords: 32 random letters and digits made on the first run and read back from `OUT/users.json` later; when the users exist and `users.json` does not, their passwords are reset and a new file is written (the run says so). They never reach a command line, the output, a ConfigMap or git (`console_test.sh` guards the script, the smoke the run). A second run with the same inputs changes nothing; new `REDIRECTS` change only the client's redirects and web origins. Keycloak keeps its data on a volume ("Keycloak keeps its state" below): the client, roles and users survive a Keycloak or node restart; after `kind-down`/`kind-up` run the command again. `users.json` is trusted on re-runs: one from another cluster (or an older `kind-up`) holds passwords this Keycloak does not have, so logins fail; delete it and run again to reset the passwords. A run that is killed can leave a 0700 temp dir `.work/<name>/console.*` with plaintext passwords (gitignored); the next `kind-down` removes it. Each run also puts back what it owns if someone changed it in Keycloak (the `org` attribute's admin-only permissions, the client's settings and its only flow override `browser`).

`OUT` rules: a new directory is made 0700; an existing one is used only if it is 0700 or tighter and holds nothing but this tool's files (`issuer`, `client_id`, `ca.crt`, `users.json`), and it is never chmodded. A directory inside the repository is refused unless git ignores it. Redirects: `https://`, or `http://` only for `localhost`, `127.0.0.1` and `[::1]`; a lower-case host, a port 1-65535, no wildcard, fragment or space (they are stored exactly as given). `make kind-console` passes the values single-quoted from their raw text, so a quote, `$(` or backquote in one is never run.

**Not a Vault login.** The console's tokens carry the audience `allowra-console` and no `qv-core` (the access token also carries `qv-console`; the ID token does not, and the console API refuses a token of type ID), and the client's scope holds only the console roles, so the core refuses them on `/v2` (the `console` case: 401). They are for Vault's read API `/console/v1` (`api/console-v1.openapi.yaml`): the kind core serves it (`console.enabled`, `console.org` = `tenant-kind-smoke`, origins `http://localhost:5173` and `https://console.kind.test` in `values-kind.yaml`), so run `make kind-console` with `ORG=tenant-kind-smoke` and redirects on those origins to call it; another `ORG` gets 403 `org_mismatch`. Vault's own clients, r**From the browser on the Mac**: the issuer's host is `keycloak.localhost`, port 8443. Browsers and curl resolve every `*.localhost` name to loopback, so no `/etc/hosts` entry is needed: keep `make kind-console-forward` running (a port-forward 127.0.0.1:8443 to the Keycloak Service) and trust `ca.crt` in the browser (or accept the warning once). In the cluster, CoreDNS answers `keycloak.localhost` with the Keycloak Service's address (a `rewrite` rule `make kind-up` adds), so the core and any pod reach Keycloak under the issuer's own name; `keycloak.qv.svc:8443` (Gate's `token_url`) still works too.

**The issuer changed** (KC3): it was `https://keycloak:8443/realms/quorumvault` and is now `https://keycloak.localhost:8443/realms/quorumvault`. Read it from `OUT/issuer`; never hard-code it. A cluster made before this change keeps the old name: run `make kind-down && make kind-up`, then `make kind-console` (and `make kind-gate`) again. An old `127.0.0.1 keycloak` line in `/etc/hosts` is harmless and can be removed.ycloak:8443/realms/quorumvault`.

## Keep mode (Gate's key survives kind-down)

Opt-in: `make kind-gate ... KEEP=1` (or `QV_KIND_KEEP_GATE=1` in the environment; `make kind-smoke KEEP=1` passes it to the `gate` case). Gate's keyset `hot-1`, and so `wallet_address` and `wallet_id`, then stays the same across `make kind-down` / `make kind-up`, so a testnet address funded once keeps its funds. Without it nothing changes.

| Step | What happens |
|---|---|
| First `kind-gate` in keep mode | after the DKG each party exports its own encrypted share of `hot-1` inside its pod (`mpc-party backup export`, under a recovery key made once); the keep dir gets the three backups, the recovery key pair, `hot-1.json` (public) and `wallet_id` |
| `kind-down` | removes the cluster and `.work`; the keep dir stays (it says so) |
| `kind-up`, then `kind-gate` in keep mode | each party's keyset status (A, B and C; read only, `kindctl status`) is read. The parties without `hot-1` (all three on a fresh cluster, the rest after a run that died halfway) restore their share instead of a DKG (`mpc-party backup restore -no-records`: the lane never changes its admin set or recovery-key registry); the three restart, reconcile and prove the keyset, and all three must then show the kept address, resolved, on one generation, or `kind-gate` fails. A party that holds another `hot-1` fails it at once. The rest of `kind-gate` runs as usual (token, zone, books, Keycloak) |
| Again on the same cluster | nothing restored, exported or restarted; the three parties' status and the address are checked against the keep dir |
| `make kind-gate-forget` | deletes the keep dir (asks first unless `YES=1`; removes only a dir with the lane's mark). The next `kind-gate` makes a new key and address |

The keep dir is `~/.qv-kind-keep/<cluster name>/` (`QV_KIND_KEEP_DIR` wins; `lib.sh` `keep_dir` refuses a path whose real path, symbolic links resolved and letter case ignored on macOS, is inside or above this checkout or the repository's main checkout; a keep dir that is a symbolic link is refused), mode 0700, files 0600, with a `README`. It is **key material**, for testnets only unless `kind-gate CHAIN=base` made it: the three backups plus `recovery.private` are the whole signing key. Nothing prints it. The cluster name comes from the checkout's path (`QV_KIND_NAME`), so the keep dir belongs to one checkout unless the name is set. A cluster whose parties already hold a different `hot-1` (for example `kind-gate` ran there without keep mode) is refused with the two addresses: `kind-down` and `kind-up`, or `kind-gate-forget`. A refresh of `hot-1` would move the parties to a new generation and make the kept generation-1 backups stale; the lane never refreshes `hot-1`. On any failure the exit trap removes the secrets it put into the parties' `keep-tmp` and the keep dir's `tmp`. Only `hot-1` is kept: `hot-0`, `btc-0` and everything else are new on every `kind-up`. `teesim` replaces the parties, so keep mode on that cluster ends with it (the keep dir is untouched). `ci/kind/keep_test.sh` tests the keep dir and forget guards without a cluster; CI runs it, and the `gate` case once in keep mode (the save path). The restore needs a second `kind-up` (about 3 minutes more) and is shown locally (KS1a report), not in CI.

## Keycloak keeps its state

Keycloak runs `start-dev`, whose database is H2 in files under `/opt/keycloak/data/h2`. That directory is the PVC `keycloak-data` (`deps/keycloak.yaml`, kind's default StorageClass `standard`, local-path). So everything made at runtime survives a restart of the Keycloak pod and of the kind node container (`docker restart <name>-control-plane`, a VM reboot): the realm, the client `agentgate` with **the same secret** (Gate's `client_secret` keeps working, no `kind-gate` rerun), `allowra-console` and its users, passkeys, sessions' signing keys. The Deployment is `Recreate` with one replica, so two pods never open one H2 file. `ci/helm/kind_keycloak_state_test.go` guards this without a cluster.

**A realm change in the repository does not reach a running cluster by itself**: `--import-realm` skips a realm that exists. To apply one:

| Way | What is lost |
|---|---|
| `make kind-down && make kind-up` | the whole cluster |
| `kubectl --context kind-<name> -n qv delete deployment/keycloak pvc/keycloak-data`, then `make kind-up` (it re-applies the ConfigMap and the manifest; Keycloak starts empty and imports the realm) | only Keycloak's runtime state: run `make kind-gate` (Gate gets a new `client_secret` in `OUT`) and `make kind-console` again |

**Not the local chain.** anvil keeps its chain in memory: after a node restart the mock USDC and Gate's balance on it are gone. With the lane's own chain, run `make kind-gate` again (about 25 s; the same `client_secret`, a new `usdc_address`). With `CHAIN=base-sepolia` Gate pays on the real chain, so nothing of Gate's is on anvil (not tested across a restart in the lane).

`make kind-down` deletes the node container and its `/var` volume, where local-path keeps the files (`/var/local-path-provisioner/pvc-…_qv_keycloak-data`), so no Keycloak data is left for the next cluster of the same name.

**A cluster made before this change** has no volume. `make kind-up` on it adds one: Keycloak restarts once with an empty database and imports the realm, so run `make kind-gate` (new `client_secret`) and `make kind-console` once more; after that, restarts keep everything.

## Gate on Base Sepolia (`CHAIN=base-sepolia`)

Opt-in. Gate's hot shard 1 pays **real Circle USDC on Base Sepolia** (chain id: `lib.sh` `QV_KIND_SEPOLIA_CHAIN_ID`, USDC `0x036CbD53842c5426634e7929541eC2318f3dCF7e`). The lane's own anvil chain and every other case stay as they are.

```bash
make kind-gate CHAIN=base-sepolia PUBKEY=gate.pub KID=gate-1 OUT=/abs/out    # NAMESPACE=agentgate; RPC_URL_FILE=/abs/url for another RPC (default https://sepolia.base.org)
```

| | |
|---|---|
| Chain | a second EVM chain `base-sepolia` in the zone (gateway and both cosigners) and a second release of `qv-business`, `qv-business-base-sepolia` (one release serves one chain; it shares the database, Temporal and Kafka, has no archiver, no migration Jobs and no public ingress). Gate's wallet is `qv-us/base-sepolia/USDC/hot/omnibus/1`, keyset `hot-1`. Shard 0 there is Vault's sweep destination: a keyset of its own, `sep-0`, never funded |
| The anvil chain | goes back to the lane's plain config: no shard 1, no x402, no gate section, `agentgate` off. The anvil chain's id is private (`lib.sh`), so nothing it signs is valid on Base Sepolia; nothing of Gate's is signable on anvil all the same, a second line of defence. A later `kind-gate` without `CHAIN` removes the second release |
| No `FUND` | refused. Nothing is deployed, minted or given a balance on that chain. The command prints `fund <wallet_address> with ~1 USDC (Circle faucet)` and the balance it reads. Run it again after funding: it books the funding as the operator's seed (on-chain balance minus the books, per asset and shard, only while no x402 authorization is open) |
| Keep mode | implied: `hot-1` survives `kind-down` (README "Keep mode"). The keep dir is marked as the funded key (`chain`), and so is the cluster's work dir (`.work/<name>/gate/real-chain`, which only `kind-down` removes). A cluster that holds that key refuses anvil mode and the stand-in (below). Real mode refuses a `hot-1` that another mode made on the same cluster (it has signed there): `kind-down` and `kind-up` first. `make kind-gate-forget` refuses a marked keep dir unless `YES=1 REAL=1`: it deletes the funded key |
| Token domain | name and version are read from the contract (`name()`, `version()`; today `USDC`, `2`), never assumed. Limits as in anvil mode: 0.05 USDC per payment, 0.50 per hour, 1 per day |
| Output | the same files. `chain_id` Base Sepolia's, `usdc_address` Circle's, `rpc_url` the RPC URL (0600; with `RPC_URL_FILE` its content, which may carry an API key, goes only there and into the release's custody Secret, never into argv, a log or a ConfigMap; the lane's tools replace it with `<rpc-url>` in every error). A URL with `user:password@` is refused: a key goes in the path or the query |
| Who reads the chain | the second release's core and worker (deposit scan: one `eth_blockNumber` per 30 s, 10 s on the stand-in; no deposit addresses; x402 settlement by `AuthorizationUsed` logs; Reconcile on request). Only they get egress: DNS and the RPC host's addresses (resolved at each run) on the URL's port (443 by default). Keycloak admits the release's pods on its port (`kind-idp-in-base-sepolia`; the lane's own rule names release `qv-business` only). The gateway and cosigners need no RPC. Gate reads the chain through its own RPC and its facilitator pays the gas: Vault needs no ETH there |
| Deposits | off: the factory is a placeholder address with no code (both configs need one). Deposits would need a factory deployed on Base Sepolia with shard 0 as destination |

An `http://<service>.<namespace>.svc:<port>` URL in `RPC_URL_FILE` names a node **in the cluster** that stands in for the chain: egress to that namespace's port only, no keep mode. The `gate-sepolia` smoke case runs this against an anvil in namespace `qv-sepolia-sim` (`deps/sepolia-sim.yaml`) with a private chain id (`lib.sh` `QV_KIND_SEPOLIA_SIM_CHAIN_ID`, anvil's own, not Base Sepolia's: `chain_id` in the output is that id, and no authorization signed for the stand-in's token is valid on the real chain) and the EIP-3009 mock at Circle's address, and a pre-funded account that plays the human: onboard (balance 0), fund by transfer, onboard again (books it), pay 0.01 USDC from a pod (200, the signature checked against the domain read from the chain, the transfer mines), the refusals, a third run changes nothing, the zone refuses a credential-less job, nothing of Gate's on the anvil chain, Reconcile clean, and only the release's core and worker reach the node.

## Gate on Base mainnet (pilot)

`CHAIN=base`: a small, capped mainnet pilot. Gate's hot shard 1 pays **real USDC on Base mainnet**. It works as "Gate on Base Sepolia" above does; this section says what differs. What the pilot is not is in [Limits](../../docs/limits.md): one kind node, SoftHSM, self-signed certificates, no external audit.

Use a cluster of its own, and name it in every command:

```bash
export QV_KIND_NAME=qv-kind-base-pilot
make kind-up
make kind-gate CHAIN=base PUBKEY=gate.pub KID=gate-1 OUT=/abs/out RPC_URL_FILE=/abs/url    # NAMESPACE=agentgate
```

| | |
|---|---|
| RPC | `RPC_URL_FILE` is required (a 0600 file); there is no default. `https` on port 443 only; `user:password@` is refused. The URL is never printed. The node's chain id must be `lib.sh` `QV_KIND_BASE_CHAIN_ID`. Only the release's core and worker reach the RPC host, on 443, at the addresses it had when `kind-gate` ran: if the provider moves them, run the same `kind-gate` again |
| `RPC_LOG_CHUNK` | blocks per `eth_getLogs` call, 1 to 10000, default 2000 (also for `CHAIN=base-sepolia`). It must not exceed the provider's limit. **Use a provider that allows 2000; 10 (Alchemy's free plan) does not work for this pilot** ("RPC calls" below). Give it on every run. In base mode `kind-gate` asks the provider for one such span **before a key exists** and refuses with the provider's own words. If the limit falls later, payments are booked late, never skipped ([runbook](../../docs/runbooks/x402-hot-wallet.md#configuration)) |
| Token | Circle's USDC, `0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`. **Before a key exists** `kind-gate` reads `name()`, `version()`, `decimals()` and `DOMAIN_SEPARATOR()`, recomputes the separator, and refuses a mismatch or an address with no contract. Every address in `ci/kind` must pass its EIP-55 checksum (`kindcfg` test) |
| Names | keyset `hot-main-1`, release `qv-business-base`, wallet `qv-us/base/USDC/hot/omnibus/1`; shard 0 is `main-0`, never funded |
| Limits | 0.05 USDC per payment, 0.50 per hour, 1.00 per day. `kindgate` refuses any higher value on this chain. A new cluster starts with empty hour and day totals |
| Funding | no `FUND`. Make the backup first (below), then send a small amount of USDC yourself to the address it prints, and run the same `kind-gate` again: it books the transfer |
| ETH | none is needed. Deposits, and so sweeps, are off; the refill is your own transfer; nothing is cancelled on chain (an unused authorization expires). Gate's facilitator submits each payment and pays its gas, the L1 data fee included. **The other side of this:** USDC leaves the wallet only as x402 payments, at most 1.00 a day, so do not send more than you can leave there |
| Final after | 300 blocks, which are **60 s**: Base and Base Sepolia make a block every 200 ms. The worker looks every 30 s, so a payment is booked 60 to 90 s after it is mined, and an unused authorization is released 60 to 90 s after its `validBefore`; `kind-gate` waits about a minute to book a transfer that has just arrived. The provider must answer `eth_call` for a block 300 back |

**The key stays in this mode.** Anvil mode, `base-sepolia`, both stand-ins, `kind-gate-flow` and `kind-smoke` refuse a cluster or keep dir that holds the mainnet key. `CHAIN=base` refuses a cluster that another mode has used and a keep dir that another mode made. Three marks say which mode a key belongs to, and any one is enough to refuse: the keep dir's `chain`, the work dir's `gate/real-chain-base`, and the annotation `quorumvault.io/gate-key-mode` on namespace `qv-signing`. `make kind-gate-forget` needs `YES=1 MAINNET=<wallet address>`; `REAL=1` is not enough.

### RPC calls

At 5 blocks a second the block span of one `eth_getLogs` call decides whether a free plan is enough. While an authorization is open, the worker reads its events every 30 s, each time from the block at which it was requested up to the final head. One pass `t` seconds after the request makes `(5 x t + 1) / RPC_LOG_CHUNK` calls, rounded up, plus one `eth_blockNumber` and, until it sees the payment, one `eth_getBlockByNumber`. Passes go on until the payment, or `validBefore`, is 60 s old.

| Calls (Alchemy compute units) | chunk 2000 | chunk 10 |
|---|---|---|
| Idle, per month | 678,000 (13.0 million) | the same |
| One payment, mined 5 s after the request | 9 (260) | 99 (5,700) |
| One authorization of 600 s that is never used | 76 (2,500) | 3,862 (230,000) |
| First pass after the worker was down for an hour with one open | 12 (630) | 1,803 (108,000) |

Free plans: Ankr 1,000,000 calls a month; Alchemy 30,000,000 units a month and 300 units a second, which is five `eth_getLogs` a second. Idle calls were measured on the stand-in over 10 minutes with a scan every 10 s, and reduced to one every 30 s. The other rows are the formula, which a run with 0.2 s blocks, 300 confirmations, chunk 10 and a pass every 10 s confirmed. Reconcile, every 5 minutes, reads an open authorization's span once more. AgentGate's own calls are not in the table.

- **Chunk 2000 fits both plans.** On Ankr the idle deployment uses 68% of the month. Most of that is the console's wallet balances, read every 45 s.
- **Chunk 10 does not.** From about 300 s after a request, one pass needs more than the 150 calls that Alchemy's free plan allows in 30 s. When the provider refuses one call, the whole pass counts for nothing and the next one starts again with a longer span. So an authorization that is never used may never be released, and payments made after it wait with it. After an hour's outage one pass needs at least 6 minutes. Nothing is lost or booked twice, but the money stays held.
- **Backup provider:** `https://base-rpc.publicnode.com` (free, no key) served spans of 2000 and 3000 blocks and `eth_call` 300 blocks back when it was tried on 2026-12-25. The free plans of drpc (100 blocks), 1rpc (50) and Alchemy (10) do not fit.
- **If you are in that state:** put the URL of a provider that allows 2000 blocks or more in `RPC_URL_FILE` and run `kind-gate` again with `RPC_LOG_CHUNK=2000`. After an outage, do this before you start the worker again.

### Stop and resume

```bash
make kind-gate-pause
make kind-gate-resume
```

`kind-gate-pause` returns success only when the gateway and both cosigners show the pause; otherwise it fails and names the ones that do not. From then on the Vault signs nothing for the Gate wallet: Gate gets `403 kid_unknown`, also for a complete, valid request. **An authorization signed before the pause stays valid until its `validBefore`, at most 600 s.**

The pause is a signed Gate setting in the three guard databases: the wallet stays Gate-governed, with no limits and no usable Gate key. It therefore survives pod restarts, a node restart and a helm upgrade. Running `kind-gate` again keeps it and prints `PAUSED`; so does a new cluster restored from the keep dir. Only `kind-gate-resume` lifts it, or a `gate_setting` change that the operators approve in the console. A guard database that restarts can take about 3 minutes to come back. Meanwhile payments can be refused, and `kind-gate-pause` puts the pause in the other two, which is enough to stop the wallet, but fails and names the missing one: run it again. If the databases disagree about a wallet, the pause still goes in, follows the database with the highest version, and prints a warning.

`kind-gate-resume` puts `kind-gate`'s own setting back, so it first reads the full history of settings in the three databases. If anyone else changed a key, a limit or a wallet, before the pause or during it, it refuses, the wallet stays paused, and it lists the changes as `database:version`. Look at them in the console. To undo them and resume, name exactly that list: `make kind-gate-resume QV_KIND_RESUME_DROP=gateway:7,cosigner-b:7,cosigner-c:7`. Any other list is refused, so a change made after you looked is not lost. Both commands work for any Gate that `kind-gate` onboarded, not for one of `kind-gate-flow`.

### Backup and restore

```bash
make kind-gate-backup OUT=/abs/wallet.backup
make kind-gate-backup-check IN=/abs/wallet.backup    # ADDRESS=0x... on a machine that does not know the wallet
```

The backup is one encrypted file (scrypt, AES-256-GCM; 0600) with the three party shares, their recovery key and the wallet id. The passphrase (12 characters or more) comes from a prompt, or from `PASSPHRASE_FILE=` (a 0600 file). **The file and the passphrase together are the wallet's key:** keep them apart, and off this machine. Without a backup, losing this machine's disk loses the funds.

The check touches no cluster. It decrypts the file, matches the wallet address with the public key and the three shares, opens each share with the recovery key, and runs `mpc-party backup verify` on each share in the lane's local image. Without that image it prints `NOT RUN` for the last step.

To restore, on this or another machine:

1. Make sure the old cluster is gone for good. Two clusters with one key would each allow the whole limits.
2. `make kind-gate-restore IN=/abs/wallet.backup`. It writes a new keep dir, marked paused, and never writes over an existing one.
3. `make kind-up`, then the same `make kind-gate CHAIN=base ...`. It restores the key into the parties (no DKG, same address), books the balance and stays paused.
4. `make kind-gate-resume`.

### The stand-in

An `http://<service>.<namespace>.svc:<port>` URL names a node in the cluster, with a private chain id, as for Base Sepolia. Its key is marked `base-stand-in` and is never accepted as the mainnet key. It is kept only with `QV_KIND_BASE_SIM_KEEP=1`. The `gate-base` smoke case runs onboarding, payment, pause, restarts, resume and backup against it; `gate-base_test.sh` tests every refusal, and pause and resume against fake databases, without a cluster.

## Small machines (`QV_KIND_PROFILE=small`)

Opt-in, for a machine with 2 vCPUs (a small cloud VM). Kubernetes places a pod only where its CPU **requests** fit, and the lane's requests add up to more than 2 CPUs while the real use is far lower. `small` lowers the requests; nothing else changes.

```bash
QV_KIND_PROFILE=small make kind-up     # or make kind-up QV_KIND_PROFILE=small; every later step (kind-gate, kind-smoke) reads the same variable
```

| What | How (`lib.sh`, the one place that reads the variable) |
|---|---|
| The charts | `kind_values`: `deploy/helm/<chart>/values-kind-small.yaml` after `values-kind.yaml`. CPU requests only; helm merges it, so the limits stay |
| `deps/*.yaml`, the Postgres clusters | `kind_requests`: every `requests: { cpu: ... }` becomes 20m |
| The control plane (650m by kubeadm's defaults) | kubeadm patches mounted into the node when the cluster is made (`kind_config`): 110m. A cluster made with `default` keeps its own: `make kind-down` first |
| coredns, kindnet | `kubectl set resources --requests` after the cluster is made: 10m each |

Every CPU request is 10–50m. **CPU and memory limits and memory requests are unchanged**, so the pods may use as much as before; a load test on `small` measures the same pods on a smaller machine, which is not representative either way. CI does not run `small`: `default` (or no variable) is today's lane byte for byte, and an unknown value is refused. `ci/helm/kind_profile_test.go` checks both profiles without a cluster (requests, limits, and that every install goes through `kind_values` / `kind_requests`).

## Trust bundles

The charts take the CA file of their certificate volumes from the `qv-certs` trust bundle (`qv-trust-<zone>-<hash>`, an immutable ConfigMap) and not from the `ca.crt` cert-manager puts into each Secret: a projected volume (`tls.crt` and `tls.key` from the Secret, `ca.crt` from the bundle). `tls.trust.<zone>` names the bundle in each chart; the lane finds the names with `trust_args` in `lib.sh`. Empty, the charts behave as before.

## Measured here (a Mac, Docker VM 24 GiB, images cached)

| | |
|---|---|
| `make kind-up`, cold (cluster, dependencies, three parties, DKGs, both charts; service images already built) | 182–188 s (2026-11-28) |
| `make kind-gate`, first run (DKG of `hot-1`, token, zone and core configs, setting, Keycloak) / again with no change | 38 s / about 12 s |
| `make kind-smoke`, all nine cases (install 1, netpol 111, withdraw 36, crash 50, upgrade 67, admission 4, certs 117, gate 75, teesim 80 s) | about 540 s |
| Node memory with everything running | 3.9 GiB (measured before the gate case; not measured again) |

CI prints the same numbers for the runner (`.github/workflows/kind.yml`).

## What is not done

Nothing pending in the lane's own cases. Admission: only the rules that kind mode keeps are live-tested. The production-only rules (digest, the cosign signature check by Kyverno, development switches in a pod or ConfigMap, the ConfigMap writer list) need production mode, which needs Kyverno and a signed test image: later. The policy is installed for one namespace of its own, not for the lane's namespaces: the lane port-forwards into the signing namespaces, which the exec rule refuses outside the break-glass group. `tools/kindctl` makes the DKG calls (`qv-party-admin` needs a signed file per call and one connection per party; the lane has one port-forward and reads the public keys back in the same tool).

## What it cannot show

One cluster, simulated HSM (SoftHSM on a volume, `QV_ENV=dev`), no cloud, no real network between domains, no Vault. Tee-sim uses a mock enclave evidence.
