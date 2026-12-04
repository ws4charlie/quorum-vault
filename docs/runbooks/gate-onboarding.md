# Runbook: onboarding a Gate wallet with one flow (`gate_onboarding`)

One resumable flow of the console (`POST /console/v1/flows`, kind `gate_onboarding`, console-admin only) does what `gate.sh`, `qv-party-admin`, the IdP console and `qv-gate` did by hand. It composes the DKG flow (V13a), the Gate registry (V10), the Gate setting (V9), the IdP step (V11) and the certificate step (V12). Everything the flow does not do itself is an **assisted step**: it shows what to do and waits for a console-admin to say it was done.

## Start

```json
{"kind": "gate_onboarding", "params": {
  "slug": "acme", "chain": "<this Vault's chain>", "gate_kid": "acme-1", "gate_public_key": "<Ed25519, 32 bytes, base64url>", "name": "acme-main",
  "delivery": {"mode": "k8s_secret"} | {"mode": "sealed", "sealed_public_key": "<X25519, base64>"},
  "limits": {"USDC": {"per_payment": "50000", "per_hour": "500000", "per_day": "1000000"}},
  "csr_pem": "<PEM CERTIFICATE REQUEST, ECDSA P-256, no SANs: Gate keeps the key>",
  "dkg": {"scheme": "ecdsa-2of3", "window_seconds": 3600},
  "await_funding": {"asset": "USDC", "min": "1000000"}}}
```

The params are checked when the flow is created: the slug, the kid, the key, the CSR (V12's rules), the chain, and the limits against the core's x402 section (an asset it does not serve, a `per_payment` above the token's limit: 400). `await_funding` is optional (absent or `min` 0: the step is skipped). One onboarding at a time: each takes the next hot shard, so a newer flow fails at `validate` with `onboarding_in_progress` while an older one is unfinished.

## Steps

| Step | What it does | Waits for |
|---|---|---|
| `validate` | the slug is free; no older onboarding is unfinished | |
| `dkg_propose`, `dkg_await_approval`, `dkg_ceremony` | the `dkg_authorization` change (docs/runbooks/key-ceremony.md, "DKG authorized from the console"): the party admins sign offline, the ceremony runner runs it | M admin signatures; the runner. `dkg_ceremony` is **irreversible** |
| `verify_key` | re-derives the address from the public key itself and compares the public key with party A's own report of the keyset. A mismatch fails the flow with `key_mismatch` and an ALERT line; nothing later uses an address this step did not pass | |
| `shard_patch` | the next hot shard and the config patch (signing zone: signers and hot addresses for the partition, with the signer key as the zone wants it, 65 bytes; business config: `hot_shards`) in its result | |
| `shard_apply` (**assisted**) | an admin applies the patch to the gateway's and both cosigners' config and to the custody config, and restarts | `POST /console/v1/flows/{id}/steps/shard_apply/confirm`; then the step checks that this Vault's own config knows the partition at the verified address, and **stays waiting** until it does (`shard_mismatch` on another address) |
| `register` | the Gate client and the wallet (a UUIDv4 made from the flow's id) on the new partition, in one transaction | |
| `setting_propose`, `setting_await_approval`, `setting_await_apply` | the `gate_setting` change: the setting in force plus Gate's key and kid, the wallet and its limits; two operators approve; the signing zone applies it | 2 operator approvals; the zone. `setting_await_apply` is **irreversible** |
| `idp_spec`, `idp` (**assisted** in production) | the client Gate needs in the IdP (id `agentgate-<slug>`, client credentials only, roles claim exactly `gate`, the core's audience). Dev and test: the V11 step makes it and delivers its secret. Production: an admin makes it by hand | the confirmation (production). The flow cannot check the client without its secret: the result says `verified: false` |
| `cert` | OpenBao signs the CSR for `business/agentgate-<slug>` | |
| `await_funding` | waits until the cached on-chain balance of the new address reaches `min` | the human's funding; the balance poll (45 s) |
| `finish` | `{wallet_id, address, client_id, partition, gate_setting_version, keyset, certificate, funding}` | |

## Cancel

`POST /console/v1/flows/{id}/cancel` (the requester or a console-admin) before the DKG is approved withdraws the pending `dkg_authorization` change. Once the admins approved it, once `dkg_ceremony` has started, and once the operators approved the setting, it is refused (409 `flow_irreversible`): a key exists, a setting is in force.

## What the flow does not do

- **Booking the funds.** A funded address is not on the Vault's books until an operator records it (the same as Gate's first wallet: the operator's seed). `await_funding` follows the chain through the balance cache only. B6's open question on how a funded address enters the books is a follow-up: no ledger rule is invented here.
- **Production IdP.** Vault holds no realm-wide IdP credential in production, so `idp` is a person's step there (V11's decision).
- **Dynamic shards.** The config patch is an assisted step until the shard registry exists (V14).

## The registry door

The registry is written by the core only. The worker's `register` step calls the database function `gate_onboarding_register(flow_id)` (migration 0050): it registers the client and wallet of one running `gate_onboarding` flow and takes every value from the flow's own rows (the slug, name and chain from its params, the address from the `verify_key` result, the partition from `shard_patch`, the wallet id from the flow id). A worker cannot register anything else.
