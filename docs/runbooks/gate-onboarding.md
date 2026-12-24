# Runbook: onboarding a Gate wallet with one flow (`gate_onboarding`)

One resumable flow of the console (`POST /console/v1/flows`, kind `gate_onboarding`, console-admin only) does what `gate.sh`, `qv-party-admin`, the IdP console and `qv-gate` did by hand. It composes the DKG flow (V13a), the Gate registry (V10), the Gate setting (V9), the IdP step (V11) and the certificate step (V12). The one thing it cannot do itself, in production, is the IdP client: that step is **assisted**, it shows what to make and waits for a console-admin to say it was made.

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
| `validate` | the slug is free; no older onboarding is unfinished; the zone's Gate setting can be built (refused before any key or index is spent with `gate_not_configured`: the core has no gate section; `setting_base_unknown`: the zone is silent or disagrees with the last applied change; `audience_mismatch`: the zone's setting has another audience than the core's; `setting_base_unknown` also when a checker reports a setting version ahead of the gateway's; `kid_in_use`: Gate's kid is in the setting with another key; `key_in_use`: Gate's key is in the setting under another kid; `gate_skew_not_whole_seconds`: the core's gate skew is not whole seconds) | |
| `dkg_propose`, `dkg_await_approval`, `dkg_ceremony` | the `dkg_authorization` change (docs/runbooks/key-ceremony.md, "DKG authorized from the console"): the party admins sign offline, the ceremony runner runs it | M admin signatures; the runner. `dkg_ceremony` is **irreversible** |
| `verify_key` | re-derives the address from the public key itself and compares the public key with party A's own report of the keyset. A mismatch fails the flow with `key_mismatch` and an ALERT line; nothing later uses an address this step did not pass | |
| `shard_propose`, `shard_await_approval`, `shard_await_apply` (**irreversible**) | the `shard_activation` record for the next hot shard (use `gate`), made from the verified key and **bound to this flow's DKG change** (`dkg_change_id`); the operators (bob, carol) and the approvers approve it as for any shard record (docs/runbooks/shard-records.md); the zone applies it at the gateway and both cosigners with **no restart and no config patch**; the step waits until the core's own rule says the record is in force | the approvals; the zone |
| `register` | waits until the **core** has registered the shard (it re-verifies the record and its DKG result) and, in the same transaction, this flow's Gate client and wallet; reads the registry row | |
| `setting_propose`, `setting_await_approval`, `setting_await_apply` | the `gate_setting` change: the setting in force plus Gate's key and kid, the wallet and its limits; two operators approve; the signing zone applies it | 2 operator approvals; the zone. `setting_await_apply` is **irreversible** |
| `idp_spec`, `idp` (**assisted** in production) | the client Gate needs in the IdP (id `agentgate-<slug>`, client credentials only, roles claim exactly `gate`, the core's audience). Dev and test: the V11 step makes it and delivers its secret. Production: an admin makes it by hand | the confirmation (production). The flow cannot check the client without its secret: the result says `verified: false` |
| `cert` | OpenBao signs the CSR for `business/agentgate-<slug>` | |
| `await_funding` | waits until the cached on-chain balance of the new address reaches `min` | the human's funding; the balance poll (45 s) |
| `finish` | `{wallet_id, address, client_id, partition, gate_setting_version, keyset, certificate, funding}` | |

**The zone's first Gate setting.** A fresh zone reports version 0 with a bootstrap setting that has no audience. Then `setting_propose` builds version 1 itself: the core's gate audience and skew, `max_ttl` 600, the bootstrap keys plus Gate's key, and only the new wallet. "First" means version 0, never an empty audience. The operators approve it as any setting; the diff shows the audience going from empty to the core's. Retiring the bootstrap keys is a separate change.

**A setting applied by hand while the flow waits.** If another `gate_setting` change reaches the zone first, the flow's change is withdrawn as superseded (nobody can sign it any more). `setting_await_approval` then proposes again on the new base, under the key `flow-<id>-setting-r1` (then `-r2`, `-r3`): the setting in force at that moment plus Gate's key and wallet, at the next version, and the operators approve that one. A re-run after a crash finds the latest of these and uses it. After 3 re-proposals the flow fails with `setting_superseded`; start a new onboarding once the zone is quiet. Cancelling the flow withdraws whichever of these is still pending.

**Waiting for the zone's setting.** Above version 0 the base is the core's last applied `gate_setting` change, checked against what the gateway reports. While another change is in force at the gateway but the core has not yet recorded it as applied (a console change not yet marked applied), or a checker reports a version beyond the gateway's, or the gateway is silent, the setting steps wait; the step's result shows `waiting_for`, `reason` and `since`. They wait `BaseWait` (default 15 minutes), then fail with `setting_base_unknown`. A setting applied with the CLI (`gate-apply`) is never recorded by the core: the flow fails after the wait; record it (reconcile) and start a new onboarding. `setting_propose.change_id` names the first change; the live one is `change_id` in the note or result of `setting_await_approval` (the console and `ci/kind/gate-flow-lib.sh` read that).

## Cancel

`POST /console/v1/flows/{id}/cancel` (the requester or a console-admin) before the DKG is approved withdraws the pending `dkg_authorization` change. Once the admins approved it, once `dkg_ceremony` has started, and once the operators approved the setting, it is refused (409 `flow_irreversible`): a key exists, a setting is in force.

## What the flow does not do

- **Booking the funds.** A funded address is not on the Vault's books until an operator records it (the same as Gate's first wallet: the operator's seed). `await_funding` follows the chain through the balance cache only. B6's open question on how a funded address enters the books is a follow-up: no ledger rule is invented here.
- **Production IdP.** Vault holds no realm-wide IdP credential in production, so `idp` is a person's step there (V11's decision).
- **Other chains.** Only an EVM chain is onboarded (`chain_not_supported` otherwise); Bitcoin shards are not built.

## Who registers, and what a compromised worker cannot do

The registry is written by the **core**, and only from a shard record the zone applied: the core's registry loop re-verifies the record (`verifyShardChange`: the zone reports it in force at the gateway, its replicas and both cosigners; the payload is the stored one; the same checks the propose step ran), then registers it. The record must name `dkg_change_id`, and that change must be an applied `dkg_authorization` whose `zone_result` (written only by the ceremony runner, through the marker function) has the record's keyset id and public key, the record's scheme, party A's matching report, and an address the core re-derives (`ceremony.VerifyResult`, Health scheme included). One DKG result feeds at most one shard. In the **same transaction** a hook of the core registers this flow's Gate client and wallet on the new partition (the flow is found by the change's own key and requester; the wallet id is made from the flow's id), with the registry's own rules: a client that already exists and is not this flow's is refused (`slug_taken`), so is a partition another wallet holds (`partition_taken`). A refused hook leaves the shard registered (a key exists on the zone) and logs `ALERT a shard was registered but what hangs on it was refused` (audit `shard.hook_refused`), and the core records the refusal: `register` then **fails with `registration_refused`** (the reason in the message) and the failed flow no longer blocks the next one. The key stays on the zone and the index is taken; start a new onboarding after fixing the cause (docs/runbooks/shard-records.md, `registration_refused`).

The worker has no INSERT on `shards`, on the clients or on the wallets, and no function that writes them.

A compromised worker can write its own steps' results, so nothing is decided from them: the later steps (the setting, the funding, the finish) take the address and partition from the **registry row**. The database also holds that a done step's result never changes and that an assisted step (`idp` in production) is not done until the core has recorded a confirmation. The worker has no INSERT on the registry and no function that writes it. `verify_key` stays as an early check that fails a flow fast and raises the ALERT; it protects nothing by itself.

The base of the setting proposal (and of an approver's diff) is the payload of the last **applied** `gate_setting` change, accepted only when the **gateway's** report says that version is in force (`setting_base_unknown` otherwise); before any change was applied it is the gateway's own published setting. The cosigners' rows, which the worker can write, are not used.

The console's read-only views and the draft show the **gateway's** setting too (never the lowest of the checkers, whose cosigner rows a worker can write); `consistent` says when the cosigners disagree. When the gateway and the core's record of the last applied change disagree (a setting applied outside the console, with `qv-approvers`), the draft says `base_confirmed: false` and shows the gateway's published setting, so the change that brings the record up to date can be proposed; a flow that builds on the record (`gate_onboarding`) refuses with `setting_base_unknown` until then.

**Core and worker must run the same environment.** The core writes each step's `assisted` and `irreversible` flags when it creates a flow, and `idp` is assisted only outside dev and test. A worker whose own definition of a step differs from the stored flags (a core in production and a worker in dev, or the reverse) logs `ALERT flow step flags differ between the core that created the flow and this worker`, once per step: an assisted step that a worker believes is automatic is stuck, and the reverse would skip a confirmation. Fix the environment of the odd program and restart it. A change found under a flow's key that is not the one the flow would make is not adopted (`dkg_preseeded`, with an ALERT).

## Cancel, retry and what stays registered

Cancel is refused once the DKG ceremony has started, which is before the registration, so a flow with a registered wallet can no longer be cancelled. A flow that then fails (a mismatched key at the setting, a funding that never comes) leaves the client and wallet registered and the slug taken: an admin disables them through the registry's own tooling (`SetGateWalletStatus`, audited) and the Gate starts again with another slug. Only one older onboarding may be unfinished (running or waiting) when a new one starts; a failed one does not count, and two flows that picked the same shard cannot both register (`partition_taken`).
