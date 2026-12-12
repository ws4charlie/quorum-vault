# Shard records: a hot shard added to the zone without a restart (V14a)

The zone's shards are the static config (`signers`, `hot_addresses`) **plus** the signed `shard_activation` records it has applied. A record only adds; it never changes a config entry. This page covers the zone half and, at the end, the core's registry (V14b); the `hot_shard` flow comes later (V14c).

## What a record is
A change of kind `shard_activation`: `{version, shard: {chain, use (withdrawals|gate), index, keyset_id, scheme (ecdsa-2of3), public_key (65-byte uncompressed), address, partitions[]}}`. The parties' endpoints are never in it: each new partition's signer copies the entry the config already has for shard 0 of the same asset, with the record's keyset and key. A cosigner's config has no signer entries; it takes the hot address only.

## Who must approve it
Two quorums of two **separate** sets of people, both over the change hash (the approvers of a record are judged by the rule that held when it was applied: see "What a stored record is held to"):
- the zone's **operators** (`operators` in the config), `min_operators` of them, as for a `gate_setting`;
- the **approvers of withdrawals** (the zone's approver set, with its signed enrol/revoke log), as many as the strictest tier of the chain's assets asks (at least one).

The requester counts for neither. One person counts once, and an operator never also counts as an approver. Why both: a shard is a new hot address a rebalance may pay with no approval of its own, so operators alone must not be able to create one. The core calls the change `approved` only when both have signed (`operators + approvers` approvals); the zone checks it again at every checker.

## How it is applied
1. The gateway pulls it (`zone_shard_changes`, in the order of the record's version), verifies it, and asks party A (the coordinator named `A` of the signer template for the record's asset) whether it holds the keyset with that key (Health, TLS with the pin, 5 s). A party that cannot be asked, or does not report the keyset yet, makes the record **wait** with an ALERT (once per distinct trouble); only another key for the same keyset id is a refusal.
2. It checks the configuration the record would make (the codecs build, no shard has two hot addresses), stores it in `shard_changes` (append-only) and hands it to the cosigners on `qv.zone.apply`, then marks it (`zone_shard_change_mark`).
3. Each cosigner verifies it again from the bytes: operators, approvers, the key/address binding, the fit with its config, and **the approval window**.
4. The gateway and the cosigners open the new signers and rebuild their deciders at once (and every 15 s as a retry). No restart.
5. Each checker's status reports the version and the hash of the newest record it **enforces** (not the stored one; a failed reload keeps it behind). The change becomes `applied` only when the gateway and both cosigners report this change's version **and** hash.

## When a record is refused (ALERT in the log, an audit event, `apply_error` on the change)
Too few or invalid operator or approver signatures, the requester signed, the address is not the key's or is a cold, factory or sweep address, the partitions do not fit the chain or shard, the shard index is held by the config (for any asset) or an earlier record, the keyset id or public key is already used by a config signer or an earlier record (a key has one role), the keyset is another key than party A reports, the effective configuration would not build, or a window past 7 days or already ended.

A cosigner whose config lacks the asset **waits** (ALERT) rather than dropping the record: fix the config and restart it. A record ahead of a gap waits for the missing one, at the gateway too.

## What a stored record is held to
The guard database keeps, with each record, when it was applied, the approver quorum it required and the approver log's sequence it was judged by. Reading the log back, the zone holds a stored record to **that** rule: the approvers as the log stood then (an approver disabled or revoked since still counts), the quorum stored then (a tier raised since changes nothing), the apply time inside the record's window. Disabling an approver or raising a tier never makes a live shard vanish; a NEW record needs the approvers enabled now and the quorum required now. A configuration file edit (a tier) is not in the log: the stored quorum is what protects an old record from it.

A cosigner takes a forwarded record the gateway already applied with any approver it knows (enabled, disabled or revoked since); an approver it has not heard of yet is lag, not a refusal: it waits with an ALERT until its approver log catches up.

## How the core knows a record is in force
Each checker reports the version and a **chain hash** of the newest record it enforces: `sha256(previous chain hash || the hash of the record's change bytes)`. The core recomputes the chain from the records it handed to the zone (`shard_chain_hash`), so a checker that took newer records first is still "at" an older one, and two checkers on different records at one version show as a split (an ALERT in the worker's log). Each gateway replica also reports its own row (`gateway/<pod>`); a change is in force only while every replica with a heartbeat younger than 60 s agrees.

## The window binds every checker
A record applies within its approval window at the gateway **and** at every cosigner. A cosigner that was down past the window refuses the record (and is behind from then on: every later record waits for the missing one). Proposing the record again does not help (the next record takes the next version), and there is no catch-up path for a record past its window yet: keep every checker up for the whole window of a record, and treat a cosigner that reports an older version after the window as an incident. (Open design point, reported with V14a fix1.) A message replayed from the topic after its window is not taken either: no checker can be made to apply a record the gateway refused.

There is no gateway signature on the forward: the zone has no gateway signing key, and the topic is writable only by the gateway's link principal. A split is detected, not prevented: each checker reports the hash of its newest record, and `shard_change_in_force` needs all three to agree.

## What a `gate` or `withdrawals` shard may do
The zone enforces the use the record gave its partitions: a `gate` shard signs only payments of a Gate-governed wallet (a Vault withdrawal from it is refused whatever approvers signed), and a `withdrawals` shard is no Gate wallet's.

## What a cosigner cannot check
A cosigner's config holds no signer entries (no keyset ids), so it checks the one-role rule by address and public key through its hot addresses and its keyset log, not by keyset id; the keyset id is checked at the gateway, against the parties. A record that one checker takes and another would refuse shows as a split in the chain hashes.

## The core's registry (V14b)
The core keeps the shards the zone added in the table `shards` (migration 0052), and its shards are the configuration's (`hot_shards[i]` is shard `i`) **plus** the registry's, which continue the numbering with no gap (`len(hot_shards)`, then the next, ...). EVM only.
- **Who writes it:** only the core, from a loop (`RunShardRegistry`, every 5 s), not from a console path: registration must happen exactly when the zone holds the record, whoever is looking. The worker has no INSERT or UPDATE; it reads the table (it needs `-console-org`, the registry is the org's) and keeps its Config on it.
- **When:** a `shard_activation` change the zone handed over (`zone_applied_at`, no `apply_error`) and `shard_change_in_force` true: the gateway, every live gateway replica and both cosigners report the chain hash the core recomputes. The worker can write the cosigners' `zone_status` rows, so those alone give nothing; the database trigger on `shards` checks the same rule and that the row says what the change's payload says.
- **What the core checks itself:** the canonical bytes hash to the row's hash and parse as a `shard_activation` change of its org, the payload is valid (the address is the one the public key derives), the chain is its own (a change of another chain is not its candidate at all), the index is the next one, the record's partitions are exactly its own partitions of every asset of the chain at that index (a record that covers only some assets is refused), and the address is none it already uses (hot, cold, factory, sweep destination, a token). A change that fails is logged with an ALERT and skipped; it does not stop the changes after it (versions are one zone chain shared by every chain's cores). The keyset registry holding another address for the shard is an ALERT too.
- **In one transaction:** the row, the shard's partitions and ledger accounts (hot and cold of every asset), the keyset registry's generation 1 and an audit event. Then the Config and the keyset registry of every process follow.
- **Use:** a `gate` shard is Gate's (`GateShard`, V10): a withdrawal never picks it, the rebalance planner and the cold planner never touch it. A `withdrawals` shard is picked for withdrawals like a config shard (most free hot liquidity). A shard of the registry has no rebalance target and no cold limits in the configuration, so Vault's rebalance and cold moves leave it alone. If the Gate registry cannot be read, every shard counts as Gate's (fail closed), the registry's too.
- **Books and the chain:** Reconcile, the shard's hot account, the keyset watch list, `ShardAddressOf`, `FundHot`, refills and the set-destination check use the registry's shards; the EVM cell's `hotFor` finds the address in the keyset registry when the configuration has none. Config-only (V14c or later): the Gate onboarding steps (`HotShards` of `gateonboard.go`), x402's shard, the nonce pool tools and the BTC/SOL families.

## The record names its DKG, and the core refuses what it would never register (V14c)

**`dkg_change_id`.** A record carries the id of the `dkg_authorization` change that made its keyset. The core registers a shard only when that change is **applied**, marked by the ceremony runner (`zone_result`, written only by `zone_dkg_change_mark`), of its own org, and the result has the record's keyset id, scheme and public key, party A's matching report and the address the core re-derives. A record without `dkg_change_id`, or with a result that differs, gives **no registry row** (the zone does not look at it: it checks the keyset against the parties and re-derives the address itself, and has no access to the core's changes, so the binding is a core-side rule; `shardrec.Validate` accepts an empty id, the core does not). **One DKG result feeds at most one shard**: a result a registered shard (or a live shard change) already holds is refused.

**Refused at propose time.** `POST /changes` (kind `shard_activation`) and the flows run the same check as the registration (`checkShardDef`, shared with `verifyShardChange`) **before the change is stored**, so a record the core would never register does not take a version and an index: a partition set that is not the full asset list of the chain, an index that is not the next one, a keyset or address the books already hold, another chain, a chain family that is not EVM (`chain_not_supported`), a missing or unusable `dkg_change_id`, a DKG result that is used. The answer is 400 `invalid_request` with the reason in `message`; the next version and the next index stay free. A replay of the same request (same requester and key) is not checked again.

**The `hot_shard` flow** (console-admin; params `{chain, use: withdrawals|gate, scheme, label, await_funding?}`): `validate`, the DKG steps, `verify_key`, `shard_propose`, `shard_await_approval`, `shard_await_apply` (irreversible), `registry`, `await_funding` (optional), `finish`. One shard flow (`hot_shard` or `gate_onboarding`) is unfinished at a time (`shard_flow_in_progress`): each takes the next index. Cancel is allowed before the DKG is approved; after the ceremony it is refused (a key exists).

**Start-up check.** When the books hold a hot shard index (a keyset registry row of generation 1 on `entity/chain/omnibus/<i>`) that the core's configuration and registry lack, or hold at another address, the core logs ONE line `ALERT` with `shard_index`, `books_address` and `core_address`, and the core keeps running without it. The usual cause is a lane or a configuration rebuilt without the shard; the fix is the configuration (or the registry row) the books agree with, never a new key at that index.

**If a shard stays registered with nothing hanging on it** (the Gate hook refused: `ALERT a shard was registered but what hangs on it was refused`, audit `shard.hook_refused`), the key exists on the zone and the shard stays: an operator fixes the cause (an existing client with the slug, a partition another wallet holds) and starts a new onboarding; the new flow takes the next index.

## Not built
**Registry shards in v1:** they take no part in cold moves or the rebalance, and the sweep destination stays config-only. The Gate onboarding's next shard index counts the configuration's shards and the registry's.

Retiring a shard (status `retired`) is backlog; a record cannot remove or change anything. A Gate wallet on a record's partition is registered by the core's hook (V14c, docs/runbooks/gate-onboarding.md).
