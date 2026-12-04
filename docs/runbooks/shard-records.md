# Shard records: a hot shard added to the zone without a restart (V14a)

The zone's shards are the static config (`signers`, `hot_addresses`) **plus** the signed `shard_activation` records it has applied. A record only adds; it never changes a config entry. This page covers the zone half; the core's registry and the `hot_shard` flow come later (V14b, V14c).

## What a record is
A change of kind `shard_activation`: `{version, shard: {chain, use (withdrawals|gate), index, keyset_id, scheme (ecdsa-2of3), public_key (65-byte uncompressed), address, partitions[]}}`. The parties' endpoints are never in it: each new partition's signer copies the entry the config already has for shard 0 of the same asset, with the record's keyset and key.

## How it is applied
1. Operators approve it like `gate_setting`: the change hash, 2 of N distinct operators, the requester never counts (own sequence `shards`).
2. The gateway pulls it (`zone_shard_changes`), verifies it, asks party A whether it holds the keyset with that key (Health), stores it in `shard_changes` (append-only), forwards it on `qv.zone.apply` and marks it (`zone_shard_change_mark`).
3. Each cosigner verifies it again from the bytes and stores it. Nobody trusts the gateway's check: each re-derives the address from the key and tests the fit with its own config.
4. The gateway and the cosigners open the new signers and rebuild their deciders at once (and every 15 s as a retry). No restart.
5. The change becomes `applied` only when the gateway and both cosigners report the version in `zone_status.shard_version`.

## When a record is refused (ALERT in the log, an audit event, `apply_error` on the change)
Too few or invalid operator signatures, the requester signed, the address is not the key's, the partitions do not fit the chain or shard, the record collides with a config entry or an earlier record, the keyset is not what party A reports, or a window past 7 days. A cosigner whose config lacks the asset or the template **waits** (ALERT) rather than dropping the record: fix the config and restart it. A record ahead of a gap waits for the missing one.

## Not built
Retiring a shard (status `retired`) is backlog; a record cannot remove or change anything.
