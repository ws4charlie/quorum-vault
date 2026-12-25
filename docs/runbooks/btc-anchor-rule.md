# Runbook: Bitcoin anchor rule

**Rule: every version of one Bitcoin payment spends the same first input (its anchor), so at most one version can ever confirm. Upgrade every zone party first; only then turn `anchor_mode` on.**

> **Do not turn `anchor_mode` on outside test lanes** (it is off by default). A replacement the zone refuses on the keyset rule parks its payment, and today nobody can cancel a parked payment: its outputs stay reserved and its signed version stays out there. Two things lift this rule: (a) an end-to-end test of a cosigner refusal through to the cancel and the coin's reuse (the fee-caps path), still in the backlog; (b) an operator route to cancel a parked payment, which now exists behind the core's `parked_resolution` flag (off by default): [parked resolution](parked-resolution.md).

> **Order for this release: `qv-migrate` first (migration 0064, the `sign_jobs.no_claim` column), then every zone party (the gateway, cosigners B and C), then the core.** The column is additive, so the running binaries keep working. A gateway started before the migration still claims and signs, and marks no refusal `no_claim` (the core then keeps the outputs). Zone before core, because a zone party of the version before does not release a payment's claims when its cancel is signed, so an output the new core makes available after a release cancel is still claimed there, and the next payment that picks it is refused (`replay_nonce_taken`).

## Why
Before this rule the zone signed a later version of a payment (a fee bump) only if it spent exactly the same inputs as the first. That keeps a payment from being paid twice, but it also means one input spent by something else (a leaked key, a row for an output that never confirmed) blocks the payment for good: no valid version can be built, and the withdrawal is parked as a possible key compromise.

With the anchor rule, the zone records the payment's first input, its **anchor**, when it signs the first version. Every later version must spend the anchor as input 0. Two versions that both spend the anchor conflict on the chain, so only one can confirm. The other inputs may change:
- a later version may drop an input and take a **free** one (an output no other payment has claimed), or one already claimed by this payment;
- it must pay a higher absolute fee than every earlier version;
- an input another payment holds is refused (`replay_nonce_taken`), and a version without the anchor at input 0 is refused (`replay_anchor`).

A cancel of an anchored payment must spend the anchor, and its inputs must be a subset of that one payment's inputs. It may leave out an input that is gone. A payment signed before the rule (no anchor recorded) keeps the old rule: same inputs, and a cancel spends exactly them.

| Kind | Records an anchor | Later versions |
|:---|:---|:---|
| Withdrawal, hot-to-cold move, batch | yes | may swap inputs (anchor kept, fee higher) |
| Batch that pays members of a cancelled batch again | yes: the cancel's output, or no rule | the cancel's output stays input 0 |
| Drain | yes | the zone allows a swap for a free output of the draining generation (its amount stays the sum of its inputs); the worker does not build one: a gone input means a cancel that leaves it out, then a new drain move |
| Sweep, consolidation | yes | same inputs; a gone input means a cancel that leaves it out, then a new sweep or consolidation |
| Cancel, child (CPFP) | no | unchanged |

The anchor is the input with the most confirmations, at least `anchor_min_confirmations` (default and minimum `spend_confirmations`, 2). If its own transaction were reorganized out, every version of the payment would be invalid; a deeper anchor makes that less likely. If no input is deep enough, the payment is built without the rule (the core logs `no input that may be the anchor is deep enough`).

A batch that pays members of a cancelled batch again must spend that cancel's output: only then can the old batch and the new one not both confirm. The zone checks it at the batch's first version. Since later versions keep only the anchor, the zone signs such a batch under the rule only if its anchor **is** the cancel's output (`replay_anchor` otherwise), and the worker builds it that way. A batch that pays the members of two cancelled batches, or whose cancel output is not deep enough, is built without the rule.

While a generation is draining, a later version of a payment signed under it may still be signed, but takes no free output (`keyset_state`): those are the drain's to move. The worker then drops the refused version and parks the payment at once (`... refused by the zone: keyset_state: ...; the generation is draining: cancel the send`). **Cancel it with the parked resolution** (`POST /v2/parked/{owner_kind}/{id}/cancel`, two approvals, verified by the zone; [parked resolution](parked-resolution.md)), where the core's `parked_resolution` flag is on. Until it is resolved the payment's signed version stays out there, and its outputs stay reserved for it: the drain moves the free coins around them and names them. If that version confirms, it settles as usual. A batch whose workflow is still running can be cancelled with `POST /v2/batches/{id}/cancel`. Such a cancel spends the anchor and the inputs the zone signed, leaving out the quarantined one, so the zone signs it. Any version the zone does not sign is dropped the same way. Its free outputs:

- **the gateway refused it, and marked the job `no_claim`** (it had reserved nothing for that digest): available again at once. Without that mark they stay reserved, as below: a retry of a digest the gateway had already reserved (its reason ends with `[claims held]`), and any refusal by a gateway of the version before;
- **a cosigner refused it, a signer failed, or only part of the group signed:** reserved for the payment, since the zone may hold them claimed. The payment's next version takes them first. Then:
  - **its cancel settles:** available. The zone released the payment's other claims when the cancel was signed (the gateway as it stores the signature, each cosigner as it admits the cancel);
  - **its send settles:** held as claimed by the payment (owner `claimed`, owner id the payment's intent id). No payment selects them. The core log names them (`ALERT: a settled payment left coins ...`), Reconcile counts them (`qv_btc_claimed_outputs`, `qv_btc_claimed_oldest_seconds`), and `QVBtcClaimedHeld` opens a ticket after 6 hours. Free them with the [release cancel](#release-outputs-held-as-claimed);
  - **its send settles after a cancel of it was fully signed** (the cancel lost the race): the coins the cancel does not spend are available (the zone released them at the cancel's signature). Coins any cancel version spends (signed or not: an unsigned one may still be signed) stay held as claimed; the ALERT says so. Release them with the release route: it builds a further version of that cancel's own intent spending the anchor alone (Z3). When the zone signs it, it releases the cancel's other claims, and the next call makes them available. A retry of an older cancel version that spends them stays refused (`nonce_cancel`).
  - **a quarantined coin is restored** ("restore"): the newest attempt that spends it decides. Its owner still open: the coin goes back to that owner, whose settle decides. Its owner settled: the same rule as at the settle (below). An owner without the anchor rule: available.

  One rule decides, at a settle and at a restore: a coin is **available** when a release of the payment is signed, or when the zone released the payment's claims (a cancel version is fully signed, or a cancel settled) and no cancel version spends it. Otherwise it is **held as claimed**. Cancel versions are read from the attempts and from the cancel's sign jobs, which are never deleted, so a cancel the node refused still counts. In every held state the release route works: it needs the payment's send **or cancel** settled at the safe depth.

  **Residual: an anchored owner that is open but stuck for ever** (a parked payment nobody has resolved yet: [parked resolution](parked-resolution.md)). A quarantined coin that one of its attempts spent is restored as one of that owner's reserved rows, like its other inputs. It is not `claimed`: no `qv_btc_claimed_outputs`, no `QVBtcClaimedHeld`, no ALERT. `qv_btc_reserved_outputs_of_parked{kind}` counts them (with the other outputs reserved to parked owners), and `QVParkedOwner` fires after an hour; a cancel through the parked resolution frees them at its settle (the claim rule). To list them by hand: `SELECT u.txid, u.vout, u.value, u.owner_kind, u.owner_id FROM btc_utxos u JOIN btc_books_chain_diffs d ON d.outpoint = u.txid || ':' || u.vout AND d.resolution = 'restored' WHERE u.status = 'reserved' AND u.owner_kind <> 'claimed' AND NOT EXISTS (SELECT 1 FROM btc_attempts t WHERE t.owner_kind = u.owner_kind AND t.owner_id = u.owner_id AND t.settled_at IS NOT NULL);` and check each owner's workflow.

A drain moves the free coins around held ones (a draining generation too): its state names them (`N coins held as claimed by intent <id> in the signing zone ...: an operator frees them with POST /v2/btc/claims/{intent}/release ...`), the core log has an `ALERT: a draining generation's coins are held as claimed ...`, and the generation is retired only after they are released and moved. A drain refused `replay_nonce_taken` for a coin the core did not know was claimed holds it the same way.

## Release outputs held as claimed
The release cancel is a cancel of the settled payment that spends its anchor alone, paid to the shard a cancel of the payment pays (for a sweep of a deposit-only cell, the sink shard). If the payment has any cancel job (K), even a refused one, the release is a further version of K's own intent instead (the zone would refuse a new cancel when K holds the anchor; if the zone never recorded K, this is simply K's first version). The zone signs it without a higher fee only because it spends the anchor alone, also when K itself spent the anchor alone. Every release is audited (`btc_claims.release_requested`, `btc_claims.released`) with `version` (`release` or `cancel_subset`), `zone_intent`, the release's `txid` and the claims released. The settled send already spent the anchor, so the cancel can never confirm, and the core never broadcasts it. When the zone signs it, it releases the payment's other claims; then the core makes the held outputs available.

1. Find the intent: the drain state or the ALERT names it, or `SELECT owner_id, txid, vout, value FROM btc_utxos WHERE owner_kind='claimed' AND status='reserved';` (an owner id that starts with `drift:` is a books vs chain quarantine of an older version, not a claim: see [books vs chain](btc-books-vs-chain.md)).
2. As an admin with a fresh passkey login: `POST /v2/btc/claims/{intent}/release` with `{"reason": "<why>"}`. The answer is `{"state": "pending", "job": "claim-release:<intent>:a1", "outputs": [...]}`. It is refused 409 if the payment has no settled anchored send (a version of it may still confirm: wait for it to settle, or cancel it as usual), or if that send is not yet `confirmations` deep (the scanner's safe depth, default 6: ask again later), and 404 if nothing is held for it. The release never changes the payment itself: it stays paid, its ledger entries and its settled transaction stay as they are, and the cancel is no attempt of the payment (a reorganization that rolls the payment back resends its paid version, never the cancel).
3. The sign job goes through the zone like any cancel (no approval; it counts against `cancels_per_hour`).
4. Call the same endpoint again. `"state": "released"` with the outputs: they are available, and the next drain or payment may take them. `"pending"`: not signed yet, call again later. `"refused"` or a new job with `reason`: the zone refused the last one (the reason says why); fix that, and the call builds the next attempt.

After a release, the payment's anchor is held by the release cancel in the zone. If a reorganization then rolls the payment back, its paid version is resent as it is, but it can no longer be fee-bumped or replaced: the zone refuses any new version, because the release cancel holds the anchor. If the paid version does not confirm again, cancel or resolve it as drift. If someone sends the release cancel itself (its output is `<txid>:0`, called K':0), the anchor is spent by our own transaction. The core sees the release's own confirmations and parks the owner as drift naming "our own release cancel <txid>", not as a possible key compromise. The core does not book K':0 (backlog): record it by hand as a deposit to the shard if it confirms.

**Rollout of the cancel version release (Z3).** Migration first, then every zone party (gateway and cosigners), then the core. A party not yet upgraded refuses the version (`nonce_changed`, or `fee_not_higher` for a cancel that spent the anchor alone): the release stays `refused`/pending and visible in the route; ask again after the upgrade. There is no mixed-version test (backlog).

Each request and each release writes an audit record (`btc_claims.release_requested`, `btc_claims.released`) with who and why.

## What the worker does
When the outcome of a withdrawal, move or batch is *consumed* (an input of its newest version was spent by a transaction we did not make):
- **The anchor is unspent:** the gone inputs are quarantined with a diff record ([books vs chain](btc-books-vs-chain.md)), free outputs of the same shard take their place, and a new version is signed and broadcast under the same intent with a higher fee. The core log says `ALERT: BTC books vs chain drift: <outpoint> (...): ...; replaced under the anchor rule`. That is drift, not a compromise. Every good input is kept.
- **The anchor is spent:** the payment is parked with `ALERT: ... foreign_spend: <outpoint>: the anchor of the transaction was spent ...; possible key compromise`. Follow [stolen hot key](stolen-hot-key.md).
- **No free output, or the fee cap:** the workflow ALERTs and tries again a minute later; nothing is quarantined until a version can be built.
- **A resend batch whose anchor, the cancel's output, is gone because the node no longer has that cancel:**
  - the old batch confirmed in its place: parked as drift, `... batch <old> confirmed in its place (a reorganization) ...`;
  - another version of the old batch's cancel confirmed: parked as drift, `... another version (<txid>) of the cancel of batch <old> confirmed in its place ...`;
  - nothing visible took the cancel's inputs: parked as drift, `... a reorganization or a double spend ...`; the old batch may still confirm, so reconcile by hand;
  - an input of the cancel is spent in a block and the old batch is not confirmed: a foreign spend, parked with "possible key compromise" (above).
- **A sweep, consolidation or drain** (its amount is the sum of its inputs): not rebuilt. The gone inputs are quarantined, the core log says `ALERT: books vs chain drift: <outpoint> (...) gone, the anchor unspent ...; cancelling without it`, and the worker cancels it: the cancel spends the anchor and every good input back to the shard, and settles like the sweep, consolidation or drain. The planner then plans a new one. Resolve the quarantined input as drift ([books vs chain](btc-books-vs-chain.md)). A gone input another owner holds is not quarantined: parked as drift, naming the holder. A workflow that started before this release parks as before.
- **A gone input that is the cancel output a resend batch spends:** not rebuilt. Parked with `ALERT: books vs chain drift: <outpoint> (...) gone, the anchor unspent; not replaced: ...`, without "possible key compromise". Resolve the drift by hand ([books vs chain](btc-books-vs-chain.md)).

Each new version counts against `max_replacements`. Once that is used up, the workflow builds no new version: it ALERTs `the replacements are exhausted` and keeps looking, and an operator decides. The budget stops only a new version: a spent anchor still parks with the compromise ALERT, and drift still parks, however many versions were used.

## Rollout
The payload of an anchored payment carries `anchor_rule`. A zone party of the version before decodes payloads strictly and refuses that field, so a zone of mixed versions refuses anchored payments (they stay unsigned, then are cancelled and retried as usual) and never signs them under the old rule.

1. Run `qv-migrate` (0064: `sign_jobs.no_claim`). Then upgrade the gateway and both cosigners (B and C), before the core. Each applies the guard schema at start: the `signed_intents.anchor` column and the triggers that make the guard records immutable:
   - `signed_intents`: only the batch of a withdrawal row, and claims once over NULL;
   - `exclusive_claims`: only a cancel taking a claim from a payment, the release of an anchored payment's claim once a cancel holds its anchor (deliberately not "once its signature is recorded": a cosigner releases as it admits the cancel; safe because every version and the cancel spend the anchor, and the gateway is in every signing), and a payment or a cancel taking a released claim;
   - `signed_digests`: only `reserved_at` while unsigned, the signature once, fees once over NULL;
   - `signed_parents`: never changed.

   These triggers catch a bug in the guard's own code. They do not stop someone who controls a party's guard role: that role owns its tables and can drop a trigger. What protects the zone then is that the other parties keep their own records.
2. Check that every party runs the new version.
3. Upgrade the core. Then, only once the note at the top is lifted, set `chain.btc.anchor_mode: true` in the core config (optionally `anchor_min_confirmations`) and restart the workers.

To turn it off, set `anchor_mode: false`. Payments already anchored keep the rule in the zone, and their versions keep spending the anchor.

## Verify
- A new withdrawal's attempt payload has `"anchor_rule": true` and its deepest input first.
- In each guard database: `SELECT intent_id, anchor FROM signed_intents ORDER BY created_at DESC LIMIT 5;` shows the anchor.
