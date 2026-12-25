# Runbook: Bitcoin anchor rule

**Rule: every version of one Bitcoin payment spends the same first input (its anchor), so at most one version can ever confirm. Upgrade every zone party first; only then turn `anchor_mode` on.**

> **Do not turn `anchor_mode` on outside test lanes until VB3b merges** (it is off by default). Before VB3b, an output a refused replacement left claimed in the zone can stay claimed for good, and the next payment that picks it is refused.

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
| Drain | yes | the zone allows a swap for a free output of the draining generation (its amount stays the sum of its inputs); the worker does not build one and parks as drift |
| Sweep, consolidation | yes | same inputs; a gone input means a cancel that leaves it out, then a new sweep or consolidation |
| Cancel, child (CPFP) | no | unchanged |

The anchor is the input with the most confirmations, at least `anchor_min_confirmations` (default and minimum `spend_confirmations`, 2). If its own transaction were reorganized out, every version of the payment would be invalid; a deeper anchor makes that less likely. If no input is deep enough, the payment is built without the rule (the core logs `no input that may be the anchor is deep enough`).

A batch that pays members of a cancelled batch again must spend that cancel's output: only then can the old batch and the new one not both confirm. The zone checks it at the batch's first version. Since later versions keep only the anchor, the zone signs such a batch under the rule only if its anchor **is** the cancel's output (`replay_anchor` otherwise), and the worker builds it that way. A batch that pays the members of two cancelled batches, or whose cancel output is not deep enough, is built without the rule.

While a generation is draining, a later version of a payment signed under it may still be signed, but takes no free output (`keyset_state`): those are the drain's to move. The worker then drops the refused version and parks the payment at once (`... refused by the zone: keyset_state: ...; the generation is draining: cancel the send`); an operator cancels it. The cancel spends the anchor and the inputs the zone signed, leaving out the quarantined one, so the zone signs it. Any version the zone does not sign is dropped the same way. Its free outputs:

- **the gateway refused it** (it claims nothing then): available again at once;
- **a cosigner refused it, a signer failed, or only part of the group signed:** reserved for the payment until it settles, since the zone may hold them claimed (the zone-side release is VB3b). The payment's next version takes them first. When the payment's send or cancel settles, they are available again.

If the zone still holds such an output after that, the drain that picks it is refused `replay_nonce_taken`, holds it as claimed, and its state says `... the zone says it claimed ...: an operator must cancel it` (under a draining generation too). Cancel that payment's intent by hand. A drain itself may take a free output.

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
- **A sweep, consolidation or drain** (its amount is the sum of its inputs), **or a gone input that is the cancel output a resend batch spends:** not rebuilt. Parked with `ALERT: books vs chain drift: <outpoint> (...) gone, the anchor unspent; not replaced: ...`, without "possible key compromise". Resolve the drift by hand ([books vs chain](btc-books-vs-chain.md)). Cancelling a sweep or consolidation without the gone input, then planning it again, is not built yet.

Each new version counts against `max_replacements`. Once that is used up, the workflow builds no new version: it ALERTs `the replacements are exhausted` and keeps looking, and an operator decides. The budget stops only a new version: a spent anchor still parks with the compromise ALERT, and drift still parks, however many versions were used.

## Rollout
The payload of an anchored payment carries `anchor_rule`. A zone party of the version before decodes payloads strictly and refuses that field, so a zone of mixed versions refuses anchored payments (they stay unsigned, then are cancelled and retried as usual) and never signs them under the old rule.

1. Upgrade the gateway and both cosigners (B and C). Each applies the guard schema at start: the `signed_intents.anchor` column and the triggers that make the guard records immutable:
   - `signed_intents`: only the batch of a withdrawal row, and claims once over NULL;
   - `exclusive_claims`: only a cancel taking a claim from a payment;
   - `signed_digests`: only `reserved_at` while unsigned, the signature once, fees once over NULL;
   - `signed_parents`: never changed.

   These triggers catch a bug in the guard's own code. They do not stop someone who controls a party's guard role: that role owns its tables and can drop a trigger. What protects the zone then is that the other parties keep their own records.
2. Check that every party runs the new version.
3. Only after VB3b has merged (see the note at the top): set `chain.btc.anchor_mode: true` in the core config (optionally `anchor_min_confirmations`) and restart the workers.

To turn it off, set `anchor_mode: false`. Payments already anchored keep the rule in the zone, and their versions keep spending the anchor.

## Verify
- A new withdrawal's attempt payload has `"anchor_rule": true` and its deepest input first.
- In each guard database: `SELECT intent_id, anchor FROM signed_intents ORDER BY created_at DESC LIMIT 5;` shows the anchor.
