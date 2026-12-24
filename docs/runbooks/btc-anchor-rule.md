# Runbook: Bitcoin anchor rule

**Rule: every version of one Bitcoin payment spends the same first input (its anchor), so at most one version can ever confirm. Upgrade every zone party first; only then turn `anchor_mode` on.**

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
| Drain | yes | may swap inputs of equal total (its amount is the sum of its inputs) |
| Sweep, consolidation | yes | same inputs; a gone input means a cancel that leaves it out, then a new sweep or consolidation |
| Cancel, child (CPFP) | no | unchanged |

The anchor is the input with the most confirmations, at least `anchor_min_confirmations` (default and minimum `spend_confirmations`, 2). If its own transaction were reorganized out, every version of the payment would be invalid; a deeper anchor makes that less likely. If no input is deep enough, the payment is built without the rule (the core logs `no input is deep enough to anchor`).

## What the worker does
When the outcome of a withdrawal, move or batch is *consumed* (an input of its newest version was spent by a transaction we did not make):
- **The anchor is unspent:** the gone inputs are quarantined with a diff record ([books vs chain](btc-books-vs-chain.md)), free outputs of the same shard take their place, and a new version is signed and broadcast under the same intent with a higher fee. The core log says `ALERT: BTC books vs chain drift: <outpoint> (...): ...; replaced under the anchor rule`. That is drift, not a compromise. Every good input is kept.
- **The anchor is spent:** the payment is parked with `ALERT: ... foreign_spend: <outpoint>: the anchor of the transaction was spent ...; possible key compromise`. Follow [stolen hot key](stolen-hot-key.md).
- **No free output, or the fee cap:** the workflow ALERTs and tries again a minute later; nothing is quarantined until a version can be built.

Each new version counts against `max_replacements`.

## Rollout
The payload of an anchored payment carries `anchor_rule`. A zone party of the version before decodes payloads strictly and refuses that field, so a zone of mixed versions refuses anchored payments (they stay unsigned, then are cancelled and retried as usual) and never signs them under the old rule.

1. Upgrade the gateway and both cosigners (B and C). Each applies the guard schema at start: the `signed_intents.anchor` column and the triggers that make `signed_intents` and `exclusive_claims` immutable (the only updates allowed: the batch of a withdrawal row, claims once over NULL, a cancel taking a claim).
2. Check that every party runs the new version.
3. Set `chain.btc.anchor_mode: true` in the core config (optionally `anchor_min_confirmations`) and restart the workers.

To turn it off, set `anchor_mode: false`. Payments already anchored keep the rule in the zone, and their versions keep spending the anchor.

## Verify
- A new withdrawal's attempt payload has `"anchor_rule": true` and its deepest input first.
- In each guard database: `SELECT intent_id, anchor FROM signed_intents ORDER BY created_at DESC LIMIT 5;` shows the anchor.
