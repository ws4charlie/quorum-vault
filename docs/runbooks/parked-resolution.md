# Parked resolution: cancel a parked payment

A **parked** owner (a withdrawal, a batch, a sweep, a hot-to-cold move, a consolidation, a drain or a rebalance whose reason starts with `parked:`) has stopped on purpose: its workflow ended, the customer's hold and what the chain reserved for it stay, and nothing acts on it until a person does. This runbook is the way out for the parked reasons that a **cancel** resolves. It needs the core's `parked_resolution` flag (off by default).

## Alerts

- `QVParkedOwner`: an owner has been parked for over an hour (ticket) or a day (page). `qv_parked_owners{chain,kind,reason_class}` says which kind and why; the core log has the `ALERT: parked for an operator` line with the owner and the reason.
- `QVOwnerStalled`: an owner signing or broadcast has not moved for 6 hours and is not parked. Check that its workflow runs (Temporal, workflow id = the owner's id).
- `qv_btc_reserved_outputs_of_parked{kind}`: Bitcoin outputs reserved to a parked owner, restored ones included. A cancel frees them at its settle.

## Which reasons a cancel resolves

| Reason (the text after `parked: `) | Action |
|---|---|
| `the replacement of an input spent by a transaction we did not make was refused by the zone: ...` (Bitcoin, the keyset rule; also on a whole batch) | cancel here |
| `a cancel is needed and cannot be built: ...` | fix the cause first (usually fee caps too low for the cancel), then cancel here; if it still cannot be built, the resolution ends refused and you may propose again |
| a batch member (a withdrawal in the batch queue, any reason) | `not resolvable here: use reject`: `POST /v2/withdrawals/{id}/rejections`. For a member resent from a cancelled batch, the reject route first proves from the chain that the batch paid nobody ([books vs chain](btc-books-vs-chain.md)) |
| `the zone has refused fee caps ...` | not a cancel: apply the fee-cap change to the core and the zone ([fee caps](btc-fee-caps.md)) |
| no cancel and not clean, the gateway refused the cancel, nonce consumed, foreign spend, books vs chain drift (and row 1 when the input is already spent at depth) | **abandon** (below): only with a transaction S, named on the chain, that consumed what every version of the payment needs |

Any other reason answers `not resolvable: <reason>`.

## Steps

1. **Propose** (an admin, with a passkey step-up):
   ```
   POST /v2/parked/{owner_kind}/{id}/cancel      {"note": "what was fixed, or the incident"}
   ```
   `owner_kind` is one of `withdrawal`, `batch`, `sweep`, `to-cold`, `consolidate`, `drain`, `rebalance`. The core builds the change (`parked_release`) from its own records: the owner, the chain, the action, the parked reason as it is now, and the owner's tracks. The answer names the change.
2. **Approve**: two people other than the requester approve the change (`POST /v2/changes/{id}/approvals`), within 24 hours.
3. **The zone verifies** the approvals at the signature level against its own operators and signs its verdict (`qv-parked-verdict-v1`). A refusal or no verdict within the window cancels the change.
4. **The core applies** it (within about 15 seconds): the owner's reason becomes `parked: resolving <change id>` and the `ParkedResolve` workflow (`parked-resolve:<change id>`) starts. If the owner's reason changed since the proposal, the change is cancelled (`parked_snapshot_changed`): propose again.
5. **The workflow** cancels the owner on its cancel track and releases it only once the cancel settled:
   - our cancel settled: the owner is released as its own workflow would have released it (a withdrawal voided with its hold released, a move settled as failed, a batch's members back to `approved` with `resend_of`). The resolution ends `settled`;
   - a version of the owner's own send settled first: it settles as paid through its normal path and the hold is captured, not voided. The resolution ends `settled_as_paid`;
   - **every start of the workflow makes one real try** of the cancel, whatever an earlier attempt was refused for: if the cancel track already has jobs, the core follows a signed attempt, waits for one still with the gateway, or enqueues the same transaction again (no higher fee; the normal bump raises it once it is signed) under a new intent when nothing got past the gateway (case a), or under the intent that holds the zone's claims (case b). On EVM a nonce already handed to the drain is "nothing to free" instead;
   - the cancel is refused **as expired while the successor is not active** (`keyset_state: ... and the intent has expired`, from the gateway or from a cosigner), or its signing failed twice: the resolution **renews** it by itself and keeps going (every 5 minutes). It never ends at the not_after: a cancel's not_after only bounds how long a guard waits while the successor is not active there. To unblock it, **activate the successor in the gateway and every cosigner**; the next renewal then signs. The worker logs `parked resolution: the cancel was refused, renewing` with the reason;
   - the automatic renewal stops **72 hours after the resolution started**: the resolution ends `expired` (never while a job is being signed, and a fully signed cancel is still followed), and the owner goes back to its parked reason with `[resolution <id> expired: the successor was not active for 72 h: <last refusal>]`. **Activate the successor in the gateway and every cosigner, then propose again**: the new resolution makes a real try at once and has its own 72 hours;
   - any other refusal ends the resolution `refused` (renewing by itself would only repeat it): another `keyset_state` (`claimed by a drain`, `retired`, no successor named), the shape (`tx_mismatch`), the claims (`replay_cancel_claims`, `replay_intent_conflict`, ... ; for example a cosigner that has neither the mark nor the claims), the policy (`policy_*`), and any refusal of a Solana cancel. So is a cancel that cannot be built, or that stops where the owner would have parked. With several inputs, a renewal by itself needs every refused input to be the lag. The owner goes back to its parked reason with `[resolution <id> refused: <why>]` appended. **Fix the cause** (for example apply the keyset changes to that cosigner) **and propose again**: the new resolution's start makes the real try above;
   - a batch with nothing signed is discarded at once (its members back in the queue), as `POST /v2/batches/{id}/cancel` does.

   The audit log has `parked.resolution_started` and `parked.resolution_ended` for the owner. A worker that died in between is picked up by the core's sweep, which restarts the workflow for every open resolution.

## Abandon: the payment can never happen

Use abandon only when a cancel cannot free anything because a transaction **S** already consumed what every version of the payment (its send, every cancel, CPFP and claim-release attempt) needs: on Bitcoin an input common to all of them, spent at depth. If that input is still unspent the route answers `not abandon: ... propose a cancel`.

1. **Propose**: `POST /v2/parked/{owner_kind}/{id}/abandon {"note": "...", "incident": "INC-..."}`. The core finds S and puts the proof in the change (`proof.spender`, `proof.block`, `proof.height`, `proof.consumed`, and `proof.spender_owner` when S is another owner's transaction of ours). `incident` (128 characters) is required when S is of no owner of ours: the input is then a loss, written off later with VW1.
   - `503 chain_unavailable` with `from`: the node could not answer, or the scan stopped at a bound (144 blocks without a hint). Call again with `"from": <from>`, or give the hint `"spender": "<txid>", "block": "<hash>"` (checked by the same rules, never trusted alone).
   - Solana: the proof walks the last 5000 transactions of the nonce account; an S older than that is refused (409), and a hint does not extend the walk. Looking up an older S is not built.
   - `409 not yet`: S is below the safe depth, or a job of the owner is still with the gateway. Wait.
   - `409 ours: settle as <txid> (attempt <id>)`: S is the owner's **own** transaction. See below.
2. **Approvers check S on an independent node** before approving: that `proof.spender` is in `proof.block` at `proof.height`, spends `proof.consumed`, and is not one of ours unless `proof.spender_owner` says so. The zone verifies the approvals as for a cancel.
   - EVM: S is the transaction from the owner's address at its nonce, or a type-4 transaction carrying an authorization of that address at that nonce (`proof.by = authorization`). "nonce n passed in block b with no transaction of the sender" (for example a CREATE by delegated code) is refused: a person must look. A pruned node cannot answer (503).
   - Solana: S is the durable-nonce transaction on the owner's value (it signed the value and advances the account), succeeded or failed. A value moved by a transaction that did not sign it is refused naming that transaction. This includes a successful advance or withdraw of the account in an ordinary transaction (the drain's withdrawal of the nonce account is one): see "not provable" below.
   - EVM safe depth: S must have the chain's `confirmations` blocks on top (the same setting as everywhere else). On Base, blocks come every 200 ms, so 300 blocks is about 60 s. Never set it to a few seconds' worth of blocks.
   - A batch: every member is voided and the batch row ends `abandoned` in one transaction; a member resent from an earlier cancelled batch needs that batch proven gone ([books vs chain](btc-books-vs-chain.md)), else the release waits or ends refused naming the member and the batch.
3. **Apply** checks the proof again (a node down changes nothing; a reorg or a mined version of ours cancels the change). The workflow checks it a **third** time right before the release, then in one transaction: every input of every version is closed (spent by S or another foreign transaction at depth: quarantined with a books-vs-chain record of source `abandon`; spent by another owner of ours: spent; unspent: held as `claimed/<intent>`; never available), the owner ends failed (a withdrawal's hold voided back to the customer), and the resolution ends `abandoned`. An input spent below depth, or a node down, waits. On EVM the nonce allocation becomes `abandoned` (used, never handed out again); on Solana the allocation becomes `abandoned` and the nonce account is free for the next payment. `qv_parked_resolutions{status="abandoned"}` counts them.

**`ours: settle as <txid>`** (refusal at the route, `change.cancelled` at apply, or the resolution `refused`, each with an `ALERT parked abandon: the spender is the owner's own transaction` line): S is a version of this owner (its send, a cancel, `R` or `K'`), but its normal settle path did not settle it (for example its attempt row is gone, or it is an `R`/`K'`, which have no attempt row). Never abandon it. Restore the owner's attempt record for that transaction so its normal settle path books it, or escalate; no money is released meanwhile.

**`not provable` (Solana)** (refusal at the route with no change made, or the resolution `refused`, each with an `ALERT parked abandon: not provable` line naming the account, the value and the transactions): the owner's nonce value was advanced or withdrawn by an ordinary transaction that did not sign it, and no durable-nonce transaction on the value exists. Which value that transaction consumed cannot be proven, so nothing is released and nothing is voided. **This payment stays parked: there is no product exit for it.** Check who used the nonce authority (the hot key) to send that transaction: a transaction of the nonce authority this system did not make is a possible key compromise ([stolen-hot-key.md](stolen-hot-key.md)). Resolving the payment then needs a reviewed decision outside this command. The refusal never makes a change, so a later proposal (with new evidence) is possible.

**Coverage and rollout.** There is no full end-to-end test of abandon on Bitcoin or Solana: the e2e stack's MPC hot key signs only what the signing zone allows, so S cannot be produced there. What covers those chains: the provers against a real node (bitcoind regtest, solana-test-validator) through propose, apply and release with a test-held key and no zone (`TestParkedAbandonBTCNode`, `TestParkedAbandonSOLNode`), the zone's decider for the release cancels (`TestParkedAbandonReleaseUnderACompromisedGeneration`), and the DB tests. EVM has a full e2e (`TestParkedAbandonEVM`). `parked_resolution` stays **off by default**; turning it on for a Bitcoin or Solana deployment is the human owner's decision.

## Turning it off

With `parked_resolution` off the core refuses new proposals and applies nothing, but it still drives every open resolution to its end (the sweep keeps starting `ParkedResolve`). **Never clear `failure_reason` (or a batch's `reason`) by hand while it says `parked: resolving <change>`**: the resolution would lose its owner, and a cancel in flight may still settle.

## Rollout

The migration (0065), then the zone (gateway with its verdict key: it verifies `btc_writeoff` and `parked_release` with the same key), then the core with `"parked_resolution": true` (it needs `writeoff_verdict_keys`). Reconcile checks every resolution's verdict on every run (`parked_verdicts`).
