# Runbook: Bitcoin books vs chain

**Rule: an output the books hold and the chain does not is quarantined, never spent, until an admin resolves it.**

## Why
The core keeps its own table of Bitcoin outputs (`btc_utxos`). Builders pick inputs from it. If an output in the table is no longer on the chain, any transaction that spends it is invalid. This happens when a leaked hot key spends our coins, or when a row was written for an output that never confirmed. The node then refuses the payment, and before this rule the withdrawal was parked as a possible key compromise.

Two checks find such an output:

- **The pre-sign check** runs in the worker, on every input of every build, before anything is signed. It quarantines at once (source `presign`).
- **Reconcile** runs in the core on its own timer (`reconcile.interval`, default `5m`; runs never overlap: a replica that finds a run in progress skips its turn) and on `GET /v2/reconcile`. It compares the whole table with the chain. An **available** row that is gone with no signed transaction of ours spending it is quarantined (source `reconcile`) when:
  - it is seen so in **two consistent reads in a row**; and
  - the streak is at least `reconcile.books_chain.min_gap` old (default: the interval), or a new block came between.

  One read is not enough: a row is gone for a moment between our transaction confirming and Settle recording it. Two reads back to back (the timer and a `GET`) are not enough either.

  A reserved row is never quarantined here: it belongs to a live workflow, and the pre-sign check and that workflow's own outcome handle it.

Two guards stop a node that is wrong from quarantining good outputs:
- **The node is behind the books.** If the node's height is below what the deposit scan has already read, or below the block of a settled transaction of ours (Settle records that block; its change is in the books before the scan reaches it): a node restored from an old snapshot, or stuck, Reconcile records nothing and the core log says `ALERT: BTC books vs chain: the node is behind the books`. The last-read metric goes stale.
- **The cap.** A run that would quarantine more than `reconcile.books_chain.max_quarantine_per_run` outputs (default 5) quarantines none and ALERTs once with the list. Check the node first, then each output.

A quarantined row has status `quarantined`, owner kind `quarantine`, and as owner id its record in `btc_books_chain_diffs`. No builder selects it. Its value stays booked, so Reconcile keeps reporting it until it is resolved.

## What you see
- The alerts:
  - **QVBtcBooksChainRowGone** (page): a row gone, no attempt of ours.
  - **QVBtcBooksChainQuarantinedOnChain** (ticket): a quarantined output is unspent in a block.
  - **QVBtcBooksChainDiff** (ticket): the other kinds.
  - **QVBtcBooksChainStale** (page): no consistent read for 20 minutes on any core replica (the freshest read counts: a replica that keeps finding a run in progress does not page).
- In the core log (Reconcile) or the worker log (pre-sign): `ALERT: BTC books vs chain drift: <txid:vout> (...)`, once per output.
- Metrics on the core's metrics port:
  - `qv_btc_books_chain_diffs{chain,kind}`: differences at the last consistent read.
  - `qv_btc_books_chain_diff_runs{chain,kind}`: how many consistent reads in a row had that kind.
  - `qv_btc_books_chain_last_read_timestamp_seconds{chain}`: the last consistent read of that replica (0 until its first).
- A drain's state text says `N coins quarantined as books vs chain drift`. A generation does not retire while it holds a quarantined output.

| Kind | Meaning | Quarantined? |
|---|---|---|
| `row_gone_no_attempt` | a row the chain does not have unspent, and no transaction of ours spends it | available rows, after two reads |
| `row_gone_own_attempt` | a row the chain does not have unspent, spent by an attempt of ours that has not confirmed | no: Settle records it |
| `value_mismatch` | the row and the chain disagree on the value | no |
| `hot_output_not_in_books` | an unspent output on a hot address that the table does not hold | no |
| `deposit_output_unexplained` | an unspent output on a deposit address that no deposit of ours explains | no |
| `quarantined_on_chain` | a quarantined row whose output is unspent in a block (a check against a node that was behind, a reorg) | already: verify and restore it |

The pre-sign check writes kinds `presign_spent` and `presign_missing` into the record. They count as `row_gone_no_attempt` in the metric.

## Fix
1. List the open records:
   ```sql
   SELECT outpoint, kind, source, found_by, held_for_resend, first_seen_at, quarantined_at, detail
   FROM btc_books_chain_diffs WHERE status = 'quarantined' ORDER BY quarantined_at;
   ```
2. For each output, look it up on an explorer or the node (`gettxout <txid> <vout> true`, `getrawtransaction <txid> true`):
   - **Spent by a transaction we did not make:** treat the hot key as leaked ([stolen hot key](stolen-hot-key.md)). Then resolve it as spent.
   - **Unspent after all** (a reorg, a node that was behind): restore it.
3. An admin resolves each output with a fresh passkey login. Every resolve is audited (`btc_output.resolved`: who, when, reason, the row before and after, the record):
   ```
   POST /v2/btc/utxos/<txid>:<vout>/resolve   {"action": "spent",   "reason": "spent by <txid> outside the system"}
   POST /v2/btc/utxos/<txid>:<vout>/resolve   {"action": "restore", "reason": "back on chain after the reorg at <height>"}
   ```
   - `spent` marks the row spent and closes the record.
   - `restore` asks the node again (`gettxout`, the mempool included). It refuses with 409 if the chain does not have the output unspent in a block: an output only in the mempool is refused too. Otherwise the row is available again, or held again for the cancelled batch it was held for. A batch hold given back this way is released again once every member of that batch has ended (paid or voided; not parked).
   - Both are idempotent: the same call again answers 200 with `"changed": false` and writes nothing.
4. **The ledger is not changed by a resolve.** After `spent`, the ledger still holds the output's value in the account that held it, so Reconcile lists the record under `awaiting_writeoff` and is not Clean. Write the loss off (next section).

## Write the loss off
A write-off books the loss of a resolved spent output against the account that held it. It never touches customer accounts: the operator makes customers whole, not the books.
```
Transfer  From: loss:<chain>:<asset>   To: hot:<partition> | cold:<partition> | dep:<chain>:<asset>
          Amount: the output's value   Request ID: writeoff:<record id>
```
`hot:`, `cold:` and `dep:` carry minus what the chain holds. The Transfer raises the holding account by the lost value, back to what the chain holds. `loss:<chain>:<asset>` (kind `loss`) is the running total of operator losses. Putting operator money back is a separate `opfund` booking.

Worked example: hot partition p0 holds 1.00000000 BTC on chain, including a 0.10000000 output spent outside the system.

| Account | Before | Transfer loss → hot 0.1 | After |
|---|---|---|---|
| `hot:p0` | −1.00000000 (mirrors 1.0 on chain) | +0.10000000 | −0.90000000 (mirrors 0.9 on chain) |
| `loss:btc:BTC` | 0 | −0.10000000 | −0.10000000 (operator loss to date) |
| Sum of the transfer | | 0 | |

After it, `hot` compares 0.9 with the 0.9 on chain, and `hot_outputs` compares 0.9 with the table, which no longer has the 0.1 row: both are green.

Until the write-off is applied, Reconcile takes the value of each resolved spent output out of the ledger side of its own pair only (`hot`/`hot_outputs` of its partition, `cold`/`cold_outputs` of its cold address, or `deposit_addresses`/`deposit_outputs`). Those checks then show any other difference, and `awaiting_writeoff` names the records. The metric `qv_btc_writeoff_pending{chain}` (and `qv_btc_writeoff_pending_sats{chain}`) counts them; **QVBtcWriteoffPending** opens a ticket when it stays above 0 for 24 hours.

Steps:
1. **Request.** An admin, with a fresh passkey login, gives the record id (`btc_books_chain_diffs.id`, `bcd-...`), a reason and the incident:
   ```
   POST /v2/btc/writeoffs   Idempotency-Key: <unique>
   {"record": "bcd-...", "reason": "spent by <txid> outside the system", "incident": "INC-123"}
   ```
   The core builds the change from its own tables (chain, outpoint, value, partition, account) and answers with the change id (kind `btc_writeoff`). It refuses with 409 a record that is not resolved spent, whose row is not spent, that is already written off, or that has a write-off awaiting approval.
2. **Approve.** Two other people (more if the strictest withdrawal tier needs more) approve the change with their passkeys, in the console's approvals or with `qv-approve approve-change <change id>`. Both show the outpoint, value, account, incident and reason. The requester's approval is refused, and a second approval by the same person replaces their first.
   - **Write-off approvers must also be zone operators**: listed in the signing zone's `operators` section (the gateway's config) with their identity (the identity provider's `sub`) and the same passkey, for the console's RP ID and origin. The core counts people; the zone counts signatures, and refuses the whole change for an approver it does not know.
3. **Zone verification.** The signing zone's gateway checks the approvals at the signature level, independently of the core (the check of a `gate_setting` change): each passkey assertion answers the change's hash with the console's origin and RP ID and user verification, at least two distinct zone operators, none of them the requester, a retired operator only for write-offs created at or before its `retired_after.writeoff` (unix seconds), and only while the zone's own clock is not past it either. **Once the zone's clock passes that bound, the retired operator never counts again**: an approved write-off still awaiting verification with that approver is refused (or, with two other operators' approvals, verified without it). Request again and have current operators approve. It records its verdict in its own audit chain (`writeoff.verified` with the change hash and the operators counted, or `writeoff.refused` with the reason) and marks the change. A verdict is recorded once: when the mark fails (the business database is away), the next rounds mark again with the recorded time and the recorded operators, without a new record or a recount. A refusal because the approval window ended is cancelled as `writeoff_unverified_expired`. Nothing is booked before a verdict that verified.
   - **Signed verdict.** The zone signs every verdict with its own Ed25519 verdict key (`writeoff_verdict_key` in the gateway config: a kid and a key file, used for nothing else): the org, change id, change hash, verified or refused, the counted operators' identities and its verify time, under the prefix `qv-writeoff-verdict-v1`. The core holds the public keys as `writeoff_verdict_keys` (`[{kid, public_key}]`) and refuses write-off requests without them (503 `writeoff_verdict_keys_off`). It checks the signature under the change's row lock before it books, and again on every Reconcile run. The verdict key file must have no world bit and no group write bit, or the gateway does not start. 0600 and 0400 pass. So do 0440 and 0640: group read is allowed on purpose, because the chart mounts the Secret 0440 for the pod's fsGroup (as it does the HSM PIN file). Keep the group to the gateway's own pod.
   - **Reconcile, from what is booked.** Check `writeoff_verdicts` walks `btc_writeoffs`, not the change list: each row's change must be an applied `btc_writeoff` whose payload says the row's chain, record, outpoint, value and account, its ledger transaction `writeoff:<record>` must move exactly that value from `loss:<chain>:<asset>` to that account, and its verdict must verify. Check `loss_account` compares the loss account (its posted balance and the sum of its entries) with minus the sum of the rows that passed, and names every ledger transaction on it without such a row. Either red pages (**QVBtcWriteoffVerdictInvalid**). The database refuses a row whose change is not an approved `btc_writeoff` the zone verified, whose payload differs, or whose ledger transaction does not match (trigger `btc_writeoffs_insert_guard`). It also refuses a row whose record is no longer resolved spent, or whose change the zone verified after the approval window (0063). So a red `loss_account` with a stray `writeoff:*` transaction means something posted to the loss account without the write-off flow. Treat it as an incident, as for an invalid verdict.
   - **What protects the zone's marks.** The trigger on `change_requests` accepts the markers and the verdict columns only while the session setting `qv.zone_writeoff_mark` names the change, but any role can set that setting. The protection is the grants: qv_core may update only `status`, `approvals` and `updated_at` (0049), and only qv_gateway may execute `zone_writeoff_mark`. Never grant table-wide UPDATE on `change_requests`.
   - **A verdict that does not verify** (no signature, a forged one, an unknown kid, or a field changed since the zone signed) books nothing, logs `ALERT btc write-off: the zone verdict does not verify`, turns Reconcile red and pages (**QVBtcWriteoffVerdictInvalid**, `qv_btc_writeoff_verdict_invalid`). Someone wrote to the business database without the zone's key: treat it as an incident. An approved change with such a verdict is cancelled at its expiry (reason `writeoff_verdict_invalid`).
   - **Key fingerprints.** At start the core logs each verdict key (`zone verdict key`, kid and fingerprint) and exports `qv_writeoff_verdict_key_info{kid,fingerprint}`. **A fingerprint that changes for the same kid means the key was swapped**: find out who changed the config before you trust it. To rotate: add the new `{kid, public_key}` to the core, switch the gateway to the new key, and keep the old kid listed while any applied write-off is signed under it (Reconcile checks them all).
   - **Refused:** the next Reconcile tick cancels the change (audit `change.cancelled`, reason `writeoff_zone_refused`, the zone's reason in `detail`, e.g. `approver <sub> not a zone operator`). Fix the cause (enrol the approver as a zone operator, or have someone who is approve), then request again.
   - **No verdict:** the zone is down, or runs without an `operators` section or a `change_org`. `awaiting_writeoff` says `awaiting zone verification`, and **QVBtcWriteoffUnverified** opens a ticket after an hour (`qv_btc_writeoff_unverified_seconds`). Check the gateway's log for the write-off verifier. A change with no verdict by its expiry is cancelled (reason `writeoff_unverified_expired`); request again.
4. **Apply.** The Bitcoin core's Reconcile timer applies a verified write-off at its next tick, never at the approval. This is why a request is refused (503 `reconcile_timer_off`) while `reconcile.interval` is `off`.
   - The apply reads the zone's verdict again under the change's row lock, then checks again everything the approvers saw, against what the core would build now: the record is resolved spent, the row is spent with the same outpoint, value, holding, partition and address, the asset is the chain's native asset, the account is the output's holding account, `requested_by` is the requester, and no write-off exists.
   - If the check passes, one transaction posts the Transfer, records it in `btc_writeoffs`, marks the change applied, and audits `btc_output.written_off` (with `zone_verified_at`).
   - If the check fails, the change is cancelled with the reason (audit `change.cancelled`, reason `writeoff_recheck_failed`, the mismatch in `detail`) and nothing is booked. Find out why, then request again if the loss still stands.
   - **Any other apply error** (a ledger account missing, a ledger refusal, the database) leaves the change approved, logs the error on the core (`reconcile timer: applying approved btc write-offs failed`), and is retried on every Reconcile tick. Nothing is booked meanwhile, so the record stays under `awaiting_writeoff` and **QVBtcWriteoffPending** opens its ticket after 24 hours. Fix the cause from the core's log; the next tick applies it.
5. **Check.** The next Reconcile no longer lists the record under `awaiting_writeoff`; with nothing else open it is Clean.

A quarantined output that a transaction of ours spends after all (it confirms and is settled) is marked spent, and its record closes by itself (resolution `settled`, by `settle`).

## Parked resend members
Members of a cancelled batch may only be paid by spending the output of that batch's cancel, which is held for them. When no output is held any more, they are parked ("no output is held for the resend of a cancelled batch"). The reason names the output and says what became of it:
- `held output <txid>:<vout> quarantined as books vs chain drift (record <id>)`, with `, resolved spent` once the record is closed that way: the chain does not have it.
- `its cancel's output <txid>:<vout> is not held for it any more (now ...)`: the hold ended normally. It was released while every member was parked, or a batch that paid the other members spent it, and this member was resumed afterwards.

A resolve does not resume parked members. For each one:
- Check on the chain whether the cancelled batch's transaction paid it.
  - **Paid:** fail the withdrawal as paid (incident process).
  - **Not paid, and the output was restored:** resume the member. It is paid from the restored hold.
  - **Not paid, and the output was resolved spent, or the hold was released or spent without drift:** a resume would park the member again, because it still names the cancelled batch. Void the withdrawal with the reject route (`POST /v2/withdrawals/{id}/rejections`), then request it again. The route checks the chain itself before it voids a withdrawal resent from a cancelled batch, and it does so for every cancelled batch the withdrawal was in. It voids only when that batch's cancel is in the best chain at the crediting depth (`confirmations`, default 6) and spends an input in common with every version of the batch. Otherwise it refuses with 409, naming the batch and why; if a version of the batch is in the chain, the refusal names its txid (see btc-deep-reorg.md). When the node cannot answer it refuses with 503. A refusal records nothing and keeps the hold.

## Rolling deploy from the version before VB2
A worker of the old version quarantines with owner `claimed` and an owner id `drift:...` even after migration 0058 ran. The new code takes such a row as quarantined (the pre-sign check holds it, the drain note counts it), and every Reconcile run moves it over to `quarantined` with a record (source `migration`). Nothing needs to be done by hand.

## Verify
- `qv_btc_books_chain_diffs{kind="row_gone_no_attempt"}` is 0 after the next Reconcile, and the alert has cleared.
- `qv_btc_writeoff_pending` is 0: every output resolved spent is written off (`SELECT * FROM btc_writeoffs ORDER BY applied_at DESC`).
- `SELECT count(*) FROM btc_utxos WHERE status = 'quarantined'` is 0, or lists only outputs still under investigation.
