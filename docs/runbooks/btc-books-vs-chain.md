# Runbook: Bitcoin books vs chain

**Rule: an output the books hold and the chain does not is quarantined, never spent, until an admin resolves it.**

## Why
The core keeps its own table of Bitcoin outputs (`btc_utxos`). Builders pick inputs from it. If an output in the table is no longer on the chain, any transaction that spends it is invalid. This happens when a leaked hot key spends our coins, or when a row was written for an output that never confirmed. The node then refuses the payment, and before this rule the withdrawal was parked as a possible key compromise.

Two checks find such an output:

- **The pre-sign check** runs in the worker, on every input of every build, before anything is signed. It quarantines at once (source `presign`).
- **Reconcile** runs in the core every 5 minutes and on `GET /v2/reconcile`. It compares the whole table with the chain. An **available** row that is gone with no transaction of ours spending it, and seen so in **two consistent reads in a row**, is quarantined (source `reconcile`). One read is not enough, because a row is gone for a moment between our transaction confirming and Settle recording it. A reserved row is never quarantined here: it belongs to a live workflow, and the pre-sign check and that workflow's own outcome handle it.

A quarantined row has status `quarantined`, owner kind `quarantine`, and as owner id its record in `btc_books_chain_diffs`. No builder selects it. Its value stays booked, so Reconcile keeps reporting it until it is resolved.

## What you see
- The alert **QVBtcBooksChainRowGone** (page), or **QVBtcBooksChainDiff** (ticket) for the other kinds.
- In the core log (Reconcile) or the worker log (pre-sign): `ALERT: BTC books vs chain drift: <txid:vout> (...)`, once per output.
- Metrics on the core's metrics port:
  - `qv_btc_books_chain_diffs{chain,kind}`: differences at the last consistent read.
  - `qv_btc_books_chain_diff_runs{chain,kind}`: how many consistent reads in a row had that kind.
- A drain's state text says `N coins quarantined as books vs chain drift`. A generation does not retire while it holds a quarantined output.

| Kind | Meaning | Quarantined? |
|---|---|---|
| `row_gone_no_attempt` | a row the chain does not have unspent, and no transaction of ours spends it | available rows, after two reads |
| `row_gone_own_attempt` | a row the chain does not have unspent, spent by an attempt of ours that has not confirmed | no: Settle records it |
| `value_mismatch` | the row and the chain disagree on the value | no |
| `hot_output_not_in_books` | an unspent output on a hot address that the table does not hold | no |
| `deposit_output_unexplained` | an unspent output on a deposit address that no deposit of ours explains | no |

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
   - `restore` asks the node again (`gettxout`, the mempool included) and refuses with 409 if the chain does not have the output. Otherwise the row is available again, or held again for the cancelled batch it was held for.
   - Both are idempotent: the same call again answers 200 with `"changed": false` and writes nothing.
4. **The ledger is not changed by a resolve.** After `spent`, the hot wallet's ledger balance is higher than the chain's by the output's value, and Reconcile's hot check reports it. Book the loss through the incident process. No tool does this.

## Parked resend members
When the output a cancelled batch's resend must spend is quarantined, the batch's members are parked ("the cancelled batch may have been paid after all"). A resolve does not resume them. For each parked member:
- Check on the chain whether the cancelled batch's transaction paid it.
  - **Paid:** fail the withdrawal as paid (incident process).
  - **Not paid, and the output was restored:** resume the member. It is paid from the restored hold.
  - **Not paid, and the output was resolved spent:** a resume would park the member again, because it still names the cancelled batch. Void the withdrawal and request it again.

## Verify
- `qv_btc_books_chain_diffs{kind="row_gone_no_attempt"}` is 0 after the next Reconcile, and the alert has cleared.
- `SELECT count(*) FROM btc_utxos WHERE status = 'quarantined'` is 0, or lists only outputs still under investigation.
