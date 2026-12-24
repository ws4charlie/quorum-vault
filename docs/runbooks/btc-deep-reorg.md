# Runbook: Bitcoin deep reorg

**Rule: what the books took from blocks the chain no longer has is undone only by the rollback, applied by an admin after a dry run.**

## Why
The books take two things from blocks:

- **Credits.** The scanner credits a deposit (or the operator's own funding of a hot or cold address) at `confirmations` (default 6).
- **Settles.** A transaction of ours settles at `spend_confirmations` (default 2): its inputs become spent and its change becomes an available output. Settle records the block by height and hash (`btc_attempts.settled_height`, `settled_block_hash`).

A reorganization deeper than that leaves the books holding credits and outputs the chain does not have:

- **Deeper than the scan depth:** the scanner finds the block it ended on gone, stops (a row in `scan_halts`) and credits nothing more. Nothing is reversed on its own.
- **Deeper than the settle depth only** (3 to 5 blocks): the scanner does not stop, but a settle of ours may be in an orphaned block. Reconcile shows it ([books vs chain](btc-books-vs-chain.md)).

## What you see
- In the worker log: `ALERT: scanning is halted and credits are kept`. Reconcile's `scan_caught_up` check fails (the cursor does not move).
- Reconcile differences and quarantines for outputs of the orphaned blocks ([books vs chain](btc-books-vs-chain.md)).
- After a rollback, in the core log: `ALERT: BTC reorg rollback: a person must look: ...`, one line per flagged item.
- Later, in the worker log: `ALERT: BTC reorg loss incident: ...` if a rolled-back transaction of ours can no longer confirm.

## Fix
1. **Check the node first.** Compare its tip with a second node or an explorer. A node on a minority fork, or one restored from an old snapshot, is fixed, never rolled back to. The rollback trusts the node.
2. **Dry run.** An admin with a fresh passkey login:
   ```
   POST /v2/btc/reorg/rollback   {}
   ```
   It changes nothing and answers the plan:

   | Field | Meaning |
   |---|---|
   | `fork_height`, `fork_hash` | the highest block the scanner read that the node still has |
   | `top_height`, `depth` | the highest block the scanner read, and how many are orphaned |
   | `cursor_from`, `cursor_to` | the scan restarts at `fork_height + 1` |
   | `halt` | the halt it clears |
   | `settles` | settles of ours above the fork whose block is gone: `rolled_back` (in no block now) or `moved` (mined again in the new chain: only its block changes) |
   | `deposits`, `fundings` | credits from orphaned blocks: `reversed`, `kept` or `flagged` |
   | `withdrawals_reconfirming` | withdrawals that stay completed to the customer, flagged until their transaction is in a block again |
   | `flags` | what a person must look at (step 5) |

   It refuses with 409 when the fork is more than `reconcile.books_chain.reorg_max_depth` blocks (default 100) below the highest scanned block. A reorg that deep is an incident of its own: stop, and escalate.
3. **Apply** the plan you read, naming its fork height:
   ```
   POST /v2/btc/reorg/rollback   {"apply": true, "fork_height": <fork_height>, "reason": "reorg of <depth> at <height>, node checked against <source>"}
   ```
   If the fork moved since the dry run, it refuses with 409: dry run again. A second apply finds nothing to do and changes nothing. Each apply is audited (`btc_reorg.rolled_back`: who, reason, the plan) and kept in `btc_reorg_rollbacks`.
4. **What it did:**
   - **Settles rolled back:** the outputs Settle recorded leave the books (a quarantined one too: its diff record closes as `rolled_back`). The inputs are reserved again for their owner. The attempt is marked `reconfirming`. An output that a later rolled-back settle of ours spends stays reserved for that spender.
   - **The worker re-drives them** at every scan pass: it sends the stored raw transaction again and settles it once it is in a block again (`reconfirmed`). The ledger is not touched: the withdrawal was booked once, and the same transaction pays the same fee. The flag `reorged_reconfirming` on the withdrawal clears then (event `withdrawal.reconfirmed`).
   - **Credits reversed:** the ledger gets a reversal transaction (`reorg-reverse:<rollback>:<credit>`). Nothing is deleted. The deposit row stays with status `reorged`, and its dedup key is freed. The output leaves the books. If the rescan finds the same output in the new chain, it books it again under the next generation of its id (`dep:<key>~r1`). Each reversal is a row in `reorg_reversals`.
   - **The scan restarts:** the orphaned blocks and deferred deposits above the fork are forgotten, the cursor goes back to the fork, and the halt is cleared.
5. **Flags.** The rollback leaves each of these as it is:
   - **A credit whose output is in use** (reserved or spent by something the rollback does not re-drive): the money may be gone. Find the transaction that spends it, then decide as for a theft ([stolen hot key](stolen-hot-key.md)) or a payment that needs reversing.
   - **A credit the balance no longer covers** (the customer spent or withdrew it): the credit stands. Book the loss through the incident process.
   - **An output or input of a settle in use elsewhere:** check it on the node, then resolve it ([books vs chain](btc-books-vs-chain.md)).
   - **A settle found by height alone** (settled before migration 0059 recorded hashes): check on the node that its transaction is in no block of the new chain.
6. **Loss incident.** `ALERT: BTC reorg loss incident` means a rolled-back transaction of ours cannot confirm: an input of it was spent by another transaction in the new chain, or never came back. The attempt is marked `double_spent`, audited (`btc_reorg.double_spent`), and nothing more happens. The withdrawal stays completed to the customer with its flag. Treat it as an incident: find who spent the input, and recover or write off through the incident process.

## Limits
- **Outputs recorded before migration 0059** have no block height, so the rollback cannot find a funding from an orphaned block among them. Reconcile still reports them. To list the candidates:
  ```sql
  SELECT id, metadata FROM ledger_txns WHERE id LIKE 'hot-fund:%' OR id LIKE 'cold-fund:%' ORDER BY created_at DESC;
  ```
- **Settles recorded before migration 0058** have no height either, and the rollback does not see them.
- A deposit or a funding of the same output in the new chain, but in another block, is credited again by the rescan. Its old credit is reversed. Nothing is counted twice.

## Verify
- `SELECT * FROM scan_halts` is empty, and `SELECT next_height FROM chain_cursors` moves past the old top.
- `SELECT owner_kind, owner_id, txid, reorg_state FROM btc_attempts WHERE reorg_state IN ('reconfirming', 'double_spent')` lists nothing, or only incidents under investigation.
- `SELECT id FROM withdrawals WHERE reorged_at IS NOT NULL` is empty.
- Reconcile is clean: `qv_btc_books_chain_diffs` is 0 for every kind.
