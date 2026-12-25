# Runbook: the zone chain check (Bitcoin)

**Rule: each signing party asks its own bitcoind about an outpoint before it claims it for the first time. Each party is `off` (default), `observe` or `enforce`, by its own config.**

## What it is
Before a signing party (gateway, cosigner-b, cosigner-c) claims a Bitcoin outpoint for the first time, it calls `gettxout(txid, vout, include_mempool=false)` on its own node and checks four things:
- the output exists, unspent, in a block;
- its value equals the value the job pins;
- its script is the script of the pinned key path;
- it has enough confirmations: `anchor_min_conf` (N) for the anchor input, `input_min_conf` (M, default 1) for every other input.

The change of the party's own signed CPFP parent is exempt (`exempt`): that parent is not in a block yet, and the zone signed the transaction that creates it (`signed_parents`).

Double-pay safety does not depend on this check: the claims stop a double spend, and a wrong value pin only makes an invalid signature (segwit commits the input amounts). The check is defense in depth. It keeps claims off outpoints that do not exist and gives a clear refusal reason. Design: VB §2.

The cold party stays offline and has no check.

## Which inputs are checked
Only a **first claim**: an input this decision claims for the first time.
- Checked: the inputs of a new intent; an input that newly joins an anchored intent; a released claim (VB3b) that another intent takes over.
- Never checked: a **cancel** (intent kind `cancel`: the cancel of a claimed intent, the cancel of a compromised generation, and the release cancel of VB3b). A cosigner that never recorded the claim takes the cancel's inputs as new claims; the release cancel's anchor is already spent on chain, so the node would answer `missing` for ever; and a node that is down must not block an emergency cancel. A cancel pays only the zone's own shard. Counted `exempt`. **An emergency drain is checked** like any other intent (see "A node down during a stolen-key drain").
- Not checked: a retry of the same digest, another input's signature of the same transaction, and a replacement that spends inputs the intent already holds. An earlier version of the intent may already have spent them on chain, so the node would say `missing`.

No call to the node runs inside the guard transaction (the per-chain lock that every decision of the chain waits for). The party asks its node first, then takes the lock and decides with the answers. If an input became a first claim in between (another decision released it), it has no answer: in enforce that is a retry (`chain_recheck`), never a signature of an unchecked input.

## One node per party
Each party runs its own wallet-free bitcoind (`-disablewallet=1`, see [btc-node-requirements.md](btc-node-requirements.md); this node needs no `-txindex`). This is the same trust split as the parties themselves. Never point two parties at one node: a party that trusts another party's node checks nothing of its own.

Each party's zone config (`gateway.json`, `cosigner.json`) has its own section:

```json
"btc_chain_check": {
  "mode": "observe",
  "rpc_url": "http://127.0.0.1:8332",
  "rpc_auth_file": "/home/bitcoin/.bitcoin/.cookie",
  "anchor_min_conf": 6,
  "input_min_conf": 1,
  "timeout": "5s",
  "budget": "10s",
  "lag_grace": "20m"
}
```

- `rpc_auth_file` holds one line, `user:password`: the node's `.cookie` (a read-only mount of its data directory) or an `rpcauth` user. Mode 0600, or 0440 for a chart's fsGroup mount. A file with a group write bit or any world bit is refused.
- **The party reads `rpc_auth_file` again when the node answers 401** and repeats that call once with the new credentials. bitcoind writes a new `.cookie` at every start, so a node restart needs no party restart, as long as the party sees the node's current cookie file.
- The URL never carries credentials.
- The zone must have exactly one Bitcoin chain. The node must be on that chain's network: `getblockchaininfo.chain` is `main` for mainnet, `test` for testnet3, `signet`, `regtest`.
- The party reads and validates the section at start. A bad section stops the party. The start log line `zone chain check` shows the mode, the URL, the network, the floors and the budget, never the credentials.

## Modes
| Mode | What the party does |
|---|---|
| `off` (default; no section) | nothing. No node, no check. Only `qv_zone_chain_check_mode` is published |
| `observe` | checks every first claim, logs each mismatch as an ALERT line, counts every outcome. **Never refuses, for any reason.** `missing` and `too_few_confirmations` are mismatches at once here (no `lag_grace`: the job signs and never comes back, so a grace would hide them); their ALERT line adds "the node may be behind". A node that is down only shows in the metrics |
| `enforce` | checks every first claim. `value_mismatch` and `script_mismatch` refuse the digest at once: `zone_chain_check: <reason>: ...`, not retried. `missing` and `too_few_confirmations` are a **retry** while the outpoint's `lag_grace` runs, then refused. `chain_unavailable` and `chain_recheck` are a **retry**, `chain_unavailable` with an ALERT. On a retry the gateway leaves the job to its lease; a cosigner answers unavailable. That party's Bitcoin signing pauses until its node answers |

At start, in observe and enforce, the party asks its node once. A node on another network logs `ALERT zone chain check: the party's node is on another network`, and **in enforce the party refuses to start**. A node that is only down logs an ALERT and the party starts (in enforce its signings retry until the node answers).

### Rollout, per party
1. `observe`, for at least a week of normal traffic, with the node alert quiet. Watch `qv_zone_chain_check_total` grow. Every `qv_zone_chain_check_mismatch_total` increase needs an answer before enforce:
   - each `value_mismatch` or `script_mismatch` is explained as an incident ("When a mismatch fires");
   - each `missing` or `too_few_confirmations` is traced to node lag (the same outpoint passes on that party's node later: `gettxout <txid> <vout> false` there), or else treated as an incident. A node one block behind counts here in observe; in enforce `lag_grace` absorbs it.
2. `enforce`, by config, one party at a time, with a restart of that party.
3. A party in enforce pages on a node down (`QVZoneChainCheckNodeUnavailableEnforce`). To get signing back fast without the node, set that party to `observe` and restart it.

### Why `missing` and `too_few_confirmations` wait (`lag_grace`)
Each party asks its own node, and a node one block behind the core's answers exactly these two for a good coin. A cosigner's refusal comes after the gateway has reserved and claimed, so it would drop the version and leave the coins held (the VB3b problem). So in enforce (only) these two are a retry for `lag_grace` (default 20 m, about two blocks; `0s` makes them final at once; at most 24 h and at most `max_intent_age`, what a job may wait), counted from the first time this party's node gave either answer for that outpoint. After it they are final for that intent, including its other sign jobs: one job per input of the same transaction (`:a1` is input 0, `:a1.1` input 1), and its replacements, all under one intent id. The core does not decide a refused attempt while another input's job is still with the gateway (custody `ErrSiblingSigning`), so a refusal of input 0 waits for input 1's decision instead of building a cancel the zone would refuse. Another intent that asks after the grace (say the first one never came back) gets a fresh grace. Any other answer from the node (found, deep enough, a mismatch) drops the clock, so a later lag starts a fresh one. The party never compares its node's height with anything from the core: the zone does not trust the core for this. The clock is in memory: a party restart starts it again. While it runs, the party logs `zone chain check: the party's node may be behind (enforce: retried until lag_grace ends)` with `final_at`, and the result is counted in `qv_zone_chain_check_total` but not as a mismatch.

## Time budget (enforce)
Per job, the check makes at most `1 + inputs` calls before the guard transaction: one `getblockchaininfo` and one `gettxout` per first-claim input. Each call is bounded by `timeout`, and is repeated once only after a 401 that brought new credentials. All of them together are bounded by `budget`: an input not answered when it runs out is `chain_unavailable` (a retry in enforce).

| | Default | Bound |
|---|---|---|
| `timeout` (one call) | 5 s | at most 1 m, at most `budget` |
| `budget` (the whole check of a job) | 10 s | at most 1 m; at most half of `sign_timeout`; the gateway also at most half of `-lease`, and `budget + sign_timeout` less than `-lease` (it refuses to start otherwise) |
| `sign_timeout` | 30 s | a cosigner runs the check inside party A's signing call, which the sign timeout bounds |
| gateway job lease (`-lease`) | 2 m | |

Without the budget, a job of `max_inputs` 20 inputs could take 21 × 5 s = 105 s (twice that with 401 repeats): close to the 2-minute lease. With it, the check takes at most 10 s. On a cosigner that leaves 20 s of the 30 s sign timeout for its decision and the signing. On the gateway, the check (10 s), the guard transaction and the signing call (30 s, the cosigner's own check included) stay under the 2-minute lease. The lock wait does not grow: no call to the node runs under the lock.

## What each reason means
| Reason | Meaning | Likely cause |
|---|---|---|
| `ok` | passed | |
| `exempt` | own signed CPFP parent, not asked of the node | |
| `missing` | `gettxout` answered null | the output was never created, is already spent, or is only in the mempool; or the party's node is behind or on another chain |
| `value_mismatch` | the chain's value is not the pinned one | a wrong pin from the business zone (bug or compromise) |
| `script_mismatch` | the chain's script is not the pinned key path's | a wrong path or a foreign output pinned as ours |
| `too_few_confirmations` | under N (anchor) or M (others) | a pin of an output that is too fresh, or the party's node is behind |
| `chain_unavailable` | the node is down, timed out, refused the credentials, answered an error or nothing, is on another network (`node on network X, zone on Y`), or is in initial block download | the node, its credentials, its network or the link to it. **Retryable** |
| `chain_recheck` | the input became a first claim after the check ran (another decision released it before the lock) | a race. **Retryable** in enforce; observe signs it |

`value_mismatch` and `script_mismatch` are mismatches at once. `missing` and `too_few_confirmations` are mismatches once `lag_grace` has passed for the outpoint. Enforce refuses a mismatch without retry.

**Initial block download on a quiet test network.** bitcoind reports `initialblockdownload: true` until its tip is younger than `-maxtipage` (24 h by default). A signet, testnet or regtest node with no block for a day reports it even when fully synced, so every check is `chain_unavailable`. Mine a block, or start that test node with a larger `-maxtipage`. Never raise it on mainnet.

## Metrics and alerts
The rules are in `monitoring/btc-zone-chain-check.rules.yml`. The gateway writes the series to its textfile (`<mpc-metrics-file>-chaincheck.prom`); the cosigner serves them on its metrics port.

| Series | |
|---|---|
| `qv_zone_chain_check_mode{party,mode}` | 1 for the configured mode (`off`, `observe`, `enforce`) |
| `qv_zone_chain_check_total{party,result}` | checks of first claims by outcome (every reason above) |
| `qv_zone_chain_check_mismatch_total{party,reason}` | the four mismatch reasons |
| `qv_zone_chain_check_unavailable{party}` | 1 while the party's node cannot answer (the last probe or check) |

| Alert | Severity | Fires when |
|---|---|---|
| `QVZoneChainCheckNodeUnavailableEnforce` | **page** | a party in enforce: its node has not answered for 2 minutes. Its Bitcoin signing is paused |
| `QVZoneChainCheckNodeUnavailable` | ticket | a party in observe: its node has not answered for 5 minutes |
| `QVZoneChainCheckMismatch` | ticket | any mismatch in the last 15 minutes (refused in enforce, signed in observe) |

## When the node is down (`QVZoneChainCheckNodeUnavailable*`)
1. Find the party in the alert. Check that party's node, not another party's: `bitcoin-cli getblockchaininfo` on its host.
2. **Down:** restart it. The party reads the new `.cookie` on its first 401; nothing else to do if it reads the node's cookie file. **In initial block download:** wait until it has synced (or see the quiet-test-network note above). **On another network:** the party's `rpc_url` names the wrong node; fix the config and restart the party. **Refusing credentials** with an `rpcauth` user: check that `rpc_auth_file` matches the node.
3. The gauge goes back to 0 at the next probe (30 s) once the node answers. The party log says `the party's node answers again`. In enforce, the jobs that retried are decided again (the gateway at the end of their lease).
4. In enforce, if the node cannot come back soon: set that party to `observe` and restart it. Its signing resumes, unchecked.

## When a mismatch fires (`QVZoneChainCheckMismatch`)
1. The ALERT line `zone chain check mismatch (observe: not refused)` or `(enforce: refused)` in the party's log has the job, the outpoint, the anchor flag and the detail (the chain's value or script against the pin).
2. Ask a second party's node, and the business node, about the same outpoint (`gettxout <txid> <vout> false`).
   - **Only this party's node disagrees:** that node is behind, forked or broken. Fix the node. In enforce the withdrawal was refused. **A refusal by the gateway** comes before any reservation (NoClaim): the core releases its outputs and the request can be made again. **A refusal by a cosigner** comes after the gateway reserved and claimed: the outputs stay held until the cancel or release path frees them ([btc-anchor-rule.md](btc-anchor-rule.md), VB3b).
   - **Every node disagrees with the pin:** the business zone pinned a wrong input. Treat it as an incident: find the job's origin in the core, and move no further party to enforce until the cause is known.
3. `too_few_confirmations` or `missing` on one party only, after `lag_grace`, means that node stayed behind for the whole grace: a stuck or slow node, not a block of lag.

## A node down during a stolen-key drain
The emergency drain of a stolen Bitcoin key ([stolen-hot-key.md](stolen-hot-key.md)) is **not** exempt: in enforce, a party whose node is down retries the drain until its node answers, and every minute the thief has counts. If a party's node cannot be brought back at once:
1. Set that party's `btc_chain_check.mode` to `observe` in its zone config (`gateway.json` or `cosigner.json`).
2. **Restart that party.** The section is read only at start: a shard reload does not read it again.
3. The drain signs at its next try (the gateway at the end of the job's lease). Set the party back to `enforce`, with another restart, once its node answers.

## Test stack
The BTC e2e stack has one regtest node per zone party: the compose services `bitcoind-gateway` and `bitcoind-cosigner-b`. Each is wallet-free and follows the lane's `bitcoind` over P2P only; the test creates each afresh on a free host port of its own, which stays across a stop and start. The 2-party lane has no cosigner-c. `e2e/btc/zonecheck_test.go`:
- `TestWithdrawalZoneChainCheckObserve`: both parties in observe. The flow signs and broadcasts a withdrawal; each process's metrics show checks run (`ok` > 0) and no mismatch. Then the direct checks, per party, against that party's own node, with the withdrawal's real outpoints: a good pin `ok`, the pin one sat off `value_mismatch`, a spent outpoint `missing`, that party's node stopped `chain_unavailable` (and that party's process raises the probe ALERT; the other party's node still answers).
- `TestWithdrawalZoneChainCheckEnforce`: the gateway in enforce, `lag_grace` 60 s. Its node cut off from the network while the hot wallet is funded (a node behind): the withdrawal waits (`missing`, a retry), nothing is refused; the node catches up and the same withdrawal is signed and confirmed. Cut off again past `lag_grace`: the withdrawal is refused `zone_chain_check: missing`, nothing is signed, the money is released. Its node stopped: the next withdrawal retries (`chain_unavailable`), with the ALERT. The node starts again with a new cookie; the gateway reads it on the 401, and the withdrawal is signed and confirmed.
