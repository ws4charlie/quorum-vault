# Runbook: the zone chain check (Bitcoin)

**Rule: each signing party asks its own bitcoind about an outpoint before it claims it. Today the check only observes: it logs and counts, and never refuses.**

## What it is
Before a signing party (gateway, cosigner-b, cosigner-c) claims a Bitcoin outpoint, it calls `gettxout(txid, vout, include_mempool=false)` on its own node and checks four things:
- the output exists, unspent, in a block;
- its value equals the value the job pins;
- its script is the script of the pinned key path;
- it has enough confirmations: `anchor_min_conf` (N) for the anchor input, `input_min_conf` (M, default 1) for every other input.

The change of the party's own signed CPFP parent is exempt (`exempt`): that parent is not in a block yet, and the zone signed the transaction that creates it.

Double-pay safety does not depend on this check: the claims stop a double spend, and a wrong value pin only makes an invalid signature (segwit commits the input amounts). The check is defense in depth. It keeps claims off outpoints that do not exist, gives a clear refusal reason, and lets the zone release dropped claims later. Design: VB §2.

The cold party stays offline and has no check.

## One node per party
Each party runs its own wallet-free bitcoind (`-disablewallet=1`, see [btc-node-requirements.md](btc-node-requirements.md); this node needs no `-txindex`). This is the same trust split as the parties themselves. Never point two parties at one node: a party that trusts another party's node checks nothing of its own.

Each party's zone config (`gateway.json`, `cosigner.json`) has its own section:

```json
"btc_chain_check": {
  "mode": "observe",
  "rpc_url": "http://127.0.0.1:8332",
  "rpc_auth_file": "/etc/qv/btc-node/auth",
  "anchor_min_conf": 6,
  "input_min_conf": 1,
  "timeout": "5s"
}
```

- `rpc_auth_file` holds one line, `user:password` (a bitcoind `.cookie` or an `rpcauth` user). Mode 0600, or 0440 for a chart's fsGroup mount. A file with a group write bit or any world bit is refused.
- The URL never carries credentials.
- The party reads and validates the section at start. A bad section stops the party. The start log line `zone chain check` shows the mode, the URL and the floors, never the credentials.

## Modes
| Mode | What the party does |
|---|---|
| `off` (default; no section) | nothing. No node, no check. Only `qv_zone_chain_check_mode` is published |
| `observe` | checks, logs each mismatch as an ALERT line, counts every outcome. **Never refuses.** A node that is down only shows in the metrics |
| `enforce` | **not accepted yet**: a config that names it fails at start. It comes with VB4b, which calls the check from the decider before the first claim of an outpoint and refuses on a mismatch, per party, by config |

Roll out per party: observe first, watch the metrics for a while, then enforce (after VB4b).

**VB4a limit:** the decider does not call the check yet. In observe mode today, each party loads its section, probes its node every 30 s and publishes the metrics. The checks of real signings start with VB4b.

## What each reason means
| Reason | Meaning | Likely cause |
|---|---|---|
| `ok` | passed | |
| `exempt` | own signed CPFP parent, not asked of the node | |
| `missing` | `gettxout` answered null | the output was never created, is already spent, or is only in the mempool; or the party's node is behind or on another chain |
| `value_mismatch` | the chain's value is not the pinned one | a wrong pin from the business zone (bug or compromise) |
| `script_mismatch` | the chain's script is not the pinned key path's | a wrong path or a foreign output pinned as ours |
| `too_few_confirmations` | under N (anchor) or M (others) | a pin of an output that is too fresh, or the party's node is behind |
| `chain_unavailable` | the node is down, timed out, answered an error or is in initial block download | the node, its credentials or the network between the party and the node. **Retryable** |

`missing`, `value_mismatch`, `script_mismatch` and `too_few_confirmations` count as mismatches: enforce will refuse them without retry.

## Metrics and alerts
The rules are in `monitoring/btc-zone-chain-check.rules.yml`. The gateway writes the series to its textfile (`<mpc-metrics-file>-chaincheck.prom`); the cosigner serves them on its metrics port.

| Series | |
|---|---|
| `qv_zone_chain_check_mode{party,mode}` | 1 for the configured mode |
| `qv_zone_chain_check_total{party,result}` | checks by outcome (every reason above) |
| `qv_zone_chain_check_mismatch_total{party,reason}` | the four mismatch reasons |
| `qv_zone_chain_check_unavailable{party}` | 1 while the party's node cannot answer (the last probe or check) |

| Alert | Severity | Fires when |
|---|---|---|
| `QVZoneChainCheckNodeUnavailable` | ticket | the party's node has not answered for 5 minutes |
| `QVZoneChainCheckMismatch` | ticket | any mismatch in the last 15 minutes |

Both are tickets because observe never refuses. Under enforce (VB4b) a node that is down pauses that party's signing, and the node alert becomes a page for a party in enforce.

## When the node is down (`QVZoneChainCheckNodeUnavailable`)
1. Find the party in the alert. Check that party's node, not another party's: `bitcoin-cli getblockchaininfo` on its host.
2. **Down:** restart it. **In initial block download** (`initialblockdownload: true`): wait until it has synced. **Refusing credentials:** check that `rpc_auth_file` matches the node. A `.cookie` changes at every node restart, so a party that reads the cookie needs the new file and a restart.
3. The gauge goes back to 0 at the next probe (30 s) once the node answers. The party log says `the party's node answers again`.
4. In observe mode, signing goes on meanwhile, unchecked. Restore the node before you move that party to enforce.

## When a mismatch fires (`QVZoneChainCheckMismatch`)
1. The ALERT line `zone chain check mismatch (observe: not refused)` in the party's log has the job, the outpoint, the anchor flag and the detail (the chain's value or script against the pin).
2. Ask a second party's node, and the business node, about the same outpoint (`gettxout <txid> <vout> false`).
   - **Only this party's node disagrees:** that node is behind, forked or broken. Fix the node.
   - **Every node disagrees with the pin:** the business zone pinned a wrong input. Treat it as an incident: find the job's origin in the core, and do not move any party to enforce until the cause is known.
3. `too_few_confirmations` right after a block, on one party only, is usually that node a block behind. One occurrence is noise; repeats are a slow node.

## Test stack
The BTC e2e stack has one regtest node per zone party: the compose services `bitcoind-gateway` and `bitcoind-cosigner-b`. Each is wallet-free and follows the lane's `bitcoind` over P2P only. The 2-party lane has no cosigner-c. `TestWithdrawalZoneChainCheckObserve` (`e2e/btc/zonecheck_test.go`) starts them. No flow calls the check before VB4b, so the test calls it directly, per party, against that party's own node, with real outpoints of a withdrawal:
- a good pin: `ok`;
- the pin one sat off: `value_mismatch`;
- a spent outpoint: `missing`;
- that party's node stopped: `chain_unavailable` (and that party's process raises the probe ALERT; the other party's node still answers).

It asserts each result and each party's metric. The whole-flow test, which also requires that each party ran more than zero checks, comes with VB4b.
