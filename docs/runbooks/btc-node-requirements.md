# Runbook: the Bitcoin node the vault needs

**Rule: a full node with `-txindex=1`, never pruned, with its wallet disabled.**

## Why
| Flag | Why the vault needs it |
|---|---|
| `-txindex=1` | the cell reads its own confirmed transactions with `getrawtransaction` (Settle, the outcome of a send, the deep-reorg rollback) |
| no `-prune` | Bitcoin Core does not allow `-txindex` on a pruned node, and the [deep-reorg rollback](btc-deep-reorg.md) compares old blocks with the node's |
| `-disablewallet=1` | the cell never uses the node's wallet. Every key is the system's (MPC or cold); a node wallet is one more thing that could hold or move money |

## What you see
- A pruned node: qv-core and qv-worker refuse to start (`btc: the node is pruned`).
- A node with its wallet enabled, on any network but regtest: a start-up warning (`btc: the node has its wallet enabled`).

## Fix
Run the node with:
```
-txindex=1 -disablewallet=1 -server=1
```
and without `-prune`. A node that ran pruned must be re-synced from scratch.

## Test nodes
The two test nodes keep their wallet, on regtest only, because the tests pay and mine with it:
- the compose `bitcoind` (`docker-compose.yml`): the BTC e2e harness funds test wallets from a faucet wallet (`e2e/btc/harness_test.go`);
- the kind lane's `bitcoind` (`ci/kind/deps/chains.yaml`): the kind driver mines with a wallet (`ci/kind/tools/kindwd/main.go`).

The compose stack also has one wallet-free regtest node per zone party (`bitcoind-gateway`, `bitcoind-cosigner-b`), for the zone chain check ([btc-zone-chain-check.md](btc-zone-chain-check.md)). No other node in this repository runs bitcoind, and there is no production chart for one: `-disablewallet=1` on the production node is the operator's to set. The start-up warning is the check.

A node in initial block download, or one whose tip is below what the scanner read (restored from an old snapshot), is refused by the [deep-reorg rollback](btc-deep-reorg.md).

## Verify
```
bitcoin-cli getindexinfo        # txindex: synced true
bitcoin-cli getblockchaininfo   # pruned: false
bitcoin-cli listwallets         # error -32601 (method not found): the wallet is disabled
```
