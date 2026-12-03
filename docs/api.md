# Core API

[中文](zh/api.md)

The core API is the one door into QuorumVault. People and services ask it for things: open a customer, get a deposit address, request or approve a withdrawal. It checks who is asking, records the request and hands the work on. It holds no keys and signs nothing.

<p align="center"><img src="images/api.png" width="60%" alt="A caller sends a request. The core API checks who it is, records the request and starts a workflow. Signing happens elsewhere, in the signing zone."></p>

## What you can ask it

| Area | Requests |
|:---|:---|
| Customers | Open a customer, get deposit addresses, read balances |
| Withdrawals | Request, approve or reject, read the status |
| Cold storage | Export and import refill files, record cold movements |
| Keys | Register, activate, drain or retire a key generation |
| Checks | Run Reconcile, verify the audit trail |

## What it does with every request

1. Checks the caller's token and role ([Identity](identity.md), [People](people.md)).
2. Records who asked before anything changes. If that cannot be written, nothing happens.
3. Returns the first answer again when a request is repeated, so a retry is safe.
4. Starts a [workflow](workflows.md) and answers at once; the caller reads the status later.

An approval sent here is only passed along: the [signing zone](signing-zone.md) checks it itself.

## AgentGate

One caller is a service of another product: AgentGate, which decides whether an AI agent may make a payment. It may ask for one thing only, the signature of a payment from a Gate-governed wallet, and it brings a short-lived [credential](gate-credential.md) it issued for exactly that payment. It shows its own certificate and token, and every other request is refused to it. The core checks only the request's form and answers a repeat with the first answer; the signing zone checks the credential.

## The operator console

The core also serves a read API for an operator console under `/console/v1`; its contract is `api/console-v1.openapi.yaml`. It has its own login check: the token must be a person's, made for the audience `qv-console`, and carry the org of this Vault (one Vault serves one org; another or missing org is refused 403 `org_mismatch`) and a console role (`console-viewer`, `console-operator`, `console-approver` or `console-admin`). It needs no passkey, because it only reads, and it has no route that approves anything. A console token does not work on `/v2`, and a `/v2` token does not work here. A browser may call it only from the origins listed in `QV_CONSOLE_ORIGINS`. Errors are flat (`{"error": "<code>", "message": "..."}`), lists are paged with an opaque cursor, and each user has a rate limit. `GET /console/v1/health` shows the core, its database, the audit chain, the last reconcile and the client certificates AgentGate has called with (when each ends and the whole days left; the core notes them at most once a minute per client, and the worker alerts at 30 days and at the end, even while the Gate is idle); `GET /console/v1/signatures` lists what the signing API answered AgentGate (signed or refused, newest first, with the key id and the audit chain's seq and hash), read from the audit chain. `GET /console/v1/wallets` lists the hot-shard generations and the cold addresses with what each is used for (`gate`, `withdrawals` or `cold`), its state, and its balances; the balances are read from the chain by the worker every 45 seconds (`-wallet-balances-interval`) into a cache, never by the request, and each carries the block and the time it was read at, and a wallet whose newest balance is older than three intervals (or has none) is marked `stale`. A threshold in the business config (`wallet_alerts`) can mark a wallet `low_balance`; that is informational. The signing zone reports about itself, and the health answer shows it (`signing_zone`: the gateway and the two cosigners, each up when its heartbeat is younger than 60 seconds, and `guards_setting_version`: the Gate setting version each one enforces, with `consistent` true only when all three are up and agree). The gateway writes its own row in the business database. A cosigner has no path there, so it publishes its status every 15 seconds on its own Kafka topic (`qv.zone.status.cosigner-b`, `-c`), which only its link certificate may write, and the worker stores it. `GET /console/v1/gate-settings` shows the Gate setting in force (the lowest version across the checkers that are up, the keys, the clock limits, the operators who signed) and `/gate-settings/{wallet_id}` one wallet's limits and what it used in the last hour and day. This is information for people: the core decides nothing from it.

The console also starts and follows flows, which are resumable multi-step actions (later: onboarding a Gate wallet, adding a shard, renewing a certificate). `POST /console/v1/flows` (console-operator or -admin) takes a `kind`, `params` and an `Idempotency-Key`; it only records the flow, with all its steps, and the worker runs it (`qv-worker`, a polling engine on the business database, not Temporal). The same key with the same body returns the same flow, another body is 409. `GET /console/v1/flows` lists flows and `GET /console/v1/flows/{id}` shows one with its steps, so a browser can close and come back: the flow is the record, and nothing depends on the page. A step that waits (for an approval quorum, a balance, a timer) is moved by data in the database. Each step is committed with its audit event in one transaction, a step is idempotent, and after a crash another worker takes the flow when the first worker's lease ends and runs the step again. A failed step is run again with `POST .../steps/{name}/retry`; `POST .../cancel` stops a flow, but is refused (409 `flow_irreversible`) once a step that cannot be undone has started. A flow approves nothing by itself, so these routes need no passkey. The only kind today is `noop`, a test kind that exists in dev and test environments and is refused in production. The rule for the steps of every kind: a step is idempotent and stops when its context ends, because a worker can lose its lease while a step's effect on the outside is already done, and the next worker then runs the step again; an effect outside the database must therefore be keyed by the flow and step. There is no lease heartbeat, so a step must finish within four fifths of the lease (`-flow-lease`, default 5 minutes); a longer job is two steps, the second waiting for the first's result. A step that waits is looked at every `-flow-wait-poll` (2 s) at first and then less often, up to once a minute. On a stop the worker lets its running steps finish (within `-stop-timeout`) and gives its leases back, so another worker takes the flows at once. The worker publishes `qv_flows{kind,status}`, `qv_flow_step_duration_seconds` and `qv_flow_step_failures_total`.
