# kind-console's values (REDIRECTS, ORG, OUT) are never exported, and this comes before any $(shell): see kind_console_q below.
unexport REDIRECTS ORG OUT
# Load .env if present (written by `make dev-env`; see .env.example).
ifneq (,$(wildcard .env))
include .env
export
endif

export CGO_ENABLED := 1
# Local runs get a compose project name and a block of host ports of their own per checkout (scripts/e2e-lane.sh; nothing in CI), so two worktrees
# do not collide. Set a variable in the environment or .env to override it. `make e2e-lane` shows them, `make e2e-clean` removes this checkout's stacks.
define lane_set
$(1) ?= $(2)
export $(1)
endef
$(foreach kv,$(shell scripts/e2e-lane.sh vars),$(eval $(call lane_set,$(word 1,$(subst =, ,$(kv))),$(patsubst $(word 1,$(subst =, ,$(kv)))=%,%,$(kv)))))
# Both Postgres servers want TLS and a client certificate (docs/runbooks/certificates.md): the DSNs name the files `make pki` writes.
# (one variable, QV_PKI_DIR: the environment wins, so a nested make or scripts/e2e-all.sh keeps the directory of its own run)
QV_PKI_DIR ?= $(CURDIR)/data/pki
export QV_PKI_DIR
DATABASE_URL ?= postgres://qv@localhost:$(or $(QV_PG_PORT),55432)/quorumvault?sslmode=verify-full&sslrootcert=$(QV_PKI_DIR)/business/admin/ca.crt&sslcert=$(QV_PKI_DIR)/business/admin/tls.crt&sslkey=$(QV_PKI_DIR)/business/admin/tls.key
export DATABASE_URL
# the signing zone's Postgres (the replay-guard databases) is another server with another authority
QV_SIGNING_DB_URL ?= postgres://qv@localhost:$(or $(QV_SIGNING_DB_PORT),55433)/qv_signing?sslmode=verify-full&sslrootcert=$(QV_PKI_DIR)/signing/admin/ca.crt&sslcert=$(QV_PKI_DIR)/signing/admin/tls.crt&sslkey=$(QV_PKI_DIR)/signing/admin/tls.key
export QV_SIGNING_DB_URL

.PHONY: migrate pki monitoring-up monitoring-down test-monitoring dev-env test-e2e-all test-mpc test-mpc-soak test-e2e-evm test-e2e-evm-latency test-e2e-evm-flows test-e2e-evm-drill test-e2e-evm-identity test-e2e-x402 test-e2e-evm-gate base-up base-down test-e2e-approval-web keycloak-up keycloak-down test-e2e-evm-tx-failures test-e2e-evm-recovery test-e2e-tee-sim mpc-build btc-up btc-down sol-up sol-down test-e2e-sol-deposits test-e2e-sol-signing test-e2e-sol-withdrawals test-e2e-sol-wd-faults test-e2e-sol-sweeps test-e2e-sol-sweep-faults test-e2e-sol-cold test-e2e-sol-cold-crash test-e2e-sol-cold-moves-crash test-e2e-sol-nonces test-e2e-btc-deposits test-e2e-btc-withdrawals test-e2e-btc-recovery test-e2e-btc-feecaps test-e2e-btc-sweeps test-e2e-btc-cold test-e2e-btc-refill test-e2e-btc-refill-stuck test-e2e-btc-consolidate test-e2e-btc-batching test-e2e-btc-batching-recovery setup softhsm db-up db-down chain-up chain-down infra-up infra-down test-infra test test-db test-short vet test-e2e-btc-cpfp images e2e-lane e2e-clean e2e-clean-stale e2e-slots e2e-repeat

setup: softhsm pki db-up chain-up

# OpenBao (docker compose, data on a volume), a root and one child CA per trust zone, and short-lived certificates for every service from it, into data/pki
# (gitignored; the root key and OpenBao's unseal key are in data/openbao, development only). Run again to rotate; services reload. docs/runbooks/certificates.md
pki:
	./scripts/pki.sh

# Writes .env with random SoftHSM PINs if there is none (never overwrites). Run it first on a fresh checkout.
dev-env:
	./scripts/dev-env.sh

softhsm:
	./scripts/setup-softhsm.sh

# Starts both Postgres servers, then applies the migrations as the OWNER role (qv-core and qv-worker only check them) and lets the service roles log in
# (development only; production enables login itself, see docs/runbooks/database-roles.md).
db-up: pki
	docker compose up -d --wait postgres signing-db
	go run ./cmd/qv-migrate -enable-login
	go run ./cmd/qv-migrate -zone signing -enable-login

# Applies pending migrations as the owner role: run it before starting a new release of qv-core or qv-worker (DATABASE_URL names the admin certificate).
migrate:
	go run ./cmd/qv-migrate

db-down:
	docker compose down

chain-up:
	docker compose up -d --wait anvil

chain-down:
	docker compose rm -sf anvil

# Phase 2 infra (profile "infra"): Temporal + its own Postgres + UI, and Redpanda.
infra-up:
	docker compose --profile infra up -d --wait temporal-db temporal temporal-gate temporal-ui redpanda

infra-down:
	docker compose --profile infra rm -sfv temporal-ui temporal-gate temporal temporal-schema temporal-db redpanda

# Monitoring (profile "monitoring"): a read-only Prometheus over monitoring/ and node-exporter's textfile collector for the gateway's metrics file.
monitoring-up:
	mkdir -p "$${QV_MPC_METRICS_DIR:-.mpc-metrics}"
	docker compose --profile monitoring up -d prometheus node-exporter

monitoring-down:
	docker compose --profile monitoring stop prometheus node-exporter

# promtool check and unit tests of the rules in monitoring/ (pulls the pinned Prometheus image on first use; the Go test skips when promtool is absent).
test-monitoring:
	docker pull "$$(sed -n 's/^ *image: \(prom\/prometheus:.*\)$$/\1/p' docker-compose.yml)"
	go test -count=1 -v ./monitoring/

# Smoke test against `make infra-up`: a Temporal workflow and a Redpanda round trip.
test-infra:
	QV_REQUIRE_INFRA=1 go test -count=1 -v ./internal/infratest/... ./internal/workflow/...

test:
	QV_REQUIRE_DB=1 QV_REQUIRE_HSM=1 go test -count=1 -p 1 ./...

# The tests that need Postgres, with the CI set-up and QV_REQUIRE_DB=1 (a skip for want of a database fails): ci/test-db.sh. Run it for every change that touches the database.
test-db:
	ci/test-db.sh

test-short:
	go test -short -p 1 -timeout 20m ./...

vet:
	go vet ./...

# Rewrite the shared Gate credential test vectors (TEST ONLY keys); a test fails if the file drifts.
.PHONY: gate-vectors
gate-vectors:
	go run ./internal/gatecred/gatecredtest/gen > testdata/gate-credential/vectors.json

.PHONY: test-custody
# End-to-end closed loop with real everything. Needs: Postgres (`make db-up`), SoftHSM
# (`make softhsm`), Temporal + Redpanda (`make infra-up`) and an anvil node with chain ID
# 11155111 on QV_ANVIL_RPC (default http://127.0.0.1:18545, e.g.
# `docker run -d --rm -p 127.0.0.1:18545:8545 ghcr.io/foundry-rs/foundry:v1.8.5 "anvil --host 0.0.0.0 --chain-id 11155111"`).
test-custody:
	QV_REQUIRE_CUSTODY=1 QV_REQUIRE_DB=1 QV_REQUIRE_HSM=1 go test -count=1 -p 1 -timeout 30m -v ./e2e/custody/...

# The end-to-end suite for the EVM chain: the closed loop (deposits, sweeps, withdrawals, hot to cold, refills) with the hot keys on
# two-party MPC (mpc-party A and B, qv-cosigner, real SoftHSM sealing), plus the failure tests. Needs `make mpc-build`, `make softhsm`,
# `make infra-up`, Postgres and anvil. Jobs are named e2e-<chain>-<group>: the chain decides how nonces, UTXOs or blockhashes fail.
# test-e2e-evm runs ALL tests (about 15 minutes). To run one test, or a few, by name (a Go -run regexp):
#   make test-e2e-evm TEST=TestMPCRefreshDuringLiveWithdrawals
#   make test-e2e-evm TEST='TestMPCRefresh|TestHappyPath'
# and, to run only some crash boundaries of TestCrashAtEveryBoundary: QV_CRASH_BOUNDARIES=withdrawal.after_broadcast.
# The go test of the end-to-end groups. CI sets QV_GOTEST=ci/gotest.sh: it runs the test binaries the `build` job compiled once (same flags, same package
# directory); anything it does not recognise runs `go test` itself. Locally it is plain go test.
QV_GOTEST ?= go test
E2E_EVM_ENV := QV_CUSTODY_SIGNER=mpc QV_REQUIRE_CUSTODY=1 QV_REQUIRE_DB=1 QV_REQUIRE_HSM=1
test-e2e-evm:
	$(E2E_EVM_ENV) $(QV_GOTEST) -count=1 -p 1 -timeout 40m -v $(if $(TEST),-run '$(TEST)') ./e2e/custody/...

# The signing latency with delay added between the two parties (20 ms, 100 ms, 1 s per frame): a measurement of a real duration (about
# 2 minutes) that asserts little, so it is not part of test-e2e-evm. The nightly workflow runs it.
test-e2e-evm-latency:
	$(E2E_EVM_ENV) QV_E2E_LATENCY=1 $(QV_GOTEST) -count=1 -p 1 -timeout 20m -v -run 'TestMPCWithdrawalLatencyWithSlowLink' ./e2e/custody/...

# Pull-request CI: everything except the failure tests, in three groups that run in parallel jobs (each on its own runner with its
# own anvil, Temporal, Redpanda and Postgres). The nightly workflow runs all of test-e2e-evm.
#   flows        deposits, sweeps, withdrawals, approvals, hot to cold, refills: the business flows working
#   tx-failures  what the chain does to a transaction: reverted, dropped, stuck, replaced, nonce taken from under us
#   recovery     processes and links dying: gateway and relay restarts, a refresh under load, a worker crash at a boundary
E2E_EVM_FLOWS := TestSmallDepositHeldAtHighFeeThenSwept|TestTwoApproversAndInitiatorCannotApprove|TestWebAuthnApprovalThroughTheCoreAPI|TestApprovalTimeoutVoidsTheHold|TestHumanRejectionVoids|TestInsufficientFundsIsRefused|TestFrozenFactoryDefersSweeps|TestGatewayRejectionReleasesNonceAndHold|TestDuplicateRequestsAndSignals|TestHappyPathETHAndToken|TestWorkflowReplayOfRecordedHistories|TestColdMoveRespectsOpenWithdrawals|TestColdMoveBelowLowRaisesOneAlert|TestRefillCeremonyEndToEnd|TestColdMoveExcessEthAndToken|TestMeasureClosedLoop|TestFiftyCustomersConcurrent|TestRefillImportAndReexportAttacks|TestRefillNotConfirming|TestFactoryAdminRotationCeremony|TestGuardianFreezeAndCeremonyUnfreeze|TestAdminRoleTransferTwoSteps|TestParkedRefillIsClosedByAnOperator|TestRebalanceFeedsADryShardAndWithdrawalsGoThere|TestRebalanceAndToColdDoNotFight|TestRebalanceNeverMovesReservedFunds|TestRebalanceTokenNeedsGasOnSource|TestReconcileCleanAtEveryStageOfAWithdrawal|TestReconcileCatchesATokenDifferenceInFlight|TestReconcileCleanAtEveryStageOfARebalance|TestReconcileCleanAtEveryStageOfARefill|TestRekeyFullReplacementDrivenByTheTool|TestRekeyCompromisedGenerationOnlyDrains|TestRekeyRefusesWhenTheZoneAndTheCoreDisagree|TestColdKeyReplacementEVM
E2E_EVM_TX_FAILURES := TestRevertedWithdrawalVoidsAndRecordsFee|TestDroppedTransactionIsReplacedAndPaidOnce|TestConsumedNonceParksWithOneAlert|TestRestartedWorkflowAfterMinedReplacementSettlesOnce|TestStuckTransactionIsReplacedOnce|TestReconcileCleanWhileAWithdrawalIsReplaced|TestReconcileCleanWhileAWithdrawalIsCancelled|TestReconcileCleanWhileAWithdrawalReverts|TestMinedCancelBooksItsGas|TestParkedAbandonEVM
E2E_EVM_RECOVERY := TestGatewayAndRelayRestart|TestMPCRefreshDuringLiveWithdrawals|TestMPCOnePartyDownWithdrawalsContinue|TestMPCRestartOfAWhileCIsDown|TestMPCRoutePreferredPairIsSignedAuditedAndHotSwitchable|TestMPCRouteFollowsHealthWithHysteresis|TestCrashAtEveryBoundary|TestReconcileCleanAtEveryStageOfASweep|TestReconcileCleanAtEveryStageOfAColdMove|TestWorkerRestartDuringWithdrawalSettlesOnce|TestWorkerStopTimeoutFinishesOrAbandons
test-e2e-evm-flows:
	$(E2E_EVM_ENV) $(QV_GOTEST) -count=1 -p 1 -timeout 25m -v -run '$(E2E_EVM_FLOWS)' ./e2e/custody/...
# The drain of a shard and the emergency drill (a hot key may be stolen, with a withdrawal and a sweep in flight): their own group, so a stall in the
# emergency path ends at this group's own time limit and not inside the flows. 12 minutes is about three times a quiet run.
# QV_DRILL_COUNT=30 QV_DRILL_TIMEOUT=90m repeats the three tests (a soak of the race); QV_DRILL_RUN=TestEmergencyDrillStolenHotKey repeats one.
E2E_EVM_DRILL := TestDrainMovesAShardToItsSuccessor|TestDrainCrashBetweenBroadcastAndConfirmAndBetweenAssets|TestEmergencyDrillStolenHotKey
test-e2e-evm-drill:
	$(E2E_EVM_ENV) $(QV_GOTEST) -count=$(or $(QV_DRILL_COUNT),1) -p 1 -timeout $(or $(QV_DRILL_TIMEOUT),12m) -v -run '$(or $(QV_DRILL_RUN),$(E2E_EVM_DRILL))' ./e2e/custody/...
# x402 on a local Base Sepolia (docs/evm.md, "x402 authorizations"): a token with EIP-3009 on an anvil node of chain id 84532 takes the signatures of the
# signing zone (software key) and of an HSM key, and the core's liability accounting is read through the real reader. The tests set the chain id of the node
# at QV_ANVIL_RPC (a CI lane's own anvil) to 84532 themselves; `make base-up` starts a separate dev node of 84532 on 18546.
# TestGateAPIThroughTheZoneOnALocalBaseSepolia is AgentGate's signing API (core) through the real gateway and its credential rule.
test-e2e-x402:
	QV_REQUIRE_CHAIN=1 QV_REQUIRE_DB=1 QV_REQUIRE_HSM=1 $(QV_GOTEST) -count=1 -p 1 -timeout 15m -v -run 'TestEIP3009SignedByTheZoneIsAcceptedByTheToken|TestGateCredentialPaymentsLandOnAnvil|TestX402LiabilityOnALocalBaseSepolia|TestHSMSignedEIP712DigestIsAcceptedByTheToken|TestGateAPIThroughTheZoneOnALocalBaseSepolia' ./internal/gateway ./internal/custody ./internal/hsmsigner
# The GATE-CONNECT demo (docs/gate-credential.md, README "Payments approved by AgentGate"): AgentGate's request through qv-core's signing API (its client
# certificate and token), the gateway and both cosigners checking the credential, the two-party MPC signature, the token on the lane's anvil as chain 84532
# paying it, the x402 liability booked; then the repeat, the refusals and an expiry. Needs what test-e2e-evm-flows needs.
test-e2e-evm-gate:
	$(E2E_EVM_ENV) scripts/fail-on-skip.sh $(QV_GOTEST) -count=1 -p 1 -timeout 15m -v -run 'TestGatePaymentSignedByMPCOnALocalBaseSepolia' ./e2e/custody/...
base-up:
	docker compose --profile x402 up -d --wait anvil-base-sepolia
base-down:
	docker compose --profile x402 rm -sf anvil-base-sepolia
# Real identity provider: a two-approver withdrawal with tokens from the dev Keycloak (docker compose profile identity; `make keycloak-up` first).
test-e2e-evm-identity:
	./scripts/keycloak-env.sh
	$(E2E_EVM_ENV) QV_E2E_KEYCLOAK_URL=$${QV_E2E_KEYCLOAK_URL:-https://127.0.0.1:$(or $(QV_KEYCLOAK_PORT),8180)} $(QV_GOTEST) -count=1 -p 1 -timeout 25m -v -run 'TestOIDCWithRealKeycloak' ./e2e/custody/...
# The approval page in a headless Chromium with a virtual passkey (SIMULATED), against the dev Keycloak (`make keycloak-up`) and the real core and gateway.
# Chromium: QV_E2E_CHROME_URL (a running one, as CI has it), QV_E2E_CHROME, or Google Chrome / Chromium on this machine. Signs with the HSM, not mpc-party.
test-e2e-approval-web:
	./scripts/keycloak-env.sh
	QV_REQUIRE_CUSTODY=1 QV_REQUIRE_DB=1 QV_REQUIRE_HSM=1 QV_E2E_KEYCLOAK_URL=$${QV_E2E_KEYCLOAK_URL:-https://127.0.0.1:$(or $(QV_KEYCLOAK_PORT),8180)} $(QV_GOTEST) -count=1 -p 1 -timeout 25m -v -run 'TestApprovalPageInARealBrowser|TestApproverCLIWithASoftwareKey|TestApproverCLILoopbackLoginWithKeycloak' ./e2e/custody/...
keycloak-up:
	./scripts/keycloak-env.sh
	docker compose --profile identity up -d --wait keycloak
keycloak-down:
	docker compose --profile identity down keycloak
# SIMULATED enclave run mode (docs/enclaves.md, docs/runbooks/tee-broker.md): the whole signing path with the three parties built with -tags teesim,
# on the attested sealer, each with its own broker (own SoftHSM token, signed allowlist) and its TLS key sealed. Any mpc test runs in this mode with
# QV_CUSTODY_TEE=sim (for example: make test-e2e-evm TEST=TestMPCRefreshDuringLiveWithdrawals with that variable set).
E2E_TEE_SIM := TestTEESim
test-e2e-tee-sim:
	$(E2E_EVM_ENV) QV_CUSTODY_TEE=sim $(QV_GOTEST) -count=1 -p 1 -timeout 40m -v -run '$(E2E_TEE_SIM)' ./e2e/custody/...
test-e2e-evm-tx-failures:
	$(E2E_EVM_ENV) $(QV_GOTEST) -count=1 -p 1 -timeout 25m -v -run '$(E2E_EVM_TX_FAILURES)' ./e2e/custody/...
# recovery keeps one crash boundary on pull requests: the worker dies right after the broadcast.
test-e2e-evm-recovery:
	$(E2E_EVM_ENV) QV_CRASH_BOUNDARIES=withdrawal.after_broadcast $(QV_GOTEST) -count=1 -p 1 -timeout 25m -v -run '$(E2E_EVM_RECOVERY)' ./e2e/custody/...

# ---- Bitcoin cell (P7). All Bitcoin e2e runs on real mpc-party: HSM mode has no HD derivation. Jobs are named e2e-btc-<group>.
# Needs `make btc-up infra-up softhsm mpc-build`, Postgres, and bitcoind regtest on QV_BTC_RPC (default http://127.0.0.1:18443).
btc-up:
	docker compose --profile btc up -d --wait bitcoind

btc-down:
	docker compose --profile btc rm -sfv bitcoind bitcoind-gateway bitcoind-cosigner-b

# ---- Solana cell (P8). Deposits run on real mpc-party (2-party HD Ed25519 derivation) and solana-test-validator. Jobs are named e2e-sol-<group>.
# Needs `make sol-up infra-up softhsm mpc-build`, Postgres, and the validator on QV_SOL_RPC (default http://127.0.0.1:18899).
sol-up:
	docker compose --profile solana up -d --build --wait solana

sol-down:
	docker compose --profile solana rm -sfv solana

E2E_SOL_ENV := QV_REQUIRE_SOL=1 QV_REQUIRE_DB=1 QV_REQUIRE_HSM=1
E2E_SOL_DEPOSITS := TestSOL|TestSPL|TestMany|TestRent|TestDerived|TestWrongNetwork|TestReconcile
test-e2e-sol-deposits:
	$(E2E_SOL_ENV) scripts/fail-on-skip.sh $(QV_GOTEST) -count=1 -p 1 -timeout 25m -v -run '$(E2E_SOL_DEPOSITS)' ./e2e/sol/...

# Signing zone for Solana (P8-4): qv-gateway, mpc-party A, B and C (2-of-3 Ed25519 hot shard, 2-party HD deposit keys), the cosigners of B and C, Postgres
# and the validator; every signed transaction lands on it. Needs `make sol-up softhsm mpc-build`.
test-e2e-sol-signing:
	$(E2E_SOL_ENV) scripts/fail-on-skip.sh $(QV_GOTEST) -count=1 -p 1 -timeout 25m -v ./e2e/solsign/...

# Solana withdrawals on durable nonces (P8-5): the hot shard on 2-of-3 mpc-party, gateway, cosigners, qv-core and qv-worker, the validator. Needs `make sol-up infra-up softhsm mpc-build`.
# Two groups: the flows (settle, fail, refuse, fee raise, park, queue), and the faults (zone attacks, operator pool and cancel, one party down, crash at every boundary).
test-e2e-sol-withdrawals:
	$(E2E_SOL_ENV) scripts/fail-on-skip.sh $(QV_GOTEST) -count=1 -p 1 -timeout 25m -v -run 'TestWdFlows' ./e2e/sol/...

test-e2e-sol-wd-faults:
	$(E2E_SOL_ENV) scripts/fail-on-skip.sh $(QV_GOTEST) -count=1 -p 1 -timeout 25m -v -run 'TestWdFaults|TestWdCrash' ./e2e/sol/...

# Solana sweeps (P8-6): deposit addresses to the hot shard, batched, on durable nonces. Flows (SOL and token, batch, close, stuck, failed), and the faults (zone
# attacks, one party down, crash at every boundary). Needs `make sol-up infra-up softhsm mpc-build`.
test-e2e-sol-sweeps:
	$(E2E_SOL_ENV) scripts/fail-on-skip.sh $(QV_GOTEST) -count=1 -p 1 -timeout 25m -v -run 'TestSwFlows' ./e2e/sol/...

test-e2e-sol-sweep-faults:
	$(E2E_SOL_ENV) scripts/fail-on-skip.sh $(QV_GOTEST) -count=1 -p 1 -timeout 25m -v -run 'TestSwFaults|TestSwCrash' ./e2e/sol/...

# Solana cold tier (P8-7): moves to cold and rebalance between the shards of a pool, the refill ceremony (the cold key is an Ed25519 key in the qv-cold SoftHSM
# token, qv-cold a separate process, only files crossing) with its attacks, a refill that cannot mine and is closed by an operator; and the crash tests at every
# boundary of a refill, a move to cold and a rebalance. Needs `make sol-up infra-up softhsm mpc-build`.
E2E_SOL_COLD := TestColdMovesAndRebalance|TestColdRefillCeremony|TestColdRefillParked|TestColdRefillRequestExpires|TestColdRefillIsSentAgainUntilItLands|TestColdRefillsOfTwoAssetsRunInParallel|TestColdKeyReplacementSOL
test-e2e-sol-cold:
	$(E2E_SOL_ENV) scripts/fail-on-skip.sh $(QV_GOTEST) -count=1 -p 1 -timeout 25m -v -run '$(E2E_SOL_COLD)' ./e2e/sol/...

test-e2e-sol-cold-crash:
	$(E2E_SOL_ENV) scripts/fail-on-skip.sh $(QV_GOTEST) -count=1 -p 1 -timeout 25m -v -run 'TestColdRefillCrash' ./e2e/sol/...

test-e2e-sol-cold-moves-crash:
	$(E2E_SOL_ENV) scripts/fail-on-skip.sh $(QV_GOTEST) -count=1 -p 1 -timeout 25m -v -run 'TestColdCrash' ./e2e/sol/...

# Retiring and closing nonce accounts to get the rent back: the hot pool through the signing zone, the cold pool in an offline ceremony. Needs `make sol-up infra-up softhsm mpc-build`.
test-e2e-sol-nonces:
	$(E2E_SOL_ENV) scripts/fail-on-skip.sh $(QV_GOTEST) -count=1 -p 1 -timeout 25m -v -run 'TestNonceRetireAndClose|TestColdNonceRetireAndClose' ./e2e/sol/...

E2E_BTC_ENV := QV_REQUIRE_BTC=1 QV_REQUIRE_DB=1 QV_REQUIRE_HSM=1
E2E_BTC_DEPOSITS := TestXpub|TestDeposit|TestTwoOutputs|TestRescan|TestShallowReorg|TestDeepReorg|TestBelowMinimum|TestCoinbase|TestWrongNetwork|TestTwoInputTransactionsSign
E2E_BTC_WITHDRAWALS := TestWithdrawal|TestTwoInputWithdrawal|TestExactAmount|TestManyConcurrent|TestRefusedByTheGateway|TestReorgRemoves
test-e2e-btc-deposits:
	$(E2E_BTC_ENV) scripts/fail-on-skip.sh $(QV_GOTEST) -count=1 -p 1 -timeout 25m -v -run '$(E2E_BTC_DEPOSITS)' ./e2e/btc/...

# Withdrawals on real mpc-party: qv-gateway, party B's cosigner, the workflows, bitcoind regtest with -txindex.
test-e2e-btc-withdrawals:
	$(E2E_BTC_ENV) scripts/fail-on-skip.sh $(QV_GOTEST) -count=1 -p 1 -timeout 25m -v -run '$(E2E_BTC_WITHDRAWALS)' ./e2e/btc/...

# Sweeps: credited deposits move into the hot shard and become spendable, on real mpc-party (deposit-branch keys), gateway, cosigner and regtest; and the
# recovery of sweeps: bump, cancel, release, an outside spend, every crash boundary.
E2E_BTC_SWEEPS := TestSweep|TestRecoverySweep|TestRekey
test-e2e-btc-sweeps:
	$(E2E_BTC_ENV) scripts/fail-on-skip.sh $(QV_GOTEST) -count=1 -p 1 -timeout 25m -v -run '$(E2E_BTC_SWEEPS)' ./e2e/btc/...

# Recovery: fee bumps, cancel, an outside spend, every crash boundary, a killed gateway, a node restarted with an empty mempool. The last one
# restarts the compose bitcoind (`docker compose --profile btc restart bitcoind`), so it needs the node from `make btc-up`.
E2E_BTC_RECOVERY := TestRecovery
test-e2e-btc-recovery:
	$(E2E_BTC_ENV) scripts/fail-on-skip.sh $(QV_GOTEST) -count=1 -p 1 -timeout 30m -v -run '$(E2E_BTC_RECOVERY)' -skip 'TestRecoverySweep' ./e2e/btc/...

# Signed fee-cap changes end to end: qv-fee-caps sign, apply, show and metrics against real databases, a stuck send raised past its old cap, the window while the
# core and the zone differ, refused changes, a revoked approver.
E2E_BTC_FEECAPS := TestFeeCaps
test-e2e-btc-feecaps:
	$(E2E_BTC_ENV) scripts/fail-on-skip.sh $(QV_GOTEST) -count=1 -p 1 -timeout 25m -v -run '$(E2E_BTC_FEECAPS)' ./e2e/btc/...

# Reconciliation against the chain (scantxoutset) and hot-to-cold moves: bands, rounds under max_inputs, the attacks, crash boundaries, the cancel.
E2E_BTC_COLD := TestCold|TestReconcile
test-e2e-btc-cold:
	$(E2E_BTC_ENV) scripts/fail-on-skip.sh $(QV_GOTEST) -count=1 -p 1 -timeout 25m -v -run '$(E2E_BTC_COLD)' ./e2e/btc/...

# Refills on Bitcoin: the cold key in the qv-cold SoftHSM token, qv-cold as a separate process, only files crossing. Needs `make setup` for the token.
E2E_BTC_REFILL_STUCK := TestRefill(Stuck|Offline|Signed|TheLost)
E2E_BTC_REFILL := TestRefill
test-e2e-btc-refill:
	$(E2E_BTC_ENV) scripts/fail-on-skip.sh $(QV_GOTEST) -count=1 -p 1 -timeout 25m -v -run '$(E2E_BTC_REFILL)' -skip '$(E2E_BTC_REFILL_STUCK)' ./e2e/btc/...

# Stuck refills: the fee-bumped second ceremony, both ways round, the lost signed file, the fee attacks through real files. Its own group so that each CI job
# stays well under ten minutes (the two together take about six on a laptop).
test-e2e-btc-refill-stuck:
	$(E2E_BTC_ENV) scripts/fail-on-skip.sh $(QV_GOTEST) -count=1 -p 1 -timeout 25m -v -run '$(E2E_BTC_REFILL_STUCK)' ./e2e/btc/...

# Consolidation of a hot shard's small outputs: the smallest merged and the largest left free, the conditions that hold it back, one at a time, a withdrawal
# alongside, the cancel, every crash boundary, Reconcile in flight, the attacks through real files.
E2E_BTC_CONSOLIDATE := TestConsolidate
test-e2e-btc-consolidate:
	$(E2E_BTC_ENV) scripts/fail-on-skip.sh $(QV_GOTEST) -count=1 -p 1 -timeout 25m -v -run '$(E2E_BTC_CONSOLIDATE)' ./e2e/btc/...

# Batches of withdrawals (several in one transaction), batching on: sealing by count and by age, first in first out, max_in_flight, the prefix under max_inputs, the
# core's second look at every destination, the zone's own ceiling. The second group is the failures: a bumped batch (to the cap, an earlier attempt confirming), the
# cancel of one withdrawal and of a whole batch at each moment, the survivors paid once, a crash at every boundary.
E2E_BTC_BATCHING_RECOVERY := TestBatchRecovery
test-e2e-btc-batching:
	$(E2E_BTC_ENV) scripts/fail-on-skip.sh $(QV_GOTEST) -count=1 -p 1 -timeout 25m -v -run 'TestBatch' -skip '$(E2E_BTC_BATCHING_RECOVERY)' ./e2e/btc/...

test-e2e-btc-batching-recovery:
	$(E2E_BTC_ENV) scripts/fail-on-skip.sh $(QV_GOTEST) -count=1 -p 1 -timeout 25m -v -run '$(E2E_BTC_BATCHING_RECOVERY)' ./e2e/btc/...

# CPFP: a send that RBF cannot raise any more is pulled in by a child that spends its change back to the shard: a withdrawal and a batch, the books and
# Reconcile, a cancel after a child, a crash between the child's signature and its broadcast, and every hostile child refused by the real zone.
E2E_BTC_CPFP := TestCPFP
test-e2e-btc-cpfp:
	$(E2E_BTC_ENV) scripts/fail-on-skip.sh $(QV_GOTEST) -count=1 -p 1 -timeout 25m -v -run '$(E2E_BTC_CPFP)' ./e2e/btc/...

# cb-mpc signing path end to end (needs the C++ build once: `make mpc-build`; Postgres; anvil on 127.0.0.1:18545 with chain
# id 11155111 for the mining test: docker run -d --name qv-anvil-p5b3 -p 127.0.0.1:18545:8545 ghcr.io/foundry-rs/foundry:v1.8.5 "anvil --host 0.0.0.0 --chain-id 11155111").
# Real processes: qv-gateway, mpc-party A and B, qv-cosigner.
mpc-build:
	cd mpc-party && scripts/fetch-build-cbmpc.sh

# The audit-head archive (internal/auditchain): the tests start their own SeaweedFS in compliance mode (docker, image pinned in docker-compose.yml);
# the Kafka ones need Redpanda (`make infra-up`; QV_KAFKA_BROKERS if it is not on 19092) and Postgres (`make db-up`).
.PHONY: test-archive
test-archive:
	QV_REQUIRE_DB=1 QV_REQUIRE_INFRA=1 QV_REQUIRE_WORM=1 $(QV_GOTEST) -count=1 -p 1 -timeout 15m -v ./internal/auditchain/...

# One named e2e test N times, with the pass count (scripts/e2e-repeat.sh; CONTRIBUTING.md: every new e2e test runs 20 times before review):
#   make e2e-repeat GROUP=mpc-signing TEST=TestLocalRefusalsAndDisagreement N=20
e2e-repeat:
	@test -n "$(GROUP)" -a -n "$(TEST)" || { echo "usage: make e2e-repeat GROUP=<ci group, or core> TEST=<name or regexp> [N=20]"; exit 2; }
	scripts/e2e-repeat.sh -n $(or $(N),20) '$(GROUP)' '$(TEST)'

test-mpc:
	QV_MPC_E2E=1 QV_REQUIRE_DB=1 QV_ANVIL_RPC=$${QV_ANVIL_RPC:-http://127.0.0.1:18545} $(QV_GOTEST) -count=1 -p 1 -timeout 20m -v ./e2e/mpcsign/... ./e2e/partyadmin/...

# Soak: 50 signatures per second for 10 minutes through the whole path, with RSS and thread counts of every process.
# QV_MPC_SOAK_MINUTES and QV_MPC_SOAK_RATE change the length and the rate.
test-mpc-soak:
	QV_MPC_SOAK=1 QV_MPC_E2E=1 QV_REQUIRE_DB=1 QV_ANVIL_RPC=$${QV_ANVIL_RPC:-http://127.0.0.1:18545} $(QV_GOTEST) -count=1 -p 1 -timeout 40m -v -run TestSoakWholePath ./e2e/mpcsign/...

# Every CI test group at the same time, each lane with its own Postgres, anvil, bitcoind and SoftHSM tokens (scripts/e2e-all.sh; needs `make softhsm mpc-build`).
#   make test-e2e-all                        all groups
#   make test-e2e-all GROUPS=e2e-btc-cold,test   some groups (CI job names; evm and btc stand for all of theirs)
#   make test-e2e-all LANES=4                another number of lanes
test-e2e-all:
	QV_E2E_GROUPS='$(GROUPS)' $(if $(LANES),LANES=$(LANES)) scripts/e2e-all.sh

# Lanes: this checkout's compose project and ports; remove only its stacks; list and remove the stacks of checkouts that no longer exist; who holds the lane slots.
e2e-lane:
	scripts/e2e-lane.sh show
e2e-clean:
	scripts/e2e-lane.sh clean
e2e-clean-stale:
	scripts/e2e-lane.sh clean-stale
e2e-slots:
	scripts/e2e-lane.sh slots

# Container images of every deployable and the tools images (deploy/images/README.md): production images and the -dev variants, built locally, never pushed.
# The first build compiles cb-mpc and takes several minutes. `deploy/images/build.sh repro` builds every binary twice and compares the hashes.
images:
	deploy/images/build.sh

# Business-zone chart checks (deploy/helm/qv-business): lint, render, Kubernetes schemas, policy and image-contract tests. Needs helm and kubeconform (brew install helm kubeconform).
helm-check:
	ci/helm/check.sh

# The kind lane (ci/kind/README.md): a local cluster for THIS checkout with the dependencies and the charts installed; `kind-smoke` runs the checks against it; `kind-down` removes it.
.PHONY: kind-up kind-smoke kind-down kind-gate kind-gate-flow kind-gate-forget kind-gate-pause kind-gate-resume kind-gate-backup kind-gate-backup-check kind-gate-restore kind-console kind-console-forward
# QV_KIND_PROFILE=small (environment or command line: make hands both to the scripts): lower CPU requests for a 2-vCPU machine
# (ci/kind/README.md, "Small machines"); ci/kind/lib.sh reads and checks it
# KEEP=1 (or QV_KIND_KEEP_GATE=1 in the environment): keep mode, Gate's keyset hot-1 survives kind-down in ~/.qv-kind-keep/<cluster> (ci/kind/README.md, "Keep mode")
KIND_KEEP_ENV := $(if $(filter 1,$(KEEP)),QV_KIND_KEEP_GATE=1 )
kind-up:
	ci/kind/up.sh
# GROUP=<name>: one group of ci/kind/smoke/groups (what one CI job runs on its own fresh lane); no GROUP: every group in order on this lane
kind-smoke:
	$(KIND_KEEP_ENV)ci/kind/smoke/run.sh $(if $(GROUP),--group $(GROUP))
kind-down:
	ci/kind/down.sh
# Onboards an AgentGate into the kind cluster (after kind-up) and writes its connection files into OUT (ci/kind/README.md, "AgentGate onboarding"). Idempotent.
#   make kind-gate PUBKEY=gate.pub KID=gate-1 FUND=1000000 OUT=/abs/out [NAMESPACE=agentgate] [KEEP=1]   (with make -C, give absolute paths)
#   make kind-gate CHAIN=base-sepolia PUBKEY=gate.pub KID=gate-1 OUT=/abs/out [NAMESPACE=agentgate] [RPC_URL_FILE=/abs/url]   Gate's shard 1 on the real Base
#     Sepolia (README "Gate on Base Sepolia"): no FUND (it prints the address to fund from Circle's faucet), keep mode implied
#   make kind-gate CHAIN=base PUBKEY=gate.pub KID=gate-1 OUT=/abs/out RPC_URL_FILE=/abs/url [NAMESPACE=agentgate]   Base MAINNET, a small, capped pilot (README
#     "Gate on Base mainnet (pilot)"): RPC_URL_FILE is required (https), no FUND, a cluster of its own
#     RPC_LOG_CHUNK=<blocks> (both chains, default 2000): blocks per eth_getLogs call, at most what the RPC provider allows (10 on Alchemy's free plan)
NAMESPACE ?= agentgate
kind-gate:
	@if [ "$(CHAIN)" = base ]; then \
	  test -z "$(FUND)" || { echo "kind-gate: FUND is refused with CHAIN=base: nothing is minted on Base mainnet; send USDC yourself to the address it prints" >&2; exit 2; }; \
	  test -n "$(PUBKEY)" -a -n "$(KID)" -a -n "$(OUT)" -a -n "$(RPC_URL_FILE)" || { echo "usage: make kind-gate CHAIN=base PUBKEY=<file> KID=<kid> OUT=<dir> RPC_URL_FILE=<file with an https URL> [NAMESPACE=agentgate]   (RPC_URL_FILE is required: no default)" >&2; exit 2; }; \
	  ci/kind/gate.sh --chain base --pubkey "$(PUBKEY)" --kid "$(KID)" --namespace "$(NAMESPACE)" --out "$(OUT)" --rpc-url-file "$(RPC_URL_FILE)" $(if $(RPC_LOG_CHUNK),--rpc-log-chunk "$(RPC_LOG_CHUNK)"); \
	elif [ -n "$(CHAIN)" ] && [ "$(CHAIN)" != evm-kind ]; then \
	  test -z "$(FUND)" || { echo "kind-gate: FUND is refused with CHAIN=$(CHAIN): nothing is minted there; fund the address it prints from Circle's faucet" >&2; exit 2; }; \
	  test -n "$(PUBKEY)" -a -n "$(KID)" -a -n "$(OUT)" || { echo "usage: make kind-gate CHAIN=base-sepolia PUBKEY=<file> KID=<kid> OUT=<dir> [NAMESPACE=agentgate] [RPC_URL_FILE=<file>]" >&2; exit 2; }; \
	  ci/kind/gate.sh --chain "$(CHAIN)" --pubkey "$(PUBKEY)" --kid "$(KID)" --namespace "$(NAMESPACE)" --out "$(OUT)" $(if $(RPC_URL_FILE),--rpc-url-file "$(RPC_URL_FILE)") $(if $(RPC_LOG_CHUNK),--rpc-log-chunk "$(RPC_LOG_CHUNK)"); \
	else \
	  test -n "$(PUBKEY)" -a -n "$(KID)" -a -n "$(FUND)" -a -n "$(OUT)" || { echo "usage: make kind-gate PUBKEY=<file> KID=<kid> FUND=<atomic USDC> OUT=<dir> [NAMESPACE=agentgate]" >&2; exit 2; }; \
	  $(KIND_KEEP_ENV)ci/kind/gate.sh --pubkey "$(PUBKEY)" --kid "$(KID)" --namespace "$(NAMESPACE)" --fund "$(FUND)" --out "$(OUT)"; \
	fi
# Onboards an AgentGate through the console flow gate_onboarding (after kind-up), as an operator does, and writes the same OUT as kind-gate plus flow_id
# (ci/kind/README.md, "AgentGate onboarding by the console flow"). Mock lane only: CHAIN=base-sepolia stays on kind-gate. Idempotent per OUT and KID.
#   make kind-gate-flow PUBKEY=/abs/gate.pub KID=gate-1 OUT=/abs/out [NAMESPACE=agentgate] [FUND=1000000] [SLUG=...]
kind-gate-flow:
	@if [ -n "$(CHAIN)" ] && [ "$(CHAIN)" != evm-kind ]; then echo "kind-gate-flow: Sepolia stays on kind-gate (keep mode); kind-gate-flow is mock only" >&2; exit 2; fi; \
	  test -n "$(PUBKEY)" -a -n "$(KID)" -a -n "$(OUT)" || { echo "usage: make kind-gate-flow PUBKEY=<file> KID=<kid> OUT=<dir> [NAMESPACE=agentgate] [FUND=<atomic USDC>] [SLUG=<slug>]" >&2; exit 2; }; \
	  ci/kind/gate-flow.sh --pubkey "$(PUBKEY)" --kid "$(KID)" --namespace "$(NAMESPACE)" --out "$(OUT)" $(if $(FUND),--fund "$(FUND)") $(if $(SLUG),--slug "$(SLUG)")
# Sets up the login of AgentGate's console in the kind cluster's Keycloak (after kind-up): public PKCE client allowra-console, roles console-admin/-operator/
# -approver/-viewer, one dev user per role, and writes issuer, client_id, ca.crt and users.json (0600) into OUT (ci/kind/README.md, "Console login"). Idempotent.
#   make kind-console REDIRECTS=http://localhost:5173/callback[,URL...] ORG=<tenant id> OUT=/abs/out   (with make -C, give absolute paths)
# kind-console's values reach the shell single-quoted from their raw text ($(value)) and are never exported: make expands an exported variable to put
# it in the environment of every $(shell) (make 4.4 does that at parse time, line `$(foreach kv,$(shell ...` below) and of every recipe, so a
# `$(shell ...)` in a value would run. Hence the unexport at the top of this file, before any $(shell): a quote, $( or backquote in a value is passed on as text, never run
# (ci/kind/console_test.sh checks it; make 3.81, 4.3 and 4.4.1).
kind_console_q = '$(subst ','\'',$(value $(1)))'
kind-console:
	@test -n $(call kind_console_q,REDIRECTS) -a -n $(call kind_console_q,ORG) -a -n $(call kind_console_q,OUT) || { echo "usage: make kind-console REDIRECTS=<URL[,URL...]> ORG=<tenant id> OUT=<dir>" >&2; exit 2; }
	ci/kind/console.sh --redirects $(call kind_console_q,REDIRECTS) --org $(call kind_console_q,ORG) --out $(call kind_console_q,OUT)
# The browser's way to the issuer https://keycloak.localhost:8443: a port-forward 127.0.0.1:8443 -> Keycloak in the foreground (*.localhost is loopback: no /etc/hosts entry)
kind-console-forward:
	ci/kind/console.sh --forward
# Deletes this cluster's keep dir (a new Gate key and address on the next kind-gate). Asks first unless YES=1. A keep dir of the real Base Sepolia
# (kind-gate CHAIN=base-sepolia) is refused unless REAL=1 too: its key is funded. One of Base mainnet (CHAIN=base) is refused unless MAINNET=<its wallet address>.
kind-gate-forget:
	YES="$(YES)" REAL="$(REAL)" MAINNET="$(MAINNET)" ci/kind/forget.sh
# Stop and resume the wallet of kind-gate's Gate (ci/kind/README.md, "Stop and resume"): pause returns when the gateway and both cosigners sign nothing for it.
# It survives pod restarts, a node restart and a further kind-gate; only kind-gate-resume lifts it. Name the cluster with QV_KIND_NAME.
# kind-gate-resume refuses when someone else changed the Gate setting; QV_KIND_RESUME_DROP=<exactly the database:version list it prints> undoes those changes.
kind-gate-pause:
	ci/kind/pause.sh pause
kind-gate-resume:
	ci/kind/pause.sh resume
# The Base mainnet wallet's key as ONE encrypted file (ci/kind/README.md, "Backup and restore"). The passphrase: a prompt, or PASSPHRASE_FILE=<0600 file>.
#   make kind-gate-backup OUT=/abs/file ; make kind-gate-backup-check IN=/abs/file [ADDRESS=0x...] ; make kind-gate-restore IN=/abs/file
kind-gate-backup:
	@PASSPHRASE_FILE="$(PASSPHRASE_FILE)" ci/kind/backup.sh backup "$(OUT)"
kind-gate-backup-check:
	@PASSPHRASE_FILE="$(PASSPHRASE_FILE)" ADDRESS="$(ADDRESS)" ci/kind/backup.sh check "$(IN)"
kind-gate-restore:
	@PASSPHRASE_FILE="$(PASSPHRASE_FILE)" ADDRESS="$(ADDRESS)" ci/kind/backup.sh restore "$(IN)"

# ---- The local load test (loadtest/README.md, docs/measurements/load-local.md). Not a CI gate: a real run takes minutes and its numbers depend on the machine.
# Needs what test-e2e-evm needs (`make setup infra-up softhsm mpc-build`). The stack is the e2e stack of this checkout's lane; the generator drives the core's API.
#   make load-local SCENARIO=loadtest/scenarios/evm-mixed.json
#   make load-local SCENARIO=... WORKERS=2 CORES=2 SHARDS=4 DELAY_MS=20 RATE_SCALE=2 OUT=data/load/mine
# Results (result.json, ops.jsonl, stack.json, report.html) go to OUT (default data/load/<time>). `make load-dash-up` first for the live dashboard.
.PHONY: load-local load-smoke load-dash-up load-dash-down load-report
SCENARIO ?= loadtest/scenarios/smoke.json
load-local:
	QV_LOAD_SCENARIO=$(abspath $(SCENARIO)) $(if $(OUT),QV_LOAD_OUT=$(abspath $(OUT))) $(if $(OUT),,QV_LOAD_OUT=$(abspath data/load)/$(shell date +%Y%m%d-%H%M%S)) $(if $(SHARDS),QV_LOAD_SHARDS=$(SHARDS)) $(if $(WORKERS),QV_LOAD_WORKERS=$(WORKERS)) \
	  $(if $(CORES),QV_LOAD_CORES=$(CORES)) $(if $(DELAY_MS),QV_LOAD_LINK_DELAY_MS=$(DELAY_MS)) $(if $(RATE_SCALE),QV_LOAD_RATE_SCALE=$(RATE_SCALE)) \
	  $(if $(SEED),QV_LOAD_SEED=$(SEED)) $(if $(RUN_ID),QV_LOAD_RUN_ID=$(RUN_ID)) $(if $(LABEL),QV_LOAD_LABEL='$(LABEL)') $(if $(wildcard data/load/targets),QV_LOAD_TARGETS_DIR=$(abspath data/load/targets)) \
	  $(E2E_EVM_ENV) $(QV_GOTEST) -count=1 -p 1 -timeout 90m -v -run 'TestLoadLocal$$' ./e2e/custody/

# The smoke scenario: a handful of operations, correctness only.
load-smoke:
	$(MAKE) load-local SCENARIO=loadtest/scenarios/smoke.json

# The page of a finished run again, from its result.json: make load-report OUT=data/load/<run>
load-report:
	go run ./loadtest/cmd/qv-load report -in $(OUT)

# Prometheus and Grafana for a live run (deploy/load/compose.yml): http://127.0.0.1:$(QV_LOAD_GRAFANA_PORT) with the dashboard "QuorumVault load run" already there.
load-dash-up:
	deploy/load/dash.sh up
load-dash-down:
	deploy/load/dash.sh down

# The same generator against the kind lane's pods (loadtest/kind/run.sh; `make kind-up` first). It has its own default scenario: SCENARIO defaults to the smoke
# scenario of load-local, so only a SCENARIO given on the command line (or in the environment) replaces the kind one.
#   make load-kind                                  (loadtest/scenarios/evm-kind.json)
#   make load-kind SCENARIO=loadtest/scenarios/smoke.json OUT=data/load/kind-smoke
.PHONY: load-kind
KIND_SCENARIO := loadtest/scenarios/evm-kind.json
load-kind:
	loadtest/kind/run.sh $(if $(filter command line environment,$(origin SCENARIO)),$(SCENARIO),$(KIND_SCENARIO)) $(OUT)
