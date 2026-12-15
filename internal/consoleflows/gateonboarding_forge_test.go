package consoleflows

import (
	"context"
	"crypto/ecdsa"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/crypto"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/ws4charlie/quorum-vault/internal/ceremony"
	"github.com/ws4charlie/quorum-vault/internal/console/zoneread"
	"github.com/ws4charlie/quorum-vault/internal/custody"
	"github.com/ws4charlie/quorum-vault/internal/flow"
	"github.com/ws4charlie/quorum-vault/internal/gateway"
	"github.com/ws4charlie/quorum-vault/internal/shardrec"
)

// registryCount is the rows a forged or refused onboarding must not leave: confirmations, Gate wallets and registered clients.
func (r *onbRig) registryCount(t *testing.T) (n int) {
	t.Helper()
	r.pool.QueryRow(context.Background(), `SELECT (SELECT count(*) FROM flow_confirmations) + (SELECT count(*) FROM gate_wallets) + (SELECT count(*) FROM gate_clients WHERE registered_at > 'epoch')`).Scan(&n)
	return
}

// shardPayloadOf is the record a flow would propose for the keyset: the verified key (as the parties made it), the flow's DKG change and one partition per asset.
func (r *onbRig) shardPayloadOf(keyset, dkgChange string, key *ecdsa.PrivateKey) []byte {
	pub := hex.EncodeToString(crypto.FromECDSAPub(&key.PublicKey))
	d := shardrec.ShardDef{Chain: "evm-kind", Use: shardrec.UseGate, Index: r.svc.HotShardCount(), KeysetID: keyset, Scheme: "ecdsa-2of3", PublicKey: pub, Address: crypto.PubkeyToAddress(key.PublicKey).Hex(), DKGChangeID: dkgChange}
	for _, a := range []string{"ETH", "USDC"} {
		d.Partitions = append(d.Partitions, r.svc.HotPartition(a, d.Index))
	}
	b, _ := json.Marshal(shardrec.ShardPayload{Version: 1, Shard: d})
	return b
}

// Guard (P1 of the V13b review, V14c): a compromised WORKER cannot get a Gate wallet registered at an address of its choosing. The worker's tools are its own UPDATEs of flow_steps (status,
// result) and whatever the database lets its role do. It forges verify_key's result with a key of its own: the shard_propose step then builds a record from it, and the CORE refuses the record at
// propose time (the key is not the DKG result's), so nothing reaches the zone. It cannot change a done step's result, mark an assisted step done without a confirmation, write the Gate registry
// or the shard registry, or call the old registration function.
func TestWorkerCannotForgeTheRegistration(t *testing.T) {
	r := newOnbRig(t)
	ctx := context.Background()
	f, err := r.start(t, "carol", "onb-forge", r.params(t, nil))
	if err != nil {
		t.Fatal(err)
	}
	f, cid, keyset := r.toCeremony(t, f)
	r.mark(t, cid, r.ceremonyResult(keyset, nil))
	f = r.until(t, f.ID, waitingAt("shard_await_approval")) // the real flow got this far: now the worker's role acts by hand on another flow
	w := r.worker
	exec := func(q string, args ...any) error { _, err := w.Exec(ctx, q, args...); return err }
	f2, err := r.start(t, "carol", "onb-forge-2", r.params(t, func(m map[string]any) { m["slug"] = "evil" }))
	if err != nil {
		t.Fatal(err)
	}
	evil, _ := crypto.GenerateKey()
	evilPub := hex.EncodeToString(crypto.CompressPubkey(&evil.PublicKey))
	evilAddr := strings.ToLower(crypto.PubkeyToAddress(evil.PublicKey).Hex())
	forged := `{"verified":true,"address":"` + evilAddr + `","public_key":"` + evilPub + `","keyset_id":"` + keyset + `","generation":1}`
	// the worker may move its own steps: pending -> running -> done with a result of its choice (the test means nothing if it could not)
	for _, to := range []string{"running", "done"} {
		if err := exec(`UPDATE flow_steps SET status = $3, result = CASE WHEN $3 = 'done' THEN $4::jsonb ELSE result END WHERE flow_id = $1 AND name = $2`, f2.ID, "verify_key", to, forged); err != nil {
			t.Fatalf("verify_key -> %s: the forgery of a step the worker owns must be possible for the test to mean anything: %v", to, err)
		}
	}
	// what the forged result would feed: a record with the attacker's key and the flow's DKG change, which the core refuses at propose time
	if err := r.svc.CheckShardProposal(ctx, r.shardPayloadOf(keyset, cid, evil)); !errors.Is(err, custody.ErrShardRefused) {
		t.Errorf("the core took a record with the attacker's key and the flow's DKG change: %v", err)
	}
	// a done step's result cannot change afterwards
	if err := exec(`UPDATE flow_steps SET result = '{"verified":true,"address":"0x1"}'::jsonb WHERE flow_id = $1 AND name = 'verify_key'`, f2.ID); err == nil {
		t.Error("the worker changed a done step's result")
	}
	// an assisted step cannot be done without a confirmation
	if err := exec(`UPDATE flow_steps SET status = 'running' WHERE flow_id = $1 AND name = 'idp'`, f2.ID); err != nil {
		t.Fatal(err)
	}
	if err := exec(`UPDATE flow_steps SET status = 'done' WHERE flow_id = $1 AND name = 'idp'`, f2.ID); err == nil {
		t.Error("the worker marked an assisted step done without a confirmation")
	}
	// the registries are not the worker's to write, and the old door is gone
	if err := exec(`INSERT INTO gate_wallets (wallet_id, org, name, chain, partition, address, gate_client, created_by) VALUES ('11111111-1111-4111-8111-111111111111', $1, 'x', 'evm-kind', 'qv-us/evm-kind/USDC/hot/omnibus/1', $2, 'spiffe://quorumvault/business/agentgate-evil', 'w')`, onbOrg, evilAddr); err == nil {
		t.Error("the worker wrote the Gate registry")
	}
	if err := exec(`INSERT INTO shards (org, chain, idx, use, keyset_id, public_key, address, partitions, version, change_id) VALUES ($1, 'evm-kind', 1, 'gate', 'x', $2, $3, '{a}', 1, $4::uuid)`, onbOrg, evilPub, evilAddr, cid); err == nil {
		t.Error("the worker wrote the shard registry")
	}
	if err := exec(`SELECT gate_onboarding_register($1)`, f.ID); err == nil {
		t.Error("the old worker door gate_onboarding_register still works")
	}
	if n := r.registryCount(t); n != 0 {
		t.Fatalf("%d registry rows after the worker's forgeries", n)
	}
	var n int
	r.pool.QueryRow(ctx, `SELECT count(*) FROM shards`).Scan(&n)
	if n != 0 {
		t.Fatalf("%d shard rows after the worker's forgeries", n)
	}
	// the real flow goes on: the zone takes ITS record; the core registers the wallet at the runner's key whatever the worker wrote elsewhere
	r.shardToZone(t, f)
	f = r.until(t, f.ID, waitingAt("setting_await_approval"))
	var addr, part string
	if err := r.pool.QueryRow(ctx, `SELECT address, partition FROM gate_wallets`).Scan(&addr, &part); err != nil {
		t.Fatal(err)
	}
	if addr != r.address() || part != "qv-us/evm-kind/USDC/hot/omnibus/1" {
		t.Errorf("the wallet carries %s on %s, want the runner's key %s on shard 1", addr, part, r.address())
	}
	r.pool.QueryRow(ctx, `SELECT count(*) FROM gate_wallets WHERE address = $1 OR partition LIKE '%/9'`, evilAddr).Scan(&n)
	if n != 0 {
		t.Errorf("a wallet carries the forged address or partition")
	}
}

// Guard: the core checks the runner's marker itself, at propose time and again at registration. A forged or mismatched result (a forged address, another key at party A, no report of party A,
// another scheme), a record without its DKG change, a record whose key or keyset is not the DKG result's are each REFUSED and propose nothing. Mutation-checked: with ceremony.VerifyResult
// returning nil the forged cases are accepted. A client that already exists and a partition another wallet holds are refused by the registration hook: the shard stays registered (the zone
// has the record for good), no wallet is made, and the core logs an ALERT.
func TestCoreRefusesForgedOrMismatchedResults(t *testing.T) {
	other, _ := crypto.GenerateKey()
	otherPub := fmt.Sprintf("%x", crypto.CompressPubkey(&other.PublicKey))
	for name, mutate := range map[string]func(*ceremony.Result){
		"a forged address": func(res *ceremony.Result) {
			res.Addresses = map[string]string{"evm": crypto.PubkeyToAddress(other.PublicKey).Hex()}
		},
		"party A reports another key":  func(res *ceremony.Result) { res.Health.PublicKey = otherPub },
		"no report of party A":         func(res *ceremony.Result) { res.Health = nil },
		"party A reports another type": func(res *ceremony.Result) { res.Health.Scheme = "ed25519-2of3" },
		"another scheme in the result": func(res *ceremony.Result) { res.Scheme = "ed25519-2of3" },
	} {
		t.Run(name, func(t *testing.T) {
			r := newOnbRig(t)
			ctx := context.Background()
			f, _ := r.start(t, "carol", "onb-r", r.params(t, nil))
			f, cid, keyset := r.toCeremony(t, f)
			r.mark(t, cid, r.ceremonyResult(keyset, mutate)) // the marker checks only the keyset id and the public key: the forged parts pass it, as the runner's word would
			// the DKG change is applied by the flow's own ceremony step; the core's check of the record against it refuses
			r.until(t, f.ID, func(g *flow.Flow) bool {
				return stepOf(g, "dkg_ceremony").Status == flow.StepDone || g.Status == flow.FlowFailed
			})
			if err := r.svc.CheckShardProposal(ctx, r.shardPayloadOf(keyset, cid, r.dkgKey)); !errors.Is(err, custody.ErrShardRefused) {
				t.Fatalf("the core took a record against a forged DKG result: %v", err)
			}
			if n := r.registryCount(t); n != 0 {
				t.Errorf("%d registry rows", n)
			}
		})
	}
	t.Run("no dkg_change_id, or another change's", func(t *testing.T) {
		r := newOnbRig(t)
		ctx := context.Background()
		f, _ := r.start(t, "carol", "onb-nd", r.params(t, nil))
		f, cid, keyset := r.toCeremony(t, f)
		r.mark(t, cid, r.ceremonyResult(keyset, nil))
		r.until(t, f.ID, waitingAt("shard_await_approval"))
		for name, id := range map[string]string{"none": "", "a change that is no DKG": "00000000-0000-4000-8000-0000000000aa"} {
			if err := r.svc.CheckShardProposal(ctx, r.shardPayloadOfDKG(keyset, id, r.dkgKey)); !errors.Is(err, custody.ErrShardRefused) {
				t.Errorf("%s: %v", name, err)
			}
		}
	})
	t.Run("the client already exists and is not this flow's", func(t *testing.T) {
		r := newOnbRig(t)
		ctx := context.Background()
		f, _ := r.start(t, "carol", "onb-st", r.params(t, nil))
		f, cid, keyset := r.toCeremony(t, f)
		r.mark(t, cid, r.ceremonyResult(keyset, nil))
		f = r.until(t, f.ID, waitingAt("shard_await_approval"))
		name, _ := custody.GateClientName("acme") // somebody registers the slug after the flow's validate step
		tx, _ := r.pool.Begin(ctx)
		r.svc.RegisterGateClient(ctx, tx, name, "ops")
		tx.Commit(ctx)
		r.shardToZone(t, f)
		r.registerLoop(t)
		var n int
		r.pool.QueryRow(ctx, `SELECT count(*) FROM gate_wallets`).Scan(&n)
		if n != 0 {
			t.Errorf("a wallet was attached to an existing client")
		}
		r.pool.QueryRow(ctx, `SELECT count(*) FROM shards`).Scan(&n)
		if n != 1 {
			t.Errorf("%d shard rows: the record is in the zone for good, the shard stays registered", n)
		}
		if !strings.Contains(r.logs.String(), "ALERT a shard was registered but what hangs on it was refused") || !strings.Contains(r.logs.String(), "slug_taken") {
			t.Errorf("no ALERT naming slug_taken: %s", r.logs.String())
		}
		// P2 (V14c fix1): the core recorded the hook's refusal, so the flow fails with registration_refused (it does not wait for ever and does not hold the next flow)
		g := r.until(t, f.ID, status(flow.FlowFailed))
		if s := stepOf(g, "register"); s.Status != flow.StepFailed || s.ErrorCode == nil || *s.ErrorCode != "registration_refused" || s.ErrorMsg == nil || !strings.Contains(*s.ErrorMsg, "slug_taken") {
			t.Errorf("the register step: %s", stepsOf(g))
		}
		var src string
		if err := r.pool.QueryRow(ctx, `SELECT source FROM shard_refusals`).Scan(&src); err != nil || src != "hook" {
			t.Errorf("the hook's refusal row: %v %q", err, src)
		}
		f2, err := r.startHot(t, "carol", "hot-after", r.hotParams(nil))
		if err != nil {
			t.Fatal(err)
		}
		f2 = r.until(t, f2.ID, func(h *flow.Flow) bool {
			return stepOf(h, "validate").Status == flow.StepDone || h.Status == flow.FlowFailed
		})
		if f2.Status == flow.FlowFailed {
			t.Errorf("a new flow after the refused onboarding: %s", stepsOf(f2))
		}
	})
	t.Run("another wallet holds the partition", func(t *testing.T) {
		r := newOnbRig(t)
		ctx := context.Background()
		f, _ := r.start(t, "carol", "onb-pt", r.params(t, nil))
		f, cid, keyset := r.toCeremony(t, f)
		r.mark(t, cid, r.ceremonyResult(keyset, nil))
		f = r.until(t, f.ID, waitingAt("shard_await_approval"))
		addr := "0x00000000000000000000000000000000000000cc"
		tx, _ := r.pool.Begin(ctx)
		n2, _ := custody.GateClientName("squatter")
		r.svc.RegisterGateClient(ctx, tx, n2, "ops")
		// the squatter holds the partition the new shard will have (written by the owner: the core's own rule would refuse a partition of a shard it does not have yet)
		if _, err := tx.Exec(ctx, `INSERT INTO gate_wallets (wallet_id, org, name, chain, partition, address, gate_client, created_by) VALUES ('22222222-2222-4222-8222-222222222222', $1, 'sq', 'evm-kind', 'qv-us/evm-kind/USDC/hot/omnibus/1', $2, $3, 'ops')`, onbOrg, addr, n2); err != nil {
			tx.Rollback(ctx)
			t.Fatal(err)
		}
		tx.Commit(ctx)
		r.shardToZone(t, f)
		r.registerLoop(t)
		var n int
		r.pool.QueryRow(ctx, `SELECT count(*) FROM gate_wallets WHERE wallet_id <> '22222222-2222-4222-8222-222222222222'`).Scan(&n)
		if n != 0 || !strings.Contains(r.logs.String(), "partition_taken") {
			t.Errorf("a wallet on a taken partition (%d): %s", n, r.logs.String())
		}
	})
}

// shardPayloadOfDKG is shardPayloadOf with the DKG change id as given.
func (r *onbRig) shardPayloadOfDKG(keyset, dkg string, key *ecdsa.PrivateKey) []byte {
	return r.shardPayloadOf(keyset, dkg, key)
}

// registerLoop is one pass of the core's registry loop.
func (r *onbRig) registerLoop(t *testing.T) {
	t.Helper()
	if _, err := r.svc.RegisterShards(context.Background(), slog.New(slog.NewTextHandler(r.logs, nil))); err != nil {
		t.Fatal(err)
	}
}

// Guard (P2 of the V13b review): the base of a setting proposal and of an approver's diff is the core's record of the last applied change, checked against the GATEWAY's report. A planted
// cosigner row (the worker writes those) changes neither; a gateway that disagrees with the record is refused (ErrBaseUnknown -> setting_base_unknown).
func TestSettingBaseIsNotTheCosignersRows(t *testing.T) {
	r := newOnbRig(t)
	ctx := context.Background()
	r.runToFinish(t) // applies setting version 2 with the new Gate
	base, err := zoneread.GateBase(ctx, r.pool)
	if err != nil || base.Version != 2 || len(base.Wallets) != 1 {
		t.Fatalf("the base after the flow: %+v %v", base, err)
	}
	empty, _ := json.Marshal(gateway.PublicGateSetting{Version: 1, Audience: "evil", Keys: []gateway.PublicGateKey{}, Wallets: []gateway.PublicGateWallet{}, Signers: []string{}})
	if _, err := r.worker.Exec(ctx, `UPDATE zone_status SET setting_version = 1, gate_setting = $1 WHERE name = 'cosigner-b'`, empty); err != nil {
		t.Fatalf("the worker plants a cosigner row (it may): %v", err)
	}
	again, err := zoneread.GateBase(ctx, r.pool)
	if err != nil || again.Version != 2 || again.Audience != base.Audience || len(again.Wallets) != 1 {
		t.Errorf("a planted cosigner row changed the base: %+v %v", again, err)
	}
	if _, err := r.pool.Exec(ctx, `UPDATE zone_status SET setting_version = 7 WHERE name = 'gateway'`); err != nil {
		t.Fatal(err)
	}
	if _, err := zoneread.GateBase(ctx, r.pool); !errors.Is(err, zoneread.ErrBaseUnknown) {
		t.Errorf("a gateway that disagrees with the last applied change: %v", err)
	}
}

// Guard (V13b fix2): dkg_propose adopts a change found by the flow's key only when it is the one the flow would make. A change seeded first (same requester and key) with another keyset,
// scheme or window is NOT adopted: the step fails dkg_preseeded with an ALERT, and nothing the flow does later uses it.
func TestDKGProposeRefusesAPreseededChange(t *testing.T) {
	for name, payload := range map[string]func(r *onbRig, flowID string) ceremony.Payload{
		"another keyset": func(r *onbRig, id string) ceremony.Payload {
			p, _ := ceremony.NewPayload("ks-evil", "ecdsa-2of3", "", "prod", r.svc.Now(), time.Hour, func(b []byte) error { copy(b, "0123456789abcdef"); return nil })
			return p
		},
		"another scheme": func(r *onbRig, id string) ceremony.Payload {
			p, _ := ceremony.NewPayload(ceremony.MintKeysetID(id), "ed25519-2of3", "", "prod", r.svc.Now(), time.Hour, func(b []byte) error { copy(b, "0123456789abcdef"); return nil })
			return p
		},
		"another window": func(r *onbRig, id string) ceremony.Payload {
			p, _ := ceremony.NewPayload(ceremony.MintKeysetID(id), "ecdsa-2of3", "", "prod", r.svc.Now(), 10*time.Minute, func(b []byte) error { copy(b, "0123456789abcdef"); return nil })
			return p
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := newOnbRig(t)
			ctx := context.Background()
			old := slog.Default() // the step logs through the default logger
			slog.SetDefault(slog.New(slog.NewTextHandler(r.logs, nil)))
			t.Cleanup(func() { slog.SetDefault(old) })
			f, err := r.start(t, "carol", "onb-seed", r.params(t, nil))
			if err != nil {
				t.Fatal(err)
			}
			raw, _ := json.Marshal(payload(r, f.ID.String()))
			if _, _, err := r.svc.CreateChange(custody.WithActor(ctx, "carol"), custody.ChangeRequest{Kind: ceremony.ChangeKind, Payload: raw, RequestedBy: "carol", IdempotencyKey: "flow-" + f.ID.String() + onbDKGSuffix}); err != nil {
				t.Fatal(err)
			}
			f = r.until(t, f.ID, status(flow.FlowFailed))
			if s := stepOf(f, "dkg_propose"); s.ErrorCode == nil || *s.ErrorCode != "dkg_preseeded" {
				t.Fatalf("dkg_propose: %s", stepsOf(f))
			}
			if !strings.Contains(r.logs.String(), "ALERT dkg_propose") {
				t.Error("no ALERT")
			}
		})
	}
}

func mustGet(t *testing.T, r *onbRig, id uuid.UUID) *flow.Flow {
	g, err := flow.Get(context.Background(), r.pool, onbOrg, id)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

// failingTx makes the queries that mention a table fail like a timeout does (the connection lives; the statement is cancelled).
type failingTx struct {
	pgx.Tx
	on   string
	fail *int
}

func (f failingTx) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	if *f.fail > 0 && strings.Contains(sql, f.on) {
		*f.fail--
		return failRow{errors.New("canceling statement due to statement timeout")}
	}
	return f.Tx.QueryRow(ctx, sql, args...)
}

type failRow struct{ err error }

func (r failRow) Scan(...any) error { return r.err }

func (r *onbRig) refusalRows(t *testing.T) (n int) {
	t.Helper()
	r.pool.QueryRow(context.Background(), `SELECT count(*) FROM shard_refusals`).Scan(&n)
	return
}

// Guard (V14c fix4, P1): an error of the hook that is not a decision (a statement timeout on its DKG lookup, any other error) is not a refusal: nothing is recorded, the registration is undone
// whole and tried again, and the next pass registers the shard and the Gate. Run through RegisterShards.
func TestHookErrorThatIsNoDecisionIsRetriedNotRecorded(t *testing.T) {
	for name, inject := range map[string]func(real custody.ShardHook, n *int) custody.ShardHook{
		"a timeout on the DKG lookup": func(real custody.ShardHook, n *int) custody.ShardHook {
			return func(ctx context.Context, tx pgx.Tx, ch custody.ShardChange, d shardrec.ShardDef) error {
				return real(ctx, failingTx{tx, "idempotency_key", n}, ch, d)
			}
		},
		"another error": func(real custody.ShardHook, n *int) custody.ShardHook {
			return func(ctx context.Context, tx pgx.Tx, ch custody.ShardChange, d shardrec.ShardDef) error {
				if *n > 0 {
					*n--
					return errors.New("something that is not a decision")
				}
				return real(ctx, tx, ch, d)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := newOnbRig(t)
			ctx := context.Background()
			f, _ := r.start(t, "carol", "onb-tr", r.params(t, nil))
			f, cid, keyset := r.toCeremony(t, f)
			r.mark(t, cid, r.ceremonyResult(keyset, nil))
			f = r.until(t, f.ID, waitingAt("shard_await_approval"))
			n := 1
			r.svc.OnShardRegistered = inject(OnboardingShardHook(r.svc), &n)
			r.shardToZone(t, f)
			if _, err := r.svc.RegisterShards(ctx, slog.New(slog.NewTextHandler(r.logs, nil))); err == nil {
				t.Fatal("the registration went on after a hook error that is no decision")
			}
			if r.refusalRows(t) != 0 || r.registryShardRows(t) != 0 {
				t.Fatalf("recorded or registered after an undecided error: %d refusals, %d shards", r.refusalRows(t), r.registryShardRows(t))
			}
			r.registerLoop(t) // the next pass
			if r.refusalRows(t) != 0 || r.registryShardRows(t) != 1 {
				t.Fatalf("the retry: %d refusals, %d shards", r.refusalRows(t), r.registryShardRows(t))
			}
			var w int
			r.pool.QueryRow(ctx, `SELECT count(*) FROM gate_wallets`).Scan(&w)
			if w != 1 {
				t.Errorf("%d Gate wallets after the retry", w)
			}
		})
	}
}

// Guard (V14c fix4, P2): flow params that cannot be read, or that have no limits, are DECIDED from the signed record's flow: the hook refuses (params_invalid) and the registry goes on (no panic, no
// loop that blocks every later shard).
func TestHookRefusesUnusableFlowParams(t *testing.T) {
	for name, set := range map[string]string{
		"no limits":  `UPDATE flows SET params = jsonb_set(params, '{limits}', '{}')`,
		"bad params": `UPDATE flows SET params = '"x"'::jsonb`,
	} {
		t.Run(name, func(t *testing.T) {
			r := newOnbRig(t)
			ctx := context.Background()
			f, _ := r.start(t, "carol", "onb-pi", r.params(t, nil))
			f, cid, keyset := r.toCeremony(t, f)
			r.mark(t, cid, r.ceremonyResult(keyset, nil))
			f = r.until(t, f.ID, waitingAt("shard_await_approval"))
			r.shardToZone(t, f)
			if _, err := r.pool.Exec(ctx, set+` WHERE id = $1`, f.ID); err != nil {
				t.Skipf("the flow's params cannot be changed here: %v", err)
			}
			r.registerLoop(t)
			var src, reason string
			if err := r.pool.QueryRow(ctx, `SELECT source, reason FROM shard_refusals`).Scan(&src, &reason); err != nil || src != "hook" || !strings.Contains(reason, "params_invalid") {
				t.Fatalf("the refusal: %v %q %q", err, src, reason)
			}
			if r.registryShardRows(t) != 1 {
				t.Errorf("%d shard rows: the shard stays registered", r.registryShardRows(t))
			}
		})
	}
}
