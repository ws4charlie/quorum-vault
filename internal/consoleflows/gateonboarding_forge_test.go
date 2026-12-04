package consoleflows

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/crypto"

	"github.com/ws4charlie/quorum-vault/internal/ceremony"
	"github.com/ws4charlie/quorum-vault/internal/console/zoneread"
	"github.com/ws4charlie/quorum-vault/internal/custody"
	"github.com/ws4charlie/quorum-vault/internal/flow"
	"github.com/ws4charlie/quorum-vault/internal/gateway"
)

// registryCount is the rows a forged or refused onboarding must not leave: confirmations, Gate wallets and registered clients.
func (r *onbRig) registryCount(t *testing.T) (n int) {
	t.Helper()
	r.pool.QueryRow(context.Background(), `SELECT (SELECT count(*) FROM flow_confirmations) + (SELECT count(*) FROM gate_wallets) + (SELECT count(*) FROM gate_clients WHERE registered_at > 'epoch')`).Scan(&n)
	return
}

// Guard (P1 of the V13b review): a compromised WORKER cannot get a Gate wallet registered at an address of its choosing. The worker's tools are its own UPDATEs of flow_steps (status, result)
// and whatever the database lets its role do: it forges verify_key's result and shard_patch's partition, and tries to mark shard_apply done without a confirmation, to change a done step's
// result, to write the registry and to call the old registration function. None of that registers anything; the real registration is the CORE's, at the admin's confirmation, from the
// runner's marker and the core's config, so the wallet carries the real address whatever the worker wrote.
func TestWorkerCannotForgeTheRegistration(t *testing.T) {
	r := newOnbRig(t)
	ctx := context.Background()
	f, err := r.start(t, "carol", "onb-forge", r.params(t, nil))
	if err != nil {
		t.Fatal(err)
	}
	f, cid, keyset := r.toCeremony(t, f)
	r.mark(t, cid, r.ceremonyResult(keyset, nil))
	// the engine stops here: what follows is the worker's role acting by hand
	const evil = "0x00000000000000000000000000000000000bad1"
	w := r.worker
	exec := func(q string, args ...any) error { _, err := w.Exec(ctx, q, args...); return err }
	forge := map[string]string{
		"verify_key":  `{"verified":true,"address":"` + evil + `","keyset_id":"` + keyset + `"}`,
		"shard_patch": `{"partition":"qv-us/evm-kind/USDC/hot/omnibus/9","address":"` + evil + `"}`,
	}
	for name, result := range forge { // the worker may move its own steps: pending -> running -> done with a result of its choice
		for _, to := range []string{"running", "done"} {
			if err := exec(`UPDATE flow_steps SET status = $3, result = CASE WHEN $3 = 'done' THEN $4::jsonb ELSE result END WHERE flow_id = $1 AND name = $2`, f.ID, name, to, result); err != nil {
				t.Fatalf("%s -> %s: the forgery of a step the worker owns must be possible for the test to mean anything: %v", name, to, err)
			}
		}
	}
	// a done step's result cannot change afterwards
	if err := exec(`UPDATE flow_steps SET result = '{"verified":true,"address":"0x1"}'::jsonb WHERE flow_id = $1 AND name = 'verify_key'`, f.ID); err == nil {
		t.Error("the worker changed a done step's result")
	}
	// an assisted step cannot be done without a confirmation
	if err := exec(`UPDATE flow_steps SET status = 'running' WHERE flow_id = $1 AND name = 'shard_apply'`, f.ID); err != nil {
		t.Fatal(err)
	}
	if err := exec(`UPDATE flow_steps SET status = 'done' WHERE flow_id = $1 AND name = 'shard_apply'`, f.ID); err == nil {
		t.Error("the worker marked an assisted step done without a confirmation")
	}
	// the registry is not the worker's to write, and the old door is gone
	if err := exec(`INSERT INTO gate_wallets (wallet_id, org, name, chain, partition, address, gate_client, created_by) VALUES ('11111111-1111-4111-8111-111111111111', $1, 'x', 'evm-kind', 'qv-us/evm-kind/USDC/hot/omnibus/1', $2, 'spiffe://quorumvault/business/agentgate-evil', 'w')`, onbOrg, evil); err == nil {
		t.Error("the worker wrote the registry")
	}
	if err := exec(`SELECT gate_onboarding_register($1)`, f.ID); err == nil {
		t.Error("the old worker door gate_onboarding_register still works")
	}
	if n := r.registryCount(t); n != 0 {
		t.Fatalf("%d registry rows after the worker's forgeries", n)
	}
	// the admin applies the patch and confirms: the CORE registers from the runner's marker and its own config (the running step is confirmable)
	r.applyConfig()
	if _, err := flow.ConfirmBy(ctx, r.core, r.reg, onbOrg, f.ID, "shard_apply", "admin-1"); err != nil {
		t.Fatal(err)
	}
	var addr, part string
	if err := r.pool.QueryRow(ctx, `SELECT address, partition FROM gate_wallets`).Scan(&addr, &part); err != nil {
		t.Fatal(err)
	}
	if addr != r.address() || part != "qv-us/evm-kind/USDC/hot/omnibus/1" {
		t.Errorf("the wallet carries %s on %s, want the runner's key %s on shard 1", addr, part, r.address())
	}
	var n int
	r.pool.QueryRow(ctx, `SELECT count(*) FROM gate_wallets WHERE address = $1 OR partition LIKE '%/9'`, evil).Scan(&n)
	if n != 0 {
		t.Errorf("a wallet carries the forged address or partition")
	}
}

// Guard: the core's confirmation verifies the runner's marker itself. A forged or mismatched result (a forged address, another key at party A, no report of party A, another scheme or keyset),
// no marker, a core that does not run the new config, a client that already exists and a partition another wallet holds are each REFUSED (409, a stable code) and register nothing.
// Mutation-checked: with ceremony.VerifyResult returning nil the forged cases register a wallet.
func TestConfirmRefusesForgedOrMismatchedResults(t *testing.T) {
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
			// the worker's own verify_key (an early check) stops such a flow before shard_apply; to test the CORE alone the flow is put where an admin could confirm: the step waiting
			r.pool.Exec(ctx, `UPDATE flows SET status = 'waiting' WHERE id = $1`, f.ID)
			r.pool.Exec(ctx, `UPDATE flow_steps SET status = 'waiting' WHERE flow_id = $1 AND name = 'shard_apply'`, f.ID)
			r.applyConfig()
			var ce *flow.ConfirmError
			if _, err := flow.ConfirmBy(ctx, r.core, r.reg, onbOrg, f.ID, "shard_apply", "admin-1"); !errors.As(err, &ce) || ce.Code != "key_mismatch" {
				t.Fatalf("confirm: %v, want key_mismatch", err)
			}
			if n := r.registryCount(t); n != 0 {
				t.Errorf("%d registry rows after a refused confirmation", n)
			}
		})
	}
	t.Run("the core does not run the new config", func(t *testing.T) {
		r := newOnbRig(t)
		f, _ := r.start(t, "carol", "onb-nc", r.params(t, nil))
		f, cid, keyset := r.toCeremony(t, f)
		r.mark(t, cid, r.ceremonyResult(keyset, nil))
		f = r.until(t, f.ID, waitingAt("shard_apply"))
		var ce *flow.ConfirmError
		if _, err := flow.ConfirmBy(context.Background(), r.core, r.reg, onbOrg, f.ID, "shard_apply", "admin-1"); !errors.As(err, &ce) || ce.Code != "shard_not_applied" {
			t.Fatalf("confirm before the core runs the new config: %v", err)
		}
		if !strings.Contains(ce.Message, "apply the patch and restart first") {
			t.Errorf("the message does not say what to do: %s", ce.Message)
		}
		if n := r.registryCount(t); n != 0 {
			t.Errorf("%d registry rows", n)
		}
	})
	t.Run("the client already exists and is not this flow's", func(t *testing.T) {
		r := newOnbRig(t)
		ctx := context.Background()
		f, _ := r.start(t, "carol", "onb-st", r.params(t, nil))
		f, cid, keyset := r.toCeremony(t, f)
		r.mark(t, cid, r.ceremonyResult(keyset, nil))
		f = r.until(t, f.ID, waitingAt("shard_apply"))
		name, _ := custody.GateClientName("acme") // somebody registers the slug after the flow's validate step
		tx, _ := r.pool.Begin(ctx)
		r.svc.RegisterGateClient(ctx, tx, name, "ops")
		tx.Commit(ctx)
		r.applyConfig()
		var ce *flow.ConfirmError
		if _, err := flow.ConfirmBy(ctx, r.core, r.reg, onbOrg, f.ID, "shard_apply", "admin-1"); !errors.As(err, &ce) || ce.Code != "slug_taken" {
			t.Fatalf("confirm onto an existing client: %v", err)
		}
		var n int
		r.pool.QueryRow(ctx, `SELECT count(*) FROM gate_wallets`).Scan(&n)
		if n != 0 {
			t.Errorf("a wallet was attached to an existing client")
		}
	})
	t.Run("another wallet holds the partition", func(t *testing.T) {
		r := newOnbRig(t)
		ctx := context.Background()
		f, _ := r.start(t, "carol", "onb-pt", r.params(t, nil))
		f, cid, keyset := r.toCeremony(t, f)
		r.mark(t, cid, r.ceremonyResult(keyset, nil))
		f = r.until(t, f.ID, waitingAt("shard_apply"))
		r.applyConfig()
		addr := "0x00000000000000000000000000000000000000cc"
		tx, _ := r.pool.Begin(ctx)
		n2, _ := custody.GateClientName("squatter")
		r.svc.RegisterGateClient(ctx, tx, n2, "ops")
		if _, err := r.svc.RegisterGateWallet(ctx, tx, custody.GateWalletReg{ID: "22222222-2222-4222-8222-222222222222", Name: "sq", Chain: "evm-kind", Partition: "qv-us/evm-kind/USDC/hot/omnibus/1", Address: &addr, Client: n2}, "ops"); err != nil {
			t.Fatal(err)
		}
		tx.Commit(ctx)
		var ce *flow.ConfirmError
		if _, err := flow.ConfirmBy(ctx, r.core, r.reg, onbOrg, f.ID, "shard_apply", "admin-1"); !errors.As(err, &ce) || ce.Code != "partition_taken" {
			t.Fatalf("confirm onto a taken partition: %v", err)
		}
	})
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
