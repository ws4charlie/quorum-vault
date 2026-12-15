package consoleflows

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"sort"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/ws4charlie/quorum-vault/internal/ceremony"
	"github.com/ws4charlie/quorum-vault/internal/custody"
	"github.com/ws4charlie/quorum-vault/internal/flow"
	"github.com/ws4charlie/quorum-vault/internal/partition"
	"github.com/ws4charlie/quorum-vault/internal/shardrec"
)

// Kind hot_shard (V14c): a new hot shard added to the signing zone by a signed record, with no restart and no config patch. Console-admin starts it.
//
//	params  {"chain", "use": "withdrawals" | "gate", "scheme": "ecdsa-2of3", "label", "window_seconds" (optional, the DKG's request window), "await_funding": {"asset", "min"} (optional)}
//
// Steps, in order (R reversible, I irreversible):
//
//	validate               R  the chain is this core's (an EVM chain: any other is chain_not_supported), the use and scheme are allowed, no other shard flow is unfinished (each takes the next index)
//	dkg_propose            R  the dkg_authorization change (V13a); the party admins sign its request offline
//	dkg_await_approval     R  waits for M distinct admin signatures; cancelling the flow before this ends WITHDRAWS the change
//	dkg_ceremony           I  waits for the ceremony runner's marker; the keyset exists once it starts
//	verify_key             R  the address re-derived from the public key, the public key compared with party A's own report; a mismatch fails the flow (key_mismatch, ALERT)
//	shard_propose          R  the shard_activation change: the next index, one hot partition per asset of the chain, the verified key, and dkg_change_id (the DKG result the core binds the record to).
//	                          The core REFUSES at propose time (invalid_shard) a record it would refuse to register, so no zone version and no index is spent on it
//	shard_await_approval   R  the zone's operators AND the approvers of withdrawals (two quorums); cancelling before this ends withdraws the change
//	shard_await_apply      I  waits until the gateway, its replicas and both cosigners hold the record (shard_change_in_force); a record the zone refused fails the step
//	registry               R  waits until the core registered the shard (the core re-verifies the record's bytes and its DKG result; the worker cannot write the registry) and reads its row
//	await_funding          R  (optional) waits until the shard's address holds the minimum
//	finish                    the result: index, address, use, keyset, partitions, record version
//
// Irreversible: dkg_ceremony and shard_await_apply. Cancel is refused (409 flow_irreversible) once either has started and, before that, when a change of the flow is already approved.
// The flow holds public data only.

// HotShardParams are the params of the kind.
type HotShardParams struct {
	Chain         string `json:"chain"`
	Use           string `json:"use"`
	Scheme        string `json:"scheme"`
	Label         string `json:"label"`
	WindowSeconds int    `json:"window_seconds,omitempty"`
	AwaitFunding  *struct {
		Asset string `json:"asset"`
		Min   string `json:"min"`
	} `json:"await_funding,omitempty"`
}

var reLabel = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$`)

const (
	hotDKGSuffix   = "-dkg"
	hotShardSuffix = "-shard"
)

func hotParams(in *flow.In) (HotShardParams, error) {
	var p HotShardParams
	err := json.Unmarshal(in.Params, &p)
	return p, err
}

func validateHotShard(svc *custody.Service) func(json.RawMessage) (json.RawMessage, error) {
	return func(raw json.RawMessage) (json.RawMessage, error) {
		var p HotShardParams
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&p); err != nil || dec.More() {
			return nil, &flow.ParamError{Field: "params", Message: "params must be {chain, use, scheme, label[, window_seconds, await_funding]}: " + fmt.Sprint(err)}
		}
		bad := func(f, m string) (json.RawMessage, error) {
			return nil, &flow.ParamError{Field: "params." + f, Message: m}
		}
		if p.Chain == "" || len(p.Chain) > 64 {
			return bad("chain", "chain is required")
		}
		if svc != nil && svc.OnboardingChain() != "" {
			if p.Chain != svc.OnboardingChain() {
				return bad("chain", "chain_not_supported: this Vault serves the chain "+svc.OnboardingChain()+" only")
			}
			if svc.Cfg != nil && svc.Cfg.Family != "" && svc.Cfg.Family != custody.FamilyEVM {
				return bad("chain", "chain_not_supported: hot shards added at run time are EVM only")
			}
		}
		if p.Use != shardrec.UseWithdrawals && p.Use != shardrec.UseGate {
			return bad("use", "use is withdrawals or gate")
		}
		if p.Scheme != shardrec.SchemeECDSA2of3 {
			return bad("scheme", "scheme is "+shardrec.SchemeECDSA2of3+": the only scheme of an EVM hot shard")
		}
		if !reLabel.MatchString(p.Label) {
			return bad("label", "label is 1-64 characters of letters, digits, space, dot, dash and underscore")
		}
		if p.WindowSeconds != 0 && (p.WindowSeconds < 60 || p.WindowSeconds > 86400) {
			return bad("window_seconds", "window_seconds is from 60 to 86400")
		}
		if p.AwaitFunding != nil && !reDigits.MatchString(p.AwaitFunding.Min) {
			return bad("await_funding.min", "min is a whole number in the asset's base units (0 skips the wait)")
		}
		if p.AwaitFunding != nil && p.AwaitFunding.Asset == "" {
			return bad("await_funding.asset", "await_funding.asset is required")
		}
		return json.Marshal(p)
	}
}

// shardWiring says how the shard-record steps are named and keyed in the flow that holds them (hot_shard and gate_onboarding).
type shardWiring struct {
	propose, approval, apply string
	verify, dkgPropose       string // the steps whose results the record is made from
	keySuffix                string
	use                      func(in *flow.In) string
}

func (w shardWiring) key(in *flow.In) string { return changeKey(in) + w.keySuffix }

// verifyKeyStep is the verify_key step of both flows: the runner's word is re-checked (address derived from the public key, public key against party A's report) and a mismatch stops the flow.
func verifyKeyStep(log *slog.Logger, ceremonyStep, auditPrefix string) flow.Func {
	return func(ctx context.Context, in *flow.In) (json.RawMessage, error) {
		res, err := onbResult[ceremony.Result](in, ceremonyStep)
		if err != nil {
			return nil, err
		}
		if err := ceremony.VerifyResult(res); err != nil {
			in.Audit(auditPrefix+".key_mismatch", map[string]any{"keyset_id": res.KeysetID, "reason": err.Error()})
			if log != nil {
				log.Error("ALERT shard flow: the key does not check out", "flow", in.FlowID.String(), "requested_by", in.RequestedBy, "keyset", res.KeysetID, "reason", err.Error())
			}
			return nil, &flow.StepError{Code: "key_mismatch", Message: err.Error()}
		}
		addr := strings.ToLower(res.Addresses["evm"])
		in.Audit(auditPrefix+".key_verified", map[string]any{"keyset_id": res.KeysetID, "address": addr})
		return json.Marshal(onbVerified{KeysetID: res.KeysetID, PublicKey: res.PublicKey, Address: addr, Generation: res.Generation, Verified: true})
	}
}

type shardProposed struct {
	proposed
	Index       int      `json:"index"`
	Use         string   `json:"use"`
	Partitions  []string `json:"partitions"`
	DKGChangeID string   `json:"dkg_change_id"`
}

// proposeShard is the shard_propose step: the record, made from the verified key and the flow's DKG change, proposed to the zone's operators and approvers. The core refuses at CreateChange what it
// would refuse to register (invalid_shard); the step is idempotent by the flow's key.
func proposeShard(ctx context.Context, svc *custody.Service, in *flow.In, w shardWiring) (json.RawMessage, error) {
	ctx = custody.WithActor(ctx, in.RequestedBy)
	if c, err := svc.ChangeByKey(ctx, in.RequestedBy, w.key(in)); err == nil { // a second run: the change is already there
		var p shardrec.ShardPayload
		_ = json.Unmarshal(c.Payload, &p)
		return json.Marshal(shardProposed{proposed: proposed{ChangeID: c.ID, Version: p.Version, Hash: hex.EncodeToString(c.Hash[:])}, Index: p.Shard.Index, Use: p.Shard.Use, Partitions: p.Shard.Partitions, DKGChangeID: p.Shard.DKGChangeID})
	} else if !errors.Is(err, custody.ErrNotFound) {
		return nil, err
	}
	// one shard flow at a time, checked again here: validate ran once, and a failed flow that is retried later skipped it (a newer flow may have been validated while it was failed)
	if n, err := shardFlowRacing(ctx, in); err != nil {
		return nil, err
	} else if n > 0 {
		return nil, &flow.StepError{Code: "shard_flow_in_progress", Message: "another hot shard or Gate onboarding flow is unfinished: it takes the same shard index; finish or cancel it first"}
	}
	v, err := onbResult[onbVerified](in, w.verify)
	if err != nil || !v.Verified {
		return nil, &flow.StepError{Code: "key_not_verified", Message: "the key was not verified: the shard record is made from a verified key only"}
	}
	var dk dkgProposed
	if err := json.Unmarshal(in.Results[w.dkgPropose], &dk); err != nil || dk.ChangeID == "" {
		return nil, fmt.Errorf("the %s step has no change", w.dkgPropose)
	}
	pub, err := uncompressedKey(v.PublicKey)
	if err != nil {
		return nil, &flow.StepError{Code: "key_mismatch", Message: err.Error()}
	}
	if svc.Cfg == nil {
		return nil, &flow.StepError{Code: "not_configured", Message: "this worker has no custody config"}
	}
	idx := svc.HotShardCount()
	parts := make([]string, 0, len(svc.Cfg.AssetList))
	for _, a := range svc.Cfg.AssetList {
		parts = append(parts, svc.HotPartition(a, idx))
	}
	sort.Strings(parts)
	ver, err := svc.NextShardVersion(ctx)
	if err != nil {
		return nil, err
	}
	pl := shardrec.ShardPayload{Version: ver, Shard: shardrec.ShardDef{Chain: svc.Cfg.Chain, Use: w.use(in), Index: idx, KeysetID: v.KeysetID, Scheme: shardrec.SchemeECDSA2of3,
		PublicKey: pub, Address: v.Address, Partitions: parts, DKGChangeID: dk.ChangeID}}
	payload, _ := json.Marshal(pl)
	c, _, err := svc.CreateChange(ctx, custody.ChangeRequest{Kind: shardrec.ChangeKind, Payload: payload, RequestedBy: in.RequestedBy, IdempotencyKey: w.key(in),
		Guard: func(ctx context.Context, tx pgx.Tx) error { return flowStillActive(ctx, tx, in.FlowID) }})
	var ic *custody.InvalidChange
	if errors.As(err, &ic) {
		return nil, &flow.StepError{Code: "invalid_shard", Message: ic.Msg}
	}
	if err != nil {
		return nil, err
	}
	in.Audit("console.shard.proposed", map[string]any{"change_id": c.ID, "index": idx, "use": pl.Shard.Use, "keyset_id": v.KeysetID, "dkg_change_id": dk.ChangeID})
	return json.Marshal(shardProposed{proposed: proposed{ChangeID: c.ID, Version: ver, Hash: hex.EncodeToString(c.Hash[:])}, Index: idx, Use: pl.Shard.Use, Partitions: parts, DKGChangeID: dk.ChangeID})
}

// awaitShardApply waits until the zone holds the record at every checker (shard_change_in_force); a record the zone refused fails the step.
func awaitShardApply(ctx context.Context, svc *custody.Service, in *flow.In, w shardWiring) (json.RawMessage, error) {
	p, err := proposalOf(in, w.propose)
	if err != nil {
		return nil, err
	}
	g, err := svc.ShardProgressOf(ctx, p.ChangeID)
	if err != nil {
		return nil, err
	}
	if g.ApplyError != nil {
		if nerr := svc.NoteGateChangeApplyFailed(ctx, p.ChangeID, *g.ApplyError); nerr != nil {
			return nil, nerr
		}
		return nil, &flow.StepError{Code: "apply_refused", Message: "the signing zone refused the record: " + *g.ApplyError}
	}
	if g.Status != custody.ChangeApplied {
		if !g.HandedOver || !g.InForce {
			return nil, flow.ErrNotYet
		}
		if err := svc.MarkShardChangeApplied(ctx, p.ChangeID); err != nil {
			if errors.Is(err, custody.ErrNotYet) {
				return nil, flow.ErrNotYet
			}
			return nil, err
		}
	}
	return json.Marshal(map[string]any{"change_id": p.ChangeID, "version": p.Version})
}

// shardRegistryStep waits until the core registered the shard of the flow's record and reads its row: later steps take the address from the registry, never from a step result.
func shardRegistryStep(ctx context.Context, svc *custody.Service, in *flow.In, w shardWiring) (json.RawMessage, error) {
	p, err := proposalOf(in, w.propose)
	if err != nil {
		return nil, err
	}
	r, ok, err := svc.RegisteredShardOf(ctx, in.Q, p.ChangeID)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, shardRefusedOrWait(ctx, in, p.ChangeID)
	}
	return json.Marshal(map[string]any{"index": r.Index, "use": r.Use, "address": strings.ToLower(r.Address), "keyset_id": r.KeysetID, "partitions": r.Partitions, "change_id": p.ChangeID})
}

// shardRefusedOrWait is what a step that waits for the core's registration does when the row is not there: the core's permanent refusal of the record fails the step (registration_refused, with the
// reason: the key stays on the zone and the index is taken, the operators start a new flow), else it waits. Only the core writes the refusal.
func shardRefusedOrWait(ctx context.Context, in *flow.In, changeID string) error {
	r, refused, err := custody.ShardRefusalOf(ctx, in.Q, changeID)
	if err != nil {
		return err
	}
	if refused {
		return &flow.StepError{Code: "registration_refused", Message: "the core refused to register the shard (" + r.Source + "): " + r.Reason + ". The key stays on the signing zone and its index is taken: start a new flow"}
	}
	return flow.ErrNotYet
}

type shardRegistered struct {
	Index      int      `json:"index"`
	Use        string   `json:"use"`
	Address    string   `json:"address"`
	KeysetID   string   `json:"keyset_id"`
	Partitions []string `json:"partitions"`
	ChangeID   string   `json:"change_id"`
}

// shardOnCancel withdraws the flow's pending changes (the DKG's, the shard record's, and for onboarding the setting's) in the cancel's own transaction; an approved one refuses the cancel.
func shardOnCancel(svc *custody.Service, suffixes ...string) func(ctx context.Context, tx pgx.Tx, c flow.CancelCtx) error {
	return func(ctx context.Context, tx pgx.Tx, c flow.CancelCtx) error {
		if svc == nil {
			return errors.New("no custody service")
		}
		for _, suffix := range suffixes {
			err := svc.WithdrawFlowChange(ctx, tx, c.RequestedBy, "flow-"+c.FlowID.String()+suffix, c.FlowID.String(), c.Actor)
			if errors.Is(err, custody.ErrChangeApproved) {
				return flow.ErrIrreversible
			}
			if err != nil {
				return err
			}
		}
		return nil
	}
}

// shardFlowsInProgress counts the earlier unfinished flows that take a shard index (both kinds): two at once would both pick the next index.
func shardFlowsInProgress(ctx context.Context, in *flow.In) (int, error) {
	var n int
	err := in.Q.QueryRow(ctx, `SELECT count(*) FROM flows WHERE kind IN ('gate_onboarding', 'hot_shard') AND org = $1 AND id <> $2 AND status IN ('running', 'waiting')
		AND (created_at, id) < (SELECT created_at, id FROM flows WHERE id = $2)`, in.Org, in.FlowID).Scan(&n)
	return n, err
}

// shardFlowRacing counts the other shard flows that would take the same index as this one, for the propose step (the validate step's count does not see a failed flow that is retried later): a flow
// older than this one that is unfinished, and any unfinished flow that is newer and already past its validate (it was validated while this one was failed, and this one was retried since).
// Failed flows are not counted (a flow that failed with registration_refused is over), nor cancelled ones.
func shardFlowRacing(ctx context.Context, in *flow.In) (int, error) {
	var n int
	err := in.Q.QueryRow(ctx, `SELECT count(*) FROM flows g WHERE g.kind IN ('gate_onboarding', 'hot_shard') AND g.org = $1 AND g.id <> $2 AND g.status IN ('running', 'waiting')
		AND ((g.created_at, g.id) < (SELECT created_at, id FROM flows WHERE id = $2)
		     OR EXISTS (SELECT 1 FROM flow_steps s WHERE s.flow_id = g.id AND s.name = 'validate' AND s.status = 'done'))`, in.Org, in.FlowID).Scan(&n)
	return n, err
}

// HotShard is the kind. d may be nil (the core only checks params).
func HotShard(d *OnboardingDeps) flow.Kind {
	svc := d.svc()
	need := func() error {
		if svc == nil {
			return &flow.StepError{Code: "not_configured", Message: "this worker cannot run the hot shard flow (no custody service)"}
		}
		return nil
	}
	dw := dkgWiring{propose: "dkg_propose", approval: "dkg_await_approval", ceremony: "dkg_ceremony", keySuffix: hotDKGSuffix, params: func(in *flow.In) (DKGParams, error) {
		p, err := hotParams(in)
		return DKGParams{Scheme: p.Scheme, WindowSeconds: p.WindowSeconds}, err
	}}
	sw := shardWiring{propose: "shard_propose", approval: "shard_await_approval", apply: "shard_await_apply", verify: "verify_key", dkgPropose: "dkg_propose", keySuffix: hotShardSuffix,
		use: func(in *flow.In) string { p, _ := hotParams(in); return p.Use }}
	var log *slog.Logger
	if d != nil {
		log = d.Log
	}
	steps := []flow.Step{{Name: "validate", Run: func(ctx context.Context, in *flow.In) (json.RawMessage, error) {
		if err := need(); err != nil {
			return nil, err
		}
		p, err := hotParams(in)
		if err != nil {
			return nil, err
		}
		if svc.Cfg == nil || (svc.Cfg.Family != "" && svc.Cfg.Family != custody.FamilyEVM) {
			return nil, &flow.StepError{Code: "chain_not_supported", Message: "hot shards added at run time are EVM only"}
		}
		if p.Chain != svc.OnboardingChain() {
			return nil, &flow.StepError{Code: "chain_not_supported", Message: "this Vault serves the chain " + svc.OnboardingChain() + " only"}
		}
		n, err := shardFlowsInProgress(ctx, in)
		if err != nil {
			return nil, err
		}
		if n > 0 {
			return nil, &flow.StepError{Code: "shard_flow_in_progress", Message: "another hot shard or Gate onboarding flow is unfinished: finish or cancel it first (one at a time: each takes the next shard index)"}
		}
		return json.Marshal(map[string]any{"chain": p.Chain, "use": p.Use, "label": p.Label})
	}}}
	steps = append(steps, dkgSteps(svc, dw)...)
	steps = append(steps,
		flow.Step{Name: "verify_key", Run: verifyKeyStep(log, "dkg_ceremony", "console.hotshard")},
		flow.Step{Name: sw.propose, Run: func(ctx context.Context, in *flow.In) (json.RawMessage, error) {
			if err := need(); err != nil {
				return nil, err
			}
			return proposeShard(ctx, svc, in, sw)
		}},
		flow.Step{Name: sw.approval, Run: func(ctx context.Context, in *flow.In) (json.RawMessage, error) {
			return awaitApprovalW(ctx, svc, in, sw.propose)
		}},
		flow.Step{Name: sw.apply, Irreversible: true, Run: func(ctx context.Context, in *flow.In) (json.RawMessage, error) {
			return awaitShardApply(ctx, svc, in, sw)
		}},
		flow.Step{Name: "registry", Run: func(ctx context.Context, in *flow.In) (json.RawMessage, error) {
			return shardRegistryStep(ctx, svc, in, sw)
		}},
		flow.Step{Name: "await_funding", Run: func(ctx context.Context, in *flow.In) (json.RawMessage, error) { return hotShardFunding(ctx, in) }},
		flow.Step{Name: "finish", Run: func(ctx context.Context, in *flow.In) (json.RawMessage, error) {
			r, err := onbResult[shardRegistered](in, "registry")
			if err != nil {
				return nil, err
			}
			v, err := onbResult[onbVerified](in, "verify_key")
			if err != nil {
				return nil, err
			}
			pr, _ := proposalOf(in, sw.propose)
			out := map[string]any{"index": r.Index, "use": r.Use, "address": r.Address, "partitions": r.Partitions, "shard_record_version": pr.Version, "change_id": r.ChangeID,
				"keyset": map[string]any{"keyset_id": v.KeysetID, "public_key": v.PublicKey, "generation": v.Generation}}
			if f, err := onbResult[map[string]any](in, "await_funding"); err == nil {
				out["funding"] = f
			}
			return json.Marshal(out)
		}},
	)
	return flow.Kind{Name: "hot_shard", Validate: validateHotShard(svc), Steps: steps, OnCancel: shardOnCancel(svc, hotDKGSuffix, hotShardSuffix)}
}

func hotShardFunding(ctx context.Context, in *flow.In) (json.RawMessage, error) {
	p, err := hotParams(in)
	if err != nil {
		return nil, err
	}
	reg, err := onbResult[shardRegistered](in, "registry") // the address is the registry's, never a step result of the DKG
	if err != nil {
		return nil, err
	}
	if p.AwaitFunding == nil || strings.Trim(p.AwaitFunding.Min, "0") == "" {
		return json.Marshal(map[string]any{"skipped": true, "address": reg.Address})
	}
	var enough bool
	var amount string
	err = in.Q.QueryRow(ctx, `SELECT amount::text, amount >= $3::numeric FROM wallet_balances WHERE lower(address) = lower($1) AND asset = $2`, reg.Address, p.AwaitFunding.Asset, p.AwaitFunding.Min).Scan(&amount, &enough)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && !enough) {
		return nil, flow.ErrNotYet
	}
	if err != nil {
		return nil, err
	}
	in.Audit("console.hotshard.funded", map[string]any{"address": reg.Address, "asset": p.AwaitFunding.Asset, "balance": amount})
	return json.Marshal(map[string]any{"address": reg.Address, "asset": p.AwaitFunding.Asset, "balance": amount, "min": p.AwaitFunding.Min})
}

var reShardKey = regexp.MustCompile(`^flow-([0-9a-f-]{36})` + hotShardSuffix + `$`)

// OnboardingShardHook is what the CORE does, in the transaction that registers a shard, for a gate_onboarding flow's record: it registers the flow's Gate client and wallet on the shard's partition.
// Nothing here comes from the worker: the record is the one the zone applied and the core re-verified (its DKG result included), and the flow is found by the change's own key and requester.
//   - the record is of use gate, and its keyset is the one made from the flow's id (the DKG change the record names is the flow's own);
//   - the partition is the core's own partition of the flow's first asset at the record's index, one of the record's partitions;
//   - the client and wallet are registered by the core's registry code, bound to the flow (the wallet id is made from the flow's id).
//
// A refusal (slug_taken, partition_taken, register_refused) leaves the shard registered and is logged as an ALERT by the registry loop.
func OnboardingShardHook(svc *custody.Service) custody.ShardHook {
	return func(ctx context.Context, tx pgx.Tx, ch custody.ShardChange, d shardrec.ShardDef) error {
		m := reShardKey.FindStringSubmatch(ch.Key)
		if m == nil {
			return nil
		}
		fid, err := uuid.Parse(m[1])
		if err != nil {
			return nil
		}
		var kind, org string
		var params []byte
		err = tx.QueryRow(ctx, `SELECT kind, org, params FROM flows WHERE id = $1 AND requested_by = $2`, fid, ch.RequestedBy).Scan(&kind, &org, &params)
		if errors.Is(err, pgx.ErrNoRows) || (err == nil && (kind != "gate_onboarding" || org != svc.Org())) {
			return nil // not an onboarding flow's record
		}
		if err != nil {
			return err
		}
		refuse := func(code, msg string) error { return &custody.HookRefusal{Msg: code + ": " + msg} }
		// Only a DECIDED answer is a refusal: signed or committed data that says no (unreadable flow params, no limits, a key that is not this flow's, a taken slug). Any error of a query is not: it is
		// returned as it is, the whole registration is undone and tried again.
		var p OnboardingParams
		if err := json.Unmarshal(params, &p); err != nil {
			return refuse("params_invalid", "the flow's params cannot be read: "+err.Error())
		}
		if len(p.Limits) == 0 {
			return refuse("params_invalid", "the flow has no limits, so no asset to name the wallet's partition")
		}
		if d.Use != shardrec.UseGate {
			return refuse("use_mismatch", "an onboarding flow's shard is a gate shard")
		}
		if d.KeysetID != ceremony.MintKeysetID(fid.String()) {
			return refuse("keyset_mismatch", "the record's keyset is not the one made from this flow's id")
		}
		var dkgID string
		switch err := tx.QueryRow(ctx, `SELECT id::text FROM change_requests WHERE requested_by = $1 AND idempotency_key = $2 AND kind = $3`, ch.RequestedBy, "flow-"+fid.String()+onbDKGSuffix, ceremony.ChangeKind).Scan(&dkgID); {
		case errors.Is(err, pgx.ErrNoRows):
			return refuse("keyset_mismatch", "this flow has no DKG change")
		case err != nil:
			return err // a timeout, a cancel, a reset: not a decision
		case dkgID != d.DKGChangeID:
			return refuse("keyset_mismatch", "the record's DKG change is not this flow's")
		}
		assets := make([]string, 0, len(p.Limits))
		for a := range p.Limits {
			assets = append(assets, a)
		}
		sort.Strings(assets)
		part := svc.HotPartition(assets[0], d.Index)
		if k, err := partition.Parse(part); err != nil || k.Shard != d.Index || k.Asset != assets[0] || k.String() != part || !contains(d.Partitions, part) {
			return refuse("partition_format", "the partition "+part+" is not one of the record's")
		}
		addr := strings.ToLower(d.Address)
		w := custody.GateWalletReg{ID: walletIDOfFlow(fid), Name: p.Name, Chain: p.Chain, Partition: part, Address: &addr}
		cn, wn, err := svc.OnboardGateIn(ctx, tx, custody.OnboardIn{FlowID: fid, Slug: p.Slug, Wallet: w, RequestedBy: ch.RequestedBy})
		switch {
		case errors.Is(err, custody.ErrOnboardSlugTaken):
			return refuse("slug_taken", "the Gate client for this slug is already registered and is not this flow's")
		case errors.Is(err, custody.ErrOnboardPartitionTaken):
			return refuse("partition_taken", "another Gate wallet holds the partition "+part)
		case err != nil:
			// including ErrInvalid (the Gate registry's partition rules): those are decided from the in-memory Config (isHotPartitionOf, checkShardFitsGate, the shard the registering transaction pre-set),
			// not from committed state, so they are NOT recorded as a refusal: the registration is undone and tried again. The checks that matter for this record (partition_format above, the slug and the
			// partition's holder) are decided from the data.
			return err
		}
		return flow.Audit(ctx, tx, "console.onboarding.registered", fid, ch.RequestedBy, "system", map[string]any{"wallet_id": w.ID, "partition": part, "address": addr, "new_client": cn, "new_wallet": wn, "keyset_id": d.KeysetID})
	}
}

func contains(a []string, s string) bool {
	for _, x := range a {
		if x == s {
			return true
		}
	}
	return false
}
