package consoleflows

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/ethereum/go-ethereum/crypto"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/ws4charlie/quorum-vault/internal/auth"
	"github.com/ws4charlie/quorum-vault/internal/ceremony"
	"github.com/ws4charlie/quorum-vault/internal/console/zoneread"
	"github.com/ws4charlie/quorum-vault/internal/custody"
	"github.com/ws4charlie/quorum-vault/internal/flow"
	"github.com/ws4charlie/quorum-vault/internal/gateway"
	"github.com/ws4charlie/quorum-vault/internal/idp"
	"github.com/ws4charlie/quorum-vault/internal/partition"
	"github.com/ws4charlie/quorum-vault/internal/pki"
)

// Kind gate_onboarding (V13b): one resumable flow that onboards a new Gate wallet, composing V9 to V13a. Console-admin starts it (console.kindRoles).
//
//	params  {"slug", "chain", "gate_kid", "gate_public_key" (Ed25519, base64url), "name", "delivery": {"mode", "sealed_public_key"}, "limits": {asset: {per_payment, per_hour, per_day}},
//	         "csr_pem", "dkg": {"scheme": "ecdsa-2of3", "window_seconds"}, "await_funding": {"asset", "min"} (optional: wait until the new address holds at least min of asset)}
//
// Steps, in order (R reversible, I irreversible, A assisted: waits for a console-admin's confirmation):
//
//	validate               R  the slug is free (or held by this flow's own earlier run) and no other onboarding is running; nothing else touches the wallet's partition
//	dkg_propose            R  the dkg_authorization change (V13a): the party admins sign its request offline
//	dkg_await_approval     R  waits for M distinct admin signatures; cancelling the flow before this ends WITHDRAWS the change
//	dkg_ceremony           I  waits for the ceremony runner's marker; the keyset exists once it starts. A refusal or a failed ceremony fails the step
//	verify_key             R  re-derives the address from the public key itself and compares the public key with party A's own report (VerifyResult); a mismatch fails the flow
//	                          with key_mismatch and an ALERT. Nothing later uses an address this step did not pass
//	shard_patch            R  computes the config patch for the new hot shard (the signing config of the gateway and both cosigners, the business config) and shows it in its result
//	shard_apply            A  waits for a console-admin's confirmation; THE CONFIRMATION REGISTERS THE GATE, in the core (onboardingOnConfirm: the runner's marker, the core's config); refused with 409 shard_not_applied
//	                          while the core does not run the new config. The worker's half waits until its own config knows the registered partition
//	register               R  waits until the registry holds this flow's wallet (registered by the core at the confirmation) and reads it; later steps take the address and partition from the registry row
//	setting_propose        R  the gate_setting change (V9): the setting in force plus Gate's key and kid, the wallet and its limits
//	setting_await_approval R  waits for two operators; cancelling before this ends withdraws the change
//	setting_await_apply    I  waits until the signing zone applied it and every checker reports the version
//	idp_spec               R  the client Gate needs in the IdP: id agentgate-<slug>, client credentials only, roles claim exactly "gate", the core's audience
//	idp                    A  dev and test (an adapter is configured): the V11 step makes the client and delivers its secret. Production: waits for a console-admin to confirm that it was
//	                          made by hand; the flow cannot check the client without its secret, and says so (verified: false)
//	cert                   R  V12: OpenBao signs the CSR for business/agentgate-<slug>
//	await_funding          R  (optional) waits until the new address holds the minimum
//	finish                    the result: wallet_id, address, client_id, certificate serial and not_after, gate_setting version, keyset
//
// Irreversible steps: dkg_ceremony (a key exists once the ceremony has started) and setting_await_apply (the setting is in force once the operators approved it). Cancel is refused (409
// flow_irreversible) once either has started and, before that, when a change of the flow is already approved. Before them cancel withdraws the pending changes in its own transaction.
// Every step is idempotent by the flow's id; the flow resumes from its rows after any crash. The flow holds public data only: no seed, share, signing key, client secret or
// private key (the sealed secret, when Gate asks for sealed delivery, is the V11 step's ciphertext).

// OnboardingParams are the params of the kind.
type OnboardingParams struct {
	Slug          string `json:"slug"`
	Chain         string `json:"chain"`
	GateKID       string `json:"gate_kid"`
	GatePublicKey string `json:"gate_public_key"`
	Name          string `json:"name"`
	Delivery      struct {
		Mode            string `json:"mode"`
		SealedPublicKey string `json:"sealed_public_key,omitempty"`
	} `json:"delivery"`
	Limits       map[string]gateway.GateLimitFile `json:"limits"`
	CSRPEM       string                           `json:"csr_pem"`
	DKG          DKGParams                        `json:"dkg"`
	AwaitFunding *struct {
		Asset string `json:"asset"`
		Min   string `json:"min"`
	} `json:"await_funding,omitempty"`
}

var (
	reOnbKID  = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	reOnbName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
	reDigits  = regexp.MustCompile(`^[0-9]{1,40}$`)
)

// OnboardingDeps is what the steps need beyond the custody service. Every field may be nil: the step that needs it then fails with a stable code (the core registers the kind with
// none, to check params).
type OnboardingDeps struct {
	Svc  *custody.Service
	IDP  *IDPDeps  // nil or an IDP without an adapter: the idp step is assisted (production)
	Cert *CertDeps // nil: the cert step fails with pki_not_configured
	// Audience is the audience of the core's tokens, for the IdP client's spec when there is no IDP adapter (production).
	Audience string
	Log      *slog.Logger // the ALERT of a key mismatch (nil: only the audit event and the failed step)
	// IDPAssisted makes the idp step assisted (production); set from the environment by both programs (IDPAssistedFor).
	IDPAssisted bool
}

// IDPAssistedFor is whether the idp step is a person's in this environment: everywhere but dev and test.
func IDPAssistedFor(env auth.Environment) bool { return env != auth.Dev && env != auth.Test }

func (d *OnboardingDeps) svc() *custody.Service {
	if d == nil {
		return nil
	}
	return d.Svc
}

// ValidateOnboardingParams returns the validator of the kind. With svc the chain and the limits are checked against the core's config as well.
func validateOnboarding(svc *custody.Service) func(json.RawMessage) (json.RawMessage, error) {
	return func(raw json.RawMessage) (json.RawMessage, error) {
		var p OnboardingParams
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&p); err != nil || dec.More() {
			return nil, &flow.ParamError{Field: "params", Message: "params must be {slug, chain, gate_kid, gate_public_key, name, delivery, limits, csr_pem, dkg[, await_funding]}: " + fmt.Sprint(err)}
		}
		bad := func(f, m string) (json.RawMessage, error) {
			return nil, &flow.ParamError{Field: "params." + f, Message: m}
		}
		if !reGateSlug.MatchString(p.Slug) {
			return bad("slug", "slug is 1-32 characters of [a-z0-9-]")
		}
		if p.Chain == "" || len(p.Chain) > 64 {
			return bad("chain", "chain is required")
		}
		if svc != nil && svc.OnboardingChain() != "" && p.Chain != svc.OnboardingChain() {
			return bad("chain", "this Vault serves the chain "+svc.OnboardingChain()+" only")
		}
		if !reOnbKID.MatchString(p.GateKID) {
			return bad("gate_kid", "gate_kid is 1-64 characters of [A-Za-z0-9._-]")
		}
		if k, err := base64.RawURLEncoding.DecodeString(p.GatePublicKey); err != nil || len(k) != 32 {
			return bad("gate_public_key", "gate_public_key is an Ed25519 public key: 32 bytes in base64url without padding")
		}
		if !reOnbName.MatchString(p.Name) {
			return bad("name", "name is 1-64 characters of [a-z0-9-], starting with a letter or digit")
		}
		switch p.Delivery.Mode {
		case idp.ModeK8sSecret:
			if p.Delivery.SealedPublicKey != "" {
				return bad("delivery.sealed_public_key", "a sealing key goes with mode sealed only")
			}
		case idp.ModeSealed:
			if _, err := idp.ParsePublicKey(p.Delivery.SealedPublicKey); err != nil {
				return bad("delivery.sealed_public_key", "the sealing key must be an X25519 public key (32 bytes) in base64")
			}
		default:
			return bad("delivery.mode", "mode is k8s_secret or sealed")
		}
		if len(p.Limits) == 0 || len(p.Limits) > 8 {
			return bad("limits", "limits has 1 to 8 assets: {asset: {per_payment, per_hour, per_day}}")
		}
		var caps map[string]*big.Int
		if svc != nil {
			caps = svc.GateTokens()
		}
		for asset, l := range p.Limits {
			if caps != nil {
				capv, ok := caps[asset]
				if !ok {
					return bad("limits."+asset, asset+" is not a token this Vault serves to Gate (its x402 section)")
				}
				if pp, ok := new(big.Int).SetString(l.PerPayment, 10); ok && capv != nil && pp.Cmp(capv) > 0 {
					return bad("limits."+asset+".per_payment", "per_payment is above the core's limit for "+asset+" ("+capv.String()+")")
				}
			}
			for f, v := range map[string]string{"per_payment": l.PerPayment, "per_hour": l.PerHour, "per_day": l.PerDay} {
				if !reDigits.MatchString(v) {
					return bad("limits."+asset+"."+f, f+" is a whole number in the asset's base units")
				}
			}
		}
		if len(p.CSRPEM) > 4096 {
			return bad("csr_pem", "the CSR is at most 4096 bytes")
		}
		id, err := pki.GateIdentity(p.Slug)
		if err != nil {
			return bad("slug", "slug is 1-32 characters of [a-z0-9-]")
		}
		if _, err := pki.CheckCSR([]byte(p.CSRPEM), id); err != nil {
			var rf *pki.CSRRefused
			if errors.As(err, &rf) {
				return bad("csr_pem", rf.Reason)
			}
			return bad("csr_pem", "the CSR is not acceptable")
		}
		if p.DKG.Scheme != "ecdsa-2of3" {
			return bad("dkg.scheme", "a Gate wallet's key is an ecdsa-2of3 keyset (a hot shard on an EVM chain)")
		}
		if p.DKG.Curve != "" {
			return bad("dkg.curve", "curve goes with scheme hd only")
		}
		if p.DKG.WindowSeconds != 0 && (p.DKG.WindowSeconds < int(ceremony.MinWindow/time.Second) || p.DKG.WindowSeconds > int(ceremony.MaxWindow/time.Second)) {
			return bad("dkg.window_seconds", "window_seconds is from 60 to 86400")
		}
		if p.AwaitFunding != nil {
			if _, ok := p.Limits[p.AwaitFunding.Asset]; !ok {
				return bad("await_funding.asset", "await_funding.asset is one of the assets in limits")
			}
			if !reDigits.MatchString(p.AwaitFunding.Min) {
				return bad("await_funding.min", "min is a whole number in the asset's base units (0 skips the wait)")
			}
		}
		return json.Marshal(p)
	}
}

// onbKeys are the change keys of the flow's two changes (beside flow-<id>, which the kinds dkg and gate_setting use).
const (
	onbDKGSuffix     = "-dkg"
	onbSettingSuffix = "-setting"
)

func onbParams(in *flow.In) (OnboardingParams, error) {
	var p OnboardingParams
	err := json.Unmarshal(in.Params, &p)
	return p, err
}

// onboardingWalletID is the wallet id of the flow: a UUIDv4 made from the flow's id, so a rerun of the step finds the same wallet and no two flows share one.
func onboardingWalletID(in *flow.In) string { return walletIDOfFlow(in.FlowID) }

func walletIDOfFlow(id uuid.UUID) string {
	h := sha256.Sum256([]byte("gate-onboarding-wallet:" + id.String()))
	b := h[:16]
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

type onbShard struct {
	Partition string `json:"partition"`
	Shard     int    `json:"shard"`
	KeysetID  string `json:"keyset_id"`
	PublicKey string `json:"public_key"` // as the ceremony and party A report it (compressed)
	// SignerPublicKey is the key as the signing zone's config wants it: the 65-byte uncompressed secp256k1 point (signers.<partition>.public_key)
	SignerPublicKey string          `json:"signer_public_key"`
	Address         string          `json:"address"`
	Patch           json.RawMessage `json:"patch"`
}

type onbVerified struct {
	KeysetID   string `json:"keyset_id"`
	PublicKey  string `json:"public_key"`
	Address    string `json:"address"` // lower-case 0x hex, derived here
	Generation int    `json:"generation"`
	Verified   bool   `json:"verified"`
}

type onbRegistered struct {
	WalletID  string `json:"wallet_id"`
	ClientID  string `json:"client_id"`
	Partition string `json:"partition"`
	Address   string `json:"address"`
}

func onbResult[T any](in *flow.In, step string) (T, error) {
	var v T
	if err := json.Unmarshal(in.Results[step], &v); err != nil {
		return v, fmt.Errorf("the %s step has no result", step)
	}
	return v, nil
}

// GateOnboarding is the kind. d is nil in programs that only check params (the core); svc inside d may be nil too.
func GateOnboarding(d *OnboardingDeps) flow.Kind {
	svc := d.svc()
	dw := dkgWiring{propose: "dkg_propose", approval: "dkg_await_approval", ceremony: "dkg_ceremony", keySuffix: onbDKGSuffix, params: func(in *flow.In) (DKGParams, error) {
		p, err := onbParams(in)
		return p.DKG, err
	}}
	sw := settingWiring{propose: "setting_propose", approval: "setting_await_approval", apply: "setting_await_apply", keySuffix: onbSettingSuffix,
		next: func(ctx context.Context, in *flow.In) (gateway.GateSettingFile, error) {
			return onboardingSetting(ctx, svc, in)
		}}
	need := func() error {
		if svc == nil {
			return &flow.StepError{Code: "not_configured", Message: "this worker cannot run the onboarding flow (no custody service)"}
		}
		return nil
	}

	steps := []flow.Step{
		{Name: "validate", Run: func(ctx context.Context, in *flow.In) (json.RawMessage, error) {
			if err := need(); err != nil {
				return nil, err
			}
			return onboardingValidate(ctx, svc, in)
		}},
	}
	steps = append(steps, dkgSteps(svc, dw)...)
	steps = append(steps,
		flow.Step{Name: "verify_key", Run: func(ctx context.Context, in *flow.In) (json.RawMessage, error) {
			res, err := onbResult[ceremony.Result](in, "dkg_ceremony")
			if err != nil {
				return nil, err
			}
			if err := ceremony.VerifyResult(res); err != nil {
				// the runner's word does not match the key, or party A's report does not: the flow stops here and nothing later uses this address
				in.Audit("console.onboarding.key_mismatch", map[string]any{"keyset_id": res.KeysetID, "reason": err.Error()})
				if d != nil && d.Log != nil {
					d.Log.Error("ALERT gate onboarding: the key does not check out", "flow", in.FlowID.String(), "requested_by", in.RequestedBy, "keyset", res.KeysetID, "reason", err.Error())
				}
				return nil, &flow.StepError{Code: "key_mismatch", Message: err.Error()}
			}
			addr := strings.ToLower(res.Addresses["evm"])
			in.Audit("console.onboarding.key_verified", map[string]any{"keyset_id": res.KeysetID, "address": addr})
			return json.Marshal(onbVerified{KeysetID: res.KeysetID, PublicKey: res.PublicKey, Address: addr, Generation: res.Generation, Verified: true})
		}},
		flow.Step{Name: "shard_patch", Run: func(ctx context.Context, in *flow.In) (json.RawMessage, error) {
			if err := need(); err != nil {
				return nil, err
			}
			return onboardingShardPatch(svc, in)
		}},
		flow.Step{Name: "shard_apply", Assisted: true, OnConfirm: onboardingOnConfirm(svc), Run: func(ctx context.Context, in *flow.In) (json.RawMessage, error) {
			if err := need(); err != nil {
				return nil, err
			}
			return onboardingShardApply(ctx, svc, in)
		}},
		flow.Step{Name: "register", Run: func(ctx context.Context, in *flow.In) (json.RawMessage, error) { return onboardingRegister(ctx, in) }},
		flow.Step{Name: sw.propose, Run: func(ctx context.Context, in *flow.In) (json.RawMessage, error) {
			if err := need(); err != nil {
				return nil, err
			}
			return proposeW(ctx, svc, in, sw)
		}},
		flow.Step{Name: sw.approval, Run: func(ctx context.Context, in *flow.In) (json.RawMessage, error) {
			return awaitApprovalW(ctx, svc, in, sw.propose)
		}},
		flow.Step{Name: sw.apply, Irreversible: true, Run: func(ctx context.Context, in *flow.In) (json.RawMessage, error) {
			return awaitApplyW(ctx, svc, in, sw.propose)
		}},
		flow.Step{Name: "idp_spec", Run: func(ctx context.Context, in *flow.In) (json.RawMessage, error) { return onboardingIDPSpec(d, in) }},
		flow.Step{Name: "idp", Assisted: d.idpAssisted(), Run: func(ctx context.Context, in *flow.In) (json.RawMessage, error) { return onboardingIDP(ctx, d, in) }},
		flow.Step{Name: "cert", Run: func(ctx context.Context, in *flow.In) (json.RawMessage, error) { return onboardingCert(ctx, d, in) }},
		flow.Step{Name: "await_funding", Run: func(ctx context.Context, in *flow.In) (json.RawMessage, error) {
			return onboardingFunding(ctx, svc, in)
		}},
		flow.Step{Name: "finish", Run: func(ctx context.Context, in *flow.In) (json.RawMessage, error) { return onboardingFinish(ctx, in) }},
	)
	return flow.Kind{Name: "gate_onboarding", Validate: validateOnboarding(svc), Steps: steps, OnCancel: func(ctx context.Context, tx pgx.Tx, c flow.CancelCtx) error {
		if svc == nil {
			return errors.New("no custody service")
		}
		// the DKG's change first (a ceremony that is approved is past the point of no return), then the setting's; an approved one of either refuses the whole cancel (the transaction rolls back)
		for _, suffix := range []string{onbDKGSuffix, onbSettingSuffix} {
			err := svc.WithdrawFlowChange(ctx, tx, c.RequestedBy, "flow-"+c.FlowID.String()+suffix, c.FlowID.String(), c.Actor)
			if errors.Is(err, custody.ErrChangeApproved) {
				return flow.ErrIrreversible
			}
			if err != nil {
				return err
			}
		}
		return nil
	}}
}

// onboardingValidate is step 1: the slug is free or held by this flow's own earlier run, and no EARLIER onboarding of the org is unfinished (two at once would both pick the next
// shard index; the older one goes on, the newer one fails and is started again when it is over).
func onboardingValidate(ctx context.Context, svc *custody.Service, in *flow.In) (json.RawMessage, error) {
	p, err := onbParams(in)
	if err != nil {
		return nil, err
	}
	name, err := custody.GateClientName(p.Slug)
	if err != nil {
		return nil, &flow.StepError{Code: "invalid", Message: err.Error()}
	}
	var other int
	if err := in.Q.QueryRow(ctx, `SELECT count(*) FROM flows WHERE kind = 'gate_onboarding' AND org = $1 AND id <> $2 AND status IN ('running', 'waiting')
		AND (created_at, id) < (SELECT created_at, id FROM flows WHERE id = $2)`, in.Org, in.FlowID).Scan(&other); err != nil {
		return nil, err
	}
	if other > 0 {
		return nil, &flow.StepError{Code: "onboarding_in_progress", Message: "another Gate onboarding is unfinished: finish or cancel it first (one at a time: each takes the next hot shard)"}
	}
	var held int
	// the slug is held by a registered client, or by an unfinished flow of another start (a finished onboarding of this flow is this flow's own)
	if err := in.Q.QueryRow(ctx, `SELECT count(*) FROM gate_clients WHERE name = $1 AND registered_at IS NOT NULL AND registered_at > 'epoch'
		AND NOT EXISTS (SELECT 1 FROM gate_wallets w WHERE w.gate_client = gate_clients.name AND w.wallet_id = $2)`, name, onboardingWalletID(in)).Scan(&held); err != nil {
		return nil, err
	}
	if held > 0 {
		return nil, &flow.StepError{Code: "slug_taken", Message: "the Gate client " + name + " is already registered: pick another slug (a certificate renewal is the gate_cert flow)"}
	}
	return json.Marshal(map[string]any{"client": name, "wallet_id": onboardingWalletID(in)})
}

// onboardingShardPatch is step shard_patch: the hot shard Gate's wallet will use, and the patch of the configs.
func onboardingShardPatch(svc *custody.Service, in *flow.In) (json.RawMessage, error) {
	p, err := onbParams(in)
	if err != nil {
		return nil, err
	}
	v, err := onbResult[onbVerified](in, "verify_key")
	if err != nil || !v.Verified {
		return nil, &flow.StepError{Code: "key_not_verified", Message: "the key was not verified: the shard patch is made from a verified key only"}
	}
	assets := make([]string, 0, len(p.Limits))
	for a := range p.Limits {
		assets = append(assets, a)
	}
	sort.Strings(assets)
	signerPub, err := uncompressedKey(v.PublicKey)
	if err != nil {
		return nil, &flow.StepError{Code: "key_mismatch", Message: err.Error()}
	}
	shard := svc.HotShardCount()
	if i, ok := svc.HotShardIndexOf(v.Address); ok { // a rerun after the config already has the shard: the same index, not the next one
		shard = i
	}
	part := svc.HotPartition(assets[0], shard)
	signers, hot := map[string]any{}, map[string]string{}
	for _, a := range svc.GateTokenSymbols() { // every token the zone serves has a signer on the new shard (the config's other shards do)
		pa := svc.HotPartition(a, shard)
		signers[pa] = map[string]any{"backend": "mpc", "scheme": p.DKG.Scheme, "keyset_id": v.KeysetID, "public_key": signerPub, "coordinators": "copy the `coordinators` of the existing hot shard's signer"}
		hot[pa] = v.Address
	}
	patch, _ := json.Marshal(map[string]any{
		"signing_zone": map[string]any{
			"file":        "the signing config of the gateway AND the copy of both cosigners (qv-signing-core config.signing, qv-party cosigner.config)",
			"signers":     signers,
			"hot_address": hot,
		},
		"business": map[string]any{
			"file":       "the custody config (chain.hot_shards)",
			"hot_shards": map[string]any{"append_at_index": shard, "address": v.Address},
		},
		"then": []string{"upgrade the signing core and both cosigners with the new config", "upgrade the business chart with the new custody config", "wait until the pods are ready", "confirm the shard_apply step"},
	})
	in.Audit("console.onboarding.shard_patch", map[string]any{"partition": part, "shard": shard, "keyset_id": v.KeysetID, "address": v.Address})
	return json.Marshal(onbShard{Partition: part, Shard: shard, KeysetID: v.KeysetID, PublicKey: v.PublicKey, SignerPublicKey: signerPub, Address: v.Address, Patch: patch})
}

// onboardingShardApply is the assisted step's WORKER half. The console-admin's confirmation is recorded by the CORE, which at that moment registers the Gate's client and wallet from its own
// records (onboardingOnConfirm). This waits for the confirmation (the database holds that the step cannot be done without one) and for THIS process's config to know the partition the core
// registered, at the address the core registered: both from the registry row, never from a step result. It stays waiting while the worker has not restarted with the new config.
func onboardingShardApply(ctx context.Context, svc *custody.Service, in *flow.In) (json.RawMessage, error) {
	c, ok, err := flow.Confirmation(ctx, in.Q, in.FlowID, in.Step)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, flow.ErrNotYet // waiting for the console-admin: the patch is in the shard_patch step's result
	}
	w, found, err := custody.GateWalletOf(ctx, in.Q, in.Org, walletIDOfFlow(in.FlowID))
	if err != nil {
		return nil, err
	}
	if !found || w.Address == nil {
		return nil, &flow.StepError{Code: "not_registered", Message: "the core confirmed this step but the registry has no wallet of this flow: this must not happen"}
	}
	if !svc.HotPartitionKnown(w.Partition) {
		return nil, flow.ErrNotYet // confirmed, but this process's config does not have the shard yet (not restarted with the new config): stays waiting, not failed
	}
	if idx, known := svc.HotShardIndexOf(*w.Address); !known || svc.HotPartition(firstAsset(w.Partition), idx) != w.Partition {
		return nil, &flow.StepError{Code: "shard_mismatch", Message: "this Vault's config does not have the registered wallet's address on the registered partition " + w.Partition}
	}
	in.Audit("console.onboarding.shard_applied", map[string]any{"partition": w.Partition, "confirmed_by": c.By})
	return json.Marshal(map[string]any{"partition": w.Partition, "confirmed_by": c.By, "confirmed_at": c.At.UTC().Format(time.RFC3339), "verified": "the core registered the wallet at the confirmation; this process's config knows its partition and address"})
}

// firstAsset is the asset of a partition id ("" when it does not parse).
func firstAsset(part string) string {
	k, err := partition.Parse(part)
	if err != nil {
		return ""
	}
	return k.Asset
}

// onboardingOnConfirm is what the CORE does when a console-admin confirms shard_apply, in the transaction that records the confirmation. Nothing here comes from the worker:
//   - the keyset's result is the one the ceremony RUNNER marked on this flow's dkg_authorization change (zone_result, written only by zone_dkg_change_mark);
//   - it is bound to the flow: the keyset id is the one made from the flow's id, the scheme and curve are the flow's params;
//   - the address is re-derived and the public key compared with party A's report (ceremony.VerifyResult, Health.Scheme included);
//   - the partition is computed from THIS core's own config, which must already hold the new shard at that address (else: apply the patch and restart first);
//   - the client and wallet are registered by the core's registry code, bound to this flow (the wallet id is made from the flow's id).
//
// Refusals are 409 with stable codes: ceremony_not_marked, keyset_mismatch, params_mismatch, key_mismatch, shard_not_applied, partition_format, slug_taken, partition_taken, register_refused.
func onboardingOnConfirm(svc *custody.Service) func(ctx context.Context, tx pgx.Tx, c flow.ConfirmCtx) error {
	return func(ctx context.Context, tx pgx.Tx, c flow.ConfirmCtx) error {
		refuse := func(code, msg string) error { return &flow.ConfirmError{Code: code, Message: msg} }
		if svc == nil || svc.Cfg == nil {
			return refuse("not_configured", "this core cannot register a Gate")
		}
		var p OnboardingParams
		if err := json.Unmarshal(c.Params, &p); err != nil {
			return err
		}
		payload, zr, marked, err := svc.DKGChangeIn(ctx, tx, c.RequestedBy, "flow-"+c.FlowID.String()+onbDKGSuffix)
		if err != nil {
			return refuse("ceremony_not_marked", "this flow has no DKG change yet")
		}
		if !marked || len(zr) == 0 {
			return refuse("ceremony_not_marked", "the ceremony runner has not reported a result for this flow's DKG")
		}
		pl, err := ceremony.ParsePayload(payload)
		if err != nil {
			return err
		}
		if pl.KeysetID != ceremony.MintKeysetID(c.FlowID.String()) {
			return refuse("keyset_mismatch", "the DKG change is for another keyset than this flow's")
		}
		if pl.Scheme != p.DKG.Scheme || pl.Curve != p.DKG.Curve {
			return refuse("params_mismatch", "the DKG change's scheme or curve is not the flow's")
		}
		var res ceremony.Result
		if err := json.Unmarshal(zr, &res); err != nil {
			return refuse("key_mismatch", "the runner's result is unreadable")
		}
		if res.KeysetID != pl.KeysetID || res.Scheme != pl.Scheme || (res.Health != nil && res.Health.Scheme != pl.Scheme) {
			return refuse("key_mismatch", "the runner's result is for another keyset or scheme than the DKG change")
		}
		if err := ceremony.VerifyResult(res); err != nil {
			return refuse("key_mismatch", err.Error())
		}
		addr := strings.ToLower(res.Addresses["evm"])
		idx, known := svc.HotShardIndexOf(addr)
		if !known {
			return refuse("shard_not_applied", "this Vault's core does not run the new config yet: apply the patch and restart first")
		}
		assets := make([]string, 0, len(p.Limits))
		for a := range p.Limits {
			assets = append(assets, a)
		}
		sort.Strings(assets)
		part := svc.HotPartition(assets[0], idx)
		if k, err := partition.Parse(part); err != nil || k.Shard != idx || k.Asset != assets[0] || k.String() != part || !svc.HotPartitionKnown(part) {
			return refuse("partition_format", "the partition "+part+" is not a hot shard of this core's config")
		}
		w := custody.GateWalletReg{ID: walletIDOfFlow(c.FlowID), Name: p.Name, Chain: p.Chain, Partition: part, Address: &addr}
		cn, wn, err := svc.OnboardGateIn(ctx, tx, custody.OnboardIn{FlowID: c.FlowID, Slug: p.Slug, Wallet: w, RequestedBy: c.RequestedBy})
		switch {
		case errors.Is(err, custody.ErrOnboardSlugTaken):
			return refuse("slug_taken", "the Gate client for this slug is already registered and is not this flow's: an onboarding never attaches a wallet to an existing client")
		case errors.Is(err, custody.ErrOnboardPartitionTaken):
			return refuse("partition_taken", "another Gate wallet holds the partition "+part)
		case errors.Is(err, custody.ErrInvalid):
			return refuse("register_refused", err.Error())
		case err != nil:
			return err
		}
		return flow.Audit(ctx, tx, "console.onboarding.registered", c.FlowID, c.RequestedBy, c.Actor, map[string]any{"wallet_id": w.ID, "partition": part, "address": addr, "new_client": cn, "new_wallet": wn, "keyset_id": pl.KeysetID})
	}
}

// onboardingRegister is the worker's register step: the registration was done by the core at the confirmation, so this only waits until the registry holds this flow's wallet and reads it.
// Everything later takes the address and partition from the registry row.
func onboardingRegister(ctx context.Context, in *flow.In) (json.RawMessage, error) {
	w, found, err := custody.GateWalletOf(ctx, in.Q, in.Org, walletIDOfFlow(in.FlowID))
	if err != nil {
		return nil, err
	}
	if !found || w.Address == nil {
		return nil, flow.ErrNotYet
	}
	return json.Marshal(onbRegistered{WalletID: w.ID, ClientID: w.Client, Partition: w.Partition, Address: *w.Address})
}

// registryRow reads this flow's wallet from the registry (the core's record): where the later steps take the address and partition from.
func registryRow(ctx context.Context, in *flow.In) (onbRegistered, error) {
	w, found, err := custody.GateWalletOf(ctx, in.Q, in.Org, walletIDOfFlow(in.FlowID))
	if err != nil {
		return onbRegistered{}, err
	}
	if !found || w.Address == nil {
		return onbRegistered{}, &flow.StepError{Code: "not_registered", Message: "the registry has no wallet of this flow"}
	}
	return onbRegistered{WalletID: w.ID, ClientID: w.Client, Partition: w.Partition, Address: *w.Address}, nil
}

// onboardingSetting is the next gate_setting: the one in force with Gate's key and the new wallet added. A kid that is in the setting with another key, or a wallet that is there
// with other limits or another partition, is refused (the flow adds, it never changes what is there).
func onboardingSetting(ctx context.Context, svc *custody.Service, in *flow.In) (gateway.GateSettingFile, error) {
	var out gateway.GateSettingFile
	p, err := onbParams(in)
	if err != nil {
		return out, err
	}
	reg, err := registryRow(ctx, in)
	if err != nil {
		return out, err
	}
	// the base is the core's record of the last applied change, checked against the gateway's report (a row the worker cannot write), not the lowest of the checkers
	pub, err := zoneread.GateBase(ctx, svc.Pool)
	if errors.Is(err, zoneread.ErrZoneSilent) {
		return out, flow.ErrNotYet // the gateway reports no setting yet: wait for it
	}
	if errors.Is(err, zoneread.ErrBaseUnknown) {
		return out, &flow.StepError{Code: "setting_base_unknown", Message: err.Error()}
	}
	if err != nil {
		return out, err
	}
	out = gateway.SettingFileOf(pub)
	for _, k := range out.Keys {
		if k.KID == p.GateKID && k.PublicKey != p.GatePublicKey {
			return out, &flow.StepError{Code: "kid_in_use", Message: "the kid " + p.GateKID + " is in the setting with another public key"}
		}
	}
	has := false
	for _, k := range out.Keys {
		has = has || k.KID == p.GateKID
	}
	if !has {
		out.Keys = append(out.Keys, gateway.GateKeyFile{KID: p.GateKID, PublicKey: p.GatePublicKey})
	}
	for _, w := range out.Wallets {
		if w.WalletID == reg.WalletID {
			return out, nil // a rerun
		}
	}
	out.Wallets = append(out.Wallets, gateway.GateWalletFile{WalletID: reg.WalletID, Partition: reg.Partition, Limits: p.Limits})
	return out, nil
}

// IDPClientSpec is what Gate's client must look like in the IdP.
type IDPClientSpec struct {
	ClientID string   `json:"client_id"`
	Grant    string   `json:"grant"`
	Roles    []string `json:"roles_claim"`
	Audience string   `json:"audience"`
	Delivery string   `json:"delivery"`
	Note     string   `json:"note"`
}

func onboardingIDPSpec(d *OnboardingDeps, in *flow.In) (json.RawMessage, error) {
	p, err := onbParams(in)
	if err != nil {
		return nil, err
	}
	aud := ""
	if d != nil {
		aud = d.Audience
		if d.IDP != nil && d.IDP.Audience != "" {
			aud = d.IDP.Audience
		}
	}
	spec := IDPClientSpec{ClientID: "agentgate-" + p.Slug, Grant: "client_credentials", Roles: []string{"gate"}, Audience: aud, Delivery: p.Delivery.Mode,
		Note: "client credentials only (no browser flow, no refresh), the roles claim exactly [\"gate\"], the audience above; the secret is Gate's to receive, never the Vault's to keep"}
	return json.Marshal(spec)
}

// idpAssisted: in production there is no IdP adapter (its credential is realm-wide: dev and test only), so the idp step is a person's and its confirmation is the core's; in dev and test it runs
// unattended. The core and the worker read the same environment, so both build the same step (the core writes the step's flag when the flow is created).
func (d *OnboardingDeps) idpAssisted() bool { return d != nil && d.IDPAssisted }

func idpAutomatic(d *OnboardingDeps) bool {
	return d != nil && d.IDP != nil && d.IDP.Adapter != nil && d.IDP.Deliver != nil
}

// onboardingIDP: with an adapter (dev, test) the V11 step runs and delivers the secret; without one (production) the step waits for a console-admin to confirm the client was made by hand.
func onboardingIDP(ctx context.Context, d *OnboardingDeps, in *flow.In) (json.RawMessage, error) {
	if !d.idpAssisted() { // dev and test: the adapter makes the client, or the step fails (it is not a step anybody can confirm)
		if !idpAutomatic(d) {
			return nil, &flow.StepError{Code: "idp_not_configured", Message: "this worker has no identity-provider adapter configured"}
		}
		return EnsureGateClientStep(d.IDP).Run(ctx, in)
	}
	c, ok, err := flow.Confirmation(ctx, in.Q, in.FlowID, in.Step)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, flow.ErrNotYet // the spec is in the idp_spec step's result
	}
	p, _ := onbParams(in)
	in.Audit("console.onboarding.idp_confirmed", map[string]any{"client_id": "agentgate-" + p.Slug, "confirmed_by": c.By})
	return json.Marshal(map[string]any{"client_id": "agentgate-" + p.Slug, "mode": "assisted", "confirmed_by": c.By, "confirmed_at": c.At.UTC().Format(time.RFC3339), "verified": false,
		"note": "the client was made by hand and the Vault does not hold its secret, so it cannot check that a token of this client is accepted: the first call of Gate shows it"})
}

func onboardingCert(ctx context.Context, d *OnboardingDeps, in *flow.In) (json.RawMessage, error) {
	if d == nil || d.Cert == nil {
		return nil, &flow.StepError{Code: "pki_not_configured", Message: "this worker has no certificate issuer configured"}
	}
	steps := GateCertSteps(d.Cert)
	var issue flow.Func
	for _, s := range steps {
		if s.Name == "issue" {
			issue = s.Run
		}
	}
	if issue == nil {
		return nil, errors.New("the issue step of gate_cert is missing")
	}
	raw, err := issue(ctx, in)
	if err != nil {
		return nil, err
	}
	var res GateCertResult
	if err := json.Unmarshal(raw, &res); err != nil {
		return nil, err
	}
	in.Audit("console.cert.issued", map[string]any{"name": res.Client, "serial": res.Serial, "not_after": res.NotAfter})
	return raw, nil
}

func onboardingFunding(ctx context.Context, svc *custody.Service, in *flow.In) (json.RawMessage, error) {
	p, err := onbParams(in)
	if err != nil {
		return nil, err
	}
	reg, err := registryRow(ctx, in) // the address is the registry's, never a step result's
	if err != nil {
		return nil, err
	}
	if p.AwaitFunding == nil || strings.Trim(p.AwaitFunding.Min, "0") == "" {
		return json.Marshal(map[string]any{"skipped": true, "address": reg.Address})
	}
	var enough, have bool
	var amount string
	err = in.Q.QueryRow(ctx, `SELECT true, amount::text, amount >= $3::numeric FROM wallet_balances WHERE lower(address) = lower($1) AND asset = $2`, reg.Address, p.AwaitFunding.Asset, p.AwaitFunding.Min).Scan(&have, &amount, &enough)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && !enough) {
		return nil, flow.ErrNotYet // the balance poller has not seen it yet, or not enough: the engine looks again with growing pauses
	}
	if err != nil {
		return nil, err
	}
	in.Audit("console.onboarding.funded", map[string]any{"address": reg.Address, "asset": p.AwaitFunding.Asset, "balance": amount})
	return json.Marshal(map[string]any{"address": reg.Address, "asset": p.AwaitFunding.Asset, "balance": amount, "min": p.AwaitFunding.Min})
}

func onboardingFinish(ctx context.Context, in *flow.In) (json.RawMessage, error) {
	reg, err := registryRow(ctx, in)
	if err != nil {
		return nil, err
	}
	v, err := onbResult[onbVerified](in, "verify_key")
	if err != nil {
		return nil, err
	}
	pr, _ := proposalOf(in, "setting_propose")
	out := map[string]any{"wallet_id": reg.WalletID, "address": reg.Address, "client_id": reg.ClientID, "partition": reg.Partition, "gate_setting_version": pr.Version,
		"keyset": map[string]any{"keyset_id": v.KeysetID, "public_key": v.PublicKey, "generation": v.Generation}}
	if c, err := onbResult[GateCertResult](in, "cert"); err == nil {
		out["certificate"] = map[string]any{"serial": c.Serial, "not_after": c.NotAfter}
	}
	if f, err := onbResult[map[string]any](in, "await_funding"); err == nil {
		out["funding"] = f
	}
	return json.Marshal(out)
}

// uncompressedKey is the 65-byte uncompressed encoding (hex) of a secp256k1 public key given compressed or not: what the signing zone's signer config takes.
func uncompressedKey(pubHex string) (string, error) {
	b, err := hex.DecodeString(pubHex)
	if err != nil {
		return "", fmt.Errorf("the public key is not hex")
	}
	var k *ecdsa.PublicKey
	if len(b) == 65 {
		k, err = crypto.UnmarshalPubkey(b)
	} else {
		k, err = crypto.DecompressPubkey(b)
	}
	if err != nil || k == nil {
		return "", fmt.Errorf("the public key is not a secp256k1 point")
	}
	return hex.EncodeToString(crypto.FromECDSAPub(k)), nil
}
