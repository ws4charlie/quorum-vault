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
	"strconv"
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
	"github.com/ws4charlie/quorum-vault/internal/pki"
	"github.com/ws4charlie/quorum-vault/internal/shardrec"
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
//	shard_propose          R  the shard_activation change (V14a/V14c), use gate: the next index, one hot partition per asset of the chain, the verified key and dkg_change_id (the DKG result the
//	                          core binds the record to). The core refuses at propose time a record it would refuse to register (invalid_shard)
//	shard_await_approval   R  waits for the zone's operators AND the approvers of withdrawals; cancelling the flow before this ends WITHDRAWS the change
//	shard_await_apply      I  waits until the gateway, its replicas and both cosigners hold the record (no restart, no config patch)
//	register               R  waits until the CORE registered the shard and, in the same transaction, this flow's Gate client and wallet (OnboardingShardHook: from the zone-applied record, its
//	                          DKG result and the flow's own records, never from a step result); later steps take the address and partition from the registry row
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
// Irreversible steps: dkg_ceremony (a key exists once the ceremony has started), shard_await_apply (the shard exists in the zone for good) and setting_await_apply (the setting is in force once the operators approved it). Cancel is refused (409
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
	// BaseWait bounds how long the setting step waits for the zone's setting to be settled (a silent gateway, reports that disagree, a setting applied outside the console and not yet recorded as
	// applied); past it the flow fails with setting_base_unknown. 0: defaultBaseWait.
	BaseWait time.Duration
}

// defaultBaseWait is OnboardingDeps.BaseWait's default: the checkers report every 15 s and a manual change is marked applied within minutes; past this the zone's state needs a person.
const defaultBaseWait = 15 * time.Minute

func (d *OnboardingDeps) baseWait() time.Duration {
	if d == nil || d.BaseWait <= 0 {
		return defaultBaseWait
	}
	return d.BaseWait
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
	onbShardSuffix   = "-shard"
	onbSettingSuffix = "-setting"
	// onbSettingReproposeMax bounds the re-proposals of the setting change after it was cancelled as superseded (keys -setting-r1 .. -setting-rN); past it the flow fails with setting_superseded.
	onbSettingReproposeMax = 3
)

// withLiveChange gives a waiting setting step a note naming the change it waits on: after a re-proposal the propose step's result still holds the first change, the live one (-setting-rN) is
// here. A done step's own result carries change_id as well.
func withLiveChange(in *flow.In, proposeStep, waitingFor string) func(json.RawMessage, error) (json.RawMessage, error) {
	return func(res json.RawMessage, err error) (json.RawMessage, error) {
		if err != flow.ErrNotYet {
			return res, err
		}
		p, perr := proposalOf(in, proposeStep)
		if perr != nil {
			return nil, flow.NotYetWith(json.RawMessage("null")) // no change to name: clear an older note
		}
		note, _ := json.Marshal(map[string]any{"waiting_for": waitingFor, "change_id": p.ChangeID, "version": p.Version})
		return nil, flow.NotYetWith(note)
	}
}

// onbSettingSuffixes are the change keys the setting step may have used, for the cancel.
func onbSettingSuffixes() []string {
	out := []string{onbSettingSuffix}
	for i := 1; i <= onbSettingReproposeMax; i++ {
		out = append(out, onbSettingSuffix+"-r"+strconv.Itoa(i))
	}
	return out
}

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

// onboardingSettingWiring is how the onboarding's setting steps are named and keyed.
func onboardingSettingWiring(svc *custody.Service, wait func() time.Duration) settingWiring {
	return settingWiring{propose: "setting_propose", approval: "setting_await_approval", apply: "setting_await_apply", keySuffix: onbSettingSuffix, reproposeMax: onbSettingReproposeMax,
		next: func(ctx context.Context, in *flow.In) (gateway.GateSettingFile, error) {
			return onboardingSetting(ctx, svc, in, wait())
		}}
}

// GateOnboarding is the kind. d is nil in programs that only check params (the core); svc inside d may be nil too.
func GateOnboarding(d *OnboardingDeps) flow.Kind {
	svc := d.svc()
	dw := dkgWiring{propose: "dkg_propose", approval: "dkg_await_approval", ceremony: "dkg_ceremony", keySuffix: onbDKGSuffix, params: func(in *flow.In) (DKGParams, error) {
		p, err := onbParams(in)
		return p.DKG, err
	}}
	sw := onboardingSettingWiring(svc, d.baseWait)
	shw := shardWiring{propose: "shard_propose", approval: "shard_await_approval", apply: "shard_await_apply", verify: "verify_key", dkgPropose: "dkg_propose", keySuffix: onbShardSuffix,
		use: func(*flow.In) string { return shardrec.UseGate }}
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
		flow.Step{Name: "verify_key", Run: verifyKeyStep(logOf(d), "dkg_ceremony", "console.onboarding")},
		flow.Step{Name: shw.propose, Run: func(ctx context.Context, in *flow.In) (json.RawMessage, error) {
			if err := need(); err != nil {
				return nil, err
			}
			return proposeShard(ctx, svc, in, shw)
		}},
		flow.Step{Name: shw.approval, Run: func(ctx context.Context, in *flow.In) (json.RawMessage, error) {
			return awaitApprovalW(ctx, svc, in, shw.propose)
		}},
		flow.Step{Name: shw.apply, Irreversible: true, Run: func(ctx context.Context, in *flow.In) (json.RawMessage, error) {
			return awaitShardApply(ctx, svc, in, shw)
		}},
		flow.Step{Name: "register", Run: func(ctx context.Context, in *flow.In) (json.RawMessage, error) { return onboardingRegister(ctx, in) }},
		flow.Step{Name: sw.propose, Run: func(ctx context.Context, in *flow.In) (json.RawMessage, error) {
			if err := need(); err != nil {
				return nil, err
			}
			return proposeW(ctx, svc, in, sw)
		}},
		flow.Step{Name: sw.approval, Run: func(ctx context.Context, in *flow.In) (json.RawMessage, error) {
			in, err := withLatestProposal(ctx, svc, in, sw)
			if err != nil {
				return nil, err
			}
			return withLiveChange(in, sw.propose, "operator approvals")(awaitApprovalW(ctx, svc, in, sw.propose))
		}},
		flow.Step{Name: sw.apply, Irreversible: true, Run: func(ctx context.Context, in *flow.In) (json.RawMessage, error) {
			in, err := withLatestProposal(ctx, svc, in, sw)
			if err != nil {
				return nil, err
			}
			return withLiveChange(in, sw.propose, "the zone to apply it")(awaitApplyW(ctx, svc, in, sw.propose))
		}},
		flow.Step{Name: "idp_spec", Run: func(ctx context.Context, in *flow.In) (json.RawMessage, error) { return onboardingIDPSpec(d, in) }},
		flow.Step{Name: "idp", Assisted: d.idpAssisted(), Run: func(ctx context.Context, in *flow.In) (json.RawMessage, error) { return onboardingIDP(ctx, d, in) }},
		flow.Step{Name: "cert", Run: func(ctx context.Context, in *flow.In) (json.RawMessage, error) { return onboardingCert(ctx, d, in) }},
		flow.Step{Name: "await_funding", Run: func(ctx context.Context, in *flow.In) (json.RawMessage, error) {
			return onboardingFunding(ctx, svc, in)
		}},
		flow.Step{Name: "finish", Run: func(ctx context.Context, in *flow.In) (json.RawMessage, error) { return onboardingFinish(ctx, in) }},
	)
	return flow.Kind{Name: "gate_onboarding", Validate: validateOnboarding(svc), Steps: steps, OnCancel: shardOnCancel(svc, append([]string{onbDKGSuffix, onbShardSuffix}, onbSettingSuffixes()...)...)}
}

func logOf(d *OnboardingDeps) *slog.Logger {
	if d == nil {
		return nil
	}
	return d.Log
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
	other, err := shardFlowsInProgress(ctx, in)
	if err != nil {
		return nil, err
	}
	if other > 0 {
		return nil, &flow.StepError{Code: "onboarding_in_progress", Message: "another Gate onboarding or hot shard flow is unfinished: finish or cancel it first (one at a time: each takes the next hot shard)"}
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
	// the setting this flow will propose must be buildable NOW, before the DKG spends a key and the shard record an index (OB1)
	base, err := firstSettingCheck(ctx, svc)
	if err != nil {
		if errors.Is(err, zoneread.ErrZoneSilent) {
			return nil, &flow.StepError{Code: "setting_base_unknown", Message: "the signing zone reports no Gate setting: the first setting cannot be built until the gateway is up"}
		}
		var bu *baseUnknown
		if errors.As(err, &bu) {
			return nil, &flow.StepError{Code: "setting_base_unknown", Message: bu.reason}
		}
		return nil, err
	}
	// the Gate's key and kid must fit the setting in force (a collision found at the setting step would come after the DKG spent a key)
	if err := keyCollision(gateway.SettingFileOf(base.pub), p); err != nil {
		return nil, err
	}
	return json.Marshal(map[string]any{"client": name, "wallet_id": onboardingWalletID(in)})
}

// firstSettingMaxTTL is the max_ttl of the first gate setting the onboarding builds (seconds).
const firstSettingMaxTTL = 600

// firstSettingCheck is what validate and the setting step both ask: the core has a gate section, the zone's setting in force can be told, and, above version 0, it has the core's audience. It
// returns the base and the core's audience; a silent gateway is zoneread.ErrZoneSilent as it is (validate refuses it, the setting step waits for it). The zone starts at version 0 with a bootstrap setting whose audience is empty, which no gate_setting change can build on.
func firstSettingCheck(ctx context.Context, svc *custody.Service) (zoneBase, error) {
	aud, skew, ok := svc.GateSettingDefaults()
	if !ok {
		return zoneBase{}, &flow.StepError{Code: "gate_not_configured", Message: "this core has no gate section: it cannot verify a Gate's credentials, so the zone's Gate setting cannot be built"}
	}
	// the base is the core's record of the last applied change, checked against the gateway's report (a row the worker cannot write), not the lowest of the checkers
	pub, err := zoneread.GateBase(ctx, svc.Pool)
	if errors.Is(err, zoneread.ErrBaseUnknown) {
		return zoneBase{}, &baseUnknown{reason: err.Error()}
	}
	if err != nil {
		return zoneBase{}, err
	}
	if pub.Version > 0 && pub.Audience != aud {
		return zoneBase{}, &flow.StepError{Code: "audience_mismatch", Message: "the zone's Gate setting (version " + strconv.FormatInt(pub.Version, 10) + ") has the audience " + strconv.Quote(pub.Audience) +
			", this core verifies credentials for " + strconv.Quote(aud) + ": a Gate's credentials would not verify"}
	}
	if pub.Version == 0 && skew%time.Second != 0 {
		// the setting file counts whole seconds; truncating 500ms to 0 would read as "default 30s" in the zone
		return zoneBase{}, &flow.StepError{Code: "gate_skew_not_whole_seconds", Message: "the core's gate skew " + skew.String() + " is not a whole number of seconds, and the zone's setting counts whole seconds: set gate.skew to whole seconds"}
	}
	// the next version counts the cosigners' rows too, the base is the gateway's alone: a cosigner ahead of the gateway would make the first payload carry a version the zone refuses
	if v, err := svc.NextGateVersion(ctx); err != nil {
		return zoneBase{}, err
	} else if v != pub.Version+1 {
		return zoneBase{}, &baseUnknown{reason: fmt.Sprintf("the zone's reports disagree about the Gate setting version: the next version is %d, the gateway's setting is version %d", v, pub.Version)}
	}
	return zoneBase{pub: pub, audience: aud, skew: skew}, nil
}

// baseUnknown: the zone's setting cannot be told yet (the gateway and the core's last applied change disagree, e.g. a setting applied outside the console and not yet marked applied; or a checker
// reports a version beyond the gateway's). validate refuses it; the setting step waits for it, bounded (waitOrFail).
type baseUnknown struct{ reason string }

func (e *baseUnknown) Error() string { return e.reason }

// waitOrFail is how the setting step waits for the zone: ErrNotYet with the reason as the step's note, until the step has waited longer than wait; then setting_base_unknown.
func waitOrFail(in *flow.In, wait time.Duration, reason string) error {
	// The wait is timed from when THIS wait began, not from the step's start (the step may have waited long for approvals): the first look stores `since` in the step's note and later looks keep it.
	since := in.Now
	var prev struct {
		WaitingFor string    `json:"waiting_for"`
		Since      time.Time `json:"since"`
	}
	if json.Unmarshal(in.Note, &prev) == nil && prev.WaitingFor == zoneWait && !prev.Since.IsZero() {
		since = prev.Since
	}
	if in.Now.Sub(since) > wait {
		return &flow.StepError{Code: "setting_base_unknown", Message: reason + " (still so after waiting " + wait.String() + ")"}
	}
	note, _ := json.Marshal(map[string]any{"waiting_for": zoneWait, "reason": reason, "since": since})
	return flow.NotYetWith(note)
}

// zoneWait is the waiting_for of the note of a wait on the zone's setting.
const zoneWait = "the zone's Gate setting"

// sameKey compares two public keys as bytes, whatever the base64 form (URL or standard alphabet, padded or not); a text that is not base64 is compared as text.
func sameKey(a, b string) bool {
	da, ea := decodeKey(a)
	db, eb := decodeKey(b)
	if ea != nil || eb != nil {
		return a == b
	}
	return bytes.Equal(da, db)
}

func decodeKey(s string) ([]byte, error) {
	var err error
	for _, enc := range []*base64.Encoding{base64.RawURLEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.StdEncoding} {
		var b []byte
		if b, err = enc.DecodeString(s); err == nil {
			return b, nil
		}
	}
	return nil, err
}

// keyCollision refuses a Gate kid that is in the setting with another public key, and a Gate public key that is in the setting under another kid.
func keyCollision(cur gateway.GateSettingFile, p OnboardingParams) error {
	for _, k := range cur.Keys {
		same := sameKey(k.PublicKey, p.GatePublicKey)
		switch {
		case k.KID == p.GateKID && !same:
			return &flow.StepError{Code: "kid_in_use", Message: "the kid " + p.GateKID + " is in the setting with another public key"}
		case k.KID != p.GateKID && same:
			return &flow.StepError{Code: "key_in_use", Message: "the Gate's public key is already in the setting under the kid " + k.KID}
		}
	}
	return nil
}

type zoneBase struct {
	pub      gateway.PublicGateSetting
	audience string
	skew     time.Duration
}

// onboardingRegister is the worker's register step: the registration is done by the core when it registers the shard (OnboardingShardHook), so this only waits until the registry holds this flow's wallet and reads it.
// Everything later takes the address and partition from the registry row.
func onboardingRegister(ctx context.Context, in *flow.In) (json.RawMessage, error) {
	w, found, err := custody.GateWalletOf(ctx, in.Q, in.Org, walletIDOfFlow(in.FlowID))
	if err != nil {
		return nil, err
	}
	if !found || w.Address == nil {
		if p, perr := proposalOf(in, "shard_propose"); perr == nil { // the core's permanent refusal (of the record, or of the Gate registration that hangs on it) fails the step
			return nil, shardRefusedOrWait(ctx, in, p.ChangeID)
		}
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
func onboardingSetting(ctx context.Context, svc *custody.Service, in *flow.In, wait time.Duration) (gateway.GateSettingFile, error) {
	var out gateway.GateSettingFile
	p, err := onbParams(in)
	if err != nil {
		return out, err
	}
	reg, err := registryRow(ctx, in)
	if err != nil {
		return out, err
	}
	base, err := firstSettingCheck(ctx, svc)
	if errors.Is(err, zoneread.ErrZoneSilent) {
		return out, waitOrFail(in, wait, "the gateway reports no Gate setting") // wait for it (validate refused a silent zone at the start)
	}
	var bu *baseUnknown
	if errors.As(err, &bu) {
		return out, waitOrFail(in, wait, bu.reason)
	}
	if err != nil {
		return out, err
	}
	out = gateway.SettingFileOf(base.pub)
	if base.pub.Version == 0 {
		// The zone's FIRST setting. "First" is the version alone, never an empty audience. The bootstrap keys stay (retiring them is a separate change); the audience, skew and max_ttl are the
		// core's; the only wallet is the new one. The approvers' diff shows the audience going from "" to the core's, plus the key and the wallet.
		out.Audience = base.audience
		out.SkewSeconds = int64(base.skew / time.Second)
		out.MaxTTLSeconds = firstSettingMaxTTL
		out.Wallets = []gateway.GateWalletFile{}
	}
	if err := keyCollision(out, p); err != nil {
		return out, err
	}
	has := false
	for _, k := range out.Keys {
		has = has || k.KID == p.GateKID // (keyCollision refused the same kid with another key)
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
	var applied struct {
		Version int64 `json:"version"`
	}
	if json.Unmarshal(in.Results["setting_await_apply"], &applied) == nil && applied.Version > 0 {
		pr.Version = applied.Version // the change that was applied (a re-proposal has its own version)
	}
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
