// Package console is the read API of the operator console, /console/v1 (api/console-v1.openapi.yaml is its contract and the source of truth).
//
// It is a separate route tree on the core with its own authenticator: the same issuer and keys as /v2, but the audience must be qv-console, only
// people may call (no service token), and the roles are the console's own (console-viewer, -operator, -approver, -admin), read from the same `roles`
// claim. A console token is refused on /v2 and a /v2 token on /console/v1, in both directions, by audience. The console needs no passkey or step-up:
// it reads, and what it proposes is approved elsewhere. There is no approve route here at all. Its one kind of write is a flow (flows.go): a record the
// worker runs, which approves nothing by itself.
//
// One Vault serves one org (Config.Org): a token whose `org` claim is missing or different is refused 403 org_mismatch before any route runs.
package console

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"regexp"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ws4charlie/quorum-vault/internal/auth"
	"github.com/ws4charlie/quorum-vault/internal/custody"
	"github.com/ws4charlie/quorum-vault/internal/flow"
	"github.com/ws4charlie/quorum-vault/internal/weborigin"
)

// Audience is the audience a console token must carry.
const Audience = "qv-console"

// Prefix is where the tree lives.
const Prefix = "/console/v1/"

var allConsole = []auth.Role{auth.ConsoleViewer, auth.ConsoleOperator, auth.ConsoleApprover, auth.ConsoleAdmin}

// rule is what one route asks for: any one of Roles. Every console route is for people (HumanOnly is set on all of them by handle) and none needs a
// step-up.
type rule struct {
	Roles []auth.Role
}

// consoleRules is what every route needs. A route without a rule does not start (handle panics), so a new route cannot be open by omission. The
// route/OpenAPI test also reads it: every key must be a path of api/console-v1.openapi.yaml and the other way round.
var consoleRules = map[string]rule{
	"GET /console/v1/health":                           {Roles: allConsole},
	"GET /console/v1/signatures":                       {Roles: allConsole},
	"GET /console/v1/signatures/{credential_id}":       {Roles: allConsole},
	"GET /console/v1/gate-settings":                    {Roles: allConsole},
	"GET /console/v1/gate-settings/draft":              {Roles: allConsole},
	"GET /console/v1/gate-settings/{wallet_id}":        {Roles: allConsole},
	"GET /console/v1/gate-clients":                     {Roles: allConsole},
	"GET /console/v1/gate-wallets":                     {Roles: allConsole},
	"GET /console/v1/wallets":                          {Roles: allConsole},
	"GET /console/v1/wallets/{id}":                     {Roles: allConsole},
	"POST /console/v1/changes":                         {Roles: []auth.Role{auth.ConsoleOperator, auth.ConsoleAdmin}},
	"GET /console/v1/approvals":                        {Roles: allConsole},
	"GET /console/v1/approvals/{kind}/{id}":            {Roles: allConsole},
	"POST /console/v1/changes/{id}/cancel":             {Roles: []auth.Role{auth.ConsoleOperator, auth.ConsoleAdmin}},
	"POST /console/v1/flows":                           {Roles: flowWriters},
	"GET /console/v1/flows":                            {Roles: allConsole},
	"GET /console/v1/flows/{id}":                       {Roles: allConsole},
	"POST /console/v1/flows/{id}/steps/{name}/retry":   {Roles: flowWriters},
	"POST /console/v1/flows/{id}/steps/{name}/confirm": {Roles: []auth.Role{auth.ConsoleAdmin}}, // an assisted step: only a console-admin says that it was done
	"POST /console/v1/flows/{id}/cancel":               {Roles: flowWriters},
}

// Config is what an operator sets.
type Config struct {
	Org             string        // the expected `org` claim; required
	Origins         []string      // exact browser origins of the console (ParseOrigins); none: no CORS header at all; also the only origins a return URL may have
	ApprovalOrigin  string        // the approval page's origin (scheme://host[:port], weborigin.Check): where approval_url points; required
	Dev             bool          // QV_ENV is dev or test: http on loopback is allowed for return URLs and the approval origin
	Limits          Limits        // each at least 1 (DefaultLimits)
	WalletPollEvery time.Duration // the worker's wallet balance poll interval (a wallet is stale after three of them); 0: DefaultWalletPollEvery
	ReconcileEvery  time.Duration // how often the shared reconcile result is refreshed by one replica; 0: no background refresh (health shows null)
}

// Deps is what the API reads. Only Authn and Pool are required.
type Deps struct {
	Authn         *auth.Authenticator // from NewAuthenticator
	Pool          *pgxpool.Pool
	Log           *slog.Logger
	Version       string                                        // the build; empty: read from the binary
	ChainID       string                                        // the chain this core serves, as the console names it
	Workflow      func(context.Context) error                   // nil error: the workflow engine answers
	AssetDecimals func(chain, asset string) (int, bool)         // decimals of a Gate credential's asset ("native" or a token address) on a CAIP-2 chain; nil: unknown
	Reconcile     func(context.Context) (custody.Report, error) // run in the background, never per request
	Env           auth.Environment                              // the environment: only dev and test have the noop flow kind; empty is taken as production
	Flows         *flow.Registry                                // the kinds of flow this core accepts; nil: flow.NewRegistry(Env)
	Service       *custody.Service                              // change requests (create, approvals needed) and the withdrawals' approval rules; nil: POST /changes answers 503
	Wallets       WalletsConfig                                 // the wallet list's settings (WalletsFromConfig); the balances come from the cache table, never from the chain
	Now           func() time.Time
}

// API is the /console/v1 handler.
type API struct {
	cfg   Config
	d     Deps
	rules map[string]rule // consoleRules; a copy, so a test can add a route of its own without touching the table
	lim   *limiter
	recs  *reconcileCache
}

var orgRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

// ValidOrg checks the org setting: 1-128 of [A-Za-z0-9._:-], starting with a letter or digit. qv-core runs it at the top of start-up.
func ValidOrg(org string) error {
	if !orgRe.MatchString(org) {
		return errors.New("console: the org (console.org / -console-org) is required: 1-128 of [A-Za-z0-9._:-], starting with a letter or digit")
	}
	return nil
}

// ValidLimits checks the rate limits: each must be at least 1.
func ValidLimits(l Limits) error {
	if l.ReadsPerMin < 1 {
		return fmt.Errorf("console: reads per minute must be at least 1, got %d", l.ReadsPerMin)
	}
	if l.WritesPerMin < 1 {
		return fmt.Errorf("console: writes per minute must be at least 1, got %d", l.WritesPerMin)
	}
	return nil
}

// New checks the configuration. The console needs an org: without one every token would be refused or, worse, none checked, so start-up fails.
func New(cfg Config, d Deps) (*API, error) {
	if err := ValidOrg(cfg.Org); err != nil {
		return nil, err
	}
	if err := ValidLimits(cfg.Limits); err != nil {
		return nil, err
	}
	if err := weborigin.Check(cfg.ApprovalOrigin, cfg.Dev); err != nil {
		return nil, fmt.Errorf("console: the approval page origin (-approval-page-origin / QV_APPROVAL_PAGE_ORIGIN) is required, an exact origin: %w", err)
	}
	if cfg.WalletPollEvery < 0 {
		return nil, errors.New("console: the wallet poll interval must not be negative")
	}
	if cfg.WalletPollEvery == 0 {
		cfg.WalletPollEvery = DefaultWalletPollEvery
	}
	if cfg.ReconcileEvery < 0 {
		return nil, errors.New("console: the reconcile interval must not be negative (0 turns the background refresh off)")
	}
	if d.Authn == nil || d.Pool == nil {
		return nil, errors.New("console: an authenticator and a database are required")
	}
	if d.Log == nil {
		d.Log = slog.New(slog.DiscardHandler)
	}
	if d.Now == nil {
		d.Now = time.Now
	}
	if d.Flows == nil {
		d.Flows = flow.NewRegistry(d.Env)
	}
	if d.Version == "" {
		d.Version = buildVersion()
	}
	a := &API{cfg: cfg, d: d, rules: maps.Clone(consoleRules), lim: newLimiter(d.Now), recs: &reconcileCache{pool: d.Pool, now: d.Now, every: cfg.ReconcileEvery, log: d.Log}}
	return a, nil
}

// NewAuthenticator builds the console's authenticator from the core's own settings: the same issuer, keys, role claim, clock skew and session
// limit, and what differs: the audience is qv-console, the core's audience is refused, the roles are the console's (named as the IdP sends them), no
// client may call as a service, and no passkey level is demanded.
func NewAuthenticator(base auth.Config, env auth.Environment) (*auth.Authenticator, error) {
	c := base
	c.Audience = Audience
	c.RejectAudiences = []string{base.Audience}
	c.RoleSet = auth.ConsoleRoles
	c.RoleMap = nil
	c.ServiceClients = nil
	c.NoACR = true
	c.RefuseIDTokens = true
	return auth.New(c, env, false)
}

// Handler returns the tree, behind CORS.
func (a *API) Handler() http.Handler {
	mux := http.NewServeMux()
	a.handle(mux, "GET /console/v1/health", a.health)
	a.handle(mux, "GET /console/v1/signatures", a.listSignatures)
	a.handle(mux, "GET /console/v1/signatures/{credential_id}", a.getSignature)
	a.handle(mux, "GET /console/v1/gate-settings", a.getGateSettings)
	a.handle(mux, "GET /console/v1/gate-settings/draft", a.getGateDraft)
	a.handle(mux, "GET /console/v1/gate-settings/{wallet_id}", a.getGateWalletSetting)
	a.handle(mux, "GET /console/v1/gate-clients", a.listGateClients)
	a.handle(mux, "GET /console/v1/gate-wallets", a.listGateWallets)
	a.handle(mux, "GET /console/v1/wallets", a.listWallets)
	a.handle(mux, "GET /console/v1/wallets/{id}", a.getWallet)
	a.handle(mux, "POST /console/v1/flows", a.createFlow)
	a.handle(mux, "GET /console/v1/flows", a.listFlows)
	a.handle(mux, "GET /console/v1/flows/{id}", a.getFlow)
	a.handle(mux, "POST /console/v1/flows/{id}/steps/{name}/retry", a.retryFlowStep)
	a.handle(mux, "POST /console/v1/flows/{id}/steps/{name}/confirm", a.confirmFlowStep)
	a.handle(mux, "POST /console/v1/flows/{id}/cancel", a.cancelFlow)
	a.handle(mux, "POST /console/v1/changes", a.createChange)
	a.handle(mux, "POST /console/v1/changes/{id}/cancel", a.cancelChange)
	a.handle(mux, "GET /console/v1/approvals", a.listApprovals)
	a.handle(mux, "GET /console/v1/approvals/{kind}/{id}", a.getApproval)
	mux.HandleFunc(Prefix, func(w http.ResponseWriter, r *http.Request) {
		WriteError(w, &Error{Status: http.StatusNotFound, Code: CodeNotFound, Message: "no such route"})
	})
	return cors(a.cfg.Origins, mux)
}

// Start runs the background work (the reconcile cache) until ctx ends.
func (a *API) Start(ctx context.Context) {
	if a.d.Reconcile == nil || a.cfg.ReconcileEvery == 0 {
		return
	}
	a.recs.run(ctx, a.d.ChainID, a.d.Reconcile)
}

// handle registers a route behind its rule. In order: the caller is authenticated (a person's bearer token with the console audience), the token's
// org must be this Vault's, the roles must fit, the per-caller rate must allow it, and only then the handler runs.
func (a *API) handle(mux *http.ServeMux, pattern string, h http.HandlerFunc) {
	rl, ok := a.rules[pattern]
	if !ok {
		panic("console: route without an auth rule: " + pattern)
	}
	write := len(pattern) < 4 || pattern[:4] != "GET "
	mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
		p, fail := a.authn(r)
		if fail != nil {
			WriteError(w, fail)
			return
		}
		if p.Org == "" || p.Org != a.cfg.Org {
			WriteError(w, &Error{Status: http.StatusForbidden, Code: CodeOrgMismatch, Message: "the token's org is missing or is not the org of this Vault"})
			return
		}
		if f := a.d.Authn.Authorize(p, auth.Rule{Roles: rl.Roles, HumanOnly: true}); f != nil {
			WriteError(w, fromFailure(f))
			return
		}
		if ok, retry := a.lim.take(p.Sub, write, a.limit(write)); !ok {
			WriteError(w, limitError(retry))
			return
		}
		h(w, r.WithContext(auth.WithPrincipal(r.Context(), p)))
	})
}

func (a *API) limit(write bool) int {
	if write {
		return a.cfg.Limits.WritesPerMin
	}
	return a.cfg.Limits.ReadsPerMin
}

func (a *API) authn(r *http.Request) (*auth.Principal, *Error) {
	p, f := a.d.Authn.Authenticate(r)
	if f != nil {
		return nil, fromFailure(f)
	}
	if p.Service || p.Dev {
		return nil, &Error{Status: http.StatusForbidden, Code: CodeForbidden, Message: "this API is for people"}
	}
	if !validSub(p.Sub) {
		return nil, &Error{Status: http.StatusUnauthorized, Code: CodeUnauthorized, Message: "the token's sub is not usable as a caller id"}
	}
	return p, nil
}

func validSub(s string) bool { return s != "" && len(s) <= 256 }

// internal logs the cause of a 500 and sends the client nothing of it.
func (a *API) internal(w http.ResponseWriter, what string, err error) {
	a.d.Log.Error("console request failed", "what", what, "error", fmt.Sprint(err))
	WriteError(w, &Error{Status: http.StatusInternalServerError, Code: CodeInternal, Message: "internal error"})
}

// internalErr logs a failure and returns the 500 to write.
func (a *API) internalErr(what string, err error) *Error {
	a.d.Log.Error("console request failed", "what", what, "error", fmt.Sprint(err))
	return &Error{Status: http.StatusInternalServerError, Code: CodeInternal, Message: "internal error"}
}
