// Command qv-core is the HTTP API of the closed loop (/v2). It writes the
// business database and talks to Temporal; it holds no key and has no access
// to the signing zone. Callers send an OIDC bearer token; the token's sub is the actor. The X-Actor header is accepted only with
// -dev-actor-header, which production start-up refuses (see internal/auth).
package main

import (
	"context"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"go.temporal.io/sdk/client"
	sdklog "go.temporal.io/sdk/log"

	"github.com/ws4charlie/quorum-vault/internal/auth"
	"github.com/ws4charlie/quorum-vault/internal/ceremony"
	"github.com/ws4charlie/quorum-vault/internal/chainfactory"
	"github.com/ws4charlie/quorum-vault/internal/console"
	"github.com/ws4charlie/quorum-vault/internal/consoleflows"
	"github.com/ws4charlie/quorum-vault/internal/custody"
	"github.com/ws4charlie/quorum-vault/internal/db"
	"github.com/ws4charlie/quorum-vault/internal/flow"
	"github.com/ws4charlie/quorum-vault/internal/gateway"
	"github.com/ws4charlie/quorum-vault/internal/health"
	"github.com/ws4charlie/quorum-vault/internal/pki"
	"github.com/ws4charlie/quorum-vault/internal/weborigin"
	"github.com/ws4charlie/quorum-vault/internal/workflow"
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	if err := run(log); err != nil {
		log.Error("qv-core stopped", "error", err.Error())
		os.Exit(1)
	}
}

func run(log *slog.Logger) error {
	gateway.RegisterChangeKinds() // the change kinds that need the zone's parser (gate_setting)
	ceremony.RegisterChangeKinds()
	cfgPath := flag.String("config", "", "custody config file (required)")
	addr := flag.String("addr", envOr("QV_HTTP_ADDR", "127.0.0.1:8080"), "listen address (env QV_HTTP_ADDR)")
	dsn := flag.String("dsn", os.Getenv("DATABASE_URL"), "business database DSN (env DATABASE_URL)")
	temporalAddr := flag.String("temporal", envOr("QV_TEMPORAL_ADDR", "127.0.0.1:7233"), "Temporal address (env QV_TEMPORAL_ADDR)")
	namespace := flag.String("namespace", "default", "Temporal namespace")
	queue := flag.String("task-queue", "", "Temporal task queue (default qv-core-<chain>, so one worker per chain cell never takes another's work)")
	oidcIssuer := flag.String("oidc-issuer", os.Getenv("QV_OIDC_ISSUER"), "OIDC issuer URL: the iss of accepted tokens (env QV_OIDC_ISSUER)")
	oidcAud := flag.String("oidc-audience", envOr("QV_OIDC_AUDIENCE", "qv-core"), "audience the tokens must carry (env QV_OIDC_AUDIENCE)")
	oidcJWKS := flag.String("oidc-jwks-url", os.Getenv("QV_OIDC_JWKS_URL"), "JWKS URL; default: discovered from the issuer (env QV_OIDC_JWKS_URL)")
	rolesClaim := flag.String("oidc-roles-claim", envOr("QV_OIDC_ROLES_CLAIM", "roles"), "claim that lists roles or groups (env QV_OIDC_ROLES_CLAIM)")
	roleMap := flag.String("oidc-role-map", os.Getenv("QV_OIDC_ROLE_MAP"), "IdP group=core role pairs, comma separated, e.g. okta-qv-approvers=approver (default: the IdP uses the core role names) (env QV_OIDC_ROLE_MAP)")
	svcClients := flag.String("oidc-service-clients", os.Getenv("QV_OIDC_SERVICE_CLIENTS"), "comma separated client ids allowed to call with a client-credentials token (env QV_OIDC_SERVICE_CLIENTS)")
	stepUpACR := flag.String("oidc-stepup-acr", envOr("QV_OIDC_STEPUP_ACR", "aal3"), "acr a step-up route needs (env QV_OIDC_STEPUP_ACR)")
	stepUpAge := flag.Duration("oidc-stepup-max-age", 5*time.Minute, "how fresh auth_time must be on a step-up route")
	maxSession := flag.Duration("oidc-max-session", 12*time.Hour, "overall session limit counted from auth_time (NIST AAL3: 12h)")
	testJWKS := flag.String("oidc-test-jwks", os.Getenv("QV_OIDC_TEST_JWKS"), "JWKS file of the TEST issuer; refused unless QV_ENV is dev or test (env QV_OIDC_TEST_JWKS)")
	oidcCA := flag.String("oidc-ca-file", os.Getenv("QV_OIDC_CA_FILE"), "CA bundle (PEM) that signed the identity provider's https certificate, when it is not a public one (the dev Keycloak: the business authority) (env QV_OIDC_CA_FILE)")
	devActor := flag.Bool("dev-actor-header", os.Getenv("QV_DEV_ACTOR_HEADER") == "1", "accept X-Actor with nothing verified; refused unless QV_ENV is dev or test (env QV_DEV_ACTOR_HEADER=1)")
	tlsFor := pki.Flags(flag.CommandLine, "")
	serviceAllow := flag.String("service-allow", envOr("QV_CORE_SERVICE_ALLOW", "business/guardian,business/worker"), "names (zone/service) of the services that may call with a client-credentials token; each must also present a business-zone client certificate with that name (env QV_CORE_SERVICE_ALLOW)")
	metricsListen := flag.String("metrics-listen", os.Getenv("QV_CORE_METRICS_LISTEN"), "serve Prometheus metrics (certificate expiry) in plain http on a loopback address, e.g. 127.0.0.1:9101 (another address only with QV_METRICS_ALLOW_NON_LOOPBACK=1); off when empty (env QV_CORE_METRICS_LISTEN)")
	healthListen := health.Flag(flag.CommandLine)
	consoleOn := flag.Bool("console", os.Getenv("QV_CONSOLE") == "1", "serve the operator console's read API, /console/v1 (audience qv-console); needs -console-org (env QV_CONSOLE=1)")
	consoleOrg := flag.String("console-org", os.Getenv("QV_CONSOLE_ORG"), "the org this Vault serves: the console's tokens must carry this `org` claim (env QV_CONSOLE_ORG)")
	consoleOrigins := flag.String("console-origins", os.Getenv("QV_CONSOLE_ORIGINS"), "comma separated exact origins (scheme://host[:port], no wildcard) of the console that may call /console/v1 from a browser; off when empty (env QV_CONSOLE_ORIGINS)")
	var envErrs []error
	consoleReads := flag.Int("console-reads-per-min", envInt("QV_CONSOLE_READS_PER_MIN", console.DefaultLimits.ReadsPerMin, &envErrs), "reads a minute per console user (env QV_CONSOLE_READS_PER_MIN)")
	consoleWrites := flag.Int("console-writes-per-min", envInt("QV_CONSOLE_WRITES_PER_MIN", console.DefaultLimits.WritesPerMin, &envErrs), "writes a minute per console user (env QV_CONSOLE_WRITES_PER_MIN)")
	consoleWalletEvery := flag.Duration("console-wallet-balances-interval", envDuration("QV_CONSOLE_WALLET_BALANCES_INTERVAL", console.DefaultWalletPollEvery, &envErrs), "how often the worker polls the wallet balances (the worker's -wallet-balances-interval, the same value): the console marks a wallet stale when its newest balance is older than three of these (env QV_CONSOLE_WALLET_BALANCES_INTERVAL)")
	consoleReconcile := flag.Duration("console-reconcile-interval", envDuration("QV_CONSOLE_RECONCILE_INTERVAL", 5*time.Minute, &envErrs), "how often one core replica runs a reconcile for the console's health answer; 0 turns it off and health shows null (env QV_CONSOLE_RECONCILE_INTERVAL)")
	approvalPageOrigin := flag.String("approval-page-origin", os.Getenv("QV_APPROVAL_PAGE_ORIGIN"), "the exact origin (scheme://host[:port]) of the approval page: where the console's approval_url points; required when -console is on (env QV_APPROVAL_PAGE_ORIGIN)")
	gateApprovals := flag.Int("change-gate-approvals", envInt("QV_CHANGE_GATE_APPROVALS", 2, &envErrs), "how many zone operators must approve a gate_setting change: the zone's operators.min_operators, never lower (env QV_CHANGE_GATE_APPROVALS)")
	var dkgKeys, dkgIdents flagList
	flag.Var(&dkgKeys, "dkg-admin-key", "a party admin public key (64 hex) of the parties' admin_keys, repeat per key (env QV_DKG_ADMIN_KEYS, comma separated): the core counts the admins' signatures of a dkg_authorization change against this set; empty turns the feature off. The runner and the parties check against their own configuration")
	dkgThreshold := flag.Int("dkg-threshold", envInt("QV_DKG_THRESHOLD", 0, &envErrs), "the parties' admin_threshold: how many distinct admin keys approve a dkg_authorization change (env QV_DKG_THRESHOLD)")
	dkgDomain := flag.String("dkg-domain", os.Getenv("QV_DKG_DOMAIN"), "the parties' admin_domain, signed into every DKG request (env QV_DKG_DOMAIN)")
	dkgWindow := flag.Duration("dkg-max-window", envDuration("QV_DKG_MAX_WINDOW", time.Hour, &envErrs), "the longest request window the core makes: the parties' admin_max_validity_seconds (default 1h) refuse a longer one (env QV_DKG_MAX_WINDOW)")
	flag.Var(&dkgIdents, "dkg-admin-identity", "KEYHEX=SUB: the person an admin key belongs to, so a requester cannot sign their own request (repeat; env QV_DKG_ADMIN_IDENTITIES, comma separated)")
	changeTTL := flag.Duration("change-ttl", envDuration("QV_CHANGE_TTL", custody.DefaultChangeTTL, &envErrs), "how long a change request can be approved before it expires, at least 1m (env QV_CHANGE_TTL)")
	flag.Func("approval-origins", "comma separated origins (scheme://host[:port]) of the approval page that may call the approval routes from a browser; off when empty (env QV_APPROVAL_ORIGINS)", custody.AllowApprovalOrigins)
	flag.Parse()
	if *cfgPath == "" || *dsn == "" {
		return errors.New("-config and -dsn (or DATABASE_URL) are required")
	}
	if err := errors.Join(envErrs...); err != nil {
		return err
	}
	if *oidcAud == console.Audience {
		return fmt.Errorf("-oidc-audience is %q, the console's audience: the two APIs must not share one", console.Audience)
	}
	acfg := v2AuthConfig(*oidcIssuer, *oidcAud, *oidcJWKS, *rolesClaim, *stepUpACR, *stepUpAge, *maxSession, splitList(*svcClients))
	if *roleMap != "" {
		acfg.RoleMap = map[string]auth.Role{}
		for _, kv := range splitList(*roleMap) {
			k, v, ok := strings.Cut(kv, "=")
			if !ok {
				return fmt.Errorf("-oidc-role-map: %q is not group=role", kv)
			}
			acfg.RoleMap[k] = auth.Role(v)
		}
	}
	if *oidcCA != "" {
		hc, err := pki.HTTPClientWithCA(*oidcCA, 10*time.Second)
		if err != nil {
			return fmt.Errorf("-oidc-ca-file: %w", err)
		}
		acfg.HTTP = hc
	}
	if *testJWKS != "" {
		b, err := os.ReadFile(*testJWKS)
		if err != nil {
			return err
		}
		acfg.StaticJWKS = b
	}
	// Start-up refuses a loose setup before anything else happens: production is the default environment.
	authn, err := auth.New(acfg, auth.EnvironmentFromEnv(), *devActor)
	if err != nil {
		return err
	}
	// The console's own authenticator, from the same settings; checked here so a bad console setting stops the start before anything is served.
	var consoleAuthn *auth.Authenticator
	var consoleCfg console.Config
	if *consoleOn {
		if strings.TrimSpace(*consoleOrg) == "" {
			return errors.New("-console is on but -console-org (QV_CONSOLE_ORG) is not set: the console needs the org it serves")
		}
		if err := console.ValidOrg(strings.TrimSpace(*consoleOrg)); err != nil {
			return fmt.Errorf("-console-org: %w", err)
		}
		limits := console.Limits{ReadsPerMin: *consoleReads, WritesPerMin: *consoleWrites}
		if *consoleReads < 1 {
			return fmt.Errorf("-console-reads-per-min (QV_CONSOLE_READS_PER_MIN) must be at least 1, got %d", *consoleReads)
		}
		if *consoleWrites < 1 {
			return fmt.Errorf("-console-writes-per-min (QV_CONSOLE_WRITES_PER_MIN) must be at least 1, got %d", *consoleWrites)
		}
		if *consoleReconcile < 0 {
			return errors.New("-console-reconcile-interval must not be negative (0 turns it off)")
		}
		if *consoleWalletEvery < time.Second {
			return errors.New("-console-wallet-balances-interval must be at least 1s (it is the worker's poll interval)")
		}
		if *oidcIssuer == "" {
			return errors.New("-console needs an OIDC issuer (-oidc-issuer)")
		}
		origins, err := console.ParseOrigins(*consoleOrigins, auth.EnvironmentFromEnv() != auth.Production)
		if err != nil {
			return fmt.Errorf("-console-origins: %w", err)
		}
		if consoleAuthn, err = console.NewAuthenticator(acfg, auth.EnvironmentFromEnv()); err != nil {
			return fmt.Errorf("console: %w", err)
		}
		if *changeTTL < time.Minute {
			return errors.New("-change-ttl (QV_CHANGE_TTL) must be at least 1m")
		}
		if *gateApprovals < 2 {
			return errors.New("-change-gate-approvals (QV_CHANGE_GATE_APPROVALS) must be at least 2: a gate setting needs two zone operators")
		}
		if err := weborigin.Check(strings.TrimSpace(*approvalPageOrigin), auth.EnvironmentFromEnv() != auth.Production); err != nil {
			return fmt.Errorf("-approval-page-origin (QV_APPROVAL_PAGE_ORIGIN) is required when -console is on, an exact origin of the approval page: %w", err)
		}
		consoleCfg = console.Config{Org: strings.TrimSpace(*consoleOrg), Origins: origins, ApprovalOrigin: strings.TrimSpace(*approvalPageOrigin), Dev: auth.EnvironmentFromEnv() != auth.Production,
			Limits: limits, ReconcileEvery: *consoleReconcile, WalletPollEvery: *consoleWalletEvery}
	} else if *consoleOrg != "" || *consoleOrigins != "" || *approvalPageOrigin != "" {
		return errors.New("-console-org, -console-origins or -approval-page-origin is set but -console is off: turn the console on (QV_CONSOLE=1) or remove them")
	}
	var gatePeer pki.AllowFunc // set once the service exists (below): the registry is read through it
	// TLS is required: only an explicit dev switch (QV_ALLOW_PLAINTEXT=1 with QV_ENV=dev) runs without it, and production refuses that.
	tsrc, err := tlsFor("qv-core", pki.ZoneBusiness, log)
	if err != nil {
		return err
	}
	if tsrc != nil {
		allow, err := pki.ParseAllow(*serviceAllow)
		if err != nil {
			return fmt.Errorf("-service-allow: %w", err)
		}
		// per-Gate names (business/agentgate-<slug>) pass when the Gate registry holds them as active clients, without a config edit; the legacy name stays on the list
		authn.RequireServiceCertOr(pki.ZoneBusiness, allow, func(n string) bool { return gatePeer != nil && gatePeer(n) })
	} else {
		log.Warn("DEV ONLY: serving plain http (QV_ALLOW_PLAINTEXT=1)")
	}
	cfg, err := custody.LoadConfig(*cfgPath)
	if err != nil {
		return err
	}
	custody.PublishVerdictKeys(cfg, log) // the zone verdict keys' fingerprints, logged and exported (VW1-fix2a)
	if *queue == "" {
		*queue = workflow.QueueFor(cfg.Chain)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	probe := health.New(log)
	stopHealth, err := probe.Serve(ctx, *healthListen)
	if err != nil {
		return err
	}
	defer stopHealth()

	pool, err := db.OpenTLS(ctx, *dsn, tsrc, pki.Allow{pki.ID(pki.ZoneBusiness, "postgres")})
	if err != nil {
		return err
	}
	defer pool.Close()
	probe.Check("database", health.Ping(pool))
	probe.Check("certificates", health.Certs(tsrc))
	if err := db.Check(ctx, pool); err != nil {
		return err
	}
	backend, err := chainfactory.Open(ctx, cfg, pool)
	if err != nil {
		return err
	}
	defer backend.Close()
	svc := custody.New(pool, cfg, backend.Adapter, backend.Reader)
	gatePeer = svc.GateCertPeerAllowed
	svc.ChangeCfg = custody.ChangeSettings{Org: consoleCfg.Org, Production: auth.EnvironmentFromEnv() == auth.Production, TTL: *changeTTL, GateSettingApprovals: *gateApprovals}
	dkg, err := dkgSettings(dkgKeys, dkgIdents, *dkgThreshold, *dkgDomain, *dkgWindow)
	if err != nil {
		return err
	}
	svc.ChangeCfg.DKG = dkg
	if err := svc.Bootstrap(ctx); err != nil {
		return err
	}
	// The core registers the shards the signing zone added by a signed record, once the zone reports each in force (gateway, replicas, both cosigners), and keeps its Config on the registry.
	// The books against the shards the core has: one plain ALERT per hot shard the books hold that the configuration and the registry do not (or hold at another address).
	// With the registry unread the check would see no registry shard and ALERT on every one: it is skipped then (the registry loop reads it again and the next start checks).
	if err := svc.SyncShards(ctx, log); err != nil {
		log.Warn("shard registry not read at start: the books are not checked against the shards this time (without the registry every registered shard would look missing)", "error", err.Error())
	} else if _, err := svc.CheckShardBooks(ctx, log); err != nil {
		log.Warn("the books were not checked against the shards at start", "error", err.Error())
	}
	// A Gate onboarding flow's record also gets its client and wallet registered here, in the same transaction (V14c): the worker has no path into the registry.
	svc.OnShardRegistered = consoleflows.OnboardingShardHook(svc)
	go svc.RunShardRegistry(ctx, 5*time.Second, true, log)
	// The Gate wallets live in the database (the Gate registry); the config's gate.wallets are imported once, idempotently, and never overwrite a row. A failed
	// import does not stop the core: the config's entries that the database lacks still serve (bound to the legacy client).
	if err := svc.CheckGateRegistryOrg(ctx); err != nil {
		return err // a registry of another org: refused at start, with the reason, rather than every Gate call refused
	}
	if rep, err := svc.ImportGateConfig(ctx, log); err != nil {
		log.Error("the Gate wallets of the config could not be imported into the registry", "error", err.Error())
	} else if len(rep.Registered) > 0 {
		log.Info("Gate wallets imported from the config into the registry", "wallets", rep.Registered)
	}
	tconn, err := workflow.ConnectionOptions(*temporalAddr, tsrc)
	if err != nil {
		return err
	}
	tc, err := client.DialContext(ctx, client.Options{HostPort: *temporalAddr, Namespace: *namespace, ConnectionOptions: tconn, Logger: sdklog.NewStructuredLogger(slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelWarn})))})
	if err != nil {
		return fmt.Errorf("dial temporal: %w", err)
	}
	defer tc.Close()

	orch := workflow.Orch{C: tc, T: workflow.DefaultTimings(cfg), Queue: *queue}
	api := custody.NewAPI(svc, orch, log, authn)
	var handler http.Handler = api.Handler()
	if *consoleOn {
		chainID := cfg.Chain
		if cfg.EVM.ChainID != 0 && (cfg.Family == "" || cfg.Family == custody.FamilyEVM) {
			chainID = fmt.Sprintf("eip155:%d", cfg.EVM.ChainID)
		}
		flowReg := flow.NewRegistry(auth.EnvironmentFromEnv())
		if err := flowReg.Register(consoleflows.GateSetting(svc)); err != nil { // the core only checks params; the worker runs the steps
			return err
		}
		if err := flowReg.Register(consoleflows.DKG(nil)); err != nil { // the core checks the params; the worker proposes and follows the ceremony
			return err
		}
		if err := flowReg.Register(consoleflows.GateOnboarding(&consoleflows.OnboardingDeps{Svc: svc, IDPAssisted: consoleflows.IDPAssistedFor(auth.EnvironmentFromEnv())})); err != nil { // the core checks the params, the chain and the limits; the worker runs the steps
			return err
		}
		if err := flowReg.Register(consoleflows.HotShard(&consoleflows.OnboardingDeps{Svc: svc})); err != nil { // the core checks the params and the chain; the worker runs the steps
			return err
		}
		if err := flowReg.Register(consoleflows.GateCert(nil)); err != nil { // the core checks the params (the CSR included); the worker issues
			return err
		}
		if env := auth.EnvironmentFromEnv(); env == auth.Dev || env == auth.Test { // the Gate client flow: dev and test only; the core checks its params, the worker runs it
			if err := flowReg.Register(consoleflows.GateClient(nil)); err != nil {
				return err
			}
		}
		capi, err := console.New(consoleCfg, console.Deps{Authn: consoleAuthn, Pool: pool, Log: log, ChainID: chainID, Env: auth.EnvironmentFromEnv(), Service: svc, Flows: flowReg,
			Workflow:  func(c context.Context) error { _, err := tc.CheckHealth(c, &client.CheckHealthRequest{}); return err },
			Reconcile: svc.Reconcile, AssetDecimals: gateAssetDecimals(cfg, chainID), Wallets: console.WalletsFromConfig(cfg, chainID)})
		if err != nil {
			return err
		}
		go capi.Start(ctx)
		mux := http.NewServeMux()
		mux.Handle("/", handler)
		mux.Handle(console.Prefix, capi.Handler())
		handler = mux
		log.Info("console API on", "prefix", console.Prefix, "org", consoleCfg.Org, "origins", consoleCfg.Origins)
	}
	srv := &http.Server{Addr: *addr, Handler: handler, ReadHeaderTimeout: 5 * time.Second}
	if tsrc != nil {
		// People come with a bearer token and no certificate; a caller that does show a certificate must have a valid, allow-listed one, and a
		// service token is accepted only with one (internal/auth). Humans and services share this one address.
		allow, _ := pki.ParseAllow(*serviceAllow)
		srv.TLSConfig = tsrc.ServerConfigOr(pki.OptionalClient, allow, func(n string) bool { return svc.GateCertPeerAllowed(n) })
		go tsrc.Run(ctx.Done())
	}
	// Reconcile on a timer, whether or not the console runs (reconcile.interval, default 5m; runs never overlap): the books-vs-chain
	// auto-quarantine and its alerts need it (docs/runbooks/btc-books-vs-chain.md).
	go svc.RunReconcileTimer(ctx, log)
	// PC1: applies approved parked releases and keeps a ParkedResolve workflow on every open resolution (with parked_resolution off it only drives the open resolutions)
	go svc.RunParkedResolutions(ctx, orch.StartParkedResolve, custody.ParkedSweepEvery, log)
	if *metricsListen != "" {
		if err := pki.CheckMetricsAddr(*metricsListen, pki.ZoneBusiness); err != nil {
			return fmt.Errorf("-metrics-listen: %w", err)
		}
		mux := http.NewServeMux()
		if tsrc != nil {
			mux.Handle("/metrics", pki.WithMetrics(custody.ScanLagMetrics(auth.WithMetrics(custody.EmergencyMetrics(pool), authn)), tsrc)) // certificate metrics, then the scan lag, then the compromised-key metrics (docs/runbooks/stolen-hot-key.md)
		}
		msrv := &http.Server{Addr: *metricsListen, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
		go func() {
			if err := msrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Error("metrics server stopped", "error", err.Error())
			}
		}()
		defer msrv.Close()
	}
	// On SIGTERM: stop being ready first (the probe), then stop accepting and let running requests finish, at most shutdownGrace.
	// run returns only after Shutdown has, so a request in flight is not cut by the process exiting.
	drained := make(chan struct{})
	go func() {
		defer close(drained)
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), shutdownGrace)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	if authn.DevHeader() {
		log.Warn("DEV ONLY: X-Actor is accepted without verification")
	}
	log.Info("qv-core listening", "addr", *addr, "chain", cfg.Chain, "issuer", *oidcIssuer)
	probe.SetReady(true)
	var serveErr error
	if tsrc != nil {
		serveErr = srv.ListenAndServeTLS("", "") // certificates come from TLSConfig.GetCertificate, which follows the files
	} else {
		serveErr = srv.ListenAndServe()
	}
	if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
		return serveErr
	}
	<-drained
	return nil
}

// shutdownGrace is how long running requests may take after SIGTERM; terminationGracePeriodSeconds must be larger (deploy/images/README.md).
const shutdownGrace = 10 * time.Second

func splitList(s string) []string {
	var out []string
	for _, x := range strings.Split(s, ",") {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, x)
		}
	}
	return out
}

// gateAssetDecimals gives the decimals of a Gate credential's asset ("native" or a lower-case token address) on this core's chain (CAIP-2), for the
// console's money objects. Another chain or an asset not in the config is unknown.
func gateAssetDecimals(cfg *custody.Config, chainID string) func(chain, asset string) (int, bool) {
	return func(chain, asset string) (int, bool) {
		if chain != chainID || (cfg.Family != "" && cfg.Family != custody.FamilyEVM) {
			return 0, false
		}
		for _, a := range cfg.Assets {
			if asset == "native" && a.Native() || asset != "native" && strings.EqualFold(a.Address.Hex(), asset) {
				return a.Decimals, true
			}
		}
		return 0, false
	}
}

// v2AuthConfig is the /v2 verifier's configuration. It refuses a token that also names the console's audience, so no one token works on both APIs.
func v2AuthConfig(issuer, aud, jwks, rolesClaim, stepUpACR string, stepUpAge, maxSession time.Duration, serviceClients []string) auth.Config {
	return auth.Config{Issuer: issuer, Audience: aud, JWKSURL: jwks, RolesClaim: rolesClaim, StepUpACR: stepUpACR,
		StepUpMaxAge: stepUpAge, MaxSession: maxSession, ServiceClients: serviceClients,
		RejectAudiences: []string{console.Audience}}
}

// envInt reads an integer from the environment; a value that is not one is an error (collected into errs), never ignored.
func envInt(k string, def int, errs *[]error) int {
	v := os.Getenv(k)
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil {
		*errs = append(*errs, fmt.Errorf("%s=%q is not a whole number", k, v))
		return def
	}
	return n
}

func envDuration(k string, def time.Duration, errs *[]error) time.Duration {
	v := os.Getenv(k)
	if v == "" {
		return def
	}
	d, err := time.ParseDuration(strings.TrimSpace(v))
	if err != nil {
		*errs = append(*errs, fmt.Errorf("%s=%q is not a duration (e.g. 5m, or 0)", k, v))
		return def
	}
	return d
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

type flagList []string

func (l *flagList) String() string     { return strings.Join(*l, ",") }
func (l *flagList) Set(v string) error { *l = append(*l, v); return nil }

// dkgSettings builds the party admin set and the ceremony settings from the flags and, when none are given, from QV_DKG_ADMIN_KEYS and QV_DKG_ADMIN_IDENTITIES.
func dkgSettings(keys, idents flagList, threshold int, domain string, window time.Duration) (custody.DKGSettings, error) {
	if len(keys) == 0 && os.Getenv("QV_DKG_ADMIN_KEYS") != "" {
		keys = strings.Split(os.Getenv("QV_DKG_ADMIN_KEYS"), ",")
	}
	if len(idents) == 0 && os.Getenv("QV_DKG_ADMIN_IDENTITIES") != "" {
		idents = strings.Split(os.Getenv("QV_DKG_ADMIN_IDENTITIES"), ",")
	}
	d := custody.DKGSettings{Threshold: threshold, Domain: domain, MaxWindow: window, Identities: map[string]string{}}
	for _, k := range keys {
		b, err := hex.DecodeString(strings.TrimSpace(k))
		if err != nil || len(b) != 32 {
			return d, fmt.Errorf("-dkg-admin-key %q: want 64 hex characters", k)
		}
		d.AdminKeys = append(d.AdminKeys, b)
	}
	for _, kv := range idents {
		k, sub, ok := strings.Cut(strings.TrimSpace(kv), "=")
		if !ok || len(k) != 64 || sub == "" {
			return d, fmt.Errorf("-dkg-admin-identity %q: want KEYHEX=SUB", kv)
		}
		d.Identities[strings.ToLower(k)] = sub
	}
	if len(d.AdminKeys) > 0 && (threshold < 1 || threshold > len(d.AdminKeys)) {
		return d, errors.New("-dkg-threshold must be from 1 to the number of -dkg-admin-key")
	}
	if len(d.AdminKeys) == 0 && threshold > 0 {
		return d, errors.New("-dkg-threshold is set without -dkg-admin-key")
	}
	if window < ceremony.MinWindow || window > ceremony.MaxWindow {
		return d, errors.New("-dkg-max-window must be from 1m to 24h")
	}
	return d, nil
}
