// Command qv-worker runs the Temporal worker of the business zone: deposit
// scan, sweep planning, sweep and withdrawal workflows. It reads the business
// database and the chain, and never signs: signatures arrive through the
// sign_jobs table, from the signing gateway. The one key it holds is the
// automated approver for the lowest approval tier.
//
// QV_FAILPOINT="<kind>.<name>" makes a worker built with -tags devauth (tests only) exit at that boundary; a production build ignores it.
package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"go.temporal.io/sdk/client"
	sdklog "go.temporal.io/sdk/log"

	"github.com/ws4charlie/quorum-vault/internal/auth"
	"github.com/ws4charlie/quorum-vault/internal/ceremony"
	"github.com/ws4charlie/quorum-vault/internal/chainfactory"
	"github.com/ws4charlie/quorum-vault/internal/consoleflows"
	"github.com/ws4charlie/quorum-vault/internal/custody"
	"github.com/ws4charlie/quorum-vault/internal/db"
	"github.com/ws4charlie/quorum-vault/internal/flow"
	"github.com/ws4charlie/quorum-vault/internal/gateway"
	"github.com/ws4charlie/quorum-vault/internal/health"
	"github.com/ws4charlie/quorum-vault/internal/idp"
	"github.com/ws4charlie/quorum-vault/internal/kafkatls"
	"github.com/ws4charlie/quorum-vault/internal/pki"
	"github.com/ws4charlie/quorum-vault/internal/workermetrics"
	"github.com/ws4charlie/quorum-vault/internal/workflow"
	"github.com/ws4charlie/quorum-vault/internal/zonestatus"
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	if err := run(log); err != nil {
		log.Error("qv-worker stopped", "error", err.Error())
		os.Exit(1)
	}
}

func run(log *slog.Logger) error {
	cfgPath := flag.String("config", "", "custody config file (required)")
	dsn := flag.String("dsn", os.Getenv("DATABASE_URL"), "business database DSN (env DATABASE_URL)")
	temporalAddr := flag.String("temporal", envOr("QV_TEMPORAL_ADDR", "127.0.0.1:7233"), "Temporal address (env QV_TEMPORAL_ADDR)")
	namespace := flag.String("namespace", "default", "Temporal namespace")
	queue := flag.String("task-queue", "", "Temporal task queue (default qv-core-<chain>, so one worker per chain cell never takes another's work)")
	autoKey := flag.String("auto-approver-key-file", os.Getenv("QV_AUTO_APPROVER_KEY_FILE"),
		"file with the automated approver's Ed25519 seed (64 hex chars); optional (env QV_AUTO_APPROVER_KEY_FILE)")
	wdStall := flag.Duration("watchdog-stall", 2*time.Minute, "a loop workflow with no new history for this long is terminated and restarted, a withdrawal or sweep workflow is only reported (ALERT); 0 turns the watchdog off")
	wdEvery := flag.Duration("watchdog-interval", 15*time.Second, "how often the watchdog looks")
	walletEvery := flag.Duration("wallet-balances-interval", 45*time.Second, "how often the balances of the hot, Gate and cold addresses are read from the chain into the cache the console's wallet list shows (30-60 s is sensible); 0 turns it off")
	brokers := flag.String("brokers", os.Getenv("QV_KAFKA_BROKERS"), "Kafka brokers (env QV_KAFKA_BROKERS): the worker reads the cosigners' status topics into the console's zone status; empty turns that off")
	walletReadTimeout := flag.Duration("wallet-balances-read-timeout", custody.DefaultWalletReadTimeout, "how long one chain read of the wallet balance poll may take before it is given up and the round goes on")
	stopTimeout := flag.Duration("stop-timeout", workflow.DefaultStopTimeout, "on SIGTERM: how long running activities may finish before they are cut and retried by another worker; the pod's terminationGracePeriodSeconds must be at least this plus 20 s")
	flowPoll := flag.Duration("flow-poll", flow.DefaultPoll, "how often the flow engine (the console's flows) looks for a flow that is due")
	flowWaitPoll := flag.Duration("flow-wait-poll", flow.DefaultWaitPoll, "how often a step that has just started to wait is looked at again (the wait between looks then grows to a minute)")
	consoleOrg := flag.String("console-org", os.Getenv("QV_CONSOLE_ORG"), "the org of this Vault (the core's console.org): the console's flows that propose changes (gate_setting) need it; without it those flows are not run (env QV_CONSOLE_ORG)")
	changeTTL := flag.Duration("change-ttl", custody.DefaultChangeTTL, "how long a change request proposed by a flow can be approved, at least 1m (the core's -change-ttl)")
	idpURL := flag.String("idp-keycloak-url", os.Getenv("QV_IDP_KEYCLOAK_URL"), "Keycloak's base URL (scheme://host[:port]) for the Gate client flows (gate_client): the adapter makes a Gate's OAuth client there; empty: those flows are not run (env QV_IDP_KEYCLOAK_URL)")
	idpRealm := flag.String("idp-realm", envOr("QV_IDP_REALM", "quorumvault"), "the Keycloak realm of the Gate clients and of the adapter's own client (env QV_IDP_REALM)")
	idpCreds := flag.String("idp-credentials-dir", envOr("QV_IDP_CREDENTIALS_DIR", "/etc/qv/idp"), "a mounted Secret with the files client_id and client_secret of the adapter's own service-account client (roles manage-clients, manage-users, view-realm of realm-management); never a flag or env value (env QV_IDP_CREDENTIALS_DIR)")
	idpCA := flag.String("idp-ca-file", os.Getenv("QV_IDP_CA_FILE"), "the CA that signed Keycloak's certificate (env QV_IDP_CA_FILE)")
	idpAudience := flag.String("idp-audience", envOr("QV_IDP_AUDIENCE", os.Getenv("QV_OIDC_AUDIENCE")), "the audience the core expects in a Gate's token (the core's QV_OIDC_AUDIENCE): the adapter puts it into the Gate client's token (env QV_IDP_AUDIENCE)")
	idpK8sNS := flag.String("idp-k8s-namespace", os.Getenv("QV_IDP_K8S_NAMESPACE"), "k8s_secret delivery: the namespace of Gate, where the worker writes the credentials Secret; empty: k8s_secret delivery is off (env QV_IDP_K8S_NAMESPACE)")
	idpK8sSecret := flag.String("idp-k8s-target", os.Getenv("QV_IDP_K8S_TARGET"), "k8s_secret delivery: the name of that one Secret (the chart's Role names the same one) (env QV_IDP_K8S_TARGET)")
	certURL := flag.String("gate-cert-openbao-url", os.Getenv("QV_GATE_CERT_OPENBAO_URL"), "OpenBao's address (https://host[:port]) for the gate_cert flow, which signs a Gate's CSR with the role gate-client of pki-business; empty: those flows are not run (env QV_GATE_CERT_OPENBAO_URL)")
	certToken := flag.String("gate-cert-token-file", os.Getenv("QV_GATE_CERT_TOKEN_FILE"), "a mounted file with the OpenBao token of the worker: its policy is `update` on pki-business/sign/gate-client and nothing else; the worker holds no CA key (env QV_GATE_CERT_TOKEN_FILE)")
	certCA := flag.String("gate-cert-ca-file", os.Getenv("QV_GATE_CERT_CA_FILE"), "the CA that signed OpenBao's own certificate (env QV_GATE_CERT_CA_FILE)")
	certTTL := flag.Duration("gate-cert-ttl", 720*time.Hour, "the lifetime of a Gate client certificate, from 1h to 720h (the role's maximum): 30 days, renewed at two thirds (about day 20); never taken from a request")
	certMinInterval := flag.Duration("gate-cert-min-interval", 10*time.Minute, "a new gate_cert flow for a Gate is refused while another for it runs or one was issued less than this ago; negative turns it off")
	dkgDomain := flag.String("dkg-domain", os.Getenv("QV_DKG_DOMAIN"), "the parties' admin_domain, signed into every DKG request the dkg flow proposes (env QV_DKG_DOMAIN)")
	dkgWindow := flag.Duration("dkg-max-window", envDurationOr("QV_DKG_MAX_WINDOW", time.Hour), "the longest request window of a dkg flow: the parties' admin_max_validity_seconds (default 1h) (env QV_DKG_MAX_WINDOW)")
	dkgThreshold := flag.Int("dkg-threshold", envIntOr("QV_DKG_THRESHOLD", 0), "the parties' admin_threshold, for the signatures a dkg flow reports (env QV_DKG_THRESHOLD); 0 turns the dkg flow off")
	flowClaimers := flag.Int("flow-claimers", flow.DefaultClaimers, "how many flows this worker runs at once")
	flowLease := flag.Duration("flow-lease", flow.DefaultLease, "how long a worker may hold a flow before another takes it over (a step is limited to four fifths of it)")
	metricsListen := flag.String("metrics-listen", os.Getenv("QV_WORKER_METRICS_LISTEN"), "serve Prometheus metrics (Temporal SDK outcomes and latencies, ready/stopping state, certificate expiry) in plain http on a loopback address, e.g. 127.0.0.1:9102 (another address only with QV_METRICS_ALLOW_NON_LOOPBACK=1); off when empty (env QV_WORKER_METRICS_LISTEN)")
	tlsFor := pki.Flags(flag.CommandLine, "")
	healthListen := health.Flag(flag.CommandLine)
	flag.Parse()
	if *cfgPath == "" || *dsn == "" {
		return errors.New("-config and -dsn (or DATABASE_URL) are required")
	}
	cfg, err := custody.LoadConfig(*cfgPath)
	if err != nil {
		return err
	}
	var key ed25519.PrivateKey
	if *autoKey != "" {
		if key, err = loadKey(*autoKey); err != nil {
			return err
		}
	}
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

	tsrc, err := tlsFor("qv-worker", pki.ZoneBusiness, log)
	if err != nil {
		return err
	}
	if tsrc != nil {
		go tsrc.Run(ctx.Done())
	}
	// The SDK reports its metrics to reg; the listener publishes them with the worker's state and the certificate expiry.
	reg := workermetrics.New(*stopTimeout)
	// qv_btc_fee_caps_zone_refusals_total is 0 from start, so a rule on its increase has a series (monitoring/fee-caps.rules.yml, docs/runbooks/btc-fee-caps.md).
	reg.AddWriter(custody.WriteFeeCapsMetrics)
	reg.AddWriter(custody.WritePresignMetrics)
	var held custody.SweepHoldMetrics // qv_sweep_held_*: deposits left below the sweep threshold (docs/runbooks/unswept-deposits.md); it reads once the database is open
	reg.AddWriter(held.Write)
	var gateCerts custody.GateClientMetrics // qv_gate_cert_days_left{client}: from the stored rows, so an idle Gate still shows (monitoring/gate-cert.rules.yml)
	reg.AddWriter(gateCerts.Write)
	var flowMetrics flow.Metrics // qv_flows{kind,status}, qv_flow_step_duration_seconds, qv_flow_step_failures_total
	reg.AddWriter(flowMetrics.Write)
	walletPoll := custody.NewWalletPollStats() // qv_wallet_balances_poll_age_seconds: how old the last successful wallet balance round is
	reg.AddWriter(walletPoll.Write)
	reg.SetReadyFunc(probe.Ready) // qv_worker_ready is what /readyz answers now: the same checks, not a flag set once at start
	if *metricsListen != "" {
		if err := pki.CheckMetricsAddr(*metricsListen, pki.ZoneBusiness); err != nil {
			return fmt.Errorf("-metrics-listen: %w", err)
		}
		mux := http.NewServeMux()
		mux.Handle("/metrics", reg.Handler(tsrc))
		msrv := &http.Server{Addr: *metricsListen, Handler: mux, ReadHeaderTimeout: 5 * time.Second, WriteTimeout: 15 * time.Second}
		go func() {
			if err := msrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Error("metrics server stopped", "error", err.Error())
			}
		}()
		defer msrv.Close()
	}
	pool, err := db.OpenTLS(ctx, *dsn, tsrc, pki.Allow{pki.ID(pki.ZoneBusiness, "postgres")})
	if err != nil {
		return err
	}
	defer pool.Close()
	held.Use(pool)
	flowMetrics.Use(pool)
	gateCerts.Use(pool)
	if *brokers != "" {
		// The cosigners' status (their own topics, written only by their link principals) into the zone status table, for the console. Read-only information.
		kopts, err := kafkatls.Options(tsrc)
		if err != nil {
			return err
		}
		go func() {
			if err := zonestatus.Run(ctx, pool, strings.Split(*brokers, ","), kopts, log); err != nil {
				log.Error("zone status reader stopped", "error", err.Error())
			}
		}()
	}
	go custody.RunGateCertCheck(ctx, pool, 24*time.Hour, log) // an ALERT log line for a Gate client certificate within 30 days of its end, from the stored row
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
	if err := svc.Bootstrap(ctx); err != nil {
		return err
	}
	tconn, err := workflow.ConnectionOptions(*temporalAddr, tsrc)
	if err != nil {
		return err
	}
	if err := workflow.RegisterNamespace(ctx, *temporalAddr, *namespace, tconn); err != nil {
		return err
	}
	tc, err := client.DialContext(ctx, client.Options{HostPort: *temporalAddr, Namespace: *namespace, ConnectionOptions: tconn, MetricsHandler: reg, Logger: sdklog.NewStructuredLogger(slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelWarn})))})
	if err != nil {
		return fmt.Errorf("dial temporal: %w", err)
	}
	defer tc.Close()
	probe.Check("temporal", func(ctx context.Context) error {
		_, err := tc.CheckHealth(ctx, &client.CheckHealthRequest{})
		return err
	})

	w := workflow.NewWorker(tc, workflow.Deps{Svc: svc, Client: tc, AutoKey: key, Log: log, T: workflow.DefaultTimings(cfg), Queue: *queue, StopTimeout: *stopTimeout})
	if err := w.Start(); err != nil {
		return err
	}
	var stopOnce sync.Once
	stopWorker := func() { stopOnce.Do(w.Stop) }
	defer stopWorker()
	if err := workflow.EnsureLoops(ctx, tc, *queue, cfg, log); err != nil {
		return err
	}
	if *wdStall > 0 {
		wd := &workflow.Watchdog{Engine: workflow.NewEngine(tc, *queue, cfg), Chain: cfg.Chain, Family: cfg.Family, OpenOwners: workflow.OpenOwnerIDs(svc),
			Interval: *wdEvery, StallAfter: *wdStall, Log: log}
		go wd.Run(ctx)
	}
	if *walletReadTimeout <= 0 {
		return errors.New("-wallet-balances-read-timeout must be above 0")
	}
	if *walletEvery < 0 {
		return errors.New("-wallet-balances-interval must not be negative (0 turns the poll off)")
	}
	if *flowPoll <= 0 || *flowWaitPoll <= 0 || *flowLease <= 0 || *flowClaimers < 1 {
		return errors.New("-flow-poll, -flow-wait-poll and -flow-lease must be above 0 and -flow-claimers at least 1")
	}
	// The console's flows: each step is committed with its audit event in one transaction, and a flow resumes from its rows after any crash (internal/flow).
	gateway.RegisterChangeKinds()
	flowReg := flow.NewRegistry(auth.EnvironmentFromEnv())
	var onbIDP *consoleflows.IDPDeps   // the Gate onboarding flow (V13b) uses the adapter and the issuer when this worker has them
	var onbCert *consoleflows.CertDeps //
	if *consoleOrg != "" {
		svc.ChangeCfg = custody.ChangeSettings{Org: *consoleOrg, Production: auth.EnvironmentFromEnv() == auth.Production, TTL: *changeTTL}
		if err := flowReg.Register(consoleflows.GateSetting(svc)); err != nil {
			return err
		}
		// The worker only READS the shard registry (the core writes it): its flows (withdrawals, refills, reconcile) see the shards the core registered. The registry is the org's, so it needs the org.
		go svc.RunShardRegistry(ctx, 5*time.Second, false, log)
		if *dkgThreshold > 0 {
			ceremony.RegisterChangeKinds()
			svc.ChangeCfg.DKG = custody.DKGSettings{AdminKeys: [][]byte{make([]byte, 32)}, Threshold: *dkgThreshold, Domain: *dkgDomain, MaxWindow: *dkgWindow} // the worker proposes and follows; the admin set is the core's
			if err := flowReg.Register(consoleflows.DKG(svc)); err != nil {
				return err
			}
		}
	}
	if env := auth.EnvironmentFromEnv(); *idpURL != "" && env != auth.Dev && env != auth.Test {
		// the adapter's credential has realm-wide rights (internal/idp, KeycloakConfig): dev and test only. A production worker that is told to run it stops, instead of ignoring the setting.
		return errors.New("-idp-keycloak-url: the IdP adapter is for dev and test only (QV_ENV dev or test); its Keycloak credential has realm-wide rights")
	} else if *idpURL != "" { // the Gate client flow is dev and test only until a production design exists (V13 precondition)
		d, err := idpDeps(*idpURL, *idpRealm, *idpCreds, *idpCA, *idpAudience, *idpK8sNS, *idpK8sSecret)
		if err != nil {
			return err
		}
		if err := flowReg.Register(consoleflows.GateClient(d)); err != nil {
			return err
		}
		onbIDP = d
		log.Info("gate_client flows on", "keycloak", *idpURL, "realm", *idpRealm, "k8s_secret_delivery", *idpK8sNS != "")
	}
	if *certURL != "" {
		if *consoleOrg == "" {
			return errors.New("-gate-cert-openbao-url needs -console-org: the Gate registry is read for the org of this Vault")
		}
		env := auth.EnvironmentFromEnv()
		hc := &http.Client{Timeout: 20 * time.Second}
		if *certCA != "" {
			c, err := pki.HTTPClientWithCA(*certCA, 20*time.Second)
			if err != nil {
				return fmt.Errorf("-gate-cert-ca-file: %w", err)
			}
			hc = c
		}
		signer, err := pki.NewCSRSigner(*certURL, *certToken, hc, *certTTL, env == auth.Dev || env == auth.Test)
		if err != nil {
			return fmt.Errorf("-gate-cert-openbao-url: %w", err)
		}
		onbCert = &consoleflows.CertDeps{Svc: svc, Signer: signer, RequireRegistered: true, MinInterval: *certMinInterval, Log: log}
		if err := flowReg.Register(consoleflows.GateCert(onbCert)); err != nil {
			return err
		}
		// the worker renews its own periodic OpenBao token (at half its period before a sign call, and every 6 hours here), and says so when it cannot: an ALERT line and the metric
		go signer.RunRenewal(ctx, 0, log)
		reg.AddWriter(func(w io.Writer) {
			st := signer.Status()
			ok, left := 0, -1.0
			if st.OK {
				ok, left = 1, time.Until(st.Expires).Seconds()
			}
			fmt.Fprintf(w, "# HELP qv_gate_cert_token_ok 1 when the worker's OpenBao token for Gate certificates was renewed or used successfully last time.\n# TYPE qv_gate_cert_token_ok gauge\nqv_gate_cert_token_ok %d\n", ok)
			fmt.Fprintf(w, "# HELP qv_gate_cert_token_expires_seconds Seconds until the worker's OpenBao token ends (-1 when unknown).\n# TYPE qv_gate_cert_token_expires_seconds gauge\nqv_gate_cert_token_expires_seconds %.0f\n", left)
		})
		log.Info("gate_cert flows on", "openbao", *certURL, "ttl", certTTL.String())
	}
	if *consoleOrg != "" && *dkgThreshold > 0 { // gate_onboarding composes the kinds above: it runs where the DKG flow does
		if err := flowReg.Register(consoleflows.GateOnboarding(&consoleflows.OnboardingDeps{Svc: svc, IDP: onbIDP, Cert: onbCert, Audience: *idpAudience, Log: log, IDPAssisted: consoleflows.IDPAssistedFor(auth.EnvironmentFromEnv())})); err != nil {
			return err
		}
	}
	if *consoleOrg != "" && *dkgThreshold > 0 { // hot_shard composes the DKG steps: it runs where the DKG flow does
		if err := flowReg.Register(consoleflows.HotShard(&consoleflows.OnboardingDeps{Svc: svc, Log: log})); err != nil {
			return err
		}
	}
	fe := &flow.Engine{Pool: pool, Reg: flowReg, Log: log, Metrics: &flowMetrics, Poll: *flowPoll, WaitPoll: *flowWaitPoll, Lease: *flowLease, Claimers: *flowClaimers,
		StopGrace: *stopTimeout, Unknown: flowMetrics.Unknown}
	flowDone := make(chan struct{})
	go func() { fe.Run(ctx); close(flowDone) }()                                     // on a stop it lets its steps finish (up to -stop-timeout) and gives its leases back
	go svc.RunWalletBalances(ctx, *walletEvery, *walletReadTimeout, walletPoll, log) // the console's wallet balances (the core reads the cache, never the node)
	go svc.RunX402(ctx, cfg.ScanInterval, log)                                       // x402 authorizations: books the ones the token shows used, releases the ones that expired (no-op without x402 config)
	log.Info("qv-worker started", "chain", cfg.Chain, "failpoint", workflow.Armed())
	probe.SetReady(true)
	// SIGTERM: not ready at once (the probe, see health.Serve), then the worker stops polling and waits up to -stop-timeout for the activities
	// and workflow tasks it is running; waits (sign, nonce, refill) hand their state back early. The process then exits 0. A second signal
	// ends it at once (exit 1); so does the bound, because the SDK cancels the activities' context then and Stop returns.
	<-ctx.Done()
	reg.SetStopping()
	log.Info("qv-worker stopping: not ready, no new tasks", "stop_timeout", stopTimeout.String())
	again := make(chan os.Signal, 1)
	signal.Notify(again, syscall.SIGINT, syscall.SIGTERM)
	done := make(chan struct{})
	go func() { stopWorker(); <-flowDone; close(done) }()
	select {
	case <-done:
		log.Info("qv-worker stopped: running activities finished or were handed back")
		return nil
	case <-again:
		log.Warn("qv-worker: second signal, exiting at once; activities in flight are retried by Temporal")
		os.Exit(1) // not return: the deferred stop would wait for the Stop that is still running
		return nil
	}
}

func loadKey(path string) (ed25519.PrivateKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read auto approver key: %w", err)
	}
	seed, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("auto approver key must be %d hex chars", ed25519.SeedSize*2)
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

// idpDeps builds the gate_client step's dependencies. The adapter's credential is read from the mounted Secret's files (never a flag), Keycloak is reached over TLS with
// the given CA, and k8s_secret delivery needs the pod's service account (the chart turns that on only with it).
func idpDeps(url, realm, credsDir, caFile, audience, k8sNS, k8sSecret string) (*consoleflows.IDPDeps, error) {
	if audience == "" {
		return nil, errors.New("-idp-audience (or QV_OIDC_AUDIENCE) is required with -idp-keycloak-url: the Gate client's token must carry the audience the core expects")
	}
	hc := &http.Client{Timeout: 20 * time.Second}
	if caFile != "" {
		c, err := pki.HTTPClientWithCA(caFile, 20*time.Second)
		if err != nil {
			return nil, fmt.Errorf("-idp-ca-file: %w", err)
		}
		hc = c
	}
	kc, err := idp.NewKeycloak(idp.KeycloakConfig{BaseURL: url, Realm: realm, CredentialsDir: credsDir, HTTP: hc, AllowHTTP: true}) // only reached in dev and test (the caller refuses production); the https rule is still the default of NewKeycloak
	if err != nil {
		return nil, err
	}
	del := idp.Deliveries{}
	if k8sNS != "" {
		if k8sSecret == "" {
			return nil, errors.New("-idp-k8s-target is required with -idp-k8s-namespace")
		}
		if del.K8s, err = idp.InClusterK8sSecret(k8sNS, k8sSecret); err != nil {
			return nil, err
		}
	}
	return &consoleflows.IDPDeps{Adapter: kc, Deliver: del, Audience: audience}, nil
}

func envDurationOr(k string, d time.Duration) time.Duration {
	if v, err := time.ParseDuration(os.Getenv(k)); err == nil {
		return v
	}
	return d
}

func envIntOr(k string, d int) int {
	var n int
	if _, err := fmt.Sscanf(os.Getenv(k), "%d", &n); err == nil {
		return n
	}
	return d
}
