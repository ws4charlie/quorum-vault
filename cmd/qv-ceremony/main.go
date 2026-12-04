// Command qv-ceremony is the ceremony runner of the signing zone (V13a, internal/ceremony): it pulls approved dkg_authorization changes from the business database through one view,
// verifies each against the admin set it is told, runs the DKG on party A with `qv-party-admin dkg -live`, and records the outcome (the public key and addresses, or a refusal) through
// one marker function. It holds a caller certificate for party A and NO signing key, no share, no seed: the admins signed offline, and the parties decide.
//
// Why a binary of its own and not a mode of the gateway: the gateway holds the signing path (an HSM PIN, the guard database, the cosigners' topic); the runner needs none of that and
// the parties pin its certificate for admin calls only. A process with a caller certificate for party A and nothing else is the smaller thing to review and to run (its own
// NetworkPolicy reaches party A's caller port and the business database, nothing more).
//
// Identities: the business database sees the certificate business/ceremony-link (issued by the BUSINESS authority, mapped to the role qv_ceremony); party A sees the caller certificate
// signing/ceremony (the signing authority; its pin is in party A's caller_pins). The core never contacts the parties and cannot reach this process.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/ws4charlie/quorum-vault/internal/ceremony"
	"github.com/ws4charlie/quorum-vault/internal/db"
	"github.com/ws4charlie/quorum-vault/internal/health"
	"github.com/ws4charlie/quorum-vault/internal/pki"
	"github.com/ws4charlie/quorum-vault/mpc-party/api/admin"
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	if err := run(log); err != nil {
		log.Error("qv-ceremony stopped", "error", err.Error())
		os.Exit(1)
	}
}

type list []string

func (l *list) String() string     { return strings.Join(*l, ",") }
func (l *list) Set(v string) error { *l = append(*l, v); return nil }

func run(log *slog.Logger) error {
	dsn := flag.String("jobs-dsn", os.Getenv("QV_CEREMONY_DSN"), "business database DSN for the role qv_ceremony (env QV_CEREMONY_DSN)")
	var parties list
	flag.Var(&parties, "party", "a party's caller address and pin, NAME=HOST:PORT@PIN; party A first (the coordinator). Env QV_CEREMONY_PARTIES, comma separated")
	callerCert := flag.String("caller-cert", os.Getenv("QV_CEREMONY_CALLER_CERT"), "the caller certificate (PEM) party A pins (env QV_CEREMONY_CALLER_CERT)")
	callerKey := flag.String("caller-key", os.Getenv("QV_CEREMONY_CALLER_KEY"), "its private key file (PEM) (env QV_CEREMONY_CALLER_KEY)")
	var adminKeys list
	flag.Var(&adminKeys, "admin-key", "an admin public key the parties are configured with (64 hex), repeat per key. Env QV_CEREMONY_ADMIN_KEYS, comma separated")
	threshold := flag.Int("admin-threshold", envInt("QV_CEREMONY_ADMIN_THRESHOLD", 0), "the parties' admin_threshold (env QV_CEREMONY_ADMIN_THRESHOLD)")
	domain := flag.String("admin-domain", os.Getenv("QV_CEREMONY_ADMIN_DOMAIN"), "the parties' admin_domain (env QV_CEREMONY_ADMIN_DOMAIN)")
	maxValidity := flag.Duration("admin-max-validity", time.Hour, "the parties' admin_max_validity_seconds: a request valid for longer is refused")
	skew := flag.Duration("admin-skew", admin.DefaultMaxAge, "the parties' admin_max_age_seconds (the clock skew they tolerate)")
	tool := flag.String("party-admin", envOr("QV_CEREMONY_TOOL", "/usr/local/bin/qv-party-admin"), "the qv-party-admin binary the runner executes for the call")
	state := flag.String("state-file", os.Getenv("QV_CEREMONY_STATE"), "the runner's record of the requests it ran (JSON lines, on a volume): a request is used once (env QV_CEREMONY_STATE)")
	poll := flag.Duration("poll", 10*time.Second, "how often the approved changes are looked at")
	timeout := flag.Duration("timeout", 5*time.Minute, "how long one ceremony may take")
	linkFor := pki.Flags(flag.CommandLine, "link-")
	healthListen := health.Flag(flag.CommandLine)
	flag.Parse()
	if len(parties) == 0 && os.Getenv("QV_CEREMONY_PARTIES") != "" {
		parties = strings.Split(os.Getenv("QV_CEREMONY_PARTIES"), ",")
	}
	if len(adminKeys) == 0 && os.Getenv("QV_CEREMONY_ADMIN_KEYS") != "" {
		adminKeys = strings.Split(os.Getenv("QV_CEREMONY_ADMIN_KEYS"), ",")
	}
	if *dsn == "" || len(parties) == 0 || *callerCert == "" || *callerKey == "" || len(adminKeys) == 0 || *threshold < 1 || *state == "" {
		return errors.New("-jobs-dsn, -party, -caller-cert, -caller-key, -admin-key, -admin-threshold and -state-file are required")
	}
	pol, err := policyOf(adminKeys, *threshold, *domain, *maxValidity, *skew)
	if err != nil {
		return err
	}
	ceremony.RegisterChangeKinds()
	st, err := ceremony.OpenState(*state)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	probe := health.New(log)
	stopHealth, err := probe.Serve(ctx, *healthListen)
	if err != nil {
		return err
	}
	defer stopHealth()
	lsrc, err := linkFor("qv-ceremony-link", pki.ZoneBusiness, log)
	if err != nil {
		return err
	}
	if lsrc != nil {
		go lsrc.Run(ctx.Done())
	}
	pool, err := db.NewPool(ctx, *dsn, lsrc, pki.Allow{pki.ID(pki.ZoneBusiness, "postgres")})
	if err != nil {
		return fmt.Errorf("open the business database: %w", err)
	}
	defer pool.Close()
	probe.Check("business database", health.Ping(pool))
	probe.Check("certificates", health.Certs(lsrc))
	r := &ceremony.Runner{Src: ceremony.PGSource{Pool: pool}, Policy: func() admin.Policy { return pol }, State: st, Now: time.Now, Log: log, WorkDir: os.TempDir(),
		Exec: ceremony.PartyAdminExec{Bin: *tool, Parties: parties, Cert: *callerCert, Key: *callerKey, Timeout: *timeout}}
	probe.SetReady(true)
	log.Info("qv-ceremony started", "parties", len(parties), "admin_keys", len(adminKeys), "threshold", *threshold, "domain", *domain)
	r.Run(ctx, *poll)
	return nil
}

func policyOf(keys []string, threshold int, domain string, maxValidity, skew time.Duration) (admin.Policy, error) {
	p := admin.Policy{Threshold: threshold, MaxValidity: maxValidity, Skew: skew, Domain: domain}
	for _, k := range keys {
		b, err := hexKey(strings.TrimSpace(k))
		if err != nil {
			return p, err
		}
		p.Keys = append(p.Keys, b)
	}
	if threshold > len(p.Keys) {
		return p, errors.New("-admin-threshold is above the number of admin keys")
	}
	return p, nil
}

func hexKey(s string) ([]byte, error) {
	if len(s) != 64 {
		return nil, fmt.Errorf("admin key %q: want 64 hex characters", s)
	}
	b := make([]byte, 32)
	for i := range b {
		var v byte
		if _, err := fmt.Sscanf(s[2*i:2*i+2], "%02x", &v); err != nil {
			return nil, fmt.Errorf("admin key %q: not hex", s)
		}
		b[i] = v
	}
	return b, nil
}

func envOr(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

func envInt(k string, d int) int {
	var n int
	if _, err := fmt.Sscanf(os.Getenv(k), "%d", &n); err == nil {
		return n
	}
	return d
}
