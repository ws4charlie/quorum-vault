// Command qv-gate is the development and administration tool of the Gate registry (docs/runbooks/agentgate-client.md): it registers a Gate client and its wallets, moves them
// between active and disabled, and lists them. Every change is audited (gate.client_registered, gate.wallet_registered, gate.wallet_status_changed) in the same transaction.
//
//	qv-gate -config custody.json -dsn $DATABASE_URL register-client  -slug acme                     business/agentgate-acme (or -legacy for business/agentgate)
//	qv-gate ...                                              register-wallet  -id UUIDv4 -name acme-main -partition P -client acme [-address 0x...]
//	qv-gate ...                                              wallet-status    -id UUID -status active|disabled
//	qv-gate ...                                              client-status    -client acme|-legacy -status active|disabled
//	qv-gate ...                                              list
//
// It is not part of any image (the images carry no qv-gate: it is run from a checkout against a development database). It refuses to write in production (QV_ENV unset): a production Vault gets its Gate wallets from the importer of the config's gate.wallets, and later from the onboarding flow's
// change request, which the operators approve; a command line that writes the registry with the core's database rights, from any machine that holds a certificate, would be a
// second way in. In dev and test it exists so that the lane (kind, e2e) can make Gates without a restart. org is the console's (-org, env QV_CONSOLE_ORG).
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/user"

	"github.com/jackc/pgx/v5"

	"github.com/ws4charlie/quorum-vault/internal/auth"
	"github.com/ws4charlie/quorum-vault/internal/custody"
	"github.com/ws4charlie/quorum-vault/internal/db"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "qv-gate:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	fs := flag.NewFlagSet("qv-gate", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "custody config file (required)")
	dsn := fs.String("dsn", os.Getenv("DATABASE_URL"), "business database DSN (env DATABASE_URL)")
	org := fs.String("org", os.Getenv("QV_CONSOLE_ORG"), "the org of this Vault (env QV_CONSOLE_ORG)")
	byFlag := fs.String("by", "qv-gate", "who is recorded as the actor (the operating-system user and host are added)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	by := new(string)
	{
		u, h := "unknown", "unknown"
		if cu, err := user.Current(); err == nil {
			u = cu.Username
		}
		if hn, err := os.Hostname(); err == nil {
			h = hn
		}
		*by = *byFlag + ":" + u + "@" + h
	}
	rest := fs.Args()
	if len(rest) == 0 || *cfgPath == "" || *dsn == "" {
		return errors.New("usage: qv-gate -config C -dsn D register-client|register-wallet|wallet-status|client-status|list ...")
	}
	cmd := rest[0]
	if cmd != "list" && auth.EnvironmentFromEnv() == auth.Production {
		return errors.New("refused: QV_ENV is not dev or test. In production the Gate registry is written by the config import and the onboarding flow, not by this tool (see its header)")
	}
	sub := flag.NewFlagSet(cmd, flag.ContinueOnError)
	slug := sub.String("slug", "", "client slug: 1-32 of [a-z0-9-]")
	legacy := sub.Bool("legacy", false, "the legacy client business/agentgate")
	id := sub.String("id", "", "wallet id (UUIDv4, lower case)")
	name := sub.String("name", "", "wallet name")
	part := sub.String("partition", "", "hot partition that pays")
	client := sub.String("client", "", "the client's slug")
	addr := sub.String("address", "", "wallet address (lower-case 0x hex), if known")
	status := sub.String("status", "", "active or disabled")
	if err := sub.Parse(rest[1:]); err != nil {
		return err
	}
	cfg, err := custody.LoadConfig(*cfgPath)
	if err != nil {
		return err
	}
	ctx := context.Background()
	pool, err := db.OpenTLS(ctx, *dsn, nil, nil)
	if err != nil {
		return err
	}
	defer pool.Close()
	svc := custody.New(pool, cfg, nil, nil)
	svc.ChangeCfg = custody.ChangeSettings{Org: *org}
	clientName := func(slug string, legacy bool) (string, error) {
		if legacy {
			return custody.LegacyGateClient, nil
		}
		return custody.GateClientName(slug)
	}
	switch cmd {
	case "list":
		return list(ctx, svc)
	case "register-client":
		n, err := clientName(*slug, *legacy)
		if err != nil {
			return err
		}
		return svc.GateTx(ctx, func(tx pgx.Tx) error {
			ok, err := svc.RegisterGateClient(ctx, tx, n, *by)
			fmt.Println(n, map[bool]string{true: "registered", false: "was already registered"}[ok])
			return err
		})
	case "register-wallet":
		n, err := clientName(*client, *client == "" && *legacy)
		if err != nil {
			return err
		}
		w := custody.GateWalletReg{ID: *id, Name: *name, Chain: cfg.Chain, Partition: *part, Client: n}
		if *addr != "" {
			w.Address = addr
		}
		return svc.GateTx(ctx, func(tx pgx.Tx) error {
			ok, err := svc.RegisterGateWallet(ctx, tx, w, *by)
			fmt.Println(*id, map[bool]string{true: "registered", false: "was already registered"}[ok])
			return err
		})
	case "wallet-status":
		return svc.GateTx(ctx, func(tx pgx.Tx) error { return svc.SetGateWalletStatus(ctx, tx, *id, *status, *by) })
	case "client-status":
		n, err := clientName(*client, *legacy)
		if err != nil {
			return err
		}
		return svc.GateTx(ctx, func(tx pgx.Tx) error { return svc.SetGateClientStatus(ctx, tx, n, *status, *by) })
	}
	return fmt.Errorf("unknown command %q", cmd)
}

func list(ctx context.Context, svc *custody.Service) error {
	rows, err := svc.Pool.Query(ctx, `SELECT 'client', name, status, org, '' FROM gate_clients WHERE registered_at IS NOT NULL
		UNION ALL SELECT 'wallet', wallet_id, status, org, gate_client || ' ' || partition FROM gate_wallets ORDER BY 1, 2`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var kind, key, status, org, more string
		if err := rows.Scan(&kind, &key, &status, &org, &more); err != nil {
			return err
		}
		fmt.Println(kind, key, status, org, more)
	}
	return rows.Err()
}
