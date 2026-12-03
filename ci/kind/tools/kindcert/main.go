// Command kindcert makes the certificate the expiry case needs: a leaf for the core, valid for an hour, issued three days ago, so it expired two days ago, with
// the CA that signed it. OpenBao will not issue a certificate that is already expired, so this tool is a tiny CA of its own (in memory, never the lane's
// OpenBao). The output directory gets tls.crt, tls.key and ca.crt (that CA): the pod that mounts it trusts the CA, so the only thing wrong with the certificate
// is that it has expired, and the service's expiry message is what the case checks.
//
//	kindcert expired -out DIR
package main

import (
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/ws4charlie/quorum-vault/internal/pki"
)

func main() {
	if len(os.Args) < 2 || os.Args[1] != "expired" {
		fmt.Fprintln(os.Stderr, "usage: kindcert expired -out DIR")
		os.Exit(2)
	}
	fs := flag.NewFlagSet("expired", flag.ExitOnError)
	out := fs.String("out", "", "output directory")
	fs.Parse(os.Args[2:])
	if err := run(*out); err != nil {
		fmt.Fprintln(os.Stderr, "kindcert:", err)
		os.Exit(1)
	}
}

func run(out string) error {
	if out == "" {
		return fmt.Errorf("-out is required")
	}
	past := time.Now().Add(-72 * time.Hour)
	ca, err := pki.NewCA(pki.ZoneBusiness, 365*24*time.Hour, past)
	if err != nil {
		return err
	}
	leaf, err := ca.Issue(pki.IssueRequest{Service: "core", DNS: []string{"qv-core.qv.svc"}, Usage: pki.Server | pki.Client, TTL: time.Hour, Now: past})
	if err != nil {
		return err
	}
	return pki.WriteLeaf(out, leaf, ca)
}
