package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/ws4charlie/quorum-vault/internal/gateway"
	"github.com/ws4charlie/quorum-vault/internal/webauthn"
)

// Passkey operators (D1). An operator whose entry in the zone config is a passkey signs a change by answering a WebAuthn challenge that is the SHA-256 of
// the change's message (the same bytes an Ed25519 operator signs). The browser page or `qv-approve` makes the assertion; these commands only hand it the
// challenge and put the answer into the change file. The zone checks the assertion itself (gateway.OperatorConfig.Verify) in the gateway and in every
// cosigner; nothing here is trusted.
//
//	qv-approvers challenge      -kind approver|gate|keyset -file F             prints the challenge (hex) for the passkey
//	qv-approvers attach         -kind approver|gate|keyset -file F -operator NAME -assertion A [-out F]   adds the passkey operator's signature
//	qv-approvers operator-entry -name NAME -identity SUB -entry E               turns an enrolment entry (from `qv-approve enrol -out`) into the operators.keys fragment
//
// An operator passkey is added to, or removed from, the operators section of the zone config (the root of trust, as the Ed25519 operators are): edit the
// file and restart the gateway and the cosigners.

// changeFile is the part of a change file the passkey commands touch.
type changeFile interface {
	message() []byte
	sigs() *[]gateway.OperatorSignature
}

type approverCF struct{ c gateway.ApproverChange }
type gateCF struct{ c gateway.GateChange }
type keysetCF struct{ c gateway.KeysetChange }

func (a *approverCF) message() []byte                    { return gateway.ApproverChangeMessage(a.c) }
func (a *approverCF) sigs() *[]gateway.OperatorSignature { return &a.c.Signatures }
func (g *gateCF) message() []byte                        { return gateway.GateChangeMessage(g.c) }
func (g *gateCF) sigs() *[]gateway.OperatorSignature     { return &g.c.Signatures }
func (k *keysetCF) message() []byte                      { return gateway.KeysetChangeMessage(k.c) }
func (k *keysetCF) sigs() *[]gateway.OperatorSignature   { return &k.c.Signatures }

func readChange(kind, path string) (changeFile, any, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	switch kind {
	case "approver":
		c := &approverCF{}
		return c, &c.c, strictJSON(b, &c.c)
	case "gate":
		c := &gateCF{}
		return c, &c.c, strictJSON(b, &c.c)
	case "keyset":
		c := &keysetCF{}
		return c, &c.c, strictJSON(b, &c.c)
	}
	return nil, nil, fmt.Errorf("-kind is approver, gate or keyset")
}

func challenge(args []string) error {
	fs := flag.NewFlagSet("challenge", flag.ContinueOnError)
	kind := fs.String("kind", "", "approver, gate or keyset")
	file := fs.String("file", "", "the change file (as written by sign, gate-sign or qv-keysets sign)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	c, _, err := readChange(*kind, *file)
	if err != nil {
		return err
	}
	h := sha256.Sum256(c.message())
	fmt.Println(hex.EncodeToString(h[:]))
	return nil
}

func attach(args []string) error {
	fs := flag.NewFlagSet("attach", flag.ContinueOnError)
	kind := fs.String("kind", "", "approver, gate or keyset")
	file := fs.String("file", "", "the change file")
	operator := fs.String("operator", "", "the passkey operator's name in the zone config")
	assertion := fs.String("assertion", "", "a JSON file with the WebAuthn assertion over the challenge (credential_id, authenticator_data, client_data_json, signature)")
	out := fs.String("out", "", "write the change file here (default stdout)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *operator == "" || *assertion == "" {
		return fmt.Errorf("-operator and -assertion are required")
	}
	c, v, err := readChange(*kind, *file)
	if err != nil {
		return err
	}
	b, err := os.ReadFile(*assertion)
	if err != nil {
		return err
	}
	var a webauthn.Assertion
	if err := strictJSON(b, &a); err != nil {
		return fmt.Errorf("%s: %w", *assertion, err)
	}
	*c.sigs() = append(*c.sigs(), gateway.OperatorSignature{Operator: *operator, WebAuthn: &a})
	j, _ := json.MarshalIndent(v, "", "  ")
	if *out == "" {
		fmt.Println(string(j))
		return nil
	}
	return os.WriteFile(*out, j, 0o600)
}

func operatorEntry(args []string) error {
	fs := flag.NewFlagSet("operator-entry", flag.ContinueOnError)
	name := fs.String("name", "", "the operator's name in the config")
	identity := fs.String("identity", "", "the person's identity: the identity provider's sub")
	entry := fs.String("entry", "", "a JSON file with the passkey's enrolment entry (what `qv-approve enrol -out` or the approval page's #/enrol gives: scheme webauthn, public_key, alg, credential_id, rp_id, origins)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *name == "" || *identity == "" || *entry == "" {
		return fmt.Errorf("-name, -identity and -entry are required")
	}
	b, err := os.ReadFile(*entry)
	if err != nil {
		return err
	}
	var e gateway.ApproverFile
	if err := strictJSON(b, &e); err != nil {
		return fmt.Errorf("%s: %w", *entry, err)
	}
	if e.Scheme != "webauthn" {
		return fmt.Errorf("%s: the entry is not a webauthn passkey", *entry)
	}
	op := gateway.OperatorFile{Scheme: "webauthn", Identity: *identity, PublicKey: e.PublicKey, Alg: e.Alg, CredentialID: e.CredentialID, RPID: e.RPID, Origins: e.Origins}
	// the zone's own checks, on this one entry
	if err := gateway.CheckOperatorFile(*name, op); err != nil {
		return err
	}
	j, _ := json.MarshalIndent(map[string]gateway.OperatorFile{*name: op}, "", "  ")
	fmt.Println(string(j))
	fmt.Fprintln(os.Stderr, "add this entry to operators.keys of the zone config of the gateway and every cosigner, and restart them. No approver may use the same credential; min_operators counts distinct identities.")
	return nil
}

// operatorRetire prints the retired_after object for an operator that is leaving: the last sequence number or version of each of the three logs, the
// highest any guard database holds. An operator is never deleted from the config (the logs are checked against the config at every read, so its old
// signatures would stop counting and the changes it co-signed would fall below quorum: a revoked approver would come back); it gets this object and
// stays, and from then on it signs nothing new. Run it on every guard database (-guard-dsn for the gateway and each cosigner), after the last record
// the operator is meant to be able to sign has been applied everywhere.
func operatorRetire(ctx context.Context, cfg *gateway.Config, stores []store) error {
	var rows []guardNumbers
	for _, s := range stores {
		set, err := s.guard.EffectiveApprovers(ctx, cfg)
		if err != nil {
			return fmt.Errorf("%s: %w", s.name, err)
		}
		ks, err := s.guard.EffectiveKeysets(ctx, cfg)
		if err != nil {
			return fmt.Errorf("%s: %w", s.name, err)
		}
		gs, err := s.guard.EffectiveGate(ctx, cfg)
		if err != nil {
			return fmt.Errorf("%s: %w", s.name, err)
		}
		rows = append(rows, guardNumbers{s.name, set.Seq, ks.Seq, gs.Version})
	}
	r, err := agreedNumbers(rows)
	if err != nil {
		return err
	}
	r.Writeoff = time.Now().Unix() // write-offs have no log: the bound is a time, the write-offs created up to now
	j, _ := json.MarshalIndent(map[string]any{"retired_after": r}, "", "  ")
	fmt.Println(string(j))
	fmt.Fprintln(os.Stderr, "add this \"retired_after\" to the operator's entry in operators.keys of the gateway's and every cosigner's config (keep the entry, its key and identity), set min_operators explicitly, and restart. A retired operator's signature counts only for records up to these numbers.")
	return nil
}

// guardNumbers are the three log positions one guard database holds.
type guardNumbers struct {
	name                     string
	approvers, keysets, gate int64
}

// agreedNumbers is the retired_after object for the guard databases, which must all hold the same position in all three logs: a database that lags
// would make the bound too low for the records the others hold (an operator's later signature would stop counting there) and taking the highest would
// be too high for the lagging one. A disagreement is an error naming the database and the log; apply the missing records everywhere first.
func agreedNumbers(rows []guardNumbers) (gateway.RetiredAfter, error) {
	if len(rows) == 0 {
		return gateway.RetiredAfter{}, fmt.Errorf("no guard database given")
	}
	first := rows[0]
	for _, r := range rows[1:] {
		for _, c := range []struct {
			log       string
			got, want int64
		}{{"approvers", r.approvers, first.approvers}, {"keysets", r.keysets, first.keysets}, {"gate", r.gate, first.gate}} {
			if c.got != c.want {
				return gateway.RetiredAfter{}, fmt.Errorf("the guard databases disagree on the %s log: %s is at %d, %s at %d: apply the same records to every database, then retire", c.log, r.name, c.got, first.name, c.want)
			}
		}
	}
	return gateway.RetiredAfter{Approvers: first.approvers, Keysets: first.keysets, Gate: first.gate}, nil
}
