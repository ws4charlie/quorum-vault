// Command qv-seal is Gate's side of sealed secret delivery (docs/runbooks/agentgate-client.md, "Receiving the client secret"). Gate makes a key pair, gives the Vault the
// PUBLIC key when it starts the gate_client flow, and later opens the ciphertext the flow stored with the private key. The Vault never sees the private key.
//
//	qv-seal keygen -out gate-seal.key                 writes the private key (mode 0600) and prints the public key to give the Vault (base64)
//	qv-seal open   -key gate-seal.key -in blob.txt    prints the client id on stderr and writes the client secret to -out (mode 0600; default stdout)
//
// The blob is the step result's delivery.sealed of the flow (GET /console/v1/flows/{id}). It is a NaCl sealed box (X25519, XSalsa20-Poly1305); the format is documented in
// internal/idp/seal.go. Not part of any image: Gate's operator builds or is given it.
package main

import (
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/ws4charlie/quorum-vault/internal/idp"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "qv-seal:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: qv-seal keygen -out FILE | qv-seal open -key FILE -in FILE [-out FILE]")
	}
	switch args[0] {
	case "keygen":
		fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
		out := fs.String("out", "", "where to write the private key (refuses to overwrite)")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *out == "" {
			return errors.New("-out is required")
		}
		k, err := idp.GenerateSealKey()
		if err != nil {
			return err
		}
		f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return err
		}
		defer f.Close()
		if _, err := f.WriteString(base64.StdEncoding.EncodeToString(append(k.Private[:], k.Public[:]...)) + "\n"); err != nil {
			return err
		}
		fmt.Println(base64.StdEncoding.EncodeToString(k.Public[:]))
		return nil
	case "open":
		fs := flag.NewFlagSet("open", flag.ContinueOnError)
		keyFile := fs.String("key", "", "the private key file made by keygen")
		in := fs.String("in", "", "the sealed blob (a file; - for stdin)")
		out := fs.String("out", "", "write the client secret here (mode 0600); default: stdout")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *keyFile == "" || *in == "" {
			return errors.New("-key and -in are required")
		}
		kb, err := os.ReadFile(*keyFile)
		if err != nil {
			return err
		}
		raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(kb)))
		if err != nil || len(raw) != 64 {
			return errors.New("the key file is not a key made by qv-seal keygen")
		}
		var k idp.SealKey
		copy(k.Private[:], raw[:32])
		copy(k.Public[:], raw[32:])
		var blob []byte
		if *in == "-" {
			blob, err = readAll(os.Stdin)
		} else {
			blob, err = os.ReadFile(*in)
		}
		if err != nil {
			return err
		}
		id, secret, err := idp.OpenSealed(k, string(blob))
		if err != nil {
			return err
		}
		fmt.Fprintln(os.Stderr, "client_id:", id)
		if *out == "" {
			fmt.Println(secret.Reveal())
			return nil
		}
		return os.WriteFile(*out, []byte(secret.Reveal()+"\n"), 0o600)
	}
	return fmt.Errorf("unknown command %q", args[0])
}

func readAll(f *os.File) ([]byte, error) {
	var b []byte
	buf := make([]byte, 4096)
	for {
		n, err := f.Read(buf)
		b = append(b, buf[:n]...)
		if err != nil {
			return b, nil
		}
	}
}
