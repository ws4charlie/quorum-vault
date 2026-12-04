package ceremony

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	wire "github.com/ws4charlie/quorum-vault/mpc-party/api/cosigner"
	pb "github.com/ws4charlie/quorum-vault/mpc-party/api/mpcparty/v1"
)

// PartyAdminExec runs the DKG with `qv-party-admin dkg`: the tool's own code verifies the file (`-live`: against what every party reports as its admin set now), checks that the keyset
// does not exist, calls party A, and compares the parties' status afterwards. The runner reuses that code as it is; it adds the checks of its own before (AuthorizedRequest).
type PartyAdminExec struct {
	Bin     string   // the qv-party-admin binary
	Parties []string // NAME=HOST:PORT@PIN, party A first
	Cert    string   // the runner's caller certificate (PEM)
	Key     string   // its key (PEM)
	Timeout time.Duration
}

var (
	reOK  = regexp.MustCompile(`(?m)^OK dkg: keyset (\S+) generation (\d+)$`)
	rePub = regexp.MustCompile(`(?m)^root_public_key: ([0-9a-f]+)$`)
)

// DKG implements Executor.
func (e PartyAdminExec) DKG(ctx context.Context, file string, p Payload) (Result, error) {
	if e.Bin == "" || len(e.Parties) == 0 || e.Cert == "" || e.Key == "" {
		return Result{}, errors.New("the executor needs the tool, at least one party, a certificate and its key")
	}
	t := e.Timeout
	if t <= 0 {
		t = 5 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, t)
	defer cancel()
	args := []string{"dkg", "-auth", file, "-keyset", p.KeysetID, "-live", "-cert", e.Cert, "-key", e.Key, "-timeout", strconv.Itoa(int(t.Seconds())-10) + "s"}
	for _, party := range e.Parties {
		args = append(args, "-party", party)
	}
	var out, errb bytes.Buffer
	cmd := exec.CommandContext(ctx, e.Bin, args...)
	cmd.Env = minimalEnv() // the tool gets PATH and nothing else of the runner's environment (the DSN, the link TLS paths, the state file are not its business)
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(errb.String())
		if msg == "" {
			msg = err.Error()
		}
		return Result{}, errors.New(msg)
	}
	m, pm := reOK.FindStringSubmatch(out.String()), rePub.FindStringSubmatch(out.String())
	if m == nil || pm == nil || m[1] != p.KeysetID {
		return Result{}, fmt.Errorf("the tool's answer was not the expected one: %s", trim(out.String(), 200))
	}
	gen, _ := strconv.Atoi(m[2])
	return Result{KeysetID: m[1], PublicKey: pm[1], Generation: gen}, nil
}

// minimalEnv is the environment of the tool: PATH only. The certificate, key, parties and timeout come as flags.
func minimalEnv() []string {
	p := os.Getenv("PATH")
	if p == "" {
		p = "/usr/local/bin:/usr/bin:/bin"
	}
	return []string{"PATH=" + p}
}

// Keyset asks party A (Health, which the runner's pin may call) whether the keyset exists, and returns what A reports: the answer after a crash between the call and its record.
func (e PartyAdminExec) Keyset(ctx context.Context, p Payload) (Result, bool, error) {
	if len(e.Parties) == 0 || e.Cert == "" || e.Key == "" {
		return Result{}, false, errors.New("the executor needs a party, a certificate and its key")
	}
	name, rest, ok := strings.Cut(e.Parties[0], "=")
	addr, pinHex, ok2 := strings.Cut(rest, "@")
	if !ok || !ok2 || name == "" {
		return Result{}, false, fmt.Errorf("party %q is not NAME=HOST:PORT@PIN", e.Parties[0])
	}
	pin, err := wire.ParsePin(pinHex)
	if err != nil {
		return Result{}, false, err
	}
	cert, err := tls.LoadX509KeyPair(e.Cert, e.Key)
	if err != nil {
		return Result{}, false, err
	}
	cc, err := grpc.NewClient(addr, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert},
		InsecureSkipVerify: true, VerifyPeerCertificate: wire.VerifyPinned(map[wire.Pin]bool{pin: true}, time.Now)}))) //nolint:gosec // the pin is the check
	if err != nil {
		return Result{}, false, err
	}
	defer cc.Close()
	x, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	h, err := pb.NewMpcPartyClient(cc).Health(x, &pb.HealthRequest{})
	if err != nil {
		return Result{}, false, err
	}
	for _, k := range h.Keysets {
		if k.KeysetId != p.KeysetID {
			continue
		}
		return keysetResult(k, p)
	}
	return Result{}, false, nil
}

// keysetResult turns a party's keyset status into a Result when it is the keyset the request asked for: resolved, generation 1 or more, the scheme of the request and a public key.
func keysetResult(k *pb.KeysetStatus, p Payload) (Result, bool, error) {
	want := map[string]pb.Scheme{"ecdsa-2of3": pb.Scheme_SCHEME_ECDSA_2OF3, "ed25519-2of3": pb.Scheme_SCHEME_ED25519_2OF3, "hd": pb.Scheme_SCHEME_UNSPECIFIED}
	w, known := want[p.Scheme]
	if !known || k.Scheme != w || !k.Resolved || k.Generation < 1 || len(k.PublicKey) == 0 {
		return Result{}, true, fmt.Errorf("party A has keyset %s, but not as this request made it (scheme %v, resolved %v, generation %d, public key %d bytes)", k.KeysetId, k.Scheme, k.Resolved, k.Generation, len(k.PublicKey))
	}
	pub := hex.EncodeToString(k.PublicKey)
	return Result{KeysetID: k.KeysetId, PublicKey: pub, Generation: int(k.Generation),
		Health: &KeysetHealth{PublicKey: pub, Generation: int(k.Generation), Resolved: k.Resolved, Scheme: p.Scheme}}, true, nil
}
