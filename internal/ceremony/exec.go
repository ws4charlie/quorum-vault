package ceremony

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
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
