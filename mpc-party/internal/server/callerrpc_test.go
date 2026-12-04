package server_test

import (
	"strings"
	"testing"

	"google.golang.org/grpc/codes"

	pb "github.com/ws4charlie/quorum-vault/mpc-party/api/mpcparty/v1"
	"github.com/ws4charlie/quorum-vault/mpc-party/internal/server"
	"github.com/ws4charlie/quorum-vault/mpc-party/internal/testenv"
)

const aclMsg = "may not call"

// The ceremony runner's pin is a pinned caller of the party, restricted by caller_rpcs: DKG and Health on A, Health on B. Every other RPC is refused by the
// allow-list before the handler; the plain pin (the gateway) keeps every RPC.
func TestCallerPinRPCAllowList(t *testing.T) {
	cer := testenv.NewCert(t, "ceremony")
	var logs strings.Builder
	p := startPair(t, pairOpts{logA: &logs, tweak: func(role string, c *server.Config) {
		c.CallerPins = append(c.CallerPins, cer.Pin)
		if role == "A" {
			c.CallerRPCs = map[string][]string{cer.Pin: {"DKG", "Health"}}
		} else {
			c.CallerRPCs = map[string][]string{cer.Pin: {"Health"}}
		}
	}})
	ctx := ctx30(t)
	ca, _ := p.Env.DialAs(t, p.A.CallerAddr(), cer, p.Env.CertA.Pin)
	cb, _ := p.Env.DialAs(t, p.B.CallerAddr(), cer, p.Env.CertB.Pin)

	denied := func(name string, err error) {
		t.Helper()
		if statusCode(err) != codes.PermissionDenied || !strings.Contains(err.Error(), aclMsg) {
			t.Errorf("%s with the ceremony pin: %v, want PermissionDenied (%s)", name, err, aclMsg)
		}
	}
	allowedByACL := func(name string, err error) {
		t.Helper()
		if err != nil && strings.Contains(err.Error(), aclMsg) {
			t.Errorf("%s was refused by the allow-list: %v", name, err)
		}
	}
	calls := func(c pb.MpcPartyClient) map[string]error {
		out := map[string]error{}
		_, out["Sign"] = c.Sign(ctx, &pb.SignRequest{})
		_, out["Node"] = c.Node(ctx, &pb.NodeRequest{})
		_, out["Derive"] = c.Derive(ctx, &pb.DeriveRequest{})
		_, out["Refresh"] = c.Refresh(ctx, &pb.RefreshRequest{KeysetId: "k"})
		_, out["Unfreeze"] = c.Unfreeze(ctx, &pb.UnfreezeRequest{KeysetId: "k"})
		_, out["AdminSet"] = c.AdminSet(ctx, &pb.AdminSetRequest{})
		_, out["RecoveryKey"] = c.RecoveryKey(ctx, &pb.RecoveryKeyRequest{})
		return out
	}
	for _, c := range []struct {
		who string
		cl  pb.MpcPartyClient
	}{{"A", ca}, {"B", cb}} {
		for name, err := range calls(c.cl) {
			denied(c.who+" "+name, err)
		}
		_, err := c.cl.Health(ctx, &pb.HealthRequest{})
		allowedByACL(c.who+" Health", err)
		if err != nil {
			t.Errorf("%s Health with the ceremony pin: %v", c.who, err)
		}
	}
	_, err := ca.DKG(ctx, &pb.DKGRequest{KeysetId: "k-ceremony"}) // refused later (no admin authorization), but not by the allow-list
	allowedByACL("A DKG", err)
	if !strings.Contains(logs.String(), "caller_refused") {
		t.Error("a refused call is not logged as caller_refused")
	}

	// the gateway's plain pin: every RPC reaches the handler
	for name, err := range calls(p.Client) {
		allowedByACL("gateway "+name, err)
	}
	_, err = p.Client.Health(ctx, &pb.HealthRequest{})
	allowedByACL("gateway Health", err)
	if err != nil {
		t.Errorf("gateway Health: %v", err)
	}
	if k := p.dkg(t, "k-gw", pb.Curve_CURVE_SECP256K1); len(k) == 0 {
		t.Error("the gateway's DKG failed")
	}
}

func TestCallerRPCsConfigChecks(t *testing.T) {
	env := testenv.NewEnv(t)
	c := env.Config(t, "A", "127.0.0.1:1", "127.0.0.1:0", "")
	other := testenv.NewCert(t, "other")
	for name, rules := range map[string]map[string][]string{
		"a pin that is not a caller pin": {other.Pin: {"Health"}},
		"an unknown RPC":                 {env.CertCaller.Pin: {"Dkg"}},
		"an empty list":                  {env.CertCaller.Pin: {}},
		"a bad pin":                      {"zz": {"Health"}},
	} {
		c.CallerRPCs = rules
		if err := c.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// two spellings of one pin: which entry wins would depend on map order, so the party refuses to start
	c.CallerRPCs = map[string][]string{env.CertCaller.Pin: {"Health"}, strings.ToUpper(env.CertCaller.Pin): {"Sign"}}
	if err := c.Validate(); err == nil {
		t.Error("two spellings of one pin: accepted")
	}
	c.CallerRPCs = map[string][]string{env.CertCaller.Pin: {"Health"}}
	if err := c.Validate(); err != nil {
		t.Errorf("a valid list: %v", err)
	}
}
