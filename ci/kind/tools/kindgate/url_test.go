package main

import (
	"context"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"
)

func TestParseRPCURL(t *testing.T) {
	ok := []struct {
		in      string
		host    string
		port    int
		standIn bool
	}{
		{"https://sepolia.base.org", "sepolia.base.org", 443, false},
		{"https://base-sepolia.g.alchemy.com/v2/SECRETKEY", "base-sepolia.g.alchemy.com", 443, false},
		{"https://rpc.example.com:8443/x?apikey=SECRET", "rpc.example.com", 8443, false},
		{"http://base-sepolia.qv-sepolia-sim.svc:8545", "base-sepolia.qv-sepolia-sim.svc", 8545, true},
		{"http://base-sepolia.qv-sepolia-sim.svc.cluster.local:8545/", "base-sepolia.qv-sepolia-sim.svc.cluster.local", 8545, true},
		{"http://node.chains.svc", "node.chains.svc", 80, true},
	}
	for _, c := range ok {
		got, err := parseRPCURL(c.in)
		if err != nil || got.Host != c.host || got.Port != c.port || got.StandIn != c.standIn {
			t.Errorf("%s: got %+v, %v; want %s %d %v", c.in, got, err, c.host, c.port, c.standIn)
		}
	}
	bad := map[string]string{
		"https://user:SECRET@rpc.example.com/": "user part",
		"http://sepolia.base.org":              "must be https",
		"http://10.0.0.1:8545":                 "must be https",
		"http://a.b.c.svc:8545":                "must be https", // not <svc>.<ns>.svc
		"https://base-sepolia.qv-sim.svc:8545": "public host",
		"ftp://x.example.com":                  "must be https",
		"https://rpc.example.com:99999":        "port",
		"https:///nohost":                      "no host",
		"not a url %zz":                        "does not parse",
	}
	for in, want := range bad {
		_, err := parseRPCURL(in)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %v, want an error with %q", in, err, want)
		}
		if err != nil && strings.Contains(err.Error(), "SECRET") {
			t.Errorf("%s: the error carries the key: %v", in, err)
		}
	}
}

// A dial and a call to an unreachable host whose URL carries a key: the errors kindgate returns never carry the key or the URL.
func TestScrubURLRealErrors(t *testing.T) {
	for _, raw := range []string{
		"http://127.0.0.1:1/v2/SECRETKEY123",
		"https://nonexistent-host.invalid/v2/SECRETKEY123?apikey=SECRETQ",
		"http://user:SECRETPW@127.0.0.1:1/x",
	} {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		var err error
		rc, ec, derr := dialChain(ctx, raw)
		if derr != nil {
			err = derr
		} else {
			_, err = ec.ChainID(ctx)
			rc.Close()
		}
		cancel()
		if err == nil {
			t.Fatalf("%s: no error from an unreachable node", raw)
		}
		got := scrubURL(err, raw).Error()
		for _, secret := range []string{"SECRETKEY123", "SECRETQ", "SECRETPW", raw} {
			if strings.Contains(got, secret) {
				t.Errorf("%s: scrubbed error still carries %q: %s", raw, secret, got)
			}
		}
		if !strings.Contains(err.Error(), "SECRET") {
			t.Logf("note: the raw error did not carry the key for %s: %v", raw, err)
		}
	}
	if scrubURL(nil, "http://x/y") != nil {
		t.Error("nil must stay nil")
	}
}

func TestToBook(t *testing.T) {
	b := func(s string) *big.Int { v, _ := new(big.Int).SetString(s, 10); return v }
	cases := []struct {
		chain, posted string
		inFlight      bool
		want          string // "" = error
	}{
		{"1000000", "0", false, "1000000"},    // first funding
		{"1000000", "-1000000", false, "0"},   // booked
		{"990000", "-980000", false, "10000"}, // a top-up after a payment
		{"980000", "-990000", false, ""},      // less on chain than booked: error
		{"980000", "-990000", true, "0"},      // ... unless a payment is in flight
		{"5", "-5", true, "0"},
	}
	for _, c := range cases {
		got, err := toBook(b(c.chain), c.posted, c.inFlight)
		if c.want == "" {
			if err == nil {
				t.Errorf("%+v: want an error, got %s", c, got)
			}
			continue
		}
		if err != nil || got.String() != c.want {
			t.Errorf("%+v: got %v %v, want %s", c, got, err, c.want)
		}
	}
	if _, err := toBook(big.NewInt(1), "x", false); err == nil {
		t.Error("a posted balance that is not a number must be an error")
	}
}

// A top-up is booked once it is final: the books must hold what the chain holds at the block Reconcile reads.
func TestIsFinal(t *testing.T) {
	arrived := int64(1000) // the transfer's block
	bal := func(_ seedRow, at *big.Int) (*big.Int, error) {
		if at.Int64() >= arrived {
			return big.NewInt(50), nil
		}
		return big.NewInt(0), nil
	}
	rows := []seedRow{{sym: "USDC", shard: 1, diff: big.NewInt(50), bal: big.NewInt(50)}}
	for _, c := range []struct {
		head int64
		conf uint64
		rows []seedRow
		want bool
	}{{1000, 0, rows, true}, {1000, 300, rows, false}, {1299, 300, rows, false}, {1300, 300, rows, true}, {10, 300, rows, false}, {10, 300, nil, true}} {
		if ok, err := isFinal(c.rows, big.NewInt(c.head), c.conf, bal); err != nil || ok != c.want {
			t.Errorf("head %d, %d confirmations, %d rows: %v %v, want %v", c.head, c.conf, len(c.rows), ok, err, c.want)
		}
	}
	if _, err := isFinal(rows, big.NewInt(2000), 300, func(seedRow, *big.Int) (*big.Int, error) { return nil, errors.New("no state") }); err == nil {
		t.Error("a failed read passed")
	}
}
