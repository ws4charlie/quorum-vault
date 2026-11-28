package main

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/rpc"
)

// The facilitator side reads rpc_url from the onboarding output, which may carry an API key: its errors never print it.
func TestScrubURL(t *testing.T) {
	raw := "https://nonexistent-host.invalid/v2/SECRETKEY123?apikey=SECRETQ"
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var err error
	if c, derr := rpc.DialContext(ctx, raw); derr != nil {
		err = derr
	} else {
		var id string
		err = c.CallContext(ctx, &id, "eth_chainId")
		c.Close()
	}
	if err == nil {
		t.Fatal("no error from an unreachable node")
	}
	got := scrubURL(err, raw).Error()
	for _, s := range []string{"SECRETKEY123", "SECRETQ", raw} {
		if strings.Contains(got, s) {
			t.Errorf("scrubbed error carries %q: %s", s, got)
		}
	}
	if scrubURL(nil, raw) != nil {
		t.Error("nil must stay nil")
	}
}
