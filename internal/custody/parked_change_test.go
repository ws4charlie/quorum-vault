package custody

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/ws4charlie/quorum-vault/internal/change"
)

// PC1 item 1: a parked_release needs at least two people besides the requester, whatever the tiers say, and expires after 24 hours whatever the
// configured change TTL.
func TestParkedReleaseQuorumAndWindow(t *testing.T) {
	s := &Service{Cfg: &Config{}}
	for _, c := range []struct {
		tier, want int
	}{{0, 2}, {1, 2}, {3, 3}} {
		s.Cfg.Tiers = nil
		if c.tier > 0 {
			s.Cfg.Tiers = map[string][]Tier{"BTC": {{Approvals: c.tier}}}
		}
		if got := s.ChangeApprovalsRequiredFor(change.KindParkedRelease); got != c.want {
			t.Fatalf("tier %d: quorum %d, want %d", c.tier, got, c.want)
		}
	}
	s.ChangeCfg.TTL = 72 * time.Hour
	if got := s.changeTTLFor(change.KindParkedRelease); got != 24*time.Hour {
		t.Fatalf("parked_release window %s", got)
	}
	if got := s.changeTTLFor("gate_setting"); got != 72*time.Hour {
		t.Fatalf("another kind's window %s", got)
	}
}

// The generic change routes cannot propose a parked_release with a payload of their own: only the parked route, which builds it from the core's records.
func TestParkedReleaseOnlyThroughItsRoute(t *testing.T) {
	s := &Service{Cfg: &Config{}}
	s.ChangeCfg.Org = "qv"
	_, _, err := s.CreateChange(context.Background(), ChangeRequest{Kind: change.KindParkedRelease, Payload: []byte(`{}`), RequestedBy: "alice", IdempotencyKey: "k"})
	var ic *InvalidChange
	if !errors.As(err, &ic) || ic.Field != "kind" {
		t.Fatalf("got %v, want an InvalidChange on kind", err)
	}
}
